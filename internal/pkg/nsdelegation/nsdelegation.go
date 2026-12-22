// Package nsdelegation detects NS delegations that can be (or already were)
// taken over: delegations whose nameservers do not serve the zone (lame
// delegation, the zone can be re-created by anyone on the same provider) and
// delegations served by a cloud provider zone that is not in the inventory.
package nsdelegation

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	maxConcurrentQueries = 16
	// controlNameServer is always authoritative for the root zone; if it does not
	// look so, DNS traffic is intercepted (transparent proxy stripping the AA
	// flag) and every nameserver would look lame.
	controlNameServer = "a.root-servers.net"
	// ownershipUnknownReason explains a KindUnknownZone finding on a zone whose
	// assigned nameservers could not be read: it may be ours, not a takeover.
	ownershipUnknownReason = "zone ownership could not be read"
)

// Nameserver hostnames of the cloud DNS services where anyone can create a zone
// of any name: a delegation they do not serve can be re-created by anyone.
var (
	AWSNameServers   = regexp.MustCompile(`^ns-\d+\.awsdns-\d+\.(com|net|org|co\.uk)$`)
	AzureNameServers = regexp.MustCompile(`^ns\d-\d+\.azure-dns\.(com|net|org|info)$`)
)

// Inventory collects the NS records read from the cloud provider APIs. It is
// not safe for concurrent use.
type Inventory struct {
	zones       map[string]map[string]struct{} // zone name -> NS assigned to (any of) our zones with that name
	delegations map[string][]string            // delegated name -> NS published by our parent zone
	unverified  map[string]struct{}            // zone names whose assigned NS could not be read
	published   map[string][]string            // zone name -> NS listed in the apex NS record of our zones
}

func NewInventory() *Inventory {
	return &Inventory{
		zones:       map[string]map[string]struct{}{},
		delegations: map[string][]string{},
		unverified:  map[string]struct{}{},
		published:   map[string][]string{},
	}
}

// AddApexNSRecord records the NS set published at the apex of one of our zones.
// Unlike AddNSRecord it is not proof of ownership: the record is editable and
// may list servers that do not host the zone. Resolvers can switch to this set
// once they reach the zone, so it is probed like the parent's delegation.
func (inv *Inventory) AddApexNSRecord(zone string, nameServers []string) {
	zone = normalize(zone)
	for _, ns := range nameServers {
		inv.published[zone] = append(inv.published[zone], normalize(ns))
	}
}

// MarkOwnershipUnknown records that the nameservers assigned to one of our
// zones named zone could not be read. Its delegation is still checked; a
// provider nameserver serving it is reported as KindUnknownZone with a reason
// saying so, since it may be ours or a takeover.
func (inv *Inventory) MarkOwnershipUnknown(zone string) {
	zone = normalize(zone)
	inv.unverified[zone] = struct{}{}
	if inv.zones[zone] == nil {
		inv.zones[zone] = map[string]struct{}{}
	}
}

// AddNSRecord records an NS record set named recordName found in zone: at the
// zone apex it is the zone's own NS set, anywhere else a delegation.
func (inv *Inventory) AddNSRecord(zone, recordName string, nameServers []string) {
	zone, recordName = normalize(zone), normalize(recordName)
	if recordName != zone {
		for _, ns := range nameServers {
			inv.delegations[recordName] = append(inv.delegations[recordName], normalize(ns))
		}
		return
	}
	set := inv.zones[zone]
	if set == nil {
		set = map[string]struct{}{}
		inv.zones[zone] = set
	}
	for _, ns := range nameServers {
		set[normalize(ns)] = struct{}{}
	}
}

// Kind classifies a finding; lower values are more urgent.
type Kind int

const (
	// KindUnknownZone: a nameserver of the scanned provider answers for the
	// delegated zone, but no inventory zone of that name uses it. The zone may
	// already be taken over, or live in an account/subscription not scanned.
	KindUnknownZone Kind = iota
	// KindDangling: cloud provider nameservers do not serve the zone (or the
	// nameserver domain can be registered), so anyone can claim the delegation.
	KindDangling
	// KindLame: other nameservers do not serve the zone. Whether it can be
	// claimed depends on who runs them.
	KindLame
	// KindMisconfigured: the nameserver hostname does not exist under a domain
	// someone already owns. The delegation is broken but cannot be claimed.
	KindMisconfigured
)

// Finding groups the nameservers of one delegation that share a Kind.
type Finding struct {
	Kind        Kind
	Name        string
	NameServers []string
	Reasons     []string // Reasons[i] explains NameServers[i]; for KindUnknownZone empty unless zone ownership could not be read
	Evidence    string   // KindUnknownZone only: what the zone serves, read from each nameserver
}

// String renders the finding on one line, listing nameservers that share a
// reason together: "name -> ns1, ns2 (REFUSED); ns3 (no response)", followed
// by the evidence if any.
func (f Finding) String() string {
	var b strings.Builder
	b.WriteString(f.Name + " -> ")
	for i, ns := range f.NameServers {
		if i > 0 {
			if f.Reasons[i] == f.Reasons[i-1] {
				b.WriteString(", ")
			} else {
				b.WriteString("; ")
			}
		}
		b.WriteString(ns)
		if last := i == len(f.NameServers)-1; (last || f.Reasons[i+1] != f.Reasons[i]) && f.Reasons[i] != "" {
			b.WriteString(" (" + f.Reasons[i] + ")")
		}
	}
	if f.Evidence != "" {
		b.WriteString(" | " + f.Evidence)
	}
	return b.String()
}

// status is the outcome of probing one nameserver for one zone.
type status int

const (
	served        status = iota // authoritative answer with the zone's SOA
	notServed                   // answered without serving the zone, or did not answer
	hostMissing                 // hostname does not exist, its domain is registered
	hostClaimable               // hostname's registrable domain does not exist
	unknown                     // could not tell (e.g. resolver failure): not reported
)

type resolver interface {
	parentDelegation(ctx context.Context, zone string) ([]string, error)
	probe(ctx context.Context, nameServer, zone string) (st status, reason string)
	evidence(ctx context.Context, nameServer, zone string) string
}

// Check probes every nameserver of every delegation (the ones read from our
// zones plus the ones parents publish for our zone apexes) and returns one
// finding per delegation and Kind, sorted by Kind then name. The inventory
// check (KindUnknownZone) is limited to nameservers matching provider (e.g.
// AWSNameServers), since the inventory only knows that provider's zones.
func (inv *Inventory) Check(ctx context.Context, provider *regexp.Regexp) []Finding {
	return inv.check(ctx, defaultClient, provider)
}

func (inv *Inventory) check(ctx context.Context, r resolver, provider *regexp.Regexp) []Finding {
	if len(inv.zones) == 0 && len(inv.delegations) == 0 {
		return nil
	}
	// Returning no findings makes the NS canary go undetected, which reports the
	// failure through the self-test notification instead of flooding alerts.
	if st, reason := r.probe(ctx, controlNameServer, ""); st != served {
		slog.Error("DNS control query failed, skipping NS delegation check", "nameserver", controlNameServer, "reason", reason)
		return nil
	}

	// Zone apexes are delegated by a parent that may live outside the inventory
	// (registrar, other provider), so their delegation is read from public DNS.
	zones := slices.Sorted(maps.Keys(inv.zones))
	apexNS := make([][]string, len(zones))
	parallel(len(zones), func(i int) {
		ns, err := r.parentDelegation(ctx, zones[i])
		if err != nil {
			slog.Warn("cannot read parent delegation", "zone", zones[i], "error", err.Error())
		}
		apexNS[i] = ns
	})

	type target struct{ zone, nameServer string }
	seen := map[target]bool{}
	var targets []target
	add := func(zone string, nameServers []string) {
		for _, ns := range nameServers {
			if t := (target{zone, ns}); !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	}
	for i, zone := range zones {
		add(zone, apexNS[i])
		// Only a zone reachable from the internet is resolved through its own NS set.
		if len(apexNS[i]) > 0 {
			add(zone, inv.published[zone])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(inv.delegations)) {
		add(name, inv.delegations[name])
	}

	type result struct {
		st     status
		reason string
	}
	results := make([]result, len(targets))
	parallel(len(targets), func(i int) {
		st, reason := r.probe(ctx, targets[i].nameServer, targets[i].zone)
		results[i] = result{st, reason}
	})

	type key struct {
		kind Kind
		name string
	}
	type nsReason struct{ nameServer, reason string }
	grouped := map[key][]nsReason{}
	for i, t := range targets {
		res := results[i]
		var kind Kind
		switch res.st {
		case served:
			if _, owned := inv.zones[t.zone][t.nameServer]; owned || !provider.MatchString(t.nameServer) {
				continue
			}
			kind, res.reason = KindUnknownZone, ""
			if _, unverified := inv.unverified[t.zone]; unverified {
				res.reason = ownershipUnknownReason
			}
		case notServed:
			kind = KindLame
			if AWSNameServers.MatchString(t.nameServer) || AzureNameServers.MatchString(t.nameServer) {
				kind = KindDangling
			}
		case hostClaimable:
			kind = KindDangling
		case hostMissing:
			kind = KindMisconfigured
		default:
			slog.Warn("cannot probe nameserver, skipping it", "zone", t.zone, "nameserver", t.nameServer, "reason", res.reason)
			continue
		}
		k := key{kind, t.zone}
		grouped[k] = append(grouped[k], nsReason{t.nameServer, res.reason})
	}

	findings := make([]Finding, 0, len(grouped))
	for k, pairs := range grouped {
		// Sorted by reason so String lists the nameservers sharing one together.
		slices.SortFunc(pairs, func(a, b nsReason) int {
			return cmp.Or(strings.Compare(a.reason, b.reason), strings.Compare(a.nameServer, b.nameServer))
		})
		f := Finding{Kind: k.kind, Name: k.name}
		for _, p := range pairs {
			f.NameServers = append(f.NameServers, p.nameServer)
			f.Reasons = append(f.Reasons, p.reason)
		}
		findings = append(findings, f)
	}
	// Rare and the most urgent: worth the extra queries to make them actionable.
	parallel(len(findings), func(i int) {
		if findings[i].Kind == KindUnknownZone {
			findings[i].Evidence = collectEvidence(ctx, r, findings[i])
		}
	})
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	return findings
}

// collectEvidence reads the evidence from every nameserver of f, since each can
// serve a different copy of the zone (ours on one, an attacker's on another).
// Nameservers giving the same evidence are grouped; if they all agree it is
// returned as is, otherwise each group is labelled with its nameservers.
func collectEvidence(ctx context.Context, r resolver, f Finding) string {
	var order []string
	byEvidence := map[string][]string{}
	for _, ns := range f.NameServers {
		e := r.evidence(ctx, ns, f.Name)
		if _, seen := byEvidence[e]; !seen {
			order = append(order, e)
		}
		byEvidence[e] = append(byEvidence[e], ns)
	}
	if len(order) == 1 {
		return order[0]
	}
	groups := make([]string, len(order))
	for i, e := range order {
		groups[i] = strings.Join(byEvidence[e], ", ") + ": " + e
	}
	return strings.Join(groups, " | ")
}

// parallel runs fn(0..n-1) with at most maxConcurrentQueries running at once.
func parallel(n int, fn func(i int)) {
	sem := make(chan struct{}, maxConcurrentQueries)
	var wg sync.WaitGroup
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			fn(i)
		})
	}
	wg.Wait()
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func parentOf(name string) string {
	_, parent, found := strings.Cut(name, ".")
	if !found {
		return ""
	}
	return parent
}
