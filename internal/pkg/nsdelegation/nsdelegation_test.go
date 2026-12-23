package nsdelegation

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"testing"
)

type probeResult struct {
	st     status
	reason string
}

type fakeResolver struct {
	parents   map[string][]string    // zone -> NS published by its parent (missing = not delegated)
	results   map[string]probeResult // "ns zone" -> result; missing = served
	evidences map[string]string      // "ns zone" -> evidence; missing = "evidence for <zone>"
	mu        sync.Mutex
	probed    []string
}

func (f *fakeResolver) parentDelegation(_ context.Context, zone string) ([]string, error) {
	return f.parents[zone], nil
}

func (f *fakeResolver) probe(_ context.Context, nameServer, zone string) (status, string) {
	f.mu.Lock()
	f.probed = append(f.probed, nameServer+" "+zone)
	f.mu.Unlock()
	r, ok := f.results[nameServer+" "+zone]
	if !ok {
		return served, ""
	}
	return r.st, r.reason
}

func (f *fakeResolver) evidence(_ context.Context, nameServer, zone string) string {
	if e, ok := f.evidences[nameServer+" "+zone]; ok {
		return e
	}
	return "evidence for " + zone
}

func TestCheck(t *testing.T) {
	inv := NewInventory()
	// Mixed case and trailing dots, as the provider APIs return them.
	inv.AddNSRecord("Example.COM.", "example.com.", []string{"ns1-02.azure-dns.com.", "ns2-02.azure-dns.net."})
	inv.AddNSRecord("example.com", "dev.example.com.", []string{"ns1-07.azure-dns.com.", "ns2-07.azure-dns.net.", "ns3-07.azure-dns.org."})
	inv.AddNSRecord("example.com", "ext.example.com", []string{"ns1.example.net", "ns2.example.net", "ns1.expired.example"})
	inv.AddNSRecord("example.com", "typo.example.com", []string{"ns1-09.azure-dns.com", "ns2-09.azure-dns.com"})
	inv.AddNSRecord("example.com", "flaky.example.com", []string{"ns1-05.azure-dns.com"})
	// Served by a third-party server whose name merely contains the provider's domain.
	inv.AddNSRecord("example.com", "self.example.com", []string{"ns1.azure-dns.example.net"})
	inv.AddNSRecord("dev.example.com", "dev.example.com", []string{"ns1-07.azure-dns.com", "ns3-07.azure-dns.org"})
	inv.AddNSRecord("typo.example.com", "typo.example.com", []string{"ns1-09.azure-dns.com", "ns2-09.azure-dns.net"})
	inv.AddNSRecord("unused.example.org", "unused.example.org", []string{"ns1-09.azure-dns.com"})

	r := &fakeResolver{
		parents: map[string][]string{
			// The parent still lists an old NS set (ns3-05, ns4-05) that no inventory zone owns.
			"example.com": {"ns1-02.azure-dns.com", "ns2-02.azure-dns.net", "ns3-05.azure-dns.org", "ns4-05.azure-dns.info"},
			// The parent's delegation matches the one read from example.com.
			"dev.example.com": {"ns1-07.azure-dns.com", "ns2-07.azure-dns.net", "ns3-07.azure-dns.org"},
		},
		results: map[string]probeResult{
			"ns2-07.azure-dns.net dev.example.com":   {notServed, "REFUSED"},
			"ns1.example.net ext.example.com":        {notServed, "no response"},
			"ns2.example.net ext.example.com":        {notServed, "REFUSED"},
			"ns1.expired.example ext.example.com":    {hostClaimable, "nameserver domain expired.example does not exist in DNS, it may be registrable: check its availability"},
			"ns2-09.azure-dns.com typo.example.com":  {hostMissing, "nameserver hostname does not exist"},
			"ns1-05.azure-dns.com flaky.example.com": {unknown, "cannot resolve nameserver: timeout"},
		},
	}

	got := inv.check(context.Background(), r, AzureNameServers)
	want := []Finding{
		// Only possible takeovers get evidence; their nameservers all give the same here.
		{KindUnknownZone, "example.com", []string{"ns3-05.azure-dns.org", "ns4-05.azure-dns.info"}, []string{"", ""},
			"evidence for example.com"},
		{KindDangling, "dev.example.com", []string{"ns2-07.azure-dns.net"}, []string{"REFUSED"}, ""},
		// A claimable NS domain is dangling; other servers not serving the zone are only lame.
		{KindDangling, "ext.example.com", []string{"ns1.expired.example"}, []string{"nameserver domain expired.example does not exist in DNS, it may be registrable: check its availability"}, ""},
		// Nameservers are sorted by reason, then name.
		{KindLame, "ext.example.com", []string{"ns2.example.net", "ns1.example.net"}, []string{"REFUSED", "no response"}, ""},
		{KindMisconfigured, "typo.example.com", []string{"ns2-09.azure-dns.com"}, []string{"nameserver hostname does not exist"}, ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("check() =\n%+v\nwant\n%+v", got, want)
	}

	slices.Sort(r.probed)
	wantProbed := []string{
		"a.root-servers.net ", // control query
		"ns1-02.azure-dns.com example.com",
		"ns1-05.azure-dns.com flaky.example.com",
		"ns1-07.azure-dns.com dev.example.com", // probed once: apex and in-zone delegation are deduplicated
		"ns1-09.azure-dns.com typo.example.com",
		"ns1.azure-dns.example.net self.example.com",
		"ns1.example.net ext.example.com",
		"ns1.expired.example ext.example.com",
		"ns2-02.azure-dns.net example.com",
		"ns2-07.azure-dns.net dev.example.com",
		"ns2-09.azure-dns.com typo.example.com",
		"ns2.example.net ext.example.com",
		"ns3-05.azure-dns.org example.com",
		"ns3-07.azure-dns.org dev.example.com",
		"ns4-05.azure-dns.info example.com",
	}
	if !slices.Equal(r.probed, wantProbed) {
		t.Errorf("probed =\n%q\nwant\n%q (unused.example.org is not delegated and must not be probed)", r.probed, wantProbed)
	}
}

func TestFindingString(t *testing.T) {
	tests := []struct {
		name    string
		finding Finding
		want    string
	}{
		{
			name:    "same reason on one line",
			finding: Finding{KindDangling, "dev.example.com", []string{"ns-1.awsdns-01.com", "ns-2.awsdns-02.net"}, []string{"REFUSED", "REFUSED"}, ""},
			want:    "dev.example.com -> ns-1.awsdns-01.com, ns-2.awsdns-02.net (REFUSED)",
		},
		{
			name:    "different reasons",
			finding: Finding{KindDangling, "x.example.com", []string{"a.example.com", "b.example.com", "c.example.com"}, []string{"REFUSED", "REFUSED", "no response"}, ""},
			want:    "x.example.com -> a.example.com, b.example.com (REFUSED); c.example.com (no response)",
		},
		{
			name:    "no reason, with evidence",
			finding: Finding{KindUnknownZone, "staging.example.com", []string{"ns1-01.azure-dns.com", "ns2-01.azure-dns.net"}, []string{"", ""}, "apex A: 192.0.2.10 [no reverse DNS]; wildcard: no"},
			want:    "staging.example.com -> ns1-01.azure-dns.com, ns2-01.azure-dns.net | apex A: 192.0.2.10 [no reverse DNS]; wildcard: no",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.finding.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckInterceptedDNS(t *testing.T) {
	inv := NewInventory()
	inv.AddNSRecord("example.com", "dev.example.com", []string{"ns1-07.azure-dns.com"})
	r := &fakeResolver{results: map[string]probeResult{
		"a.root-servers.net ":                  {notServed, "answer not authoritative"},
		"ns1-07.azure-dns.com dev.example.com": {notServed, "answer not authoritative"},
	}}
	if got := inv.check(context.Background(), r, AzureNameServers); len(got) != 0 {
		t.Errorf("check() with failing control query = %+v, want none", got)
	}
	if len(r.probed) != 1 {
		t.Errorf("probed = %q, want only the control query", r.probed)
	}
}

func TestCheckEmptyInventory(t *testing.T) {
	if got := NewInventory().check(context.Background(), &fakeResolver{}, AWSNameServers); len(got) != 0 {
		t.Errorf("check() on empty inventory = %+v, want none", got)
	}
}

func TestCheckOwnershipUnknown(t *testing.T) {
	// The parent of example.com delegates it to two Azure nameservers; the
	// inventory knows the zone exists but cannot tell which nameservers it uses.
	parents := map[string][]string{"example.com": {"ns1-05.azure-dns.com", "ns2-05.azure-dns.net"}}
	tests := []struct {
		name    string
		unknown bool
		results map[string]probeResult
		want    []Finding
	}{
		{
			name: "known zone with foreign nameservers is a possible takeover",
			want: []Finding{{KindUnknownZone, "example.com", []string{"ns1-05.azure-dns.com", "ns2-05.azure-dns.net"}, []string{"", ""},
				"evidence for example.com"}},
		},
		{
			name:    "ownership unknown: reported with a reason",
			unknown: true,
			want: []Finding{{KindUnknownZone, "example.com", []string{"ns1-05.azure-dns.com", "ns2-05.azure-dns.net"},
				[]string{ownershipUnknownReason, ownershipUnknownReason}, "evidence for example.com"}},
		},
		{
			name:    "ownership unknown: dangling nameservers still reported",
			unknown: true,
			results: map[string]probeResult{"ns2-05.azure-dns.net example.com": {notServed, "REFUSED"}},
			want: []Finding{
				{KindUnknownZone, "example.com", []string{"ns1-05.azure-dns.com"}, []string{ownershipUnknownReason},
					"evidence for example.com"},
				{KindDangling, "example.com", []string{"ns2-05.azure-dns.net"}, []string{"REFUSED"}, ""},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := NewInventory()
			if tt.unknown {
				inv.MarkOwnershipUnknown("Example.com.")
			} else {
				inv.AddNSRecord("example.com", "example.com", []string{"ns1-01.azure-dns.com"})
			}
			r := &fakeResolver{parents: parents, results: tt.results}
			if got := inv.check(context.Background(), r, AzureNameServers); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("check() =\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

func TestCheckPublishedApexNS(t *testing.T) {
	// example.com is ours on ns1-01; its apex NS record may list other servers.
	delegated := map[string][]string{"example.com": {"ns1-01.azure-dns.com"}}
	tests := []struct {
		name       string
		parents    map[string][]string
		published  []string
		results    map[string]probeResult
		want       []Finding
		wantProbed []string
	}{
		{
			name:       "published set matches the delegation: probed once",
			parents:    delegated,
			published:  []string{"NS1-01.azure-dns.com."},
			want:       []Finding{},
			wantProbed: []string{"a.root-servers.net ", "ns1-01.azure-dns.com example.com"},
		},
		{
			name:       "published server not serving the zone is dangling",
			parents:    delegated,
			published:  []string{"ns1-01.azure-dns.com", "ns2-07.azure-dns.net"},
			results:    map[string]probeResult{"ns2-07.azure-dns.net example.com": {notServed, "REFUSED"}},
			want:       []Finding{{KindDangling, "example.com", []string{"ns2-07.azure-dns.net"}, []string{"REFUSED"}, ""}},
			wantProbed: []string{"a.root-servers.net ", "ns1-01.azure-dns.com example.com", "ns2-07.azure-dns.net example.com"},
		},
		{
			name:      "published server hosting another zone of that name is a possible takeover",
			parents:   delegated,
			published: []string{"ns3-09.azure-dns.org"},
			want: []Finding{{KindUnknownZone, "example.com", []string{"ns3-09.azure-dns.org"}, []string{""},
				"evidence for example.com"}},
			wantProbed: []string{"a.root-servers.net ", "ns1-01.azure-dns.com example.com", "ns3-09.azure-dns.org example.com"},
		},
		{
			name:       "zone not delegated: published set not probed",
			published:  []string{"ns2-07.azure-dns.net"},
			results:    map[string]probeResult{"ns2-07.azure-dns.net example.com": {notServed, "REFUSED"}},
			want:       []Finding{},
			wantProbed: []string{"a.root-servers.net "},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := NewInventory()
			inv.AddNSRecord("example.com", "example.com", []string{"ns1-01.azure-dns.com"})
			inv.AddApexNSRecord("Example.com.", tt.published)
			r := &fakeResolver{parents: tt.parents, results: tt.results}
			if got := inv.check(context.Background(), r, AzureNameServers); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("check() =\n%+v\nwant\n%+v", got, tt.want)
			}
			slices.Sort(r.probed)
			if !slices.Equal(r.probed, tt.wantProbed) {
				t.Errorf("probed = %q, want %q", r.probed, tt.wantProbed)
			}
		})
	}
}

func TestCollectEvidence(t *testing.T) {
	f := Finding{Kind: KindUnknownZone, Name: "example.com",
		NameServers: []string{"ns1-05.azure-dns.com", "ns2-05.azure-dns.net", "ns3-06.azure-dns.org"}}
	tests := []struct {
		name      string
		evidences map[string]string
		want      string
	}{
		{
			name: "all nameservers agree: unlabelled",
			want: "evidence for example.com",
		},
		{
			name: "an attacker copy on one nameserver is labelled with its source",
			evidences: map[string]string{
				"ns1-05.azure-dns.com example.com": "apex A: 192.0.2.10 [ours]; wildcard: no",
				"ns2-05.azure-dns.net example.com": "apex A: 192.0.2.10 [ours]; wildcard: no",
				"ns3-06.azure-dns.org example.com": "apex A: 198.51.100.7 [vps.attacker.test]; wildcard: yes -> 198.51.100.7",
			},
			want: "ns1-05.azure-dns.com, ns2-05.azure-dns.net: apex A: 192.0.2.10 [ours]; wildcard: no" +
				" | ns3-06.azure-dns.org: apex A: 198.51.100.7 [vps.attacker.test]; wildcard: yes -> 198.51.100.7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeResolver{evidences: tt.evidences}
			if got := collectEvidence(context.Background(), r, f); got != tt.want {
				t.Errorf("collectEvidence() =\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}
