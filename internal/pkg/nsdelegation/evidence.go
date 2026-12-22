package nsdelegation

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxEvidenceIPs      = 3
	evidenceUnavailable = "evidence unavailable"
)

// evidence describes what a zone missing from the inventory serves, read
// directly from nameServer: the apex A records with their reverse DNS names,
// and whether a random name resolves (wildcard). IPs outside the organization's
// ranges or a catch-all wildcard point to a takeover rather than a zone in an
// unscanned account.
func (c *client) evidence(ctx context.Context, nameServer, zone string) string {
	ips, err := c.resolver.LookupIP(ctx, "ip4", rooted(nameServer))
	if err != nil || len(ips) == 0 {
		return evidenceUnavailable
	}
	server := ips[0].String()

	apex, err := c.aRecords(ctx, server, zone)
	if err != nil {
		return evidenceUnavailable
	}
	parts := []string{"apex A: none"}
	if len(apex) > 0 {
		described := make([]string, 0, maxEvidenceIPs+1)
		for _, ip := range apex[:min(len(apex), maxEvidenceIPs)] {
			described = append(described, ip+" ["+c.reverseName(ctx, ip)+"]")
		}
		if len(apex) > maxEvidenceIPs {
			described = append(described, fmt.Sprintf("+%d more", len(apex)-maxEvidenceIPs))
		}
		parts[0] = "apex A: " + strings.Join(described, ", ")
	}

	wildcard, err := c.exchange(ctx, server, fmt.Sprintf("wildcard-check-%x.%s", rand.Uint64(), zone), dnsmessage.TypeA)
	if err != nil || !wildcard.Authoritative ||
		(wildcard.RCode != dnsmessage.RCodeSuccess && wildcard.RCode != dnsmessage.RCodeNameError) {
		parts = append(parts, "wildcard: unknown")
	} else {
		var targets []string
		for _, rr := range wildcard.Answers {
			switch body := rr.Body.(type) {
			case *dnsmessage.AResource:
				targets = append(targets, fmt.Sprintf("%d.%d.%d.%d", body.A[0], body.A[1], body.A[2], body.A[3]))
			case *dnsmessage.CNAMEResource:
				targets = append(targets, "CNAME "+safeHostname(body.CNAME))
			}
		}
		switch {
		case len(targets) > 0:
			parts = append(parts, "wildcard: yes -> "+strings.Join(targets, ", "))
		case wildcard.RCode == dnsmessage.RCodeNameError:
			parts = append(parts, "wildcard: no")
		default:
			// NOERROR without data: the random name exists, so a wildcard serves
			// other record types (e.g. AAAA only).
			parts = append(parts, "wildcard: yes (no A or CNAME records)")
		}
	}
	return strings.Join(parts, "; ")
}

// aRecords returns the A records server answers for name.
func (c *client) aRecords(ctx context.Context, server, name string) ([]string, error) {
	resp, err := c.exchange(ctx, server, name, dnsmessage.TypeA)
	if err != nil {
		return nil, err
	}
	if resp.RCode != dnsmessage.RCodeSuccess && resp.RCode != dnsmessage.RCodeNameError {
		return nil, fmt.Errorf("A query for %s answered %s", name, rcodeName(resp.RCode))
	}
	if !resp.Authoritative {
		return nil, fmt.Errorf("A answer for %s is not authoritative", name)
	}
	var ips []string
	for _, rr := range resp.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, fmt.Sprintf("%d.%d.%d.%d", a.A[0], a.A[1], a.A[2], a.A[3]))
		}
	}
	return ips, nil
}

// safeHostname renders a name answered by the probed nameserver, which may be
// attacker-controlled, for the Slack report. DNS labels can hold any byte, so
// every character that cannot appear in a hostname (newlines, Slack markup
// such as "<!channel>") becomes '?'.
func safeHostname(name dnsmessage.Name) string {
	return strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9', r == '.', r == '-', r == '_':
			return r
		default:
			return '?'
		}
	}, normalize(name.String()))
}

// reverseName returns the PTR names of ip, which usually name the hosting
// provider (e.g. "*.cloudapp.azure.com", "*.compute.amazonaws.com").
func (c *client) reverseName(ctx context.Context, ip string) string {
	names, err := c.resolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return "no reverse DNS"
	}
	for i := range names {
		names[i] = normalize(names[i])
	}
	return strings.Join(names, ", ")
}
