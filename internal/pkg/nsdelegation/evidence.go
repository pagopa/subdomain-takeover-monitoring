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

	wildcard, err := c.aRecords(ctx, server, fmt.Sprintf("wildcard-check-%x.%s", rand.Uint64(), zone))
	switch {
	case err != nil:
		parts = append(parts, "wildcard: unknown")
	case len(wildcard) > 0:
		parts = append(parts, "wildcard: yes -> "+strings.Join(wildcard, ", "))
	default:
		parts = append(parts, "wildcard: no")
	}
	return strings.Join(parts, "; ")
}

// aRecords returns the A records server answers for name.
func (c *client) aRecords(ctx context.Context, server, name string) ([]string, error) {
	resp, err := c.exchange(ctx, server, name, dnsmessage.TypeA)
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, rr := range resp.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, fmt.Sprintf("%d.%d.%d.%d", a.A[0], a.A[1], a.A[2], a.A[3]))
		}
	}
	return ips, nil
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
