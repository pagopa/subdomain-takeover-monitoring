// Package selftest creates and verifies disposable "canary" dangling DNS
// records. A canary is a DNS record that intentionally points to a deleted
// resource; a healthy takeover scanner must always detect it. Running the
// self-test on every invocation proves the scanner is still functioning.
package selftest

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"subdomain/internal/pkg/nsdelegation"
)

// nsCanaryLabel names the NS record each canary zone delegates to its own
// nameservers. Those servers answer queries for it with a referral instead of
// an authoritative answer, so the NS delegation check must flag it as lame.
const nsCanaryLabel = "ns-canary"

// splitCNAME separates the real dangling CNAME items ("name -> target") from
// the canary ones, which contain the canary's unique random zone.
func splitCNAME(items []string, zone string) (real []string, found bool) {
	for _, item := range items {
		if strings.Contains(item, zone) {
			found = true
			continue
		}
		real = append(real, item)
	}
	return real, found
}

// splitNS separates the real NS delegation findings from the canary ones.
// found requires the canary delegation (nsRecord) to be reported as dangling.
func splitNS(findings []nsdelegation.Finding, zone, nsRecord string) (real []nsdelegation.Finding, found bool) {
	for _, f := range findings {
		if f.Name == nsRecord && f.Kind == nsdelegation.KindDangling {
			found = true
		}
		if f.Name == zone || strings.HasSuffix(f.Name, "."+zone) {
			continue
		}
		real = append(real, f)
	}
	return real, found
}

// randomHex returns a hex-encoded string of n random bytes.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
