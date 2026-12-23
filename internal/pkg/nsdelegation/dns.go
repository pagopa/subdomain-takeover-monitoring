package nsdelegation

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

const (
	queryTimeout  = 2 * time.Second
	queryAttempts = 3
)

// client talks DNS directly to nameservers. Queries never set RD, so the answer
// reflects only what the queried server itself is authoritative for.
type client struct {
	resolver *net.Resolver // recursive resolver used to find parent zones and NS addresses
	port     string
}

var defaultClient = &client{resolver: net.DefaultResolver, port: "53"}

// parentDelegation returns the NS set the parent zone publishes for zone. It
// returns nil (and no error) when a parent server authoritatively says it does
// not delegate zone, i.e. the zone is not reachable from the internet.
func (c *client) parentDelegation(ctx context.Context, zone string) ([]string, error) {
	ns, _, err := c.delegation(ctx, zone)
	return ns, err
}

// delegation is parentDelegation that also tells whether the parent answered
// NXDOMAIN (the name does not exist) rather than NOERROR without a delegation.
// Only a referral or an authoritative answer is trusted: any other response
// moves on to the next parent server.
func (c *client) delegation(ctx context.Context, zone string) (ns []string, nxdomain bool, err error) {
	parentNS, err := c.parentServers(ctx, zone)
	if err != nil {
		return nil, false, err
	}
	var childAnswer []string
	lastErr := errors.New("no parent nameserver address")
	for _, parent := range parentNS {
		ips, err := c.resolver.LookupIP(ctx, "ip4", rooted(parent))
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range ips {
			resp, err := c.exchange(ctx, ip.String(), zone, dnsmessage.TypeNS)
			if err != nil {
				lastErr = err
				continue
			}
			switch resp.RCode {
			case dnsmessage.RCodeNameError:
				if resp.Authoritative {
					return nil, true, nil
				}
				lastErr = fmt.Errorf("%s answered a non-authoritative NXDOMAIN", parent)
			case dnsmessage.RCodeSuccess:
				ns, fromChild := delegationNS(resp, zone)
				switch {
				case len(ns) > 0 && !fromChild:
					return ns, false, nil
				case len(ns) > 0:
					// This parent server also hosts zone and answered with the child's
					// apex NS, which can differ from the delegation: try the others.
					childAnswer = ns
				case resp.Authoritative:
					return nil, false, nil
				default:
					lastErr = fmt.Errorf("%s answered without a delegation for %s and is not authoritative", parent, zone)
				}
			default:
				lastErr = fmt.Errorf("%s answered %s", parent, rcodeName(resp.RCode))
			}
		}
	}
	if childAnswer != nil {
		return childAnswer, false, nil
	}
	return nil, false, fmt.Errorf("no parent nameserver of %s answered: %w", zone, lastErr)
}

// parentServers walks up from the parent of zone until it finds a name that has
// its own NS set (the zone cut) and returns those nameservers. Only "name does
// not exist / has no NS" moves up a level: any other failure is returned, so a
// broken intermediate zone is reported instead of silently skipped.
func (c *client) parentServers(ctx context.Context, zone string) ([]string, error) {
	for name := parentOf(zone); name != ""; name = parentOf(name) {
		records, err := c.resolver.LookupNS(ctx, rooted(name))
		if isNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("lookup NS %s: %w", name, err)
		}
		hosts := make([]string, 0, len(records))
		for _, r := range records {
			hosts = append(hosts, normalize(r.Host))
		}
		return hosts, nil
	}
	return nil, fmt.Errorf("no parent zone found for %s", zone)
}

// delegationNS extracts the NS set for zone from a parent's response. A parent
// normally answers with a referral (NS in the authority section, no AA); an
// authoritative answer section means it also hosts the child zone (fromChild).
func delegationNS(resp *dnsmessage.Message, zone string) (ns []string, fromChild bool) {
	for i, section := range [][]dnsmessage.Resource{resp.Answers, resp.Authorities} {
		for _, rr := range section {
			body, ok := rr.Body.(*dnsmessage.NSResource)
			if ok && normalize(rr.Header.Name.String()) == zone {
				ns = append(ns, normalize(body.NS.String()))
			}
		}
		if ns != nil {
			return ns, i == 0 && resp.Authoritative
		}
	}
	return nil, false
}

// probe asks nameServer for the SOA of zone. It returns served only for an
// authoritative NOERROR answer carrying the zone's SOA; otherwise reason
// describes what happened.
func (c *client) probe(ctx context.Context, nameServer, zone string) (status, string) {
	ips, err := c.resolver.LookupIP(ctx, "ip4", rooted(nameServer))
	if err != nil {
		if isNotFound(err) {
			// Not found also covers "exists, but has no IPv4 address".
			if _, err6 := c.resolver.LookupIP(ctx, "ip6", rooted(nameServer)); err6 == nil {
				return unknown, "nameserver has only IPv6 addresses, not probed"
			} else if !isNotFound(err6) {
				return unknown, fmt.Sprintf("cannot resolve nameserver IPv6 address: %v", err6)
			}
			return c.missingHost(ctx, nameServer)
		}
		// A resolver failure says nothing about the delegation.
		return unknown, fmt.Sprintf("cannot resolve nameserver: %v", err)
	}
	for _, ip := range ips {
		resp, err := c.exchange(ctx, ip.String(), zone, dnsmessage.TypeSOA)
		if err != nil {
			continue
		}
		if ok, reason := evaluateSOA(resp, zone); !ok {
			return notServed, reason
		}
		return served, ""
	}
	return notServed, "no response"
}

// missingHost tells whether a nonexistent nameserver hostname can be claimed:
// only if its registrable domain (e.g. "azure-dns.com") is absent from DNS,
// i.e. its parent answers an authoritative NXDOMAIN for it. DNS alone cannot
// prove the domain can be registered (held or reserved names are absent too),
// so the reason asks to check its availability.
func (c *client) missingHost(ctx context.Context, nameServer string) (status, string) {
	domain, err := publicsuffix.EffectiveTLDPlusOne(nameServer)
	if err != nil {
		return unknown, fmt.Sprintf("invalid nameserver hostname: %v", err)
	}
	ns, nxdomain, err := c.delegation(ctx, domain)
	switch {
	case err != nil:
		return unknown, fmt.Sprintf("cannot read the delegation of nameserver domain %s: %v", domain, err)
	case len(ns) > 0:
		return hostMissing, "nameserver hostname does not exist"
	case nxdomain:
		return hostClaimable, fmt.Sprintf("nameserver domain %s does not exist in DNS, it may be registrable: check its availability", domain)
	default:
		return unknown, fmt.Sprintf("nameserver domain %s exists but is not delegated", domain)
	}
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// rooted appends the root dot so the resolver does not try resolv.conf search
// domains, whose answers would mask the real one. IP literals are left as is.
func rooted(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	return host + "."
}

func evaluateSOA(resp *dnsmessage.Message, zone string) (bool, string) {
	if resp.RCode != dnsmessage.RCodeSuccess {
		return false, rcodeName(resp.RCode)
	}
	if !resp.Authoritative {
		return false, "answer not authoritative"
	}
	for _, rr := range resp.Answers {
		if _, isSOA := rr.Body.(*dnsmessage.SOAResource); isSOA && normalize(rr.Header.Name.String()) == zone {
			return true, ""
		}
	}
	return false, "no SOA in answer"
}

func rcodeName(rc dnsmessage.RCode) string {
	switch rc {
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return rc.String()
	}
}

// exchange sends one non-recursive query to server, retrying on network errors
// and falling back to TCP when the UDP answer is truncated.
func (c *client) exchange(ctx context.Context, server, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	id := uint16(rand.Uint32())
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(server, c.port)
	var lastErr error
	for range queryAttempts {
		resp, err := c.roundTrip(ctx, "udp", addr, query)
		if err == nil && resp.Truncated {
			resp, err = c.roundTrip(ctx, "tcp", addr, query)
		}
		if err == nil && resp.ID != id {
			err = fmt.Errorf("response id %d does not match query id %d", resp.ID, id)
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (c *client) roundTrip(ctx context.Context, network, addr string, query []byte) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	var buf []byte
	if network == "tcp" {
		// DNS over TCP prefixes every message with its 2-byte length.
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		buf = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf = make([]byte, 512) // no EDNS0 in the query, so UDP answers are capped at 512 bytes
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		buf = buf[:n]
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(buf); err != nil {
		return nil, err
	}
	return &resp, nil
}
