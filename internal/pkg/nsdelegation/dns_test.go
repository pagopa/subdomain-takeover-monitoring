package nsdelegation

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeServer is a UDP+TCP DNS server on 127.0.0.1 answering from a table.
// Names under "big." get a truncated UDP answer so the client must retry on TCP.
type fakeServer struct {
	port    string
	answers map[string]func(m *dnsmessage.Message) // "name type" -> fills the response
}

func startFakeServer(t *testing.T, answers map[string]func(m *dnsmessage.Message)) *fakeServer {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(udp.LocalAddr().String())
	tcp, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		udp.Close()
		t.Skipf("cannot bind TCP on the UDP port: %v", err)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	s := &fakeServer{port: port, answers: answers}

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := s.respond(buf[:n], false); resp != nil {
				udp.WriteTo(resp, addr)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err == nil {
				req := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, req); err == nil {
					resp := s.respond(req, true)
					conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
				}
			}
			conn.Close()
		}
	}()
	return s
}

func (s *fakeServer) respond(req []byte, tcp bool) []byte {
	var q dnsmessage.Message
	if q.Unpack(req) != nil || len(q.Questions) != 1 {
		return nil
	}
	question := q.Questions[0]
	m := dnsmessage.Message{
		// Behaves as a recursive resolver for RD queries (the Go resolver's lookups), as authoritative otherwise.
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: q.RecursionDesired},
		Questions: q.Questions,
	}
	name := normalize(question.Name.String())
	if fill, ok := s.answers[name+" "+question.Type.String()]; ok {
		fill(&m)
	} else if fill, ok := s.answers["*."+parentOf(name)+" "+question.Type.String()]; ok {
		fill(&m) // wildcard entry
	} else {
		m.RCode = dnsmessage.RCodeRefused
	}
	if !tcp && parentOf(name) == "big.test" {
		m = dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, Questions: q.Questions}
	}
	out, _ := m.Pack()
	return out
}

func rrName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s + ".") }

func soa(zone string) func(m *dnsmessage.Message) {
	return func(m *dnsmessage.Message) {
		m.Authoritative = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: rrName(zone), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.SOAResource{NS: rrName("ns.test"), MBox: rrName("hostmaster.test")},
		}}
	}
}

func nsRecords(zone string, hosts ...string) []dnsmessage.Resource {
	var rrs []dnsmessage.Resource
	for _, h := range hosts {
		rrs = append(rrs, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: rrName(zone), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.NSResource{NS: rrName(h)},
		})
	}
	return rrs
}

func aRecord(name string) func(m *dnsmessage.Message) {
	return aRecordIP(name, [4]byte{127, 0, 0, 1})
}

func aRecordIP(name string, ip [4]byte) func(m *dnsmessage.Message) {
	return func(m *dnsmessage.Message) {
		m.Authoritative = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: rrName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: ip},
		}}
	}
}

func cnameRecord(name, target string) func(m *dnsmessage.Message) {
	return func(m *dnsmessage.Message) {
		m.Authoritative = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: rrName(name), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.CNAMEResource{CNAME: rrName(target)},
		}}
	}
}

func ptrRecord(name, target string) func(m *dnsmessage.Message) {
	return func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: rrName(name), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.PTRResource{PTR: rrName(target)},
		}}
	}
}

// newTestClient sends every query, recursive lookups included, to the fake server.
func newTestClient(s *fakeServer) *client {
	return &client{
		port: s.port,
		resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", s.port))
		}},
	}
}

func TestProbe(t *testing.T) {
	s := startFakeServer(t, map[string]func(m *dnsmessage.Message){
		"ok.test TypeSOA":       soa("ok.test"),
		"zone.big.test TypeSOA": soa("zone.big.test"),
		"noaa.test TypeSOA": func(m *dnsmessage.Message) {
			soa("noaa.test")(m)
			m.Authoritative = false
		},
		"referral.test TypeSOA": func(m *dnsmessage.Message) { m.Authorities = nsRecords("referral.test", "ns.other.test") },
		"gone.test TypeSOA":     func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError },
	})
	c := newTestClient(s)

	tests := []struct {
		zone       string
		wantStatus status
		wantReason string
	}{
		{"ok.test", served, ""},
		{"zone.big.test", served, ""}, // truncated over UDP, answered over TCP
		{"noaa.test", notServed, "answer not authoritative"},
		{"referral.test", notServed, "answer not authoritative"},
		{"gone.test", notServed, "NXDOMAIN"},
		{"deleted.test", notServed, "REFUSED"},
	}
	for _, tt := range tests {
		t.Run(tt.zone, func(t *testing.T) {
			st, reason := c.probe(context.Background(), "127.0.0.1", tt.zone)
			if st != tt.wantStatus || reason != tt.wantReason {
				t.Errorf("probe(%s) = %v, %q; want %v, %q", tt.zone, st, reason, tt.wantStatus, tt.wantReason)
			}
		})
	}
}

func TestProbeNameServerHost(t *testing.T) {
	nxdomain := func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }
	noData := func(m *dnsmessage.Message) { m.Authoritative = true }
	servfail := func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeServerFailure }
	s := startFakeServer(t, map[string]func(m *dnsmessage.Message){
		"ns.good.test TypeA": aRecord("ns.good.test"),
		"ok.test TypeSOA":    soa("ok.test"),
		// The TLD's nameserver, asked directly whether a nameserver domain is delegated.
		"test TypeNS":                   func(m *dnsmessage.Message) { m.Answers = nsRecords("test", "ns.tld.test") },
		"ns.tld.test TypeA":             aRecord("ns.tld.test"),
		"ns9.owned.test TypeA":          nxdomain,
		"ns9.owned.test TypeAAAA":       nxdomain,
		"owned.test TypeNS":             func(m *dnsmessage.Message) { m.Authorities = nsRecords("owned.test", "ns1.owned.test") },
		"ns.unregistered.test TypeA":    nxdomain,
		"ns.unregistered.test TypeAAAA": nxdomain,
		"unregistered.test TypeNS":      func(m *dnsmessage.Message) { m.Authoritative, m.RCode = true, dnsmessage.RCodeNameError },
		// A non-authoritative NXDOMAIN from the TLD is not proof the domain is unregistered.
		"ns.lamenx.test TypeA":    nxdomain,
		"ns.lamenx.test TypeAAAA": nxdomain,
		"lamenx.test TypeNS":      nxdomain,
		// The TLD knows the name but does not delegate it: not proof it is unregistered.
		"ns.nodelegation.test TypeA":    nxdomain,
		"ns.nodelegation.test TypeAAAA": nxdomain,
		"nodelegation.test TypeNS":      noData,
		"ns.v6only.test TypeA":          noData,
		"ns.v6only.test TypeAAAA": func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: rrName("ns.v6only.test"), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}},
			}}
		},
		// No IPv4 address and a failing IPv6 lookup: not proof the host is missing.
		"ns.v6flaky.test TypeA":    noData,
		"ns.v6flaky.test TypeAAAA": servfail,
		// ns.broken.test is not in the table: the resolver answers REFUSED.
	})
	c := newTestClient(s)

	tests := []struct {
		nameServer string
		wantStatus status
		wantReason string
	}{
		{"ns.good.test", served, ""},
		{"ns9.owned.test", hostMissing, "nameserver hostname does not exist"},
		{"ns.unregistered.test", hostClaimable, "nameserver domain unregistered.test does not exist in DNS, it may be registrable: check its availability"},
		{"ns.lamenx.test", unknown, "cannot read the delegation of nameserver domain lamenx.test"},
		{"ns.nodelegation.test", unknown, "nameserver domain nodelegation.test exists but is not delegated"},
		{"ns.v6only.test", unknown, "nameserver has only IPv6 addresses, not probed"},
		{"ns.v6flaky.test", unknown, "cannot resolve nameserver IPv6 address"},
		{"ns.broken.test", unknown, ""},
	}
	for _, tt := range tests {
		t.Run(tt.nameServer, func(t *testing.T) {
			st, reason := c.probe(context.Background(), tt.nameServer, "ok.test")
			if st != tt.wantStatus || !strings.HasPrefix(reason, tt.wantReason) {
				t.Errorf("probe(%s) = %v, %q; want %v, %q", tt.nameServer, st, reason, tt.wantStatus, tt.wantReason)
			}
		})
	}
}

func TestEvidence(t *testing.T) {
	noWildcard := func(m *dnsmessage.Message) { m.Authoritative, m.RCode = true, dnsmessage.RCodeNameError }
	s := startFakeServer(t, map[string]func(m *dnsmessage.Message){
		// A catch-all zone on a host with reverse DNS (documentation IPs, RFC 5737).
		"taken.test TypeA":                aRecordIP("taken.test", [4]byte{192, 0, 2, 10}),
		"*.taken.test TypeA":              aRecordIP("any.taken.test", [4]byte{192, 0, 2, 10}),
		"10.2.0.192.in-addr.arpa TypePTR": ptrRecord("10.2.0.192.in-addr.arpa", "vps1.hosting.test"),
		"noptr.test TypeA":                aRecordIP("noptr.test", [4]byte{192, 0, 2, 20}),
		"*.noptr.test TypeA":              noWildcard,
		"empty.test TypeA":                func(m *dnsmessage.Message) { m.Authoritative = true },
		"*.empty.test TypeA":              noWildcard,
		// An authoritative server returns only the CNAME for an out-of-zone target.
		"cname.test TypeA":   func(m *dnsmessage.Message) { m.Authoritative = true },
		"*.cname.test TypeA": cnameRecord("any.cname.test", "phish.attacker.test"),
		// A malicious target: newline and Slack markup must not reach the report.
		"inject.test TypeA":   func(m *dnsmessage.Message) { m.Authoritative = true },
		"*.inject.test TypeA": cnameRecord("any.inject.test", "Evil\n<!channel>*x*.attacker.test"),
		// The wildcard query is REFUSED (not in the table): inconclusive, not "no".
		"refused.test TypeA": func(m *dnsmessage.Message) { m.Authoritative = true },
		// An AAAA-only wildcard: the A query for a random name is NOERROR without data.
		"v6wild.test TypeA":   func(m *dnsmessage.Message) { m.Authoritative = true },
		"*.v6wild.test TypeA": func(m *dnsmessage.Message) { m.Authoritative = true },
		// unavailable.test is not in the table: the apex query is REFUSED.
	})
	c := newTestClient(s)

	tests := []struct{ zone, want string }{
		{"taken.test", "apex A: 192.0.2.10 [vps1.hosting.test]; wildcard: yes -> 192.0.2.10"},
		{"noptr.test", "apex A: 192.0.2.20 [no reverse DNS]; wildcard: no"},
		{"empty.test", "apex A: none; wildcard: no"},
		{"cname.test", "apex A: none; wildcard: yes -> CNAME phish.attacker.test"},
		{"inject.test", "apex A: none; wildcard: yes -> CNAME evil???channel??x?.attacker.test"},
		{"refused.test", "apex A: none; wildcard: unknown"},
		{"v6wild.test", "apex A: none; wildcard: yes (no A or CNAME records)"},
		{"unavailable.test", "evidence unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.zone, func(t *testing.T) {
			if got := c.evidence(context.Background(), "127.0.0.1", tt.zone); got != tt.want {
				t.Errorf("evidence(%s) = %q, want %q", tt.zone, got, tt.want)
			}
		})
	}
}

func TestProbeUnreachable(t *testing.T) {
	// Nothing listens on this port: every attempt fails and the NS is reported lame.
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	conn.Close()
	c := &client{resolver: net.DefaultResolver, port: port}
	if st, reason := c.probe(context.Background(), "127.0.0.1", "any.test"); st != notServed || reason != "no response" {
		t.Errorf("probe() = %v, %q; want notServed, \"no response\"", st, reason)
	}
}

func TestParentDelegation(t *testing.T) {
	s := startFakeServer(t, map[string]func(m *dnsmessage.Message){
		// example.test is the zone cut; mid.example.test is just a name inside it (NOERROR, no NS).
		"example.test TypeNS":     func(m *dnsmessage.Message) { m.Answers = nsRecords("example.test", "ns.parent.test") },
		"ns.parent.test TypeA":    aRecord("ns.parent.test"),
		"mid.example.test TypeNS": func(m *dnsmessage.Message) {},
		// Referral, as a parent normally answers.
		"checkout.example.test TypeNS": func(m *dnsmessage.Message) {
			m.Authorities = nsRecords("checkout.example.test", "NS1-02.azure-dns.com", "ns2-02.azure-dns.net")
		},
		// Parent also hosts the child: authoritative answer section.
		"same.example.test TypeNS": func(m *dnsmessage.Message) {
			m.Authoritative = true
			m.Answers = nsRecords("same.example.test", "ns1.test")
		},
		"x.mid.example.test TypeNS": func(m *dnsmessage.Message) {
			m.Authorities = nsRecords("x.mid.example.test", "ns1.test")
		},
		"orphan.example.test TypeNS": func(m *dnsmessage.Message) { m.Authoritative, m.RCode = true, dnsmessage.RCodeNameError },
		"plain.example.test TypeNS":  func(m *dnsmessage.Message) { m.Authoritative = true }, // name exists, no NS
		// Negative answers without AA are not proof the parent has no delegation.
		"lamenx.example.test TypeNS":     func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError },
		"lamenodata.example.test TypeNS": func(m *dnsmessage.Message) {},
	})
	c := newTestClient(s)

	tests := []struct {
		zone    string
		want    []string
		wantErr bool
	}{
		{"checkout.example.test", []string{"ns1-02.azure-dns.com", "ns2-02.azure-dns.net"}, false},
		{"same.example.test", []string{"ns1.test"}, false},
		{"x.mid.example.test", []string{"ns1.test"}, false}, // parent found two levels up
		{"orphan.example.test", nil, false},
		{"plain.example.test", nil, false},
		{"lamenx.example.test", nil, true},
		{"lamenodata.example.test", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.zone, func(t *testing.T) {
			got, err := c.parentDelegation(context.Background(), tt.zone)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parentDelegation(%s) error = %v, want error %v", tt.zone, err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("parentDelegation(%s) = %q, want %q", tt.zone, got, tt.want)
			}
		})
	}
}

func TestParentDelegationBrokenParent(t *testing.T) {
	// The recursive resolver fails (REFUSED) for the parent: report it instead
	// of walking further up.
	s := startFakeServer(t, nil)
	if _, err := newTestClient(s).parentDelegation(context.Background(), "child.broken.test"); err == nil {
		t.Error("parentDelegation() error = nil, want error for a failing parent lookup")
	}
}
