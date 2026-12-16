package dnsserver

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

	"netio.dns-server/internal/cache"
	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

type testWriter struct {
	msg    *dns.Msg
	remote net.Addr
}

func (w *testWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (w *testWriter) RemoteAddr() net.Addr      { return w.remote }
func (w *testWriter) WriteMsg(m *dns.Msg) error { w.msg = m; return nil }
func (w *testWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	w.msg = m
	return len(b), nil
}
func (w *testWriter) Close() error        { return nil }
func (w *testWriter) TsigStatus() error   { return nil }
func (w *testWriter) TsigTimersOnly(bool) {}
func (w *testWriter) Hijack()             {}

func u32(v uint32) *uint32 { return &v }

func testZone() *zone.ZoneFile {
	long := strings.Repeat("k", 600) // DKIM-sized TXT value (> 255 bytes)
	return &zone.ZoneFile{
		Zone:       "example.com.",
		Serial:     2026010101,
		TTLDefault: 300,
		SOA: zone.SOA{MName: "ns1.example.com.", RName: "host.master@example.com",
			Refresh: 3600, Retry: 600, Expire: 604800, NegativeTTL: 60},
		NS: []string{"ns1.example.com.", "ns2.example.com."},
		Records: []zone.RawRecord{
			{Name: "@", Type: "A", Values: []any{"192.0.2.1"}},
			{Name: "ns1", Type: "A", Values: []any{"192.0.2.53"}},
			{Name: "ns2", Type: "A", Values: []any{"192.0.2.54"}},
			{Name: "www", Type: "CNAME", Value: "@"},
			{Name: "ext", Type: "CNAME", Value: "target.example.net."},
			{Name: "*.wild", Type: "A", Values: []any{"192.0.2.99"}},
			{Name: "exists.wild", Type: "TXT", Values: []any{"real"}},
			{Name: "a.b.ent", Type: "A", Values: []any{"192.0.2.7"}},
			{Name: "sub", Type: "NS", Values: []any{"ns.sub.example.com.", "ns.other.net."}},
			{Name: "ns.sub", Type: "A", Values: []any{"192.0.2.200"}},
			{Name: "dkim", Type: "TXT", Values: []any{long}},
			{Name: "@", Type: "MX", Values: []any{map[string]any{"preference": float64(10), "host": "mail.example.com."}}},
			{Name: "mail", Type: "A", Values: []any{"192.0.2.25"}},
			{Name: "big", Type: "A", TTL: u32(60), Values: bigA(60)},
		},
	}
}

func bigA(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = net.IPv4(198, 51, 100, byte(i+1)).String()
	}
	return out
}

func newTestResolver(t *testing.T) *Resolver {
	t.Helper()
	zi, err := testZone().ToIndex()
	if err != nil {
		t.Fatalf("ToIndex: %v", err)
	}
	store := zone.NewStore()
	store.SwapZone(zi)
	c, err := cache.NewRRCaches[*dns.Msg](1000)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(slog.New(slog.NewTextHandler(io.Discard, nil)), store, c)
	r.exchange = func(*dns.Msg, string, bool) (*dns.Msg, error) {
		return nil, errors.New("network disabled in tests")
	}
	return r
}

func query(t *testing.T, r *Resolver, name string, qtype uint16, mutate ...func(*dns.Msg)) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	for _, f := range mutate {
		f(m)
	}
	w := &testWriter{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}}
	r.ServeDNS(w, m)
	if w.msg == nil {
		t.Fatalf("no response for %s", name)
	}
	return w.msg
}

func TestAuthoritativeA(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || !resp.Authoritative || len(resp.Answer) != 1 {
		t.Fatalf("unexpected response: %v", resp)
	}
}

func TestCaseIsPreserved(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "WwW.ExAmPlE.CoM.", dns.TypeA)
	if resp.Question[0].Name != "WwW.ExAmPlE.CoM." {
		t.Fatalf("question name changed: %s", resp.Question[0].Name)
	}
	if len(resp.Answer) < 2 || resp.Answer[0].Header().Name != "WwW.ExAmPlE.CoM." {
		t.Fatalf("answer owner should keep query case: %v", resp.Answer)
	}
}

func TestZoneMatchesOnLabelBoundary(t *testing.T) {
	r := newTestResolver(t)
	// "badexample.com." must not be treated as part of "example.com."
	resp := query(t, r, "badexample.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED for foreign name, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestNXDomainHasSOA(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "nope.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError || !resp.Authoritative {
		t.Fatalf("expected authoritative NXDOMAIN, got %v", resp)
	}
	if len(resp.Ns) != 1 || resp.Ns[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("expected SOA in authority: %v", resp.Ns)
	}
	if ttl := resp.Ns[0].Header().Ttl; ttl != 60 {
		t.Fatalf("negative SOA TTL should be min(ttl, negative ttl)=60, got %d", ttl)
	}
	soa := resp.Ns[0].(*dns.SOA)
	if soa.Mbox != "host\\.master.example.com." {
		t.Fatalf("rname with dot in local part must be escaped, got %s", soa.Mbox)
	}
}

func TestNoDataForExistingName(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "mail.example.com.", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("expected NODATA, got %v", resp)
	}
}

func TestEmptyNonTerminalIsNoData(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "b.ent.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("empty non-terminal must be NOERROR/NODATA, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestWildcard(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "anything.wild.example.com.", dns.TypeA)
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Name != "anything.wild.example.com." {
		t.Fatalf("wildcard should synthesize answer: %v", resp)
	}
	// A name that exists must not be answered from the wildcard
	resp = query(t, r, "exists.wild.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("existing name must be NODATA, not wildcard: %v", resp)
	}
}

func TestDelegationReferral(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "host.sub.example.com.", dns.TypeA)
	if resp.Authoritative {
		t.Fatal("referral must not set AA")
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || len(resp.Ns) != 2 {
		t.Fatalf("expected referral with 2 NS: %v", resp)
	}
	foundGlue := false
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok && a.Hdr.Name == "ns.sub.example.com." {
			foundGlue = true
		}
	}
	if !foundGlue {
		t.Fatalf("expected in-bailiwick glue: %v", resp.Extra)
	}
}

func TestExternalCNAMEWithoutRecursion(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "ext.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected CNAME only answer: %v", resp)
	}
	if _, ok := resp.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("expected CNAME: %v", resp.Answer)
	}
}

func TestInZoneCNAMEChain(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "www.example.com.", dns.TypeA)
	if len(resp.Answer) != 2 {
		t.Fatalf("expected CNAME + A: %v", resp.Answer)
	}
}

func TestRecursionRefusedWhenDisabled(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "www.example.org.", dns.TypeA, func(m *dns.Msg) { m.RecursionDesired = true })
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestRecursionACL(t *testing.T) {
	r := newTestResolver(t)
	r.SetRecursion(true)
	r.SetRecursionACL([]string{"10.0.0.0/8"})
	if r.recursionAllowed(net.ParseIP("192.0.2.10")) {
		t.Fatal("client outside ACL must not be allowed")
	}
	if !r.recursionAllowed(net.ParseIP("10.1.2.3")) {
		t.Fatal("client inside ACL must be allowed")
	}
	if !r.recursionAllowed(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback is always allowed")
	}
}

func TestRecursionFailureIsServfail(t *testing.T) {
	r := newTestResolver(t)
	r.SetRecursion(true)
	r.RootServers = []string{"192.0.2.250:53"}
	resp := query(t, r, "www.example.org.", dns.TypeA, func(m *dns.Msg) { m.RecursionDesired = true })
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestLongTXTIsSplit(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "dkim.example.com.", dns.TypeTXT, func(m *dns.Msg) { m.SetEdns0(4096, false) })
	if len(resp.Answer) != 1 {
		t.Fatalf("expected one TXT RR: %v", resp)
	}
	txt := resp.Answer[0].(*dns.TXT)
	if len(txt.Txt) != 3 || strings.Join(txt.Txt, "") != strings.Repeat("k", 600) {
		t.Fatalf("TXT should be split in <=255 byte chunks, got %d parts", len(txt.Txt))
	}
	if _, err := resp.Pack(); err != nil {
		t.Fatalf("response must pack: %v", err)
	}
}

func TestEDNSAndTruncation(t *testing.T) {
	r := newTestResolver(t)
	// Without EDNS the 60-address answer does not fit in 512 bytes.
	resp := query(t, r, "big.example.com.", dns.TypeA)
	if !resp.Truncated {
		t.Fatal("expected TC bit for oversized UDP answer")
	}
	// With EDNS the answer fits and the OPT record is echoed.
	resp = query(t, r, "big.example.com.", dns.TypeA, func(m *dns.Msg) { m.SetEdns0(4096, false) })
	if resp.Truncated || len(resp.Answer) != 60 {
		t.Fatalf("expected full answer with EDNS, tc=%v n=%d", resp.Truncated, len(resp.Answer))
	}
	if resp.IsEdns0() == nil {
		t.Fatal("EDNS0 OPT must be echoed")
	}
}

func TestAnyIsMinimal(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "example.com.", dns.TypeANY)
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeHINFO {
		t.Fatalf("expected RFC 8482 HINFO answer: %v", resp.Answer)
	}
}

func TestAXFRRequiresACLAndTCP(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "example.com.", dns.TypeAXFR)
	if resp.Rcode == dns.RcodeSuccess {
		t.Fatalf("AXFR over UDP / without ACL must fail, got %v", resp)
	}
}

func TestMXAdditional(t *testing.T) {
	r := newTestResolver(t)
	resp := query(t, r, "example.com.", dns.TypeMX)
	found := false
	for _, rr := range resp.Extra {
		if rr.Header().Name == "mail.example.com." && rr.Header().Rrtype == dns.TypeA {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected mail.example.com A in additional: %v", resp.Extra)
	}
}

func TestSplitTXT(t *testing.T) {
	parts := splitTXT(strings.Repeat("a", 255) + "b")
	if len(parts) != 2 || len(parts[0]) != 255 || parts[1] != "b" {
		t.Fatalf("bad split: %q", parts)
	}
}

func TestNormalizeNotifyTarget(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":          "192.0.2.1:53",
		"192.0.2.1:5353":     "192.0.2.1:5353",
		"2001:db8::1":        "[2001:db8::1]:53",
		"[2001:db8::1]:5300": "[2001:db8::1]:5300",
	}
	for in, want := range cases {
		got, err := NormalizeNotifyTarget(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeNotifyTarget("ns.example.com"); err == nil {
		t.Error("host names must be rejected")
	}
}
