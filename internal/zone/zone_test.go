package zone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustIndex(t *testing.T, zf *ZoneFile) *ZoneIndex {
	t.Helper()
	zi, err := zf.ToIndex()
	if err != nil {
		t.Fatalf("ToIndex: %v", err)
	}
	return zi
}

func baseZone(name string, recs ...RawRecord) *ZoneFile {
	return &ZoneFile{
		Zone: name, Serial: 1, TTLDefault: 300,
		SOA: SOA{MName: "ns1." + name, RName: "hostmaster." + name, Refresh: 3600, Retry: 600, Expire: 86400, NegativeTTL: 300},
		NS:  []string{"ns1." + name}, Records: recs,
	}
}

func TestGetZoneForNameLabelBoundary(t *testing.T) {
	s := NewStore()
	s.SwapZone(mustIndex(t, baseZone("example.com.")))
	s.SwapZone(mustIndex(t, baseZone("sub.example.com.")))

	cases := map[string]string{
		"example.com.":          "example.com.",
		"www.example.com.":      "example.com.",
		"a.sub.example.com.":    "sub.example.com.",
		"WWW.EXAMPLE.COM.":      "example.com.",
		"badexample.com.":       "",
		"example.com.evil.net.": "",
	}
	for q, want := range cases {
		if _, got := s.GetZoneForName(q); got != want {
			t.Errorf("GetZoneForName(%q) = %q, want %q", q, got, want)
		}
	}
}

func TestValidateZoneName(t *testing.T) {
	good := []string{"example.com", "example.com.", "2.0.192.in-addr.arpa.", "xn--bcher-kva.de"}
	bad := []string{"", ".", "../etc/passwd", "a/b.com", `a\b.com`, "c:evil", "a..b", "a b.com"}
	for _, n := range good {
		if err := ValidateZoneName(n); err != nil {
			t.Errorf("%q should be valid: %v", n, err)
		}
	}
	for _, n := range bad {
		if err := ValidateZoneName(n); err == nil {
			t.Errorf("%q should be rejected", n)
		}
	}
}

func TestCNAMEConflictsAreRejected(t *testing.T) {
	zf := baseZone("example.com.",
		RawRecord{Name: "www", Type: "CNAME", Value: "example.net."},
		RawRecord{Name: "www", Type: "A", Values: []any{"192.0.2.1"}},
	)
	if _, err := zf.ToIndex(); err == nil {
		t.Fatal("CNAME and other data at the same name must be rejected")
	}
	zf = baseZone("example.com.", RawRecord{Name: "@", Type: "CNAME", Value: "example.net."})
	if _, err := zf.ToIndex(); err == nil {
		t.Fatal("CNAME at the zone apex must be rejected")
	}
}

func TestEmptyNonTerminalsAndCuts(t *testing.T) {
	zi := mustIndex(t, baseZone("example.com.",
		RawRecord{Name: "a.b.c", Type: "A", Values: []any{"192.0.2.1"}},
		RawRecord{Name: "child", Type: "NS", Values: []any{"ns.child.example.com."}},
		RawRecord{Name: "ns.child", Type: "A", Values: []any{"192.0.2.2"}},
		// NS plus address data is not a delegation (kept as plain data)
		RawRecord{Name: "odd", Type: "NS", Values: []any{"ns.example.net."}},
		RawRecord{Name: "odd", Type: "A", Values: []any{"192.0.2.3"}},
	))
	if !zi.NameExists("b.c.example.com.") || !zi.NameExists("c.example.com.") {
		t.Fatal("empty non-terminals must exist")
	}
	if cut := zi.FindCut("host.child.example.com."); cut != "child.example.com." {
		t.Fatalf("expected delegation at child.example.com., got %q", cut)
	}
	if cut := zi.FindCut("odd.example.com."); cut != "" {
		t.Fatalf("NS + A must not become a cut, got %q", cut)
	}
}

func TestValidateRecord(t *testing.T) {
	ok := []RawRecord{
		{Name: "www", Type: "A", Values: []any{"192.0.2.1"}},
		{Name: "@", Type: "MX", Values: []any{map[string]any{"preference": float64(10), "host": "mail.example.com."}}},
		{Name: "_sip._tcp", Type: "TXT", Values: []any{"x"}},
	}
	for _, r := range ok {
		if err := ValidateRecord(r); err != nil {
			t.Errorf("%+v should be valid: %v", r, err)
		}
	}
	bad := []RawRecord{
		{Name: "www", Type: "CNAME", Value: "192.0.2.1"},
		{Name: "bad name", Type: "A", Values: []any{"192.0.2.1"}},
		{Name: "@", Type: "NS", Values: []any{"192.0.2.1"}},
	}
	for _, r := range bad {
		if err := ValidateRecord(r); err == nil {
			t.Errorf("%+v should be rejected", r)
		}
	}
}

func TestNextSerial(t *testing.T) {
	today := time.Now().UTC()
	base := uint32(today.Year()*1000000 + int(today.Month())*10000 + today.Day()*100)
	if got := NextSerial(1); got != base+1 {
		t.Fatalf("NextSerial(1) = %d, want %d", got, base+1)
	}
	if got := NextSerial(base + 5); got != base+6 {
		t.Fatalf("NextSerial(base+5) = %d", got)
	}
	if got := NextSerial(4000000000); got != 4000000001 {
		t.Fatalf("serial ahead of the date must just increase, got %d", got)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	zf := baseZone("Example.COM.", RawRecord{Name: "www", Type: "A", Values: []any{"192.0.2.1"}})
	if err := SaveZoneFile(dir, zf); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com.dns")); err != nil {
		t.Fatalf("zone file must be stored lowercase: %v", err)
	}
	// a broken file must not prevent loading the others
	if err := os.WriteFile(filepath.Join(dir, "broken.dns"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	zones, errs := LoadZonesDir(dir)
	if len(zones) != 1 || len(errs) != 1 {
		t.Fatalf("expected 1 zone and 1 error, got %d zones, %v", len(zones), errs)
	}
	if _, err := ReadZoneFileFromDisk(dir, "../../etc/passwd"); err == nil {
		t.Fatal("path traversal must be rejected")
	}
}

func TestTemplateIDs(t *testing.T) {
	if ValidTemplateID("../x") || ValidTemplateID("") || ValidTemplateID(strings.Repeat("a", 65)) {
		t.Fatal("unsafe template ids must be rejected")
	}
	if !ValidTemplateID("ms365") || !ValidTemplateID("1700000000000000000") {
		t.Fatal("normal ids must be accepted")
	}
}
