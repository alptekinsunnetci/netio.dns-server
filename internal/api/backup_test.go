package api

import (
	"archive/zip"
	"bytes"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/cache"
	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

func newBackupServer(t *testing.T) *Server {
	t.Helper()
	dataDir := t.TempDir()
	zonesDir := t.TempDir()
	users, err := auth.NewUserStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { users.Close() })
	c, _ := cache.NewRRCaches[*dns.Msg](100)
	return &Server{
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Users:    users,
		Zones:    zone.NewStore(),
		Cache:    c,
		DataDir:  dataDir,
		ZonesDir: zonesDir,
	}
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	src := newBackupServer(t)
	zf := &zone.ZoneFile{Zone: "example.com.", Serial: 7, TTLDefault: 300,
		SOA:     zone.SOA{MName: "ns1.example.com.", RName: "hostmaster.example.com.", Refresh: 1, Retry: 1, Expire: 1, NegativeTTL: 1},
		NS:      []string{"ns1.example.com."},
		Records: []zone.RawRecord{{Name: "www", Type: "A", Values: []any{"192.0.2.1"}}}}
	if err := zone.SaveZoneFile(src.ZonesDir, zf); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src.DataDir, "webhooks.json"), []byte(`{"webhooks":[]}`), 0o600)
	os.WriteFile(filepath.Join(src.DataDir, ".jwt-secret"), []byte("secret"), 0o600)

	rec := httptest.NewRecorder()
	src.handleBackup(rec, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
	if rec.Code != 200 {
		t.Fatalf("backup status %d", rec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"zones/example.com.dns", "data/users.db", "data/webhooks.json", "backup-info.json"} {
		if !names[want] {
			t.Errorf("backup is missing %s (has %v)", want, names)
		}
	}
	if names["data/.jwt-secret"] {
		t.Error("JWT secret must not be part of the backup")
	}

	// Restore into a fresh server
	dst := newBackupServer(t)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("backup", "backup.zip")
	fw.Write(rec.Body.Bytes())
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/restore", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()
	dst.handleRestore(rr, req)
	if rr.Code != 200 {
		t.Fatalf("restore status %d: %s", rr.Code, rr.Body.String())
	}
	if _, ok := dst.Zones.GetZone("example.com."); !ok {
		t.Fatal("restored zone must be loaded immediately")
	}
	if _, err := os.Stat(filepath.Join(dst.DataDir, "users.db"+auth.RestoreSuffix)); err != nil {
		t.Fatal("user database must be staged for the next start")
	}
}

func TestCleanArchiveName(t *testing.T) {
	bad := []string{"../x", "zones/../../x", "/etc/passwd", `zones\..\x`, "c:/x", ""}
	for _, n := range bad {
		if got := cleanArchiveName(n); got != "" {
			t.Errorf("cleanArchiveName(%q) = %q, want rejection", n, got)
		}
	}
	if got := cleanArchiveName("zones/./example.com.dns"); got != "zones/example.com.dns" {
		t.Errorf("got %q", got)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.10.0", "v0.9.1", 1},
		{"v1.0", "v1.0.0", 0},
		{"v0.2.0", "v0.2.1", -1},
		{"1.2.3-rc1", "1.2.3", 0},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestPickLanguage(t *testing.T) {
	cases := map[string]string{
		"":                        "en",
		"tr-TR,tr;q=0.9,en;q=0.8": "tr",
		"fr-FR,de;q=0.7,ru;q=0.9": "ru",
		"de-DE":                   "de",
		"ja,zh;q=0.5":             "en",
	}
	for in, want := range cases {
		if got := pickLanguage(in); got != want {
			t.Errorf("pickLanguage(%q)=%s want %s", in, got, want)
		}
	}
}

func TestBlockedPageEscapesDomain(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleBlockedPage(rec, httptest.NewRequest(http.MethodGet, "/blocked?domain=%3Cscript%3Ealert(1)%3C/script%3E", nil))
	if bytes.Contains(rec.Body.Bytes(), []byte("<script>")) {
		t.Fatal("domain must be HTML-escaped")
	}
}

func TestNormalizeServer(t *testing.T) {
	cases := map[string]string{
		"1.1.1.1":              "1.1.1.1:53",
		"1.1.1.1:5353":         "1.1.1.1:5353",
		"2606:4700::1111":      "[2606:4700::1111]:53",
		"[2606:4700::1111]:53": "[2606:4700::1111]:53",
	}
	for in, want := range cases {
		if got := normalizeServer(in); got != want {
			t.Errorf("normalizeServer(%q)=%q want %q", in, got, want)
		}
	}
}
