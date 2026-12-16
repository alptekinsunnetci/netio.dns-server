package api

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/querylog"
	"netio.dns-server/internal/zone"
)

// backupManifest is stored as backup-info.json inside every backup archive.
type backupManifest struct {
	Application string   `json:"application"`
	Version     string   `json:"version"`
	CreatedAt   string   `json:"created_at"`
	Zones       []string `json:"zones"`
}

// obsoleteDataFiles are files left behind by older releases (the removed
// commercial license module); they are never backed up.
var obsoleteDataFiles = map[string]bool{"license.json": true, "license_cache.json": true}

// isBackupDataFile reports whether a data-dir relative path (slash separated)
// belongs in a backup. Secrets that are host specific (JWT signing key),
// downloadable caches (blocklists, GeoIP) and the live SQLite files are skipped.
func isBackupDataFile(rel string) bool {
	rel = strings.ToLower(rel)
	if strings.HasSuffix(rel, ".tmp") {
		return false
	}
	dir, name := path.Split(rel)
	switch dir {
	case "":
		return strings.HasSuffix(name, ".json") && !obsoleteDataFiles[name] && name != "backup-info.json"
	case "templates/":
		return strings.HasSuffix(name, ".json")
	}
	return false
}

// handleBackup streams a ZIP with configuration, user database snapshot and
// all zone files.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	// Snapshot the user database first so a failure can still be reported as JSON.
	var usersSnapshot string
	if s.Users != nil {
		tmp, err := os.CreateTemp("", "netio-users-*.db")
		if err == nil {
			tmp.Close()
			usersSnapshot = tmp.Name()
			defer os.Remove(usersSnapshot)
			if err := s.Users.BackupTo(usersSnapshot); err != nil {
				s.Logger.Warn("user db snapshot failed", "err", err)
				usersSnapshot = ""
			}
		}
	}

	s.audit(r, "backup_export", "")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q",
		"netio.dns-server-backup-"+time.Now().Format("20060102-150405")+".zip"))

	zw := zip.NewWriter(w)
	defer zw.Close()

	addFile := func(name, src string) {
		info, err := os.Stat(src)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		fh, err := zip.FileInfoHeader(info)
		if err != nil {
			return
		}
		fh.Name = name
		fh.Method = zip.Deflate
		fw, err := zw.CreateHeader(fh)
		if err != nil {
			return
		}
		f, err := os.Open(src)
		if err != nil {
			return
		}
		defer f.Close()
		_, _ = io.Copy(fw, f)
	}

	// Configuration files
	_ = filepath.Walk(s.DataDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.DataDir, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if isBackupDataFile(rel) {
			addFile("data/"+rel, p)
		}
		return nil
	})
	if usersSnapshot != "" {
		addFile("data/users.db", usersSnapshot)
	}

	// Zone files
	manifest := backupManifest{
		Application: buildinfo.Name,
		Version:     buildinfo.Version,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Zones:       []string{},
	}
	if entries, err := os.ReadDir(s.ZonesDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".dns") {
				continue
			}
			addFile("zones/"+e.Name(), filepath.Join(s.ZonesDir, e.Name()))
			manifest.Zones = append(manifest.Zones, strings.TrimSuffix(e.Name(), ".dns"))
		}
	}

	if fw, err := zw.Create("backup-info.json"); err == nil {
		enc := json.NewEncoder(fw)
		enc.SetIndent("", "  ")
		_ = enc.Encode(manifest)
	}
}

// cleanArchiveName validates a ZIP entry name and returns it in clean,
// slash-separated form, or "" if it must be ignored.
func cleanArchiveName(name string) string {
	if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return ""
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return ""
	}
	return clean
}

// handleRestore restores configuration and zones from an uploaded backup ZIP.
// Zones are validated and reloaded immediately. The user database is staged
// and swapped in on the next start; other configuration also needs a restart.
func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 100*1024*1024) // 100MB limit
	file, _, err := r.FormFile("backup")
	if err != nil {
		jsonError(w, "missing backup file", 400)
		return
	}
	defer file.Close()

	tmp, err := os.CreateTemp("", "netio-backup-*.zip")
	if err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	defer os.Remove(tmp.Name())
	size, err := io.Copy(tmp, file)
	tmp.Close()
	if err != nil {
		jsonError(w, err.Error(), 500)
		return
	}

	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		jsonError(w, "invalid zip file", 400)
		return
	}
	defer zr.Close()

	readEntry := func(f *zip.File, limit int64) ([]byte, error) {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("%s is too large", f.Name)
		}
		return data, nil
	}

	var (
		zonesRestored  []string
		configRestored []string
		problems       []string
		usersStaged    bool
	)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := cleanArchiveName(f.Name)
		if name == "" {
			problems = append(problems, "skipped unsafe path: "+f.Name)
			continue
		}

		switch {
		case strings.HasPrefix(name, "zones/") && strings.HasSuffix(strings.ToLower(name), ".dns"):
			data, err := readEntry(f, 50<<20)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			zf, err := zone.ParseZoneJSON(data)
			if err == nil {
				err = zone.ValidateZoneName(zf.Zone)
			}
			var zi *zone.ZoneIndex
			if err == nil {
				zi, err = zf.ToIndex()
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			unlock := s.Zones.LockZone(zi.ZoneFQDN)
			err = zone.SaveZoneFile(s.ZonesDir, zf)
			if err == nil {
				s.Zones.SwapZone(zi)
				s.Cache.InvalidateZone(zi.ZoneFQDN)
			}
			unlock()
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			zonesRestored = append(zonesRestored, zi.ZoneFQDN)

		case name == "data/users.db" || name == "users.db":
			data, err := readEntry(f, 50<<20)
			if err != nil || !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
				problems = append(problems, "users.db: not a SQLite database")
				continue
			}
			dest := filepath.Join(s.DataDir, "users.db"+auth.RestoreSuffix)
			if err := zone.WriteFileAtomic(dest, data, 0o600); err != nil {
				problems = append(problems, "users.db: "+err.Error())
				continue
			}
			usersStaged = true

		default:
			// Backups made by v0.1 stored data files at the archive root.
			rel := strings.TrimPrefix(name, "data/")
			if !isBackupDataFile(rel) {
				problems = append(problems, "skipped unknown entry: "+name)
				continue
			}
			data, err := readEntry(f, 20<<20)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			if !json.Valid(data) {
				problems = append(problems, rel+": invalid JSON")
				continue
			}
			dest := filepath.Join(s.DataDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				problems = append(problems, rel+": "+err.Error())
				continue
			}
			if err := zone.WriteFileAtomic(dest, data, 0o600); err != nil {
				problems = append(problems, rel+": "+err.Error())
				continue
			}
			configRestored = append(configRestored, rel)
		}
	}

	if zonesRestored == nil {
		zonesRestored = []string{}
	}
	if configRestored == nil {
		configRestored = []string{}
	}
	if problems == nil {
		problems = []string{}
	}
	s.audit(r, "backup_restore", fmt.Sprintf("%d zones, %d config files, users=%v from %.1fKB backup",
		len(zonesRestored), len(configRestored), usersStaged, float64(size)/1024))
	jsonOK(w, map[string]any{
		"message":          "restore complete",
		"files_restored":   len(zonesRestored) + len(configRestored) + map[bool]int{true: 1}[usersStaged],
		"zones":            zonesRestored,
		"config":           configRestored,
		"users_staged":     usersStaged,
		"restart_required": usersStaged || len(configRestored) > 0,
		"problems":         problems,
	})
}

// handleExportCSV exports query log for a date as CSV.
func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	date := r.PathValue("date")
	if !querylog.ValidDay(date) {
		jsonError(w, "invalid date (expected YYYY-MM-DD)", 400)
		return
	}
	fl := s.QueryLog.FileLog()
	if fl == nil {
		jsonError(w, "file logging not enabled", 400)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "querylog-"+date+".csv"))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"timestamp", "client_ip", "domain", "type", "rcode", "answer_count", "duration_ms", "zone", "blocked", "profile_id"})
	_ = fl.ScanDay(date, func(e querylog.Entry) {
		_ = cw.Write([]string{
			e.Timestamp.Format(time.RFC3339),
			e.ClientIP,
			csvSafe(e.Domain),
			e.Type,
			e.Rcode,
			strconv.Itoa(e.AnswerCount),
			strconv.FormatFloat(e.DurationMs, 'f', 2, 64),
			csvSafe(e.Zone),
			strconv.FormatBool(e.Blocked),
			csvSafe(e.ProfileID),
		})
	})
	cw.Flush()
}

// csvSafe neutralises values that spreadsheet applications would interpret
// as formulas (CSV injection).
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// handleVersion returns the current version.
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]string{
		"name":    buildinfo.Name,
		"version": buildinfo.Version,
	})
}

// handleVersionCheck looks up the latest published release on GitHub.
func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, VersionCheckURL, nil)
	if err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	req.Header.Set("Accept", "application/vnd.github+json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		jsonError(w, "update check failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// No release has been published yet.
		jsonOK(w, map[string]any{
			"current_version":  buildinfo.Version,
			"latest_version":   buildinfo.Version,
			"update_available": false,
			"release_url":      ReleasesURL,
		})
		return
	}
	if resp.StatusCode != http.StatusOK {
		jsonError(w, "update check returned "+resp.Status, http.StatusBadGateway)
		return
	}

	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil || rel.TagName == "" {
		jsonError(w, "failed to read the latest release", http.StatusBadGateway)
		return
	}
	releaseURL := ReleasesURL
	if strings.HasPrefix(rel.HTMLURL, "https://github.com/") {
		releaseURL = rel.HTMLURL
	}
	jsonOK(w, map[string]any{
		"current_version":  buildinfo.Version,
		"latest_version":   rel.TagName,
		"update_available": compareVersions(rel.TagName, buildinfo.Version) > 0,
		"release_url":      releaseURL,
	})
}

// compareVersions compares dotted numeric versions ("v1.10.2" > "v1.9").
// Non-numeric suffixes ("-rc1") are ignored.
func compareVersions(a, b string) int {
	parse := func(v string) []int {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if i := strings.IndexAny(v, "-+ "); i >= 0 {
			v = v[:i]
		}
		var out []int
		for _, p := range strings.Split(v, ".") {
			n, err := strconv.Atoi(p)
			if err != nil {
				n = 0
			}
			out = append(out, n)
		}
		return out
	}
	pa, pb := parse(a), parse(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

// VersionCheckURL is the GitHub API endpoint for the latest release.
var VersionCheckURL = "https://api.github.com/repos/alptekinsunnetci/netio.dns-server/releases/latest"

// ReleasesURL is where users download new versions.
const ReleasesURL = "https://github.com/alptekinsunnetci/netio.dns-server/releases"
