package zone

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Store struct {
	mu    sync.RWMutex
	zones map[string]*ZoneIndex // key: lowercase zone fqdn

	editMu sync.Mutex
	edits  map[string]*sync.Mutex
}

func NewStore() *Store {
	return &Store{zones: make(map[string]*ZoneIndex), edits: make(map[string]*sync.Mutex)}
}

// GetZoneForName returns the most specific zone that is authoritative for qname.
// Matching is done on label boundaries, so "notexample.com." never matches the
// zone "example.com.".
func (s *Store) GetZoneForName(qname string) (*ZoneIndex, string) {
	name := strings.ToLower(dns.Fqdn(qname))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for {
		if z, ok := s.zones[name]; ok {
			return z, name
		}
		if name == "." || name == "" {
			return nil, ""
		}
		i := strings.IndexByte(name, '.')
		if i < 0 || i == len(name)-1 {
			name = "."
			continue
		}
		name = name[i+1:]
	}
}

func (s *Store) SwapZone(newz *ZoneIndex) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zones[newz.ZoneFQDN] = newz
}

func (s *Store) RemoveZone(zone string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.zones, strings.ToLower(MustFQDN(zone)))
}

func (s *Store) Snapshot() map[string]*ZoneIndex {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*ZoneIndex, len(s.zones))
	for k, v := range s.zones {
		out[k] = v
	}
	return out
}

// LockZone serialises read-modify-write cycles on a single zone file so that
// concurrent API calls (UI edits, DDNS updates, auto-PTR) cannot lose updates.
// The returned function releases the lock.
func (s *Store) LockZone(zoneFQDN string) func() {
	key := strings.ToLower(MustFQDN(zoneFQDN))
	s.editMu.Lock()
	m, ok := s.edits[key]
	if !ok {
		m = &sync.Mutex{}
		s.edits[key] = m
	}
	s.editMu.Unlock()
	m.Lock()
	return m.Unlock
}

// LoadZonesDir loads every *.dns file below dir. A missing directory is
// created. Files that cannot be parsed are skipped and reported in the
// returned error slice, so one broken file cannot keep the server from starting.
func LoadZonesDir(dir string) (map[string]*ZoneIndex, []error) {
	out := make(map[string]*ZoneIndex)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return out, []error{err}
	}
	entries := make([]string, 0, 16)
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".dns") {
			entries = append(entries, path)
		}
		return nil
	})
	var errs []error
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	sort.Strings(entries)
	for _, f := range entries {
		zf, err := readZoneFile(f)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		zi, err := zf.ToIndex()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		out[zi.ZoneFQDN] = zi
	}
	return out, errs
}

func readZoneFile(path string) (*ZoneFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseZoneJSON(b)
}

// ParseZoneJSON decodes a zone file (the JSON format stored in the zones dir).
func ParseZoneJSON(b []byte) (*ZoneFile, error) {
	var z ZoneFile
	if err := json.Unmarshal(b, &z); err != nil {
		return nil, err
	}
	return &z, nil
}

// ZoneNames returns all zone names sorted alphabetically.
func (s *Store) ZoneNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.zones))
	for k := range s.zones {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Store) GetZone(name string) (*ZoneIndex, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	z, ok := s.zones[strings.ToLower(MustFQDN(name))]
	return z, ok
}

// ValidateZoneName checks that name is a syntactically valid DNS name that is
// safe to use as a file name.
func ValidateZoneName(name string) error {
	n := strings.TrimSpace(name)
	if n == "" || n == "." {
		return errors.New("zone name is required")
	}
	if strings.ContainsAny(n, `/\:*?"<>| `) || strings.Contains(n, "..") {
		return fmt.Errorf("invalid zone name %q", name)
	}
	if _, ok := dns.IsDomainName(n); !ok || !HostnameChars(n, false) {
		return fmt.Errorf("invalid zone name %q", name)
	}
	for _, label := range dns.SplitDomainName(n) {
		if len(label) > 63 {
			return fmt.Errorf("label too long in zone name %q", name)
		}
	}
	return nil
}

// HostnameChars reports whether s only uses characters that are valid in
// host names (letters, digits, '-', '_' and '.'), optionally allowing a
// leading "*." wildcard label.
func HostnameChars(s string, allowWildcard bool) bool {
	if allowWildcard {
		if s == "*" {
			return true
		}
		s = strings.TrimPrefix(s, "*.")
	}
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// zoneFileName maps a zone FQDN to its file name ("example.com." -> "example.com.dns").
func zoneFileName(zoneFQDN string) (string, error) {
	if err := ValidateZoneName(zoneFQDN); err != nil {
		return "", err
	}
	parts := strings.Split(strings.ToLower(zoneFQDN), ".")
	clean := parts[:0]
	for _, p := range parts {
		if p != "" {
			clean = append(clean, p)
		}
	}
	return strings.Join(clean, ".") + ".dns", nil
}

// ZoneFilePath returns the on-disk path of a zone file.
func ZoneFilePath(dir, zoneFQDN string) (string, error) {
	fname, err := zoneFileName(zoneFQDN)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fname), nil
}

// SaveZoneFile writes a ZoneFile to disk as JSON. The write is atomic (temp
// file + rename) so the file watcher and concurrent readers never see a
// partially written zone.
func SaveZoneFile(dir string, zf *ZoneFile) error {
	path, err := ZoneFilePath(dir, zf.Zone)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(zf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(path, data, 0o644)
}

// WriteFileAtomic writes data to a temp file in the same directory and renames
// it over path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	// On Windows a rename can briefly fail while another process (e.g. an
	// antivirus scanner or the file watcher) has the target open.
	for i := 0; ; i++ {
		err = os.Rename(tmpName, path)
		if err == nil || i >= 5 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmpName)
	}
	return err
}

// DeleteZoneFile removes a zone file from disk.
func DeleteZoneFile(dir string, zoneFQDN string) error {
	path, err := ZoneFilePath(dir, zoneFQDN)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// ReadZoneFileFromDisk reads and parses a zone file.
func ReadZoneFileFromDisk(dir string, zoneFQDN string) (*ZoneFile, error) {
	path, err := ZoneFilePath(dir, zoneFQDN)
	if err != nil {
		return nil, err
	}
	return readZoneFile(path)
}

// NextSerial returns a new SOA serial that is strictly greater than old.
// It follows the common YYYYMMDDnn convention when possible and falls back to
// old+1 otherwise (e.g. when the existing serial is already "ahead").
func NextSerial(old uint32) uint32 {
	now := time.Now().UTC()
	base := uint32(now.Year()*1000000 + int(now.Month())*10000 + now.Day()*100)
	if old < base {
		return base + 1
	}
	return old + 1
}
