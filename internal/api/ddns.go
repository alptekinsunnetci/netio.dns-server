package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

// DDNSKeyEntry represents a DDNS API key.
type DDNSKeyEntry struct {
	ID       string `json:"id"`
	Key      string `json:"key"`
	Hostname string `json:"hostname"` // FQDN or wildcard like *.example.com
	TTL      int    `json:"ttl"`
	Created  string `json:"created"`
}

// DDNSKeyStore manages DDNS API keys.
type DDNSKeyStore struct {
	mu      sync.RWMutex
	keys    []DDNSKeyEntry
	dataDir string
}

func NewDDNSKeyStore(dataDir string) *DDNSKeyStore {
	s := &DDNSKeyStore{dataDir: dataDir}
	s.load()
	return s
}

func (s *DDNSKeyStore) path() string {
	return filepath.Join(s.dataDir, "ddns.json")
}

func (s *DDNSKeyStore) load() {
	data, err := os.ReadFile(s.path())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &s.keys)
}

func (s *DDNSKeyStore) save() error {
	data, err := json.MarshalIndent(s.keys, "", "  ")
	if err != nil {
		return err
	}
	return zone.WriteFileAtomic(s.path(), data, 0o600)
}

func (s *DDNSKeyStore) GetKeys() []DDNSKeyEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DDNSKeyEntry, len(s.keys))
	for i, k := range s.keys {
		out[i] = k
		// Mask the key for display
		if len(k.Key) > 8 {
			out[i].Key = k.Key[:8] + "..."
		}
	}
	return out
}

func (s *DDNSKeyStore) AddKey(entry DDNSKeyEntry) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := generateAPIKey()
	entry.ID = fmt.Sprintf("ddns_%d", time.Now().UnixNano())
	entry.Key = key
	entry.Created = time.Now().UTC().Format(time.RFC3339)
	if entry.TTL <= 0 {
		entry.TTL = 60
	}

	s.keys = append(s.keys, entry)
	return key, s.save()
}

// GetKeyByID returns a key entry by ID (unmasked).
func (s *DDNSKeyStore) GetKeyByID(id string) (DDNSKeyEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.keys {
		if k.ID == id {
			return k, true
		}
	}
	return DDNSKeyEntry{}, false
}

func (s *DDNSKeyStore) RemoveKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.keys {
		if k.ID == id {
			s.keys = append(s.keys[:i], s.keys[i+1:]...)
			return s.save()
		}
	}
	return fmt.Errorf("key not found")
}

// LookupByKey finds a DDNS entry by its secret key.
func (s *DDNSKeyStore) LookupByKey(key string) (DDNSKeyEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if key == "" {
		return DDNSKeyEntry{}, false
	}
	var found DDNSKeyEntry
	ok := false
	for _, k := range s.keys {
		if subtle.ConstantTimeCompare([]byte(k.Key), []byte(key)) == 1 {
			found, ok = k, true
		}
	}
	return found, ok
}

// Validate checks a DDNS key and returns the matching entry.
func (s *DDNSKeyStore) Validate(key, hostname string) (DDNSKeyEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hostname = strings.ToLower(hostname)
	if !strings.HasSuffix(hostname, ".") {
		hostname += "."
	}
	if key == "" {
		return DDNSKeyEntry{}, false
	}
	if _, ok := dns.IsDomainName(hostname); !ok || strings.HasPrefix(hostname, "*") {
		return DDNSKeyEntry{}, false
	}
	for _, k := range s.keys {
		if subtle.ConstantTimeCompare([]byte(k.Key), []byte(key)) != 1 {
			continue
		}
		pattern := strings.ToLower(k.Hostname)
		if !strings.HasSuffix(pattern, ".") {
			pattern += "."
		}
		if pattern == hostname {
			return k, true
		}
		// Wildcard match
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // .example.com.
			if strings.HasSuffix(hostname, suffix) {
				return k, true
			}
		}
	}
	return DDNSKeyEntry{}, false
}

func generateAPIKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
