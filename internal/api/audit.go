package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"netio.dns-server/internal/zone"
)

type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	User      string    `json:"user"`
	Action    string    `json:"action"`
	Detail    string    `json:"detail,omitempty"`
	IP        string    `json:"ip"`
}

type AuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
	cap     int
	dataDir string
}

func NewAuditLog(dataDir string) *AuditLog {
	al := &AuditLog{
		entries: make([]AuditEntry, 0, 2000),
		cap:     2000,
		dataDir: dataDir,
	}
	al.load()
	return al
}

func (al *AuditLog) Add(user, action, detail, ip string) {
	al.mu.Lock()
	defer al.mu.Unlock()
	entry := AuditEntry{
		Timestamp: time.Now(),
		User:      user,
		Action:    action,
		Detail:    detail,
		IP:        ip,
	}
	al.entries = append(al.entries, entry)
	if len(al.entries) > al.cap {
		al.entries = al.entries[len(al.entries)-al.cap:]
	}
	al.persist()
}

func (al *AuditLog) Recent(limit int) []AuditEntry {
	al.mu.Lock()
	defer al.mu.Unlock()
	if limit <= 0 || limit > len(al.entries) {
		limit = len(al.entries)
	}
	out := make([]AuditEntry, limit)
	for i := 0; i < limit; i++ {
		out[i] = al.entries[len(al.entries)-1-i]
	}
	return out
}

func (al *AuditLog) path() string {
	return filepath.Join(al.dataDir, "audit.json")
}

func (al *AuditLog) load() {
	data, err := os.ReadFile(al.path())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &al.entries)
	if len(al.entries) > al.cap {
		al.entries = al.entries[len(al.entries)-al.cap:]
	}
}

func (al *AuditLog) persist() {
	data, err := json.Marshal(al.entries)
	if err != nil {
		return
	}
	_ = zone.WriteFileAtomic(al.path(), data, 0o600)
}

// audit is a helper to log an action from the current request context.
func (s *Server) audit(r *http.Request, action, detail string) {
	if s.Audit == nil {
		return
	}
	user := "unknown"
	if c := getClaims(r); c != nil {
		user = c.Username
	}
	s.Audit.Add(user, action, detail, clientIP(r))
}

func (s *Server) handleGetAuditLog(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		jsonOK(w, []AuditEntry{})
		return
	}
	limit := 500
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 2000 {
		limit = v
	}
	jsonOK(w, s.Audit.Recent(limit))
}
