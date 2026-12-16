package cluster

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type Role string

const (
	RoleMaster     Role = "master"
	RoleSlave      Role = "slave"
	RoleStandalone Role = "standalone"
)

type Config struct {
	Role         Role
	MasterURL    string
	SyncKey      string
	SyncInterval time.Duration
	NodeID       string
	// AdvertiseURL is the base URL under which the master can reach this
	// slave's HTTP API (for push notifications). When empty the master uses
	// the slave's source address and AdvertisePort.
	AdvertiseURL  string
	AdvertisePort string
}

type SlaveInfo struct {
	NodeID   string    `json:"node_id"`
	URL      string    `json:"url"`
	LastSeen time.Time `json:"last_seen"`
}

type ZoneSerial struct {
	Zone   string `json:"zone"`
	Serial uint32 `json:"serial"`
}

type Manager struct {
	Config Config
	Logger *slog.Logger

	mu     sync.RWMutex
	slaves map[string]*SlaveInfo // nodeID -> SlaveInfo (master keeps track)
}

func NewManager(cfg Config, logger *slog.Logger) *Manager {
	if cfg.NodeID == "" {
		cfg.NodeID, _ = os.Hostname()
		if cfg.NodeID == "" {
			cfg.NodeID = fmt.Sprintf("node-%d", time.Now().UnixNano()%10000)
		}
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 30 * time.Second
	}
	return &Manager{
		Config: cfg,
		Logger: logger,
		slaves: make(map[string]*SlaveInfo),
	}
}

// ValidateSyncKey checks the X-Sync-Key header against the configured sync key.
func (m *Manager) ValidateSyncKey(r *http.Request) bool {
	if m.Config.SyncKey == "" {
		return false
	}
	key := r.Header.Get("X-Sync-Key")
	return hmacVerify(m.Config.SyncKey, key)
}

func (m *Manager) RegisterSlave(nodeID, url string) {
	if nodeID == "" {
		nodeID = url
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, known := m.slaves[nodeID]
	m.slaves[nodeID] = &SlaveInfo{
		NodeID:   nodeID,
		URL:      strings.TrimRight(url, "/"),
		LastSeen: time.Now(),
	}
	if !known || prev.URL != url {
		m.Logger.Info("slave registered", "node_id", nodeID, "url", url)
	}
}

// ListSlaves returns a snapshot of the registered slaves, sorted by node id.
func (m *Manager) ListSlaves() []SlaveInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SlaveInfo, 0, len(m.slaves))
	for _, s := range m.slaves {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// NotifySlaves sends a zone change notification to all registered slaves (best-effort, async).
func (m *Manager) NotifySlaves(zoneFQDN string, serial uint32) {
	slaves := m.ListSlaves()
	payload, _ := json.Marshal(map[string]any{
		"zone":   zoneFQDN,
		"serial": serial,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	for _, s := range slaves {
		if s.URL == "" {
			continue
		}
		go func(slave SlaveInfo) {
			req, err := http.NewRequest("POST", slave.URL+"/api/sync/notify", bytes.NewReader(payload))
			if err != nil {
				return
			}
			req.Header.Set("X-Sync-Key", generateHMAC(m.Config.SyncKey))
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				m.Logger.Debug("notify slave failed", "node_id", slave.NodeID, "err", err)
				return
			}
			resp.Body.Close()
		}(s)
	}
}

func generateHMAC(key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("netio-dns-sync"))
	return hex.EncodeToString(mac.Sum(nil))
}

func hmacVerify(configKey, provided string) bool {
	expected := generateHMAC(configKey)
	return hmac.Equal([]byte(expected), []byte(provided))
}
