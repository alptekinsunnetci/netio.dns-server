package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"netio.dns-server/internal/buildinfo"
)

type EventType string

const (
	EventServerStart  EventType = "server_start"
	EventUpstreamDown EventType = "upstream_down"
	EventHighBlock    EventType = "high_block_rate"
	EventLoginFailed  EventType = "login_failed"
	EventBackup       EventType = "backup_created"
	EventZoneChanged  EventType = "zone_changed"
	EventCertExpiring EventType = "cert_expiring"
	EventTest         EventType = "test"
)

type WebhookConfig struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	URL     string      `json:"url"`
	Events  []EventType `json:"events"`
	Enabled bool        `json:"enabled"`
	Secret  string      `json:"secret,omitempty"`
}

type Config struct {
	Webhooks []WebhookConfig `json:"webhooks"`
}

type Payload struct {
	Event     EventType `json:"event"`
	Timestamp string    `json:"timestamp"`
	Message   string    `json:"message"`
	Data      any       `json:"data,omitempty"`
}

type Manager struct {
	mu      sync.RWMutex
	config  Config
	dataDir string
	logger  *slog.Logger
	client  *http.Client
}

func NewManager(dataDir string, logger *slog.Logger) *Manager {
	m := &Manager{
		dataDir: dataDir,
		logger:  logger,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	m.load()
	return m
}

func (m *Manager) configPath() string {
	return filepath.Join(m.dataDir, "webhooks.json")
}

func (m *Manager) load() {
	data, err := os.ReadFile(m.configPath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &m.config)
}

func (m *Manager) save() error {
	data, err := json.MarshalIndent(m.config, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.configPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configPath())
}

func (m *Manager) GetConfig() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.config
	cfg.Webhooks = make([]WebhookConfig, len(m.config.Webhooks))
	copy(cfg.Webhooks, m.config.Webhooks)
	return cfg
}

func (m *Manager) SetConfig(cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = cfg
	return m.save()
}

func (m *Manager) AddWebhook(wh WebhookConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wh.ID = fmt.Sprintf("wh_%d", time.Now().UnixNano())
	m.config.Webhooks = append(m.config.Webhooks, wh)
	return m.save()
}

func (m *Manager) RemoveWebhook(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, wh := range m.config.Webhooks {
		if wh.ID == id {
			m.config.Webhooks = append(m.config.Webhooks[:i], m.config.Webhooks[i+1:]...)
			return m.save()
		}
	}
	return fmt.Errorf("webhook not found")
}

func (m *Manager) UpdateWebhook(id string, wh WebhookConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, existing := range m.config.Webhooks {
		if existing.ID == id {
			wh.ID = id
			m.config.Webhooks[i] = wh
			return m.save()
		}
	}
	return fmt.Errorf("webhook not found")
}

// Fire sends an event to all matching webhooks (non-blocking).
func (m *Manager) Fire(event EventType, message string, data any) {
	m.mu.RLock()
	hooks := make([]WebhookConfig, len(m.config.Webhooks))
	copy(hooks, m.config.Webhooks)
	m.mu.RUnlock()

	payload := Payload{
		Event:     event,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Message:   message,
		Data:      data,
	}

	for _, wh := range hooks {
		if !wh.Enabled {
			continue
		}
		if !matchesEvent(wh.Events, event) {
			continue
		}
		go m.send(wh, payload)
	}
}

func matchesEvent(events []EventType, e EventType) bool {
	if len(events) == 0 || e == EventTest {
		return true // empty = all events
	}
	for _, ev := range events {
		if ev == e {
			return true
		}
	}
	return false
}

func (m *Manager) send(wh WebhookConfig, payload Payload) {
	body, err := json.Marshal(payload)
	if err != nil {
		m.logger.Warn("webhook marshal", "err", err)
		return
	}

	backoff := time.Second
	for attempt := 1; attempt <= 3; attempt++ {
		status, err := m.post(wh, body, payload.Event)
		if err == nil && status < 500 {
			if status >= 400 {
				m.logger.Warn("webhook rejected", "hook", wh.Name, "event", payload.Event, "status", status)
			} else {
				m.logger.Debug("webhook sent", "hook", wh.Name, "event", payload.Event, "status", status)
			}
			return
		}
		if attempt == 3 {
			m.logger.Warn("webhook send failed", "hook", wh.Name, "event", payload.Event, "status", status, "err", err)
			return
		}
		time.Sleep(backoff)
		backoff *= 3
	}
}

// Sign returns the hex HMAC-SHA256 of body keyed with secret, as sent in the
// X-Netio-Signature header ("sha256=<hex>").
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) post(wh WebhookConfig, body []byte, event EventType) (int, error) {
	req, err := http.NewRequest("POST", wh.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	req.Header.Set("X-Netio-Event", string(event))
	if wh.Secret != "" {
		req.Header.Set("X-Netio-Signature", "sha256="+Sign(wh.Secret, body))
		// Deprecated: kept for receivers written against v0.1.
		req.Header.Set("X-Webhook-Secret", wh.Secret)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return resp.StatusCode, nil
}
