package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// PersistentConfig is the JSON-serializable cluster config saved to disk.
type PersistentConfig struct {
	Role         string `json:"role"`
	MasterURL    string `json:"master_url,omitempty"`
	SyncKey      string `json:"sync_key,omitempty"`
	SyncInterval string `json:"sync_interval,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	AdvertiseURL string `json:"advertise_url,omitempty"`
}

// LoadPersistentConfig reads cluster config from data/cluster.json.
func LoadPersistentConfig(dataDir string) (*PersistentConfig, error) {
	path := filepath.Join(dataDir, "cluster.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &PersistentConfig{Role: "standalone"}, nil
		}
		return nil, err
	}
	var cfg PersistentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Role == "" {
		cfg.Role = "standalone"
	}
	return &cfg, nil
}

// SavePersistentConfig writes cluster config to data/cluster.json.
func SavePersistentConfig(dataDir string, cfg *PersistentConfig) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dataDir, "cluster.json")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ToConfig converts PersistentConfig to a runtime Config.
func (p *PersistentConfig) ToConfig() Config {
	dur, _ := time.ParseDuration(p.SyncInterval)
	if dur <= 0 {
		dur = 30 * time.Second
	}
	return Config{
		Role:         Role(p.Role),
		MasterURL:    p.MasterURL,
		SyncKey:      p.SyncKey,
		SyncInterval: dur,
		NodeID:       p.NodeID,
		AdvertiseURL: p.AdvertiseURL,
	}
}
