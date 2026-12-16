package blocklist

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// PolicyAction defines what a policy does.
type PolicyAction string

const (
	PolicyBlock  PolicyAction = "block"  // apply extra blocklists
	PolicyBypass PolicyAction = "bypass" // bypass all blocklists
	PolicyAllow  PolicyAction = "allow"  // use default blocklist rules
)

// Policy represents a client-based blocking policy.
type Policy struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Subnets     []string     `json:"subnets"` // CIDR notation
	Action      PolicyAction `json:"action"`
	ExtraLists  []string     `json:"extra_lists,omitempty"` // additional blocklist IDs
	Enabled     bool         `json:"enabled"`
	Description string       `json:"description,omitempty"`
}

type PolicyConfig struct {
	Policies []Policy `json:"policies"`
}

type PolicyManager struct {
	mu      sync.RWMutex
	config  PolicyConfig
	dataDir string
	// Parsed CIDRs for fast lookup
	parsed []parsedPolicy
}

type parsedPolicy struct {
	policy  Policy
	subnets []*net.IPNet
}

func NewPolicyManager(dataDir string) *PolicyManager {
	pm := &PolicyManager{dataDir: dataDir}
	pm.load()
	pm.rebuild()
	return pm
}

func (pm *PolicyManager) configPath() string {
	return filepath.Join(pm.dataDir, "policies.json")
}

func (pm *PolicyManager) load() {
	data, err := os.ReadFile(pm.configPath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &pm.config)
}

func (pm *PolicyManager) save() error {
	data, err := json.MarshalIndent(pm.config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pm.configPath(), data, 0o644)
}

func (pm *PolicyManager) rebuild() {
	pm.parsed = nil
	for _, p := range pm.config.Policies {
		if !p.Enabled {
			continue
		}
		pp := parsedPolicy{policy: p}
		for _, s := range p.Subnets {
			_, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				// Try single IP
				ip := net.ParseIP(s)
				if ip != nil {
					if ip4 := ip.To4(); ip4 != nil {
						_, ipnet, _ = net.ParseCIDR(s + "/32")
					} else {
						_, ipnet, _ = net.ParseCIDR(s + "/128")
					}
				}
			}
			if ipnet != nil {
				pp.subnets = append(pp.subnets, ipnet)
			}
		}
		if len(pp.subnets) > 0 {
			pm.parsed = append(pm.parsed, pp)
		}
	}
}

// GetAction returns the policy action for a client IP.
func (pm *PolicyManager) GetAction(clientIP net.IP) (PolicyAction, []string) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if clientIP == nil {
		return PolicyAllow, nil
	}

	for _, pp := range pm.parsed {
		for _, subnet := range pp.subnets {
			if subnet.Contains(clientIP) {
				return pp.policy.Action, pp.policy.ExtraLists
			}
		}
	}
	return PolicyAllow, nil
}

func (pm *PolicyManager) GetConfig() PolicyConfig {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	cfg := pm.config
	cfg.Policies = make([]Policy, len(pm.config.Policies))
	copy(cfg.Policies, pm.config.Policies)
	return cfg
}

func (pm *PolicyManager) AddPolicy(p Policy) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	p.ID = fmt.Sprintf("pol_%d", time.Now().UnixNano())
	pm.config.Policies = append(pm.config.Policies, p)
	pm.rebuild()
	return pm.save()
}

func (pm *PolicyManager) UpdatePolicy(id string, p Policy) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for i, existing := range pm.config.Policies {
		if existing.ID == id {
			p.ID = id
			pm.config.Policies[i] = p
			pm.rebuild()
			return pm.save()
		}
	}
	return fmt.Errorf("policy not found")
}

func (pm *PolicyManager) RemovePolicy(id string) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for i, p := range pm.config.Policies {
		if p.ID == id {
			pm.config.Policies = append(pm.config.Policies[:i], pm.config.Policies[i+1:]...)
			pm.rebuild()
			return pm.save()
		}
	}
	return fmt.Errorf("policy not found")
}
