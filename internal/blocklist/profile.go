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

// Profile represents a family/child DNS filtering profile.
type Profile struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Icon              string    `json:"icon"` // "child", "teen", "adult"
	BlockedCategories []string  `json:"blocked_categories"`
	CustomBlacklist   []string  `json:"custom_blacklist,omitempty"`
	CustomWhitelist   []string  `json:"custom_whitelist,omitempty"`
	Devices           []Device  `json:"devices"`
	SafeSearch        bool      `json:"safe_search"`
	Enabled           bool      `json:"enabled"`
	Schedule          *Schedule `json:"schedule,omitempty"`
}

// Device represents an assigned device in a profile.
type Device struct {
	Name string `json:"name"`
	IP   string `json:"ip"` // single IP or CIDR
}

// Schedule defines allowed internet hours.
type Schedule struct {
	Enabled      bool   `json:"enabled"`
	WeekdayStart string `json:"weekday_start"` // "08:00"
	WeekdayEnd   string `json:"weekday_end"`   // "21:00"
	WeekendStart string `json:"weekend_start"` // "09:00"
	WeekendEnd   string `json:"weekend_end"`   // "22:00"
}

type ProfileConfig struct {
	Profiles []Profile `json:"profiles"`
}

type parsedProfile struct {
	profile Profile
	subnets []*net.IPNet
	// pre-built maps for fast lookup
	blacklist map[string]bool
	whitelist map[string]bool
	catSet    map[string]bool
}

type ProfileManager struct {
	mu      sync.RWMutex
	config  ProfileConfig
	dataDir string
	parsed  []parsedProfile
}

func NewProfileManager(dataDir string) *ProfileManager {
	pm := &ProfileManager{dataDir: dataDir}
	pm.load()
	pm.rebuild()
	return pm
}

func (pm *ProfileManager) configPath() string {
	return filepath.Join(pm.dataDir, "profiles.json")
}

func (pm *ProfileManager) load() {
	data, err := os.ReadFile(pm.configPath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &pm.config)
}

func (pm *ProfileManager) save() error {
	data, err := json.MarshalIndent(pm.config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pm.configPath(), data, 0o644)
}

func (pm *ProfileManager) rebuild() {
	pm.parsed = nil
	for _, p := range pm.config.Profiles {
		if !p.Enabled {
			continue
		}
		pp := parsedProfile{
			profile:   p,
			blacklist: make(map[string]bool),
			whitelist: make(map[string]bool),
			catSet:    make(map[string]bool),
		}
		for _, d := range p.Devices {
			_, ipnet, err := net.ParseCIDR(d.IP)
			if err != nil {
				ip := net.ParseIP(d.IP)
				if ip != nil {
					if ip4 := ip.To4(); ip4 != nil {
						_, ipnet, _ = net.ParseCIDR(d.IP + "/32")
					} else {
						_, ipnet, _ = net.ParseCIDR(d.IP + "/128")
					}
				}
			}
			if ipnet != nil {
				pp.subnets = append(pp.subnets, ipnet)
			}
		}
		for _, d := range p.CustomBlacklist {
			pp.blacklist[d] = true
		}
		for _, d := range p.CustomWhitelist {
			pp.whitelist[d] = true
		}
		for _, c := range p.BlockedCategories {
			pp.catSet[c] = true
		}
		if len(pp.subnets) > 0 {
			pm.parsed = append(pm.parsed, pp)
		}
	}
}

// GetProfileForIP returns the first matching profile for a client IP, or nil.
func (pm *ProfileManager) GetProfileForIP(clientIP net.IP) *Profile {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if clientIP == nil {
		return nil
	}
	for i := range pm.parsed {
		for _, subnet := range pm.parsed[i].subnets {
			if subnet.Contains(clientIP) {
				return &pm.parsed[i].profile
			}
		}
	}
	return nil
}

// getParsedForProfile returns the parsed data for a profile ID.
func (pm *ProfileManager) getParsedForProfile(id string) *parsedProfile {
	for i := range pm.parsed {
		if pm.parsed[i].profile.ID == id {
			return &pm.parsed[i]
		}
	}
	return nil
}

// GetParsedSets returns category set, blacklist, and whitelist for a profile.
func (pm *ProfileManager) GetParsedSets(profileID string) (catSet map[string]bool, blacklist map[string]bool, whitelist map[string]bool) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	pp := pm.getParsedForProfile(profileID)
	if pp == nil {
		return nil, nil, nil
	}
	return pp.catSet, pp.blacklist, pp.whitelist
}

// IsInSchedule checks if the current time is within the profile's allowed hours.
// Returns true if access is allowed (no schedule, schedule disabled, or within hours).
func IsInSchedule(p *Profile) bool {
	if p.Schedule == nil || !p.Schedule.Enabled {
		return true
	}
	now := time.Now()
	wd := now.Weekday()
	isWeekend := wd == time.Saturday || wd == time.Sunday

	var startStr, endStr string
	if isWeekend {
		startStr = p.Schedule.WeekendStart
		endStr = p.Schedule.WeekendEnd
	} else {
		startStr = p.Schedule.WeekdayStart
		endStr = p.Schedule.WeekdayEnd
	}

	if startStr == "" || endStr == "" {
		return true
	}

	startTime, err1 := time.Parse("15:04", startStr)
	endTime, err2 := time.Parse("15:04", endStr)
	if err1 != nil || err2 != nil {
		return true
	}

	nowMinutes := now.Hour()*60 + now.Minute()
	startMinutes := startTime.Hour()*60 + startTime.Minute()
	endMinutes := endTime.Hour()*60 + endTime.Minute()

	return nowMinutes >= startMinutes && nowMinutes < endMinutes
}

func (pm *ProfileManager) GetConfig() ProfileConfig {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	cfg := pm.config
	cfg.Profiles = make([]Profile, len(pm.config.Profiles))
	copy(cfg.Profiles, pm.config.Profiles)
	return cfg
}

func (pm *ProfileManager) AddProfile(p Profile) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	p.ID = fmt.Sprintf("prof_%d", time.Now().UnixNano())
	pm.config.Profiles = append(pm.config.Profiles, p)
	pm.rebuild()
	return pm.save()
}

func (pm *ProfileManager) UpdateProfile(id string, p Profile) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for i, existing := range pm.config.Profiles {
		if existing.ID == id {
			p.ID = id
			pm.config.Profiles[i] = p
			pm.rebuild()
			return pm.save()
		}
	}
	return fmt.Errorf("profile not found")
}

func (pm *ProfileManager) RemoveProfile(id string) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for i, p := range pm.config.Profiles {
		if p.ID == id {
			pm.config.Profiles = append(pm.config.Profiles[:i], pm.config.Profiles[i+1:]...)
			pm.rebuild()
			return pm.save()
		}
	}
	return fmt.Errorf("profile not found")
}

func (pm *ProfileManager) ProfileCount() int {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	count := 0
	for _, p := range pm.config.Profiles {
		if p.Enabled {
			count++
		}
	}
	return count
}
