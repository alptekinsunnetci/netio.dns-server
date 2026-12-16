package blocklist

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type BlocklistEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	Category    string `json:"category,omitempty"` // ads, malware, tracking, adult, social, etc.
	DomainCount int    `json:"domain_count"`
	LastUpdated string `json:"last_updated,omitempty"`
	Error       string `json:"error,omitempty"`
}

type Config struct {
	Enabled        bool             `json:"enabled"`
	Lists          []BlocklistEntry `json:"lists"`
	Whitelist      []string         `json:"whitelist"`
	UpdateInterval string           `json:"update_interval"`
	BlockPageIP    string           `json:"block_page_ip,omitempty"`
}

type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

type Stats struct {
	TotalBlocked  int64            `json:"total_blocked"`
	TopBlocked    []DomainCount    `json:"top_blocked"`
	BlockedByList map[string]int64 `json:"blocked_by_list"`
}

type Engine struct {
	mu        sync.RWMutex
	config    Config
	domains   map[string]string // domain -> list_id
	whitelist map[string]bool
	dataDir   string
	logger    *slog.Logger

	totalBlocked   atomic.Int64
	trackedDomains atomic.Int64
	blockedDomains sync.Map // domain -> *atomic.Int64
	blockedByList  sync.Map // list_id -> *atomic.Int64

	stopMu sync.Mutex
	stopCh chan struct{}
}

func NewEngine(dataDir string, logger *slog.Logger) *Engine {
	return &Engine{
		dataDir:   dataDir,
		logger:    logger,
		domains:   make(map[string]string),
		whitelist: make(map[string]bool),
		config: Config{
			UpdateInterval: "24h",
		},
	}
}

func (e *Engine) configPath() string {
	return filepath.Join(e.dataDir, "blocklist.json")
}

func (e *Engine) listsDir() string {
	return filepath.Join(e.dataDir, "blocklists")
}

func (e *Engine) LoadConfig() error {
	data, err := os.ReadFile(e.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := json.Unmarshal(data, &e.config); err != nil {
		return err
	}
	e.rebuildWhitelist()
	e.rebuildDomains()
	return nil
}

func (e *Engine) SaveConfig() error {
	e.mu.RLock()
	data, err := json.MarshalIndent(e.config, "", "  ")
	e.mu.RUnlock()
	if err != nil {
		return err
	}
	return os.WriteFile(e.configPath(), data, 0o644)
}

func (e *Engine) Enabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.Enabled
}

func (e *Engine) SetEnabled(enabled bool) {
	e.mu.Lock()
	e.config.Enabled = enabled
	e.mu.Unlock()
}

func (e *Engine) BlockPageIP() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.BlockPageIP
}

func (e *Engine) SetBlockPageIP(ip string) {
	e.mu.Lock()
	e.config.BlockPageIP = ip
	e.mu.Unlock()
}

func (e *Engine) SetUpdateInterval(interval string) {
	e.mu.Lock()
	e.config.UpdateInterval = interval
	e.mu.Unlock()
}

// RestartAutoUpdate stops the current auto-update goroutine and starts a new one with the current config interval.
func (e *Engine) RestartAutoUpdate() {
	e.StopAutoUpdate()
	e.StartAutoUpdate()
}

func (e *Engine) GetConfig() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cfg := e.config
	cfg.Lists = make([]BlocklistEntry, len(e.config.Lists))
	copy(cfg.Lists, e.config.Lists)
	cfg.Whitelist = make([]string, len(e.config.Whitelist))
	copy(cfg.Whitelist, e.config.Whitelist)
	return cfg
}

func (e *Engine) IsBlocked(qname string) (bool, string) {
	e.mu.RLock()
	enabled := e.config.Enabled
	if !enabled {
		e.mu.RUnlock()
		return false, ""
	}
	domains := e.domains
	whitelist := e.whitelist
	e.mu.RUnlock()

	domain := strings.ToLower(strings.TrimSuffix(qname, "."))
	if domain == "" {
		return false, ""
	}

	// Whitelist check (exact + parent)
	if whitelist[domain] {
		return false, ""
	}
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if whitelist[parent] {
			return false, ""
		}
	}

	// Blocklist check (exact + parent)
	if listID, ok := domains[domain]; ok {
		e.recordBlock(domain, listID)
		return true, listID
	}
	for i := 1; i < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if listID, ok := domains[parent]; ok {
			e.recordBlock(domain, listID)
			return true, listID
		}
	}
	return false, ""
}

// Matches reports whether host is on an enabled blocklist (whitelist aware)
// without touching the statistics.
func (e *Engine) Matches(host string) bool {
	e.mu.RLock()
	enabled := e.config.Enabled
	domains := e.domains
	whitelist := e.whitelist
	e.mu.RUnlock()
	if !enabled {
		return false
	}
	domain := strings.ToLower(strings.TrimSuffix(host, "."))
	if domain == "" {
		return false
	}
	for d := domain; ; {
		if whitelist[d] {
			return false
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	for d := domain; ; {
		if _, ok := domains[d]; ok {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return false
}

// maxTrackedDomains caps the per-domain statistics map.
const maxTrackedDomains = 50000

func (e *Engine) recordBlock(domain, listID string) {
	e.totalBlocked.Add(1)
	v, loaded := e.blockedDomains.Load(domain)
	if !loaded {
		if e.trackedDomains.Load() >= maxTrackedDomains {
			goto byList
		}
		var stored bool
		v, stored = e.blockedDomains.LoadOrStore(domain, &atomic.Int64{})
		if !stored {
			e.trackedDomains.Add(1)
		}
	}
	v.(*atomic.Int64).Add(1)
byList:
	v2, _ := e.blockedByList.LoadOrStore(listID, &atomic.Int64{})
	v2.(*atomic.Int64).Add(1)
}

func (e *Engine) AddList(entry BlocklistEntry) error {
	if entry.ID == "" {
		entry.ID = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	e.mu.Lock()
	e.config.Lists = append(e.config.Lists, entry)
	e.mu.Unlock()
	if err := e.SaveConfig(); err != nil {
		return err
	}
	if entry.Enabled && entry.URL != "" {
		go e.downloadAndReload(entry.ID)
	}
	return nil
}

func (e *Engine) RemoveList(id string) error {
	e.mu.Lock()
	for i, l := range e.config.Lists {
		if l.ID == id {
			e.config.Lists = append(e.config.Lists[:i], e.config.Lists[i+1:]...)
			break
		}
	}
	e.mu.Unlock()
	_ = os.Remove(filepath.Join(e.listsDir(), id+".txt"))
	if err := e.SaveConfig(); err != nil {
		return err
	}
	e.mu.Lock()
	e.rebuildDomains()
	e.mu.Unlock()
	return nil
}

func (e *Engine) UpdateList(id string, name, url string, enabled bool) error {
	e.mu.Lock()
	for i, l := range e.config.Lists {
		if l.ID == id {
			if name != "" {
				e.config.Lists[i].Name = name
			}
			if url != "" {
				e.config.Lists[i].URL = url
			}
			e.config.Lists[i].Enabled = enabled
			break
		}
	}
	e.mu.Unlock()
	if err := e.SaveConfig(); err != nil {
		return err
	}
	e.mu.Lock()
	e.rebuildDomains()
	e.mu.Unlock()
	return nil
}

func (e *Engine) SetWhitelist(domains []string) {
	e.mu.Lock()
	e.config.Whitelist = domains
	e.rebuildWhitelist()
	e.mu.Unlock()
}

func (e *Engine) ForceUpdateList(id string) error {
	return e.downloadAndReload(id)
}

func (e *Engine) ForceUpdateAll() error {
	e.mu.RLock()
	lists := make([]BlocklistEntry, len(e.config.Lists))
	copy(lists, e.config.Lists)
	e.mu.RUnlock()

	var lastErr error
	for _, l := range lists {
		if l.Enabled && l.URL != "" {
			if err := e.downloadAndReload(l.ID); err != nil {
				lastErr = err
			}
		}
	}
	return lastErr
}

func (e *Engine) GetStats() Stats {
	s := Stats{
		TotalBlocked:  e.totalBlocked.Load(),
		BlockedByList: make(map[string]int64),
	}

	// Top blocked domains
	type dc struct {
		domain string
		count  int64
	}
	var all []dc
	e.blockedDomains.Range(func(k, v any) bool {
		all = append(all, dc{domain: k.(string), count: v.(*atomic.Int64).Load()})
		return true
	})
	sort.Slice(all, func(i, j int) bool { return all[i].count > all[j].count })
	limit := 20
	if len(all) < limit {
		limit = len(all)
	}
	for _, d := range all[:limit] {
		s.TopBlocked = append(s.TopBlocked, DomainCount{Domain: d.domain, Count: d.count})
	}

	// Blocked by list
	e.blockedByList.Range(func(k, v any) bool {
		s.BlockedByList[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return s
}

func (e *Engine) StartAutoUpdate() {
	e.mu.RLock()
	intervalStr := e.config.UpdateInterval
	e.mu.RUnlock()
	if intervalStr == "" {
		intervalStr = "24h"
	}
	interval, err := time.ParseDuration(intervalStr)
	if err != nil || interval < time.Minute {
		interval = 24 * time.Hour
	}

	stop := make(chan struct{})
	e.stopMu.Lock()
	e.stopCh = stop
	e.stopMu.Unlock()
	go func() {
		// Initial load: only download lists that are missing or stale; the
		// rest were already loaded from the on-disk cache by LoadConfig.
		e.updateStale(interval)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				e.logger.Info("blocklist auto-update starting")
				if err := e.ForceUpdateAll(); err != nil {
					e.logger.Warn("blocklist auto-update error", "err", err)
				}
			case <-stop:
				return
			}
		}
	}()
}

// updateStale downloads lists whose cache file is missing or older than maxAge.
func (e *Engine) updateStale(maxAge time.Duration) {
	e.mu.RLock()
	lists := make([]BlocklistEntry, len(e.config.Lists))
	copy(lists, e.config.Lists)
	e.mu.RUnlock()
	for _, l := range lists {
		if !l.Enabled || l.URL == "" {
			continue
		}
		st, err := os.Stat(filepath.Join(e.listsDir(), l.ID+".txt"))
		if err == nil && time.Since(st.ModTime()) < maxAge {
			continue
		}
		if err := e.downloadAndReload(l.ID); err != nil {
			e.logger.Warn("blocklist update failed", "id", l.ID, "err", err)
		}
	}
}

func (e *Engine) StopAutoUpdate() {
	e.stopMu.Lock()
	defer e.stopMu.Unlock()
	if e.stopCh != nil {
		close(e.stopCh)
		e.stopCh = nil
	}
}

// downloadAndReload downloads a single list and rebuilds the domain map.
func (e *Engine) downloadAndReload(id string) error {
	e.mu.RLock()
	var entry *BlocklistEntry
	for i := range e.config.Lists {
		if e.config.Lists[i].ID == id {
			entry = &e.config.Lists[i]
			break
		}
	}
	if entry == nil {
		e.mu.RUnlock()
		return fmt.Errorf("list %s not found", id)
	}
	url := entry.URL
	e.mu.RUnlock()

	e.logger.Info("downloading blocklist", "id", id, "url", url)

	client := &http.Client{Timeout: 60 * time.Second}

	// Retry with exponential backoff (3 attempts)
	var resp *http.Response
	var dlErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 5 * time.Second
			e.logger.Info("blocklist download retry", "id", id, "attempt", attempt+1, "backoff", backoff)
			time.Sleep(backoff)
		}
		req, rerr := http.NewRequest(http.MethodGet, url, nil)
		if rerr != nil {
			dlErr = rerr
			break
		}
		req.Header.Set("User-Agent", "netio.dns-server")
		resp, dlErr = client.Do(req)
		if dlErr == nil && resp.StatusCode == 200 {
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	if dlErr != nil {
		e.setListError(id, dlErr.Error())
		return dlErr
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		errMsg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		e.setListError(id, errMsg)
		return fmt.Errorf("download failed: %s", errMsg)
	}

	domains := parseBlocklist(io.LimitReader(resp.Body, 256<<20))

	// Save to disk
	dir := e.listsDir()
	_ = os.MkdirAll(dir, 0o755)
	outPath := filepath.Join(dir, id+".txt")
	tmpPath := outPath + ".tmp"
	f, err := os.Create(tmpPath)
	if err != nil {
		e.setListError(id, err.Error())
		return err
	}
	bw := bufio.NewWriter(f)
	for _, d := range domains {
		bw.WriteString(d)
		bw.WriteByte('\n')
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		os.Remove(tmpPath)
		e.setListError(id, err.Error())
		return err
	}
	f.Close()
	if err := os.Rename(tmpPath, outPath); err != nil {
		os.Remove(tmpPath)
		e.setListError(id, err.Error())
		return err
	}

	// Update entry metadata
	e.mu.Lock()
	for i := range e.config.Lists {
		if e.config.Lists[i].ID == id {
			e.config.Lists[i].DomainCount = len(domains)
			e.config.Lists[i].LastUpdated = time.Now().Format(time.RFC3339)
			e.config.Lists[i].Error = ""
			break
		}
	}
	e.rebuildDomains()
	e.mu.Unlock()

	_ = e.SaveConfig()
	e.logger.Info("blocklist updated", "id", id, "domains", len(domains))
	return nil
}

func (e *Engine) setListError(id, errMsg string) {
	e.mu.Lock()
	for i := range e.config.Lists {
		if e.config.Lists[i].ID == id {
			e.config.Lists[i].Error = errMsg
			break
		}
	}
	e.mu.Unlock()
	_ = e.SaveConfig()
}

// rebuildDomains rebuilds the in-memory domain map from cached list files. Must hold e.mu write lock.
func (e *Engine) rebuildDomains() {
	newMap := make(map[string]string)
	dir := e.listsDir()
	for _, l := range e.config.Lists {
		if !l.Enabled {
			continue
		}
		path := filepath.Join(dir, l.ID+".txt")
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			d := strings.TrimSpace(scanner.Text())
			if d != "" {
				newMap[d] = l.ID
			}
		}
		f.Close()
	}
	e.domains = newMap
}

// rebuildWhitelist rebuilds the whitelist map. Must hold e.mu write lock.
func (e *Engine) rebuildWhitelist() {
	wl := make(map[string]bool, len(e.config.Whitelist))
	for _, d := range e.config.Whitelist {
		// "*.example.com" and "example.com" both whitelist the domain and
		// its subdomains (parents are checked on lookup).
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*.")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			wl[d] = true
		}
	}
	e.whitelist = wl
}

// GetListCategory returns the category of a blocklist by its ID.
func (e *Engine) GetListCategory(listID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, l := range e.config.Lists {
		if l.ID == listID {
			return l.Category
		}
	}
	return ""
}

// GetCategories returns a map of category name to domain count.
func (e *Engine) GetCategories() map[string]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cats := make(map[string]int)
	for _, l := range e.config.Lists {
		if l.Category != "" && l.Enabled {
			cats[l.Category] += l.DomainCount
		}
	}
	return cats
}

// IsBlockedByCategories checks if a domain is blocked by any list matching the given categories,
// also checking custom blacklist/whitelist. Used by the profile system.
func (e *Engine) IsBlockedByCategories(qname string, categories map[string]bool, customBlacklist, customWhitelist map[string]bool) (bool, string) {
	domain := strings.ToLower(strings.TrimSuffix(qname, "."))
	if domain == "" {
		return false, ""
	}

	parts := strings.Split(domain, ".")

	// Custom whitelist check (exact + parent)
	if len(customWhitelist) > 0 {
		if customWhitelist[domain] {
			return false, ""
		}
		for i := 1; i < len(parts); i++ {
			parent := strings.Join(parts[i:], ".")
			if customWhitelist[parent] {
				return false, ""
			}
		}
	}

	// Custom blacklist check (exact + parent)
	if len(customBlacklist) > 0 {
		if customBlacklist[domain] {
			return true, "custom"
		}
		for i := 1; i < len(parts); i++ {
			parent := strings.Join(parts[i:], ".")
			if customBlacklist[parent] {
				return true, "custom"
			}
		}
	}

	// Category-based check: domain → list_id → category
	if len(categories) == 0 {
		return false, ""
	}

	e.mu.RLock()
	domains := e.domains
	e.mu.RUnlock()

	// Build a list_id → category map for fast lookup
	e.mu.RLock()
	listCats := make(map[string]string, len(e.config.Lists))
	for _, l := range e.config.Lists {
		if l.Enabled && l.Category != "" {
			listCats[l.ID] = l.Category
		}
	}
	e.mu.RUnlock()

	// Check exact domain + parent domains
	checkDomain := func(d string) (bool, string) {
		if listID, ok := domains[d]; ok {
			if cat, ok2 := listCats[listID]; ok2 && categories[cat] {
				e.recordBlock(domain, listID)
				return true, listID
			}
		}
		return false, ""
	}

	if blocked, listID := checkDomain(domain); blocked {
		return true, listID
	}
	for i := 1; i < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if blocked, listID := checkDomain(parent); blocked {
			return true, listID
		}
	}

	return false, ""
}

// parseBlocklist parses hosts files ("0.0.0.0 domain"), plain domain lists,
// adblock-style rules ("||domain^") and URL lists ("https://domain/path").
func parseBlocklist(r io.Reader) []string {
	seen := make(map[string]struct{})
	var domains []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		domain := parseBlocklistLine(scanner.Text())
		if domain == "" {
			continue
		}
		if _, exists := seen[domain]; !exists {
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	return domains
}

func parseBlocklistLine(line string) string {
	line = strings.TrimSpace(line)
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = strings.TrimSpace(line[:i]) // inline comments in hosts files
	}
	if line == "" || line[0] == '!' || line[0] == '[' {
		return ""
	}
	if strings.HasPrefix(line, "@@") {
		return "" // adblock exception rule
	}
	var domain string
	fields := strings.Fields(line)
	switch {
	case len(fields) >= 2 && net.ParseIP(fields[0]) != nil:
		domain = fields[1] // hosts file
	case strings.HasPrefix(line, "||"):
		domain = strings.TrimPrefix(line, "||")
		if i := strings.IndexAny(domain, "^/$"); i >= 0 {
			domain = domain[:i]
		}
	case len(fields) == 1:
		domain = fields[0]
		if i := strings.Index(domain, "://"); i >= 0 {
			domain = domain[i+3:]
		}
		if i := strings.IndexAny(domain, "/?#"); i >= 0 {
			domain = domain[:i]
		}
		if h, _, err := net.SplitHostPort(domain); err == nil {
			domain = h
		}
	default:
		return ""
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "*."), "."))
	switch domain {
	case "", "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "0.0.0.0":
		return ""
	}
	if net.ParseIP(domain) != nil || !strings.Contains(domain, ".") {
		return ""
	}
	if _, ok := dns.IsDomainName(domain); !ok || strings.ContainsAny(domain, " *|^") {
		return ""
	}
	return domain
}
