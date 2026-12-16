package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/dnsserver"
	"netio.dns-server/internal/zone"
)

type maxMindConfig struct {
	AccountID    string `json:"account_id"`
	LicenseKey   string `json:"license_key"`
	LastDownload string `json:"last_download,omitempty"`
	DBPath       string `json:"db_path,omitempty"`
}

func loadMaxMindConfig(dataDir string) (*maxMindConfig, error) {
	path := filepath.Join(dataDir, "maxmind.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &maxMindConfig{}, nil
		}
		return nil, err
	}
	var cfg maxMindConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveMaxMindConfig(dataDir string, cfg *maxMindConfig) error {
	return writeJSONFile(filepath.Join(dataDir, "maxmind.json"), cfg, 0o600)
}

// writeJSONFile atomically writes v as indented JSON to path.
func writeJSONFile(path string, v any, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return zone.WriteFileAtomic(path, data, perm)
}

func maskKey(key string) string {
	if key == "" {
		return ""
	}
	if len(key) <= 4 {
		return "****"
	}
	return "***" + key[len(key)-4:]
}

func (s *Server) handleGetMaxMind(w http.ResponseWriter, r *http.Request) {
	cfg, err := loadMaxMindConfig(s.DataDir)
	if err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	jsonOK(w, map[string]any{
		"account_id":    cfg.AccountID,
		"license_key":   maskKey(cfg.LicenseKey),
		"last_download": cfg.LastDownload,
		"db_path":       cfg.DBPath,
		"enabled":       s.Geo != nil && s.Geo.Enabled(),
		"configured":    cfg.LicenseKey != "",
	})
}

func (s *Server) handlePutMaxMind(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccountID  string `json:"account_id"`
		LicenseKey string `json:"license_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	req.AccountID = strings.TrimSpace(req.AccountID)
	req.LicenseKey = strings.TrimSpace(req.LicenseKey)

	existing, _ := loadMaxMindConfig(s.DataDir)
	// If license key is masked (or omitted), preserve the existing one
	if req.LicenseKey == "" || strings.HasPrefix(req.LicenseKey, "***") {
		if existing != nil {
			req.LicenseKey = existing.LicenseKey
		}
	}
	if req.LicenseKey == "" {
		jsonError(w, "license_key required", 400)
		return
	}

	cfg := &maxMindConfig{AccountID: req.AccountID, LicenseKey: req.LicenseKey}
	if existing != nil {
		cfg.DBPath, cfg.LastDownload = existing.DBPath, existing.LastDownload
	}
	if err := saveMaxMindConfig(s.DataDir, cfg); err != nil {
		jsonError(w, "save config failed: "+err.Error(), 500)
		return
	}
	s.audit(r, "maxmind_update", "")
	s.refreshGeoDB(w, cfg, "GeoLite2 database downloaded and loaded")
}

func (s *Server) handleDownloadMaxMind(w http.ResponseWriter, r *http.Request) {
	cfg, err := loadMaxMindConfig(s.DataDir)
	if err != nil || cfg.LicenseKey == "" {
		jsonError(w, "MaxMind not configured", 400)
		return
	}
	s.refreshGeoDB(w, cfg, "GeoLite2 database re-downloaded")
}

func (s *Server) refreshGeoDB(w http.ResponseWriter, cfg *maxMindConfig, okMsg string) {
	tmpPath, err := downloadGeoLite2(r0Context(), s.DataDir, cfg.AccountID, cfg.LicenseKey)
	if err != nil {
		jsonError(w, "download failed: "+err.Error(), 502)
		return
	}
	dbPath := filepath.Join(s.DataDir, "GeoLite2-Country.mmdb")
	if s.Geo != nil {
		err = s.Geo.Install(tmpPath, dbPath)
	} else {
		err = os.Rename(tmpPath, dbPath)
	}
	if err != nil {
		jsonError(w, "install failed: "+err.Error(), 500)
		return
	}
	cfg.DBPath = dbPath
	cfg.LastDownload = time.Now().UTC().Format(time.RFC3339)
	_ = saveMaxMindConfig(s.DataDir, cfg)
	s.Logger.Info("geoip db downloaded via API", "path", dbPath)
	jsonOK(w, map[string]string{"message": okMsg, "db_path": dbPath})
}

// --- Resolver settings ---

// ResolverSettings is persisted in data/resolver.json.
type ResolverSettings struct {
	Enabled   bool     `json:"enabled"`
	AllowFrom []string `json:"allow_from"`
}

// LoadResolverSettings reads data/resolver.json (exported for use by main).
func LoadResolverSettings(dataDir string) (ResolverSettings, error) {
	var cfg ResolverSettings
	data, err := os.ReadFile(filepath.Join(dataDir, "resolver.json"))
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func (s *Server) handleGetResolver(w http.ResponseWriter, r *http.Request) {
	cfg, _ := LoadResolverSettings(s.DataDir)
	enabled := s.Resolver != nil && s.Resolver.RecursionEnabled()
	if cfg.AllowFrom == nil {
		cfg.AllowFrom = []string{}
	}
	forwarder := s.Forwarder != nil && s.Forwarder.Enabled()
	jsonOK(w, map[string]any{
		"enabled":           enabled,
		"allow_from":        cfg.AllowFrom,
		"forwarder_enabled": forwarder,
	})
}

func (s *Server) handlePutResolver(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled   bool      `json:"enabled"`
		AllowFrom *[]string `json:"allow_from"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	if s.Resolver == nil {
		jsonError(w, "resolver not available", 500)
		return
	}
	cfg, _ := LoadResolverSettings(s.DataDir)
	cfg.Enabled = req.Enabled
	if req.AllowFrom != nil {
		list := cleanList(*req.AllowFrom)
		if _, bad := dnsserver.ParseNetList(list); len(bad) > 0 {
			jsonError(w, "invalid address(es): "+strings.Join(bad, ", "), 400)
			return
		}
		cfg.AllowFrom = list
	}
	if err := writeJSONFile(filepath.Join(s.DataDir, "resolver.json"), cfg, 0o644); err != nil {
		jsonError(w, "save failed: "+err.Error(), 500)
		return
	}
	s.Resolver.SetRecursion(cfg.Enabled)
	s.Resolver.SetRecursionACL(cfg.AllowFrom)
	if !cfg.Enabled {
		s.Resolver.FlushDelegations()
	}
	msg := "Recursive resolver disabled"
	if cfg.Enabled {
		msg = "Recursive resolver enabled"
	}
	s.audit(r, "resolver_update", fmt.Sprintf("enabled=%v allow_from=%s", cfg.Enabled, strings.Join(cfg.AllowFrom, ",")))
	s.Logger.Info("resolver settings changed via API", "enabled", cfg.Enabled, "allow_from", cfg.AllowFrom)
	jsonOK(w, map[string]string{"message": msg})
}

// --- Zone transfer (AXFR) / NOTIFY settings ---

// TransferSettings is persisted in data/transfer.json.
type TransferSettings struct {
	Allow  []string `json:"allow"`  // IPs/CIDRs allowed to AXFR
	Notify []string `json:"notify"` // secondaries to NOTIFY (ip or ip:port)
}

// LoadTransferSettings reads data/transfer.json (exported for use by main).
func LoadTransferSettings(dataDir string) (TransferSettings, error) {
	var cfg TransferSettings
	data, err := os.ReadFile(filepath.Join(dataDir, "transfer.json"))
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func (s *Server) handleGetTransfer(w http.ResponseWriter, r *http.Request) {
	cfg, _ := LoadTransferSettings(s.DataDir)
	if cfg.Allow == nil {
		cfg.Allow = []string{}
	}
	if cfg.Notify == nil {
		cfg.Notify = []string{}
	}
	jsonOK(w, cfg)
}

func (s *Server) handlePutTransfer(w http.ResponseWriter, r *http.Request) {
	var req TransferSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	req.Allow = cleanList(req.Allow)
	req.Notify = cleanList(req.Notify)
	if _, bad := dnsserver.ParseNetList(req.Allow); len(bad) > 0 {
		jsonError(w, "invalid address(es): "+strings.Join(bad, ", "), 400)
		return
	}
	for i, n := range req.Notify {
		norm, err := dnsserver.NormalizeNotifyTarget(n)
		if err != nil {
			jsonError(w, err.Error(), 400)
			return
		}
		req.Notify[i] = norm
	}
	if err := writeJSONFile(filepath.Join(s.DataDir, "transfer.json"), req, 0o644); err != nil {
		jsonError(w, "save failed: "+err.Error(), 500)
		return
	}
	if s.Resolver != nil {
		s.Resolver.SetTransferACL(req.Allow)
		s.Resolver.SetNotifyTargets(req.Notify)
	}
	s.audit(r, "transfer_update", fmt.Sprintf("allow=%s notify=%s", strings.Join(req.Allow, ","), strings.Join(req.Notify, ",")))
	jsonOK(w, map[string]string{"message": "Zone transfer settings saved"})
}

// cleanList trims entries, drops empties and duplicates.
func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// downloadGeoLite2 downloads the GeoLite2-Country database to a temporary file
// in dataDir and returns its path. The caller installs it.
func downloadGeoLite2(ctx context.Context, dataDir, accountID, licenseKey string) (string, error) {
	var req *http.Request
	var err error
	if accountID != "" {
		// Current MaxMind download endpoint (basic auth: account id + license key)
		req, err = http.NewRequestWithContext(ctx, http.MethodGet,
			"https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz", nil)
		if err == nil {
			req.SetBasicAuth(accountID, licenseKey)
		}
	} else {
		// Legacy endpoint (license key only)
		req, err = http.NewRequestWithContext(ctx, http.MethodGet,
			"https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&suffix=tar.gz&license_key="+url.QueryEscape(licenseKey), nil)
	}
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", buildinfo.UserAgent())

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		// never leak the license key through the URL in error messages
		return "", fmt.Errorf("HTTP request failed: %s", redactURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("MaxMind returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Extract .mmdb from tar.gz
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("gzip open: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("tar read: %w", err)
		}
		if header.Typeflag == tar.TypeReg && strings.HasSuffix(header.Name, ".mmdb") {
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				return "", err
			}
			f, err := os.CreateTemp(dataDir, "GeoLite2-Country-*.mmdb.tmp")
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(f, io.LimitReader(tr, 512<<20)); err != nil {
				f.Close()
				os.Remove(f.Name())
				return "", err
			}
			if err := f.Close(); err != nil {
				os.Remove(f.Name())
				return "", err
			}
			return f.Name(), nil
		}
	}
	return "", fmt.Errorf("no .mmdb file found in archive")
}

func redactURLError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func r0Context() context.Context { return context.Background() }
