package zone

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ZoneTemplate struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	TTLDefault  uint32      `json:"ttl_default"`
	Records     []RawRecord `json:"records"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

func templatesDir(dataDir string) string {
	return filepath.Join(dataDir, "templates")
}

// ValidTemplateID reports whether id is safe to use as a file name.
func ValidTemplateID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func templatePath(dataDir, id string) (string, error) {
	if !ValidTemplateID(id) {
		return "", fmt.Errorf("invalid template id %q", id)
	}
	return filepath.Join(templatesDir(dataDir), id+".json"), nil
}

// LoadTemplates reads all template JSON files from data/templates/.
func LoadTemplates(dataDir string) ([]ZoneTemplate, error) {
	dir := templatesDir(dataDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ZoneTemplate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var tpl ZoneTemplate
		if err := json.Unmarshal(data, &tpl); err != nil || !ValidTemplateID(tpl.ID) {
			continue
		}
		out = append(out, tpl)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// GetTemplate loads a single template by ID.
func GetTemplate(dataDir string, id string) (*ZoneTemplate, error) {
	path, err := templatePath(dataDir, id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tpl ZoneTemplate
	if err := json.Unmarshal(data, &tpl); err != nil {
		return nil, err
	}
	return &tpl, nil
}

// SaveTemplate writes a template to disk as data/templates/{id}.json.
func SaveTemplate(dataDir string, tpl *ZoneTemplate) error {
	dir := templatesDir(dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path, err := templatePath(dataDir, tpl.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(tpl, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, data, 0o644)
}

// DeleteTemplate removes a template file from disk.
func DeleteTemplate(dataDir string, id string) error {
	path, err := templatePath(dataDir, id)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// SeedDefaultTemplates creates default templates if the templates directory is empty or doesn't exist.
func SeedDefaultTemplates(dataDir string) error {
	dir := templatesDir(dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			return nil // already has templates
		}
	}

	now := time.Now()
	ttl := uint32(300)
	ptrTTL := func(v uint32) *uint32 { return &v }

	defaults := []ZoneTemplate{
		{
			ID: "blank", Name: "Blank Zone", Description: "Empty zone with SOA and NS only",
			TTLDefault: 300, Records: []RawRecord{},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "website", Name: "Basic Website", Description: "A record and www CNAME for root domain",
			TTLDefault: 300, Records: []RawRecord{
				{Name: "@", Type: "A", TTL: ptrTTL(ttl), Values: []any{"0.0.0.0"}},
				{Name: "www", Type: "CNAME", TTL: ptrTTL(ttl), Value: "@"},
			},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "webmail", Name: "Website + Mail", Description: "Website with mail server, SPF and DMARC",
			TTLDefault: 300, Records: []RawRecord{
				{Name: "@", Type: "A", TTL: ptrTTL(ttl), Values: []any{"0.0.0.0"}},
				{Name: "www", Type: "CNAME", TTL: ptrTTL(ttl), Value: "@"},
				{Name: "@", Type: "MX", TTL: ptrTTL(ttl), Values: []any{map[string]any{"preference": float64(10), "host": "mail.{nodot}."}}},
				{Name: "mail", Type: "A", TTL: ptrTTL(ttl), Values: []any{"0.0.0.0"}},
				{Name: "@", Type: "TXT", TTL: ptrTTL(ttl), Values: []any{"v=spf1 mx ~all"}},
				{Name: "_dmarc", Type: "TXT", TTL: ptrTTL(ttl), Values: []any{"v=DMARC1; p=none;"}},
			},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "google", Name: "Google Workspace", Description: "Google Workspace MX, SPF and www CNAME",
			TTLDefault: 300, Records: []RawRecord{
				{Name: "@", Type: "A", TTL: ptrTTL(ttl), Values: []any{"0.0.0.0"}},
				{Name: "www", Type: "CNAME", TTL: ptrTTL(ttl), Value: "@"},
				{Name: "@", Type: "MX", TTL: ptrTTL(ttl), Values: []any{
					map[string]any{"preference": float64(1), "host": "aspmx.l.google.com."},
					map[string]any{"preference": float64(5), "host": "alt1.aspmx.l.google.com."},
					map[string]any{"preference": float64(5), "host": "alt2.aspmx.l.google.com."},
					map[string]any{"preference": float64(10), "host": "alt3.aspmx.l.google.com."},
					map[string]any{"preference": float64(10), "host": "alt4.aspmx.l.google.com."},
				}},
				{Name: "@", Type: "TXT", TTL: ptrTTL(ttl), Values: []any{"v=spf1 include:_spf.google.com ~all"}},
			},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "ms365", Name: "Microsoft 365", Description: "Microsoft 365 MX, SPF and autodiscover",
			TTLDefault: 300, Records: []RawRecord{
				{Name: "@", Type: "A", TTL: ptrTTL(ttl), Values: []any{"0.0.0.0"}},
				{Name: "www", Type: "CNAME", TTL: ptrTTL(ttl), Value: "@"},
				{Name: "@", Type: "MX", TTL: ptrTTL(ttl), Values: []any{map[string]any{"preference": float64(0), "host": "{nodot}.mail.protection.outlook.com."}}},
				{Name: "@", Type: "TXT", TTL: ptrTTL(ttl), Values: []any{"v=spf1 include:spf.protection.outlook.com ~all"}},
				{Name: "autodiscover", Type: "CNAME", TTL: ptrTTL(3600), Value: "autodiscover.outlook.com."},
			},
			CreatedAt: now, UpdatedAt: now,
		},
	}

	for i := range defaults {
		if err := SaveTemplate(dataDir, &defaults[i]); err != nil {
			return fmt.Errorf("seed template %s: %w", defaults[i].ID, err)
		}
	}
	return nil
}
