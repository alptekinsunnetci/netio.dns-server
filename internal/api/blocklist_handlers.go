package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"netio.dns-server/internal/blocklist"
	"netio.dns-server/internal/buildinfo"

	"github.com/miekg/dns"
)

func (s *Server) handleGetBlocklistConfig(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.Blocklist.GetConfig())
}

func (s *Server) handlePutBlocklistConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled        *bool   `json:"enabled"`
		UpdateInterval string  `json:"update_interval"`
		BlockPageIP    *string `json:"block_page_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if req.BlockPageIP != nil {
		v := strings.TrimSpace(*req.BlockPageIP)
		if v != "" && net.ParseIP(v) == nil {
			jsonError(w, "block_page_ip must be empty or a valid IP address", 400)
			return
		}
		req.BlockPageIP = &v
	}
	if req.UpdateInterval != "" {
		d, err := time.ParseDuration(req.UpdateInterval)
		if err != nil || d < 15*time.Minute || d > 30*24*time.Hour {
			jsonError(w, "update_interval must be a duration between 15m and 720h (e.g. 6h, 24h)", 400)
			return
		}
	}
	if req.Enabled != nil {
		s.Blocklist.SetEnabled(*req.Enabled)
	}
	if req.BlockPageIP != nil {
		s.Blocklist.SetBlockPageIP(*req.BlockPageIP)
	}
	if req.UpdateInterval != "" {
		s.Blocklist.SetUpdateInterval(req.UpdateInterval)
	}
	if err := s.Blocklist.SaveConfig(); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	// Restart auto-update if interval changed
	if req.UpdateInterval != "" {
		s.Blocklist.RestartAutoUpdate()
	}
	s.audit(r, "blocklist_config_update", "")
	jsonOK(w, s.Blocklist.GetConfig())
}

func (s *Server) handleGetBlocklistLists(w http.ResponseWriter, r *http.Request) {
	cfg := s.Blocklist.GetConfig()
	if cfg.Lists == nil {
		cfg.Lists = []blocklist.BlocklistEntry{}
	}
	jsonOK(w, cfg.Lists)
}

func (s *Server) handleAddBlocklistList(w http.ResponseWriter, r *http.Request) {
	var entry blocklist.BlocklistEntry
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	entry.URL = strings.TrimSpace(entry.URL)
	if err := validateListURL(entry.URL); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	entry.Name = strings.TrimSpace(entry.Name)
	if entry.Name == "" {
		entry.Name = entry.URL
	}
	if err := s.Blocklist.AddList(entry); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "blocklist_add", entry.Name)
	jsonOK(w, map[string]string{"message": "list added"})
}

func (s *Server) handleUpdateBlocklistList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.URL != "" {
		if err := validateListURL(req.URL); err != nil {
			jsonError(w, err.Error(), 400)
			return
		}
	}
	if err := s.Blocklist.UpdateList(id, strings.TrimSpace(req.Name), strings.TrimSpace(req.URL), enabled); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	s.audit(r, "blocklist_update", id)
	jsonOK(w, map[string]string{"message": "list updated"})
}

func (s *Server) handleDeleteBlocklistList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Blocklist.RemoveList(id); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "blocklist_delete", id)
	jsonOK(w, map[string]string{"message": "list deleted"})
}

func (s *Server) handleForceUpdateBlocklistList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Blocklist.ForceUpdateList(id); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	jsonOK(w, map[string]string{"message": "list updated"})
}

func (s *Server) handleForceUpdateAllBlocklists(w http.ResponseWriter, r *http.Request) {
	if err := s.Blocklist.ForceUpdateAll(); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	jsonOK(w, map[string]string{"message": "all lists updated"})
}

func (s *Server) handleGetWhitelist(w http.ResponseWriter, r *http.Request) {
	cfg := s.Blocklist.GetConfig()
	if cfg.Whitelist == nil {
		cfg.Whitelist = []string{}
	}
	jsonOK(w, cfg.Whitelist)
}

func (s *Server) handlePutWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	domains := make([]string, 0, len(req.Domains))
	seen := map[string]bool{}
	for _, d := range req.Domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" || seen[d] {
			continue
		}
		if _, ok := dns.IsDomainName(strings.TrimPrefix(d, "*.")); !ok || strings.ContainsAny(d, " /\\") {
			jsonError(w, "invalid domain: "+d, 400)
			return
		}
		seen[d] = true
		domains = append(domains, d)
	}
	s.Blocklist.SetWhitelist(domains)
	if err := s.Blocklist.SaveConfig(); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "whitelist_update", fmt.Sprintf("%d domains", len(domains)))
	jsonOK(w, map[string]string{"message": "whitelist saved"})
}

// handleBatchToggleBlocklists toggles multiple lists at once.
func (s *Server) handleBatchToggleBlocklists(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs     []string `json:"ids"`
		Enabled bool     `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	for _, id := range req.IDs {
		_ = s.Blocklist.UpdateList(id, "", "", req.Enabled)
	}
	s.audit(r, "blocklist_batch_toggle", fmt.Sprintf("%d lists, enabled=%v", len(req.IDs), req.Enabled))
	jsonOK(w, map[string]string{"message": "batch update complete"})
}

func (s *Server) handleBlocklistStats(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.Blocklist.GetStats())
}

type blockedPageText struct {
	Lang, Title, Heading, Body, Footer string
}

var blockedPageTexts = map[string]blockedPageText{
	"en": {"en", "Blocked", "Access blocked",
		"This domain has been blocked by your network's DNS filter. If you believe this is an error, please contact your network administrator.",
		"DNS filtering"},
	"tr": {"tr", "Engellendi", "Erişim engellendi",
		"Bu alan adı ağınızın DNS filtresi tarafından engellendi. Bunun bir hata olduğunu düşünüyorsanız lütfen ağ yöneticinizle iletişime geçin.",
		"DNS filtreleme"},
	"de": {"de", "Blockiert", "Zugriff blockiert",
		"Diese Domain wurde vom DNS-Filter Ihres Netzwerks blockiert. Wenn Sie glauben, dass dies ein Fehler ist, wenden Sie sich bitte an Ihren Netzwerkadministrator.",
		"DNS-Filterung"},
	"ru": {"ru", "Заблокировано", "Доступ заблокирован",
		"Этот домен заблокирован DNS-фильтром вашей сети. Если вы считаете, что это ошибка, обратитесь к администратору сети.",
		"DNS-фильтрация"},
}

// pickLanguage returns the best supported language for an Accept-Language header.
func pickLanguage(header string) string {
	best, bestQ := "en", -1.0
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag, q := part, 1.0
		if i := strings.Index(part, ";"); i >= 0 {
			tag = strings.TrimSpace(part[:i])
			if v, ok := strings.CutPrefix(strings.TrimSpace(part[i+1:]), "q="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					q = f
				}
			}
		}
		base := strings.ToLower(strings.SplitN(tag, "-", 2)[0])
		if _, ok := blockedPageTexts[base]; ok && q > bestQ {
			best, bestQ = base, q
		}
	}
	return best
}

// handleBlockedPage serves a public HTML page for blocked domains (no auth).
func (s *Server) handleBlockedPage(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		// Use Host header as domain (browser navigated to a blocked domain)
		domain = r.Host
		if h, _, err := net.SplitHostPort(domain); err == nil {
			domain = h
		}
	}
	if domain == "" {
		domain = "unknown"
	}
	if len(domain) > 253 {
		domain = domain[:253]
	}
	txt := blockedPageTexts[pickLanguage(r.Header.Get("Accept-Language"))]

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="%s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>%s - %s</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.container{text-align:center;max-width:520px;padding:2rem}
.icon{width:64px;height:64px;margin:0 auto 1rem;color:#f87171}
h1{font-size:1.5rem;margin-bottom:.5rem;color:#f87171}
.domain{font-family:monospace;background:#1e293b;padding:.5rem 1rem;border-radius:8px;margin:1rem 0;word-break:break-all;color:#fbbf24;font-size:1.1rem}
p{color:#94a3b8;line-height:1.6;margin-bottom:1rem}
.footer{margin-top:2rem;font-size:.75rem;color:#475569}
</style>
</head>
<body>
<div class="container">
<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/></svg>
<h1>%s</h1>
<div class="domain">%s</div>
<p>%s</p>
<div class="footer">%s &mdash; %s</div>
</div>
</body>
</html>`,
		txt.Lang,
		html.EscapeString(txt.Title), buildinfo.Name,
		html.EscapeString(txt.Heading),
		html.EscapeString(domain),
		html.EscapeString(txt.Body),
		buildinfo.Name, html.EscapeString(txt.Footer))
}

func validateListURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("list url must be an absolute http(s) URL")
	}
	return nil
}
