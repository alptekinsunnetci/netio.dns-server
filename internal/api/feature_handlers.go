package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/blocklist"
	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/dnsserver"
	"netio.dns-server/internal/webhook"
	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

func validateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("webhook url must be an absolute http(s) URL")
	}
	return nil
}

func validatePolicy(p *blocklist.Policy) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("policy name is required")
	}
	switch p.Action {
	case blocklist.PolicyAllow, blocklist.PolicyBlock, blocklist.PolicyBypass:
	default:
		return errors.New("action must be allow, block or bypass")
	}
	if len(p.Subnets) == 0 {
		return errors.New("at least one subnet or IP is required")
	}
	if _, bad := dnsserver.ParseNetList(p.Subnets); len(bad) > 0 {
		return fmt.Errorf("invalid subnet(s): %s", strings.Join(bad, ", "))
	}
	return nil
}

// ---- Health / Ready ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{
		"status":  "ok",
		"uptime":  time.Since(s.StartedAt).Seconds(),
		"version": buildinfo.Version,
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{
		"status": "ready",
		"zones":  len(s.Zones.ZoneNames()),
	})
}

// ---- Zone Search ----

func (s *Server) handleZoneSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	if q == "" {
		jsonError(w, "query parameter 'q' is required", 400)
		return
	}

	type searchResult struct {
		Zone  string `json:"zone"`
		Name  string `json:"name"`
		Type  string `json:"type"`
		Value string `json:"value"`
		TTL   uint32 `json:"ttl"`
	}

	var results []searchResult
	snapshot := s.Zones.Snapshot()

	for _, zi := range snapshot {
		if !s.zoneAccess(r, zi.ZoneFQDN) {
			continue
		}
		for name, types := range zi.ByName {
			for rt, rrset := range types {
				nameMatch := strings.Contains(strings.ToLower(name), q)
				valueMatch := false

				// Check values
				values := getRRSetValues(rrset)
				for _, v := range values {
					if strings.Contains(strings.ToLower(v), q) {
						valueMatch = true
						break
					}
				}

				if nameMatch || valueMatch {
					for _, v := range values {
						results = append(results, searchResult{
							Zone:  zi.ZoneFQDN,
							Name:  name,
							Type:  string(rt),
							Value: v,
							TTL:   rrset.TTL,
						})
					}
				}
			}
		}
	}

	if results == nil {
		results = []searchResult{}
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Zone != results[j].Zone {
			return results[i].Zone < results[j].Zone
		}
		if results[i].Name != results[j].Name {
			return results[i].Name < results[j].Name
		}
		return results[i].Type < results[j].Type
	})
	if len(results) > 1000 {
		results = results[:1000]
	}
	jsonOK(w, results)
}

func getRRSetValues(rrset *zone.RRSet) []string {
	var values []string
	switch rrset.Type {
	case zone.TypeA:
		for _, ip := range rrset.A {
			values = append(values, ip.String())
		}
	case zone.TypeAAAA:
		for _, ip := range rrset.AAAA {
			values = append(values, ip.String())
		}
	case zone.TypeCNAME:
		values = append(values, rrset.CNAME)
	case zone.TypeMX:
		for _, mx := range rrset.MX {
			values = append(values, mx.Host)
		}
	case zone.TypeNS:
		values = append(values, rrset.NS...)
	case zone.TypeTXT:
		values = append(values, rrset.TXT...)
	case zone.TypeSRV:
		for _, srv := range rrset.SRV {
			values = append(values, srv.Target)
		}
	case zone.TypePTR:
		values = append(values, rrset.PTR...)
	case zone.TypeCAA:
		for _, c := range rrset.CAA {
			values = append(values, c.Tag+" "+c.Value)
		}
	case zone.TypeDNAME:
		values = append(values, rrset.DNAME)
	case zone.TypeNAPTR:
		for _, n := range rrset.NAPTR {
			values = append(values, n.Service+" "+n.Replacement)
		}
	case zone.TypeSSHFP:
		for _, s := range rrset.SSHFP {
			values = append(values, s.Fingerprint)
		}
	case zone.TypeTLSA:
		for _, t := range rrset.TLSA {
			values = append(values, t.Certificate)
		}
	case zone.TypeURI:
		for _, u := range rrset.URI {
			values = append(values, u.Target)
		}
	case zone.TypeAFSDB:
		for _, a := range rrset.AFSDB {
			values = append(values, a.Hostname)
		}
	case zone.TypeLOC:
		values = append(values, rrset.LOC...)
	case zone.TypeRP:
		for _, r := range rrset.RP {
			values = append(values, r.Mbox+" "+r.Txt)
		}
	case zone.TypeHINFO:
		for _, h := range rrset.HINFO {
			values = append(values, h.CPU+" "+h.OS)
		}
	case zone.TypeMINFO:
		for _, m := range rrset.MINFO {
			values = append(values, m.RMail+" "+m.Email)
		}
	case zone.TypeMB:
		values = append(values, rrset.MB...)
	case zone.TypeMG:
		values = append(values, rrset.MG...)
	case zone.TypeMR:
		values = append(values, rrset.MR...)
	case zone.TypeDNSKEY:
		for _, d := range rrset.DNSKEY {
			values = append(values, d.PublicKey)
		}
	case zone.TypeDS:
		for _, d := range rrset.DS {
			values = append(values, d.Digest)
		}
	case zone.TypeRRSIG:
		for _, r := range rrset.RRSIG {
			values = append(values, r.SignerName)
		}
	case zone.TypeNSEC:
		for _, n := range rrset.NSEC {
			values = append(values, n.NextDomain)
		}
	case zone.TypeNSEC3:
		for _, n := range rrset.NSEC3 {
			values = append(values, n.NextHash)
		}
	}
	return values
}

// ---- BIND Import/Export ----

func (s *Server) handleExportBIND(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	if !s.zoneAccess(r, zoneName) {
		jsonError(w, "forbidden", 403)
		return
	}

	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}

	text := zone.ExportBIND(zf)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", strings.TrimSuffix(zoneName, ".")+".zone"))
	fmt.Fprint(w, text)
}

func (s *Server) handleImportBIND(w http.ResponseWriter, r *http.Request) {
	zoneName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("zone")))
	if zoneName == "" {
		jsonError(w, "zone parameter required", 400)
		return
	}
	if err := zone.ValidateZoneName(zoneName); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
	if err != nil {
		jsonError(w, "read error", 400)
		return
	}

	zf, err := zone.ParseBIND(zoneName, string(body))
	if err != nil {
		jsonError(w, "parse error: "+err.Error(), 400)
		return
	}
	fqdn := zone.MustFQDN(zoneName)
	unlock := s.Zones.LockZone(fqdn)
	defer unlock()

	existing, _ := zone.ReadZoneFileFromDisk(s.ZonesDir, fqdn)
	if existing != nil && r.URL.Query().Get("overwrite") != "1" {
		jsonError(w, "zone already exists (pass overwrite=1 to replace it)", 409)
		return
	}
	if existing != nil && zf.Serial <= existing.Serial {
		zf.Serial = zone.NextSerial(existing.Serial)
	}
	if zf.Serial == 0 {
		zf.Serial = zone.NextSerial(0)
	}
	applyZoneDefaults(zf)
	if err := s.commitZone(r, zf, "zone_imported"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]any{"message": "zone imported", "zone": fqdn, "records": len(zf.Records)})
}

// ---- Webhook Handlers ----

func (s *Server) handleGetWebhooks(w http.ResponseWriter, r *http.Request) {
	if s.Webhooks == nil {
		jsonOK(w, []any{})
		return
	}
	hooks := s.Webhooks.GetConfig().Webhooks
	if hooks == nil {
		hooks = []webhook.WebhookConfig{}
	}
	jsonOK(w, hooks)
}

func (s *Server) handleAddWebhook(w http.ResponseWriter, r *http.Request) {
	var wh webhook.WebhookConfig
	if err := json.NewDecoder(r.Body).Decode(&wh); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if err := validateWebhookURL(wh.URL); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := s.Webhooks.AddWebhook(wh); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "webhook_add", wh.Name)
	jsonOK(w, map[string]string{"message": "webhook added"})
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var wh webhook.WebhookConfig
	if err := json.NewDecoder(r.Body).Decode(&wh); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if err := validateWebhookURL(wh.URL); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := s.Webhooks.UpdateWebhook(id, wh); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	jsonOK(w, map[string]string{"message": "webhook updated"})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Webhooks.RemoveWebhook(id); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "webhook_delete", id)
	jsonOK(w, map[string]string{"message": "webhook deleted"})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	if s.Webhooks == nil {
		jsonError(w, "webhooks not configured", 400)
		return
	}
	s.Webhooks.Fire(webhook.EventTest, "Test webhook from "+buildinfo.Name, map[string]string{"test": "true"})
	jsonOK(w, map[string]string{"message": "test webhook fired"})
}

// ---- Policy Handlers ----

func (s *Server) handleGetPolicies(w http.ResponseWriter, r *http.Request) {
	if s.Policies == nil {
		jsonOK(w, []any{})
		return
	}
	pols := s.Policies.GetConfig().Policies
	if pols == nil {
		pols = []blocklist.Policy{}
	}
	jsonOK(w, pols)
}

func (s *Server) handleAddPolicy(w http.ResponseWriter, r *http.Request) {
	var p blocklist.Policy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if err := validatePolicy(&p); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := s.Policies.AddPolicy(p); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "policy_add", p.Name)
	jsonOK(w, map[string]string{"message": "policy added"})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var p blocklist.Policy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if err := validatePolicy(&p); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := s.Policies.UpdatePolicy(id, p); err != nil {
		jsonError(w, err.Error(), 404)
		return
	}
	s.audit(r, "policy_update", p.Name)
	jsonOK(w, map[string]string{"message": "policy updated"})
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Policies.RemovePolicy(id); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "policy_delete", id)
	jsonOK(w, map[string]string{"message": "policy deleted"})
}

// ---- TOTP / 2FA Handlers ----

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}

	if u, ok := s.Users.GetByID(claims.UserID); ok && u.TOTPEnabled {
		jsonError(w, "2FA is already enabled; disable it first", 409)
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		jsonError(w, "failed to generate secret", 500)
		return
	}

	uri := auth.TOTPProvisioningURI(secret, claims.Username, buildinfo.Name)

	// Store pending secret (user must confirm with code to enable)
	if err := s.Users.SetTOTPSecret(claims.UserID, secret); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}

	jsonOK(w, map[string]string{
		"secret": secret,
		"uri":    uri,
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}

	user, ok := s.Users.GetByID(claims.UserID)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}

	if user.TOTPSecret == "" {
		jsonError(w, "run setup first", 400)
		return
	}

	if !auth.ValidateTOTP(user.TOTPSecret, req.Code) {
		jsonError(w, "invalid code", 400)
		return
	}

	if err := s.Users.EnableTOTP(claims.UserID, true); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}

	s.audit(r, "totp_enabled", claims.Username)
	jsonOK(w, map[string]string{"message": "2FA enabled"})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}

	user, ok := s.Users.GetByID(claims.UserID)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}

	if !user.TOTPEnabled {
		jsonError(w, "2FA is not enabled", 400)
		return
	}
	if !auth.ValidateTOTP(user.TOTPSecret, req.Code) {
		jsonError(w, "invalid code", 400)
		return
	}

	if err := s.Users.EnableTOTP(claims.UserID, false); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	// Also clear secret
	_ = s.Users.SetTOTPSecret(claims.UserID, "")

	s.audit(r, "totp_disabled", claims.Username)
	jsonOK(w, map[string]string{"message": "2FA disabled"})
}

func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	if claims == nil {
		jsonError(w, "unauthorized", 401)
		return
	}
	user, ok := s.Users.GetByID(claims.UserID)
	if !ok {
		jsonError(w, "user not found", 404)
		return
	}
	jsonOK(w, map[string]bool{"enabled": user.TOTPEnabled})
}

// ---- DDNS Handlers ----

func (s *Server) handleDDNSUpdate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	key := q.Get("key")
	if key == "" {
		// dyndns2-style clients send the key as the HTTP basic-auth password
		if _, pw, ok := r.BasicAuth(); ok {
			key = pw
		}
	}
	hostname := strings.TrimSpace(q.Get("hostname"))
	ip := q.Get("ip")
	if ip == "" {
		ip = q.Get("myip") // dyndns2 compatibility
	}

	if key == "" {
		jsonError(w, "key is required", 400)
		return
	}

	// Validate DDNS key
	if s.DDNSKeys == nil {
		jsonError(w, "DDNS not configured", 400)
		return
	}

	// If hostname not provided, resolve from key (works for non-wildcard keys)
	if hostname == "" {
		entry, ok := s.DDNSKeys.LookupByKey(key)
		if !ok {
			jsonError(w, "invalid key", 403)
			return
		}
		if strings.HasPrefix(entry.Hostname, "*") {
			jsonError(w, "hostname is required for wildcard DDNS keys", 400)
			return
		}
		hostname = entry.Hostname
	}

	// Auto-detect IP from request if not provided or "auto"
	if ip == "" || ip == "auto" {
		ip = clientIP(r)
	}

	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		jsonError(w, "invalid IP address", 400)
		return
	}

	entry, ok := s.DDNSKeys.Validate(key, hostname)
	if !ok {
		jsonError(w, "invalid key or hostname mismatch", 403)
		return
	}

	// Find the zone
	fqdn := strings.ToLower(hostname)
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}

	// Find which zone this hostname belongs to (most specific match)
	_, zoneFQDN := s.Zones.GetZoneForName(fqdn)
	if zoneFQDN == "" {
		jsonError(w, "no matching zone found", 404)
		return
	}

	unlock := s.Zones.LockZone(zoneFQDN)
	defer unlock()
	// Read zone file, update/add the record
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneFQDN)
	if err != nil {
		jsonError(w, "zone read error", 500)
		return
	}

	recName := "@"
	if fqdn != zoneFQDN {
		recName = strings.TrimSuffix(fqdn, "."+zoneFQDN)
	}

	recType := "A"
	if parsedIP.To4() == nil {
		recType = "AAAA"
	}

	// Find and update existing record or add new one
	ip = parsedIP.String()
	found := false
	for i, rec := range zf.Records {
		if strings.EqualFold(rec.Name, recName) && strings.EqualFold(rec.Type, recType) {
			if vals, ok := rec.Values.([]any); ok && len(vals) == 1 && vals[0] == ip {
				// Nothing changed: do not bump the serial or rewrite the file.
				jsonOK(w, map[string]string{"message": "nochg", "hostname": hostname, "ip": ip})
				return
			}
			zf.Records[i].Values = []any{ip}
			found = true
			break
		}
	}
	if !found {
		ttl := uint32(entry.TTL)
		zf.Records = append(zf.Records, zone.RawRecord{
			Name:   recName,
			Type:   recType,
			TTL:    &ttl,
			Values: []any{ip},
		})
	}

	zf.Serial = zone.NextSerial(zf.Serial)
	if err := s.saveAndReloadZone(zf); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}

	s.Logger.Info("DDNS update", "hostname", hostname, "ip", ip, "zone", zoneFQDN)
	jsonOK(w, map[string]string{"message": "updated", "hostname": hostname, "ip": ip})
}

// ---- DDNS Key Management ----

func (s *Server) handleGetDDNSKeys(w http.ResponseWriter, r *http.Request) {
	if s.DDNSKeys == nil {
		jsonOK(w, []any{})
		return
	}
	keys := s.DDNSKeys.GetKeys()
	claims := getClaims(r)
	if claims != nil && claims.Role != "admin" {
		// Filter keys to only those belonging to user's zones
		var filtered []DDNSKeyEntry
		for _, k := range keys {
			if s.ddnsHostnameAccessible(r, k.Hostname) {
				filtered = append(filtered, k)
			}
		}
		if filtered == nil {
			filtered = []DDNSKeyEntry{}
		}
		keys = filtered
	}
	jsonOK(w, keys)
}

func (s *Server) handleAddDDNSKey(w http.ResponseWriter, r *http.Request) {
	var req DDNSKeyEntry
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	req.Hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Hostname), "."))
	if req.Hostname == "" {
		jsonError(w, "hostname is required", 400)
		return
	}
	if _, ok := dns.IsDomainName(strings.TrimPrefix(req.Hostname, "*.")); !ok || strings.ContainsAny(req.Hostname, " /\\") {
		jsonError(w, "invalid hostname", 400)
		return
	}
	if _, z := s.Zones.GetZoneForName(strings.TrimPrefix(req.Hostname, "*.") + "."); z == "" {
		jsonError(w, "hostname is not inside any zone served by this server", 400)
		return
	}
	if req.TTL < 0 || req.TTL > 86400 {
		jsonError(w, "ttl must be between 0 and 86400", 400)
		return
	}
	// Non-admin: check zone access for hostname
	claims := getClaims(r)
	if claims != nil && claims.Role != "admin" {
		if !s.ddnsHostnameAccessible(r, req.Hostname) {
			jsonError(w, "forbidden", 403)
			return
		}
	}
	key, err := s.DDNSKeys.AddKey(req)
	if err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "ddns_key_add", req.Hostname)
	jsonOK(w, map[string]string{"message": "key created", "key": key})
}

func (s *Server) handleDeleteDDNSKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Non-admin: check zone access for the key's hostname
	claims := getClaims(r)
	if claims != nil && claims.Role != "admin" {
		entry, ok := s.DDNSKeys.GetKeyByID(id)
		if !ok {
			jsonError(w, "key not found", 404)
			return
		}
		if !s.ddnsHostnameAccessible(r, entry.Hostname) {
			jsonError(w, "forbidden", 403)
			return
		}
	}
	if err := s.DDNSKeys.RemoveKey(id); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}
	s.audit(r, "ddns_key_delete", id)
	jsonOK(w, map[string]string{"message": "key deleted"})
}

// ddnsHostnameAccessible checks if the user has zone access for a DDNS hostname.
func (s *Server) ddnsHostnameAccessible(r *http.Request, hostname string) bool {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	// Try each suffix as a potential zone
	parts := strings.SplitN(h, ".", 2)
	for len(parts) == 2 && parts[1] != "" {
		zone := parts[1] + "."
		if s.zoneAccess(r, zone) {
			return true
		}
		parts = strings.SplitN(parts[1], ".", 2)
	}
	// Also check the hostname itself as a zone
	if s.zoneAccess(r, h+".") {
		return true
	}
	return false
}

// ---- Server Status (DoH/DoT/RRL) ----

func (s *Server) handleServerStatus(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{
		"doh_enabled":  s.DoHAddr != "",
		"doh_address":  s.DoHAddr,
		"dot_enabled":  s.DoTAddr != "",
		"dot_address":  s.DoTAddr,
		"rrl_enabled":  s.RRLRate > 0,
		"rrl_rate":     s.RRLRate,
		"dns_address":  s.DNSAddr,
		"http_address": s.HTTPAddr,
		"version":      buildinfo.Version,
		"cluster":      clusterStatus()["role"],
	})
}

// ---- Hourly Stats for Dashboard Charts ----

func (s *Server) handleHourlyStats(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.QueryLog.HourlyStats())
}

// ---- Blocklist Category ----

func (s *Server) handleGetBlocklistCategories(w http.ResponseWriter, r *http.Request) {
	categories := map[string]int{}
	cfg := s.Blocklist.GetConfig()
	for _, l := range cfg.Lists {
		cat := l.Category
		if cat == "" {
			cat = "uncategorized"
		}
		categories[cat]++
	}
	jsonOK(w, categories)
}

// ---- Auto PTR ----

func (s *Server) handleAutoCreatePTR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
		Zone     string `json:"zone"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}

	ip := net.ParseIP(req.IP)
	if ip == nil || ip.To4() == nil {
		jsonError(w, "only IPv4 supported for auto-PTR", 400)
		return
	}

	ptrZone := zone.GeneratePTRZoneName(ip)
	ptrName := zone.GeneratePTRRecordName(ip)
	if strings.TrimSpace(req.Hostname) == "" {
		jsonError(w, "hostname is required", 400)
		return
	}

	// Check if reverse zone exists
	if _, exists := s.Zones.GetZone(ptrZone); !exists {
		jsonError(w, "reverse zone "+ptrZone+" does not exist", 404)
		return
	}

	unlock := s.Zones.LockZone(ptrZone)
	defer unlock()
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, ptrZone)
	if err != nil {
		jsonError(w, "zone read error", 500)
		return
	}

	target := req.Hostname
	if !strings.HasSuffix(target, ".") {
		target += "."
	}

	// Check if PTR already exists
	for i, rec := range zf.Records {
		if rec.Name == ptrName && rec.Type == "PTR" {
			zf.Records[i].Values = []any{target}
			zf.Serial = zone.NextSerial(zf.Serial)
			if err := s.saveAndReloadZone(zf); err != nil {
				jsonError(w, err.Error(), 500)
				return
			}
			jsonOK(w, map[string]string{"message": "PTR updated"})
			return
		}
	}

	ptrTTL := uint32(3600)
	zf.Records = append(zf.Records, zone.RawRecord{
		Name:   ptrName,
		Type:   "PTR",
		TTL:    &ptrTTL,
		Values: []any{target},
	})
	zf.Serial = zone.NextSerial(zf.Serial)

	if err := s.saveAndReloadZone(zf); err != nil {
		jsonError(w, err.Error(), 500)
		return
	}

	s.audit(r, "auto_ptr_created", fmt.Sprintf("%s -> %s", req.IP, target))
	jsonOK(w, map[string]string{"message": "PTR created", "ptr_zone": ptrZone, "record": ptrName})
}
