package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"netio.dns-server/internal/webhook"
	"netio.dns-server/internal/zone"
)

func (s *Server) handleListZones(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	snapshot := s.Zones.Snapshot()

	type zoneInfo struct {
		Zone    string `json:"zone"`
		Serial  uint32 `json:"serial"`
		Records int    `json:"records"`
		Reverse bool   `json:"reverse"`
	}

	zones := []zoneInfo{}
	for _, zi := range snapshot {
		if claims.Role != "admin" && !s.Users.UserCanAccessZone(claims.UserID, zi.ZoneFQDN) {
			continue
		}
		zones = append(zones, zoneInfo{
			Zone:    zi.ZoneFQDN,
			Serial:  zi.Serial,
			Records: zi.RecordCount,
			Reverse: strings.HasSuffix(zi.ZoneFQDN, ".in-addr.arpa.") || strings.HasSuffix(zi.ZoneFQDN, ".ip6.arpa."),
		})
	}
	sort.Slice(zones, func(i, j int) bool { return zones[i].Zone < zones[j].Zone })
	jsonOK(w, zones)
}

func (s *Server) handleGetZone(w http.ResponseWriter, r *http.Request) {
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
	if zf.Records == nil {
		zf.Records = []zone.RawRecord{}
	}
	jsonOK(w, zf)
}

func (s *Server) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	var zf zone.ZoneFile
	if err := json.NewDecoder(r.Body).Decode(&zf); err != nil {
		jsonError(w, "invalid request body: "+err.Error(), 400)
		return
	}
	zf.Zone = strings.ToLower(strings.TrimSpace(zf.Zone))
	if err := zone.ValidateZoneName(zf.Zone); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	if err := zf.Validate(); err != nil {
		jsonError(w, "validation error: "+err.Error(), 400)
		return
	}
	for _, rec := range zf.Records {
		if err := zone.ValidateRecord(rec); err != nil {
			jsonError(w, "validation error: "+err.Error(), 400)
			return
		}
	}
	fqdn := zone.MustFQDN(zf.Zone)
	unlock := s.Zones.LockZone(fqdn)
	defer unlock()

	if _, ok := s.Zones.GetZone(fqdn); ok {
		jsonError(w, "zone already exists", 409)
		return
	}
	if zf.Serial == 0 {
		zf.Serial = zone.NextSerial(0)
	}
	applyZoneDefaults(&zf)
	if err := s.commitZone(r, &zf, "zone_created"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]string{"message": "zone created", "zone": fqdn})
}

func (s *Server) handleUpdateZone(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	if !s.zoneAccess(r, zoneName) {
		jsonError(w, "forbidden", 403)
		return
	}

	var zf zone.ZoneFile
	if err := json.NewDecoder(r.Body).Decode(&zf); err != nil {
		jsonError(w, "invalid request body: "+err.Error(), 400)
		return
	}
	unlock := s.Zones.LockZone(zoneName)
	defer unlock()

	current, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}
	// Force the zone name from path and keep the serial strictly increasing,
	// otherwise secondaries would never pick up the change.
	zf.Zone = zoneName
	if zf.Serial <= current.Serial {
		zf.Serial = zone.NextSerial(current.Serial)
	}
	if err := zf.Validate(); err != nil {
		jsonError(w, "validation error: "+err.Error(), 400)
		return
	}
	applyZoneDefaults(&zf)
	if err := s.commitZone(r, &zf, "zone_updated"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]any{"message": "zone updated", "serial": zf.Serial})
}

func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	unlock := s.Zones.LockZone(zoneName)
	defer unlock()

	if _, ok := s.Zones.GetZone(zoneName); !ok {
		jsonError(w, "zone not found", 404)
		return
	}

	if err := zone.DeleteZoneFile(s.ZonesDir, zoneName); err != nil {
		s.Logger.Warn("delete zone file", "err", err)
	}
	s.Zones.RemoveZone(zoneName)
	s.Cache.InvalidateZone(zoneName)
	s.Logger.Info("zone deleted via API", "zone", zoneName)
	s.audit(r, "zone_deleted", zoneName)
	if s.Webhooks != nil {
		s.Webhooks.Fire(webhook.EventZoneChanged, "Zone deleted: "+zoneName, map[string]string{"zone": zoneName, "action": "deleted"})
	}
	NotifyClusterSlaves(zoneName, 0)
	jsonOK(w, map[string]string{"message": "zone deleted"})
}

func normalizeZoneParam(z string) string {
	z = strings.ToLower(strings.TrimSpace(z))
	if !strings.HasSuffix(z, ".") {
		z += "."
	}
	return z
}

// applyZoneDefaults fills in sane SOA timers when they are missing.
func applyZoneDefaults(zf *zone.ZoneFile) {
	if zf.TTLDefault == 0 {
		zf.TTLDefault = 3600
	}
	if zf.SOA.Refresh == 0 {
		zf.SOA.Refresh = 3600
	}
	if zf.SOA.Retry == 0 {
		zf.SOA.Retry = 600
	}
	if zf.SOA.Expire == 0 {
		zf.SOA.Expire = 604800
	}
	if zf.SOA.NegativeTTL == 0 {
		zf.SOA.NegativeTTL = 300
	}
	if zf.Records == nil {
		zf.Records = []zone.RawRecord{}
	}
}

// commitZone validates, persists and activates a zone, then informs
// secondaries, cluster slaves, webhooks and the audit log. The caller must
// hold the zone lock.
func (s *Server) commitZone(r *http.Request, zf *zone.ZoneFile, action string) error {
	zi, err := zf.ToIndex()
	if err != nil {
		return fmt.Errorf("validation error: %w", err)
	}
	if err := zone.SaveZoneFile(s.ZonesDir, zf); err != nil {
		return fmt.Errorf("save error: %w", err)
	}
	s.Zones.SwapZone(zi)
	s.Cache.InvalidateZone(zi.ZoneFQDN)
	s.Logger.Info("zone saved", "zone", zi.ZoneFQDN, "serial", zi.Serial, "action", action)

	if s.Resolver != nil {
		s.Resolver.NotifyZone(zi.ZoneFQDN)
	}
	NotifyClusterSlaves(zi.ZoneFQDN, zi.Serial)
	if r != nil {
		s.audit(r, action, fmt.Sprintf("%s (serial %d)", zi.ZoneFQDN, zi.Serial))
	}
	if s.Webhooks != nil {
		s.Webhooks.Fire(webhook.EventZoneChanged, "Zone changed: "+zi.ZoneFQDN,
			map[string]any{"zone": zi.ZoneFQDN, "serial": zi.Serial, "action": action})
	}
	return nil
}
