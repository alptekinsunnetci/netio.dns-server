package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"netio.dns-server/internal/zone"
)

func (s *Server) handleListRecords(w http.ResponseWriter, r *http.Request) {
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
	jsonOK(w, zf.Records)
}

func (s *Server) handleAddRecord(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	if !s.zoneAccess(r, zoneName) {
		jsonError(w, "forbidden", 403)
		return
	}

	var rec zone.RawRecord
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		jsonError(w, "invalid request body: "+err.Error(), 400)
		return
	}
	if err := zone.ValidateRecord(rec); err != nil {
		jsonError(w, "validation error: "+err.Error(), 400)
		return
	}

	unlock := s.Zones.LockZone(zoneName)
	defer unlock()
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}
	zf.Records = append(zf.Records, rec)
	zf.Serial = zone.NextSerial(zf.Serial)

	if err := s.commitZone(r, zf, "record_added"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]any{"message": "record added", "index": len(zf.Records) - 1, "serial": zf.Serial})
}

func (s *Server) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	if !s.zoneAccess(r, zoneName) {
		jsonError(w, "forbidden", 403)
		return
	}

	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		jsonError(w, "invalid record index", 400)
		return
	}

	var rec zone.RawRecord
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		jsonError(w, "invalid request body: "+err.Error(), 400)
		return
	}
	if err := zone.ValidateRecord(rec); err != nil {
		jsonError(w, "validation error: "+err.Error(), 400)
		return
	}

	unlock := s.Zones.LockZone(zoneName)
	defer unlock()
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}
	if idx < 0 || idx >= len(zf.Records) {
		jsonError(w, "record index out of range", 404)
		return
	}
	zf.Records[idx] = rec
	zf.Serial = zone.NextSerial(zf.Serial)

	if err := s.commitZone(r, zf, "record_updated"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]any{"message": "record updated", "serial": zf.Serial})
}

func (s *Server) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	if !s.zoneAccess(r, zoneName) {
		jsonError(w, "forbidden", 403)
		return
	}

	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		jsonError(w, "invalid record index", 400)
		return
	}

	unlock := s.Zones.LockZone(zoneName)
	defer unlock()
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}
	if idx < 0 || idx >= len(zf.Records) {
		jsonError(w, "record index out of range", 404)
		return
	}
	zf.Records = append(zf.Records[:idx], zf.Records[idx+1:]...)
	zf.Serial = zone.NextSerial(zf.Serial)

	if err := s.commitZone(r, zf, "record_deleted"); err != nil {
		jsonError(w, err.Error(), 400)
		return
	}
	jsonOK(w, map[string]any{"message": "record deleted", "serial": zf.Serial})
}

// saveAndReloadZone persists and activates a zone changed by an internal
// caller (DDNS, auto-PTR). The caller must hold the zone lock.
func (s *Server) saveAndReloadZone(zf *zone.ZoneFile) error {
	return s.commitZone(nil, zf, "zone_updated")
}
