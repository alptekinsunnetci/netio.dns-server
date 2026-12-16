package api

import (
	"net/http"
	"strconv"
	"time"

	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/querylog"
)

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	cacheStats := s.Cache.Stats()
	zoneNames := s.Zones.ZoneNames()
	uptime := time.Since(s.StartedAt).Seconds()

	resolverEnabled := false
	if s.Resolver != nil {
		resolverEnabled = s.Resolver.RecursionEnabled()
	}
	geodnsEnabled := false
	if s.Geo != nil {
		geodnsEnabled = s.Geo.Enabled()
	}

	blocklistEnabled := false
	if s.Blocklist != nil {
		blocklistEnabled = s.Blocklist.Enabled()
	}
	dnssecEnabled := false
	if s.Forwarder != nil {
		dnssecEnabled = s.Forwarder.Enabled() && s.Forwarder.DNSSECEnabled() // DNSSEC validation only applies to forwarded queries
	}

	jsonOK(w, map[string]any{
		"uptime_seconds":     uptime,
		"total_zones":        len(zoneNames),
		"zones":              zoneNames,
		"total_queries":      s.QueryLog.TotalQueries(),
		"blocked_queries":    s.QueryLog.BlockedQueries(),
		"slow_queries":       s.QueryLog.SlowQueries(),
		"cache":              cacheStats,
		"zone_stats":         s.QueryLog.ZoneStats(),
		"type_distribution":  s.QueryLog.TypeDistribution(),
		"rcode_distribution": s.QueryLog.RcodeDistribution(),
		"resolver_enabled":   resolverEnabled,
		"geodns_enabled":     geodnsEnabled,
		"blocklist_enabled":  blocklistEnabled,
		"dnssec_enabled":     dnssecEnabled,
		"profiles_count":     s.profileCount(),
		"version":            buildinfo.Version,
		"forwarder_enabled":  s.Forwarder != nil && s.Forwarder.Enabled(),
		"dns_addr":           s.DNSAddr,
	})
}

func (s *Server) profileCount() int {
	if s.Profiles == nil {
		return 0
	}
	return s.Profiles.ProfileCount()
}

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 1000 {
			limit = v
		}
	}
	entries := s.QueryLog.Recent(limit)
	if entries == nil {
		entries = []querylog.Entry{}
	}
	jsonOK(w, entries)
}

func (s *Server) handleCacheStats(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.Cache.Stats())
}

func (s *Server) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	s.Cache.Flush()
	if s.Resolver != nil {
		s.Resolver.FlushDelegations()
	}
	s.audit(r, "cache_flush", "")
	s.Logger.Info("cache flushed via API")
	jsonOK(w, map[string]string{"message": "cache flushed"})
}

func (s *Server) handleFlushCacheZone(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	s.Cache.InvalidateZone(zoneName)
	s.Logger.Info("cache flushed for zone via API", "zone", zoneName)
	jsonOK(w, map[string]string{"message": "zone cache flushed"})
}

func (s *Server) handleLogDays(w http.ResponseWriter, r *http.Request) {
	fl := s.QueryLog.FileLog()
	if fl == nil {
		jsonOK(w, []string{})
		return
	}
	jsonOK(w, fl.ListDays())
}

func (s *Server) handleLogByDate(w http.ResponseWriter, r *http.Request) {
	fl := s.QueryLog.FileLog()
	if fl == nil {
		jsonOK(w, map[string]any{"entries": []any{}, "total": 0})
		return
	}
	date := r.PathValue("date")
	if !querylog.ValidDay(date) {
		jsonError(w, "invalid date (expected YYYY-MM-DD)", 400)
		return
	}
	limit := 200
	offset := 0
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 5000 {
			limit = v
		}
	}
	if o := r.URL.Query().Get("offset"); o != "" {
		if v, err := strconv.Atoi(o); err == nil && v >= 0 && v <= 1_000_000 {
			offset = v
		}
	}
	entries, total := fl.ReadDay(date, limit, offset)
	if entries == nil {
		entries = []querylog.Entry{}
	}
	jsonOK(w, map[string]any{"entries": entries, "total": total})
}
