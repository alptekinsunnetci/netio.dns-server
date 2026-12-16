package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"netio.dns-server/internal/cluster"
	"netio.dns-server/internal/zone"
)

// cluster runtime state; changed at runtime through the settings API.
var (
	clusterMu    sync.RWMutex
	clusterMgr   *cluster.Manager
	clusterSlave *cluster.SlaveWorker
)

// SetCluster installs the active cluster manager and (for slaves) the sync
// worker. Pass nil, nil for standalone mode.
func SetCluster(mgr *cluster.Manager, sw *cluster.SlaveWorker) {
	clusterMu.Lock()
	clusterMgr, clusterSlave = mgr, sw
	clusterMu.Unlock()
}

func currentCluster() (*cluster.Manager, *cluster.SlaveWorker) {
	clusterMu.RLock()
	defer clusterMu.RUnlock()
	return clusterMgr, clusterSlave
}

// NotifyClusterSlaves tells registered slaves that a zone changed (no-op
// unless this node is a cluster master).
func NotifyClusterSlaves(zoneFQDN string, serial uint32) {
	if mgr, _ := currentCluster(); mgr != nil && mgr.Config.Role == cluster.RoleMaster {
		mgr.NotifySlaves(zoneFQDN, serial)
	}
}

// isReadOnlySlave reports whether zone data is managed by a cluster master.
func isReadOnlySlave() bool {
	mgr, _ := currentCluster()
	return mgr != nil && mgr.Config.Role == cluster.RoleSlave
}

func (s *Server) SetupSyncRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sync/zones", s.withSyncKey(s.handleSyncListZones))
	mux.HandleFunc("GET /api/sync/zones/{zone}", s.withSyncKey(s.handleSyncGetZone))
	mux.HandleFunc("POST /api/sync/register", s.withSyncKey(s.handleSyncRegister))
	mux.HandleFunc("POST /api/sync/notify", s.withSyncKey(s.handleSyncNotify))
	mux.HandleFunc("GET /api/sync/status", s.withAuth(s.adminOnly(s.handleSyncStatus)))
}

func (s *Server) withSyncKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mgr, _ := currentCluster()
		if mgr == nil || !mgr.ValidateSyncKey(r) {
			jsonError(w, "unauthorized sync key", 401)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (s *Server) handleSyncListZones(w http.ResponseWriter, r *http.Request) {
	snapshot := s.Zones.Snapshot()
	serials := make([]cluster.ZoneSerial, 0, len(snapshot))
	for _, zi := range snapshot {
		serials = append(serials, cluster.ZoneSerial{
			Zone:   zi.ZoneFQDN,
			Serial: zi.Serial,
		})
	}
	jsonOK(w, serials)
}

func (s *Server) handleSyncGetZone(w http.ResponseWriter, r *http.Request) {
	zoneName := normalizeZoneParam(r.PathValue("zone"))
	zf, err := zone.ReadZoneFileFromDisk(s.ZonesDir, zoneName)
	if err != nil {
		jsonError(w, "zone not found", 404)
		return
	}
	jsonOK(w, zf)
}

func (s *Server) handleSyncRegister(w http.ResponseWriter, r *http.Request) {
	mgr, _ := currentCluster()
	if mgr == nil || mgr.Config.Role != cluster.RoleMaster {
		jsonError(w, "this node is not a cluster master", 400)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		URL    string `json:"url"`
		Port   string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid body", 400)
		return
	}
	slaveURL := strings.TrimRight(strings.TrimSpace(req.URL), "/")
	if slaveURL != "" {
		u, err := url.Parse(slaveURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			jsonError(w, "invalid slave url", 400)
			return
		}
	} else {
		// Derive URL from the slave's address and advertised HTTP port
		port := req.Port
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			port = "8080"
		}
		if host := clientIP(r); host != "" {
			slaveURL = "http://" + net.JoinHostPort(host, port)
		}
	}
	mgr.RegisterSlave(req.NodeID, slaveURL)
	jsonOK(w, map[string]string{"message": "registered"})
}

func (s *Server) handleSyncNotify(w http.ResponseWriter, r *http.Request) {
	if _, sw := currentCluster(); sw != nil {
		sw.OnNotify()
	}
	jsonOK(w, map[string]string{"message": "notified"})
}

// clusterStatus describes the runtime cluster state.
func clusterStatus() map[string]any {
	mgr, sw := currentCluster()
	if mgr == nil {
		return map[string]any{"role": "standalone", "slaves": []any{}}
	}
	result := map[string]any{
		"role":    string(mgr.Config.Role),
		"node_id": mgr.Config.NodeID,
	}
	switch mgr.Config.Role {
	case cluster.RoleMaster:
		result["slaves"] = mgr.ListSlaves()
	case cluster.RoleSlave:
		result["master_url"] = mgr.Config.MasterURL
		result["sync_interval"] = mgr.Config.SyncInterval.String()
		if sw != nil {
			status, last := sw.Status()
			result["sync_status"] = status
			if !last.IsZero() {
				result["last_sync"] = last
			}
		}
	}
	return result
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, clusterStatus())
}
