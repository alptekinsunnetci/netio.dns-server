package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"netio.dns-server/internal/cluster"
)

func (s *Server) handleGetClusterConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := cluster.LoadPersistentConfig(s.DataDir)
	if err != nil {
		jsonError(w, "failed to load cluster config: "+err.Error(), 500)
		return
	}
	// Mask sync key in response
	masked := *cfg
	if masked.SyncKey != "" {
		if len(masked.SyncKey) > 4 {
			masked.SyncKey = "***" + masked.SyncKey[len(masked.SyncKey)-4:]
		} else {
			masked.SyncKey = "****"
		}
	}

	status := clusterStatus()
	mgr, _ := currentCluster()
	result := map[string]any{
		"config": masked,
		"active": mgr != nil,
	}
	if mgr != nil {
		result["runtime_role"] = status["role"]
		result["runtime_node_id"] = status["node_id"]
		for _, k := range []string{"slaves", "master_url", "sync_interval", "sync_status", "last_sync"} {
			if v, ok := status[k]; ok {
				result[k] = v
			}
		}
	}
	jsonOK(w, result)
}

func (s *Server) handlePutClusterConfig(w http.ResponseWriter, r *http.Request) {
	var req cluster.PersistentConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	req.Role = strings.TrimSpace(req.Role)
	req.MasterURL = strings.TrimRight(strings.TrimSpace(req.MasterURL), "/")
	req.AdvertiseURL = strings.TrimRight(strings.TrimSpace(req.AdvertiseURL), "/")
	req.NodeID = strings.TrimSpace(req.NodeID)

	// Validation
	if req.Role != "standalone" && req.Role != "master" && req.Role != "slave" {
		jsonError(w, "role must be standalone, master, or slave", 400)
		return
	}
	if req.Role == "slave" {
		if u, err := url.Parse(req.MasterURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			jsonError(w, "master_url must be an absolute http(s) URL for slave role", 400)
			return
		}
	}
	if req.AdvertiseURL != "" {
		if u, err := url.Parse(req.AdvertiseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			jsonError(w, "advertise_url must be an absolute http(s) URL", 400)
			return
		}
	}
	if req.SyncInterval != "" {
		d, err := time.ParseDuration(req.SyncInterval)
		if err != nil || d < 5*time.Second || d > 24*time.Hour {
			jsonError(w, "sync_interval must be a duration between 5s and 24h", 400)
			return
		}
	}

	// If sync_key is masked, preserve the existing key
	if strings.HasPrefix(req.SyncKey, "***") || req.SyncKey == "****" {
		existing, _ := cluster.LoadPersistentConfig(s.DataDir)
		if existing != nil && existing.SyncKey != "" {
			req.SyncKey = existing.SyncKey
		}
	}
	if (req.Role == "master" || req.Role == "slave") && len(req.SyncKey) < 16 {
		jsonError(w, "sync_key of at least 16 characters is required for cluster mode", 400)
		return
	}

	// Save to disk
	if err := cluster.SavePersistentConfig(s.DataDir, &req); err != nil {
		jsonError(w, "failed to save config: "+err.Error(), 500)
		return
	}

	// Apply at runtime
	message := s.ApplyClusterConfig(&req)
	s.audit(r, "cluster_update", "role="+req.Role)
	s.Logger.Info("cluster config updated via API", "role", req.Role)

	jsonOK(w, map[string]string{"message": message})
}

// httpPort returns the port of the HTTP listener ("8080" if unknown).
func (s *Server) httpPort() string {
	if _, port, err := net.SplitHostPort(s.HTTPAddr); err == nil && port != "" {
		return port
	}
	return "8080"
}

// ApplyClusterConfig (re)starts cluster mode according to cfg and returns a
// human readable status message.
func (s *Server) ApplyClusterConfig(cfg *cluster.PersistentConfig) string {
	newCfg := cfg.ToConfig()
	newCfg.AdvertisePort = s.httpPort()
	role := cluster.Role(cfg.Role)

	// Stop existing slave worker if running
	if s.ClusterCancel != nil {
		s.ClusterCancel()
		s.ClusterCancel = nil
	}

	switch role {
	case cluster.RoleMaster:
		mgr := cluster.NewManager(newCfg, s.Logger)
		SetCluster(mgr, nil)
		return "Cluster master mode activated. Node ID: " + mgr.Config.NodeID

	case cluster.RoleSlave:
		mgr := cluster.NewManager(newCfg, s.Logger)
		var sw *cluster.SlaveWorker
		if s.ZoneSyncer != nil {
			ctx, cancel := context.WithCancel(context.Background())
			s.ClusterCancel = cancel
			sw = cluster.NewSlaveWorker(mgr.Config, s.Logger, s.ZoneSyncer)
			go sw.Run(ctx)
		}
		SetCluster(mgr, sw)
		return "Cluster slave mode activated. Syncing from " + cfg.MasterURL
	}

	SetCluster(nil, nil)
	return "Cluster disabled. Running in standalone mode."
}
