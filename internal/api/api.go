package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/blocklist"
	"netio.dns-server/internal/cache"
	"netio.dns-server/internal/cluster"
	"netio.dns-server/internal/dnsserver"
	"netio.dns-server/internal/forwarder"
	"netio.dns-server/internal/geo"
	"netio.dns-server/internal/querylog"
	"netio.dns-server/internal/webhook"
	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

type Server struct {
	Logger        *slog.Logger
	Users         *auth.UserStore
	JWT           *auth.JWTManager
	Zones         *zone.Store
	Cache         *cache.RRCaches[*dns.Msg]
	QueryLog      *querylog.Logger
	ZonesDir      string
	DataDir       string
	Geo           *geo.GeoResolver
	Resolver      *dnsserver.Resolver
	Blocklist     *blocklist.Engine
	Forwarder     *forwarder.Forwarder
	ZoneSyncer    cluster.ZoneSyncer
	Mux           *http.ServeMux
	ClusterCancel context.CancelFunc
	StartedAt     time.Time
	Audit         *AuditLog
	Webhooks      *webhook.Manager
	Policies      *blocklist.PolicyManager
	Profiles      *blocklist.ProfileManager
	DDNSKeys      *DDNSKeyStore
	// Runtime status fields (set by main)
	DoHAddr  string
	DoTAddr  string
	RRLRate  int
	DNSAddr  string // UDP listen address, used as the default lookup target
	HTTPAddr string
}

func (s *Server) Handler(webFS fs.FS) *http.ServeMux {
	mux := http.NewServeMux()

	// Auth endpoints (no auth required, login rate-limited)
	mux.HandleFunc("POST /api/auth/login", s.rateLimitLogin(s.limitBody(s.handleLogin)))
	mux.HandleFunc("POST /api/auth/refresh", s.withAuth(s.handleRefresh))
	mux.HandleFunc("GET /api/auth/me", s.withAuth(s.handleMe))

	// Zone endpoints
	mux.HandleFunc("GET /api/zones", s.withAuth(s.handleListZones))
	mux.HandleFunc("POST /api/zones", s.withAuth(s.adminOnly(s.zoneWrite(s.handleCreateZone))))
	mux.HandleFunc("GET /api/zones/{zone}", s.withAuth(s.handleGetZone))
	mux.HandleFunc("PUT /api/zones/{zone}", s.withAuth(s.zoneWrite(s.handleUpdateZone)))
	mux.HandleFunc("DELETE /api/zones/{zone}", s.withAuth(s.adminOnly(s.zoneWrite(s.handleDeleteZone))))

	// Record endpoints
	mux.HandleFunc("GET /api/zones/{zone}/records", s.withAuth(s.handleListRecords))
	mux.HandleFunc("POST /api/zones/{zone}/records", s.withAuth(s.zoneWrite(s.handleAddRecord)))
	mux.HandleFunc("PUT /api/zones/{zone}/records/{idx}", s.withAuth(s.zoneWrite(s.handleUpdateRecord)))
	mux.HandleFunc("DELETE /api/zones/{zone}/records/{idx}", s.withAuth(s.zoneWrite(s.handleDeleteRecord)))

	// Stats
	mux.HandleFunc("GET /api/stats", s.withAuth(s.handleStats))
	mux.HandleFunc("GET /api/stats/queries", s.withAuth(s.handleQueryLog))

	// Cache
	mux.HandleFunc("GET /api/cache/stats", s.withAuth(s.handleCacheStats))
	mux.HandleFunc("DELETE /api/cache", s.withAuth(s.adminOnly(s.handleFlushCache)))
	mux.HandleFunc("DELETE /api/cache/{zone}", s.withAuth(s.adminOnly(s.handleFlushCacheZone)))

	// Users (admin only)
	mux.HandleFunc("GET /api/users", s.withAuth(s.adminOnly(s.handleListUsers)))
	mux.HandleFunc("POST /api/users", s.withAuth(s.adminOnly(s.handleCreateUser)))
	mux.HandleFunc("PUT /api/users/{id}", s.withAuth(s.adminOnly(s.handleUpdateUser)))
	mux.HandleFunc("DELETE /api/users/{id}", s.withAuth(s.adminOnly(s.handleDeleteUser)))

	// Tools
	mux.HandleFunc("POST /api/tools/lookup", s.withAuth(s.handleLookup))

	// Profile
	mux.HandleFunc("PUT /api/profile/password", s.withAuth(s.handleChangePassword))

	// Cluster config (admin only)
	mux.HandleFunc("GET /api/cluster/config", s.withAuth(s.adminOnly(s.handleGetClusterConfig)))
	mux.HandleFunc("PUT /api/cluster/config", s.withAuth(s.adminOnly(s.handlePutClusterConfig)))

	// MaxMind / GeoIP settings (admin only)
	mux.HandleFunc("GET /api/settings/maxmind", s.withAuth(s.adminOnly(s.handleGetMaxMind)))
	mux.HandleFunc("PUT /api/settings/maxmind", s.withAuth(s.adminOnly(s.handlePutMaxMind)))
	mux.HandleFunc("POST /api/settings/maxmind/download", s.withAuth(s.adminOnly(s.handleDownloadMaxMind)))

	// Resolver settings (admin only)
	mux.HandleFunc("GET /api/settings/resolver", s.withAuth(s.adminOnly(s.handleGetResolver)))
	mux.HandleFunc("PUT /api/settings/resolver", s.withAuth(s.adminOnly(s.handlePutResolver)))

	// Zone transfer (AXFR) / NOTIFY settings (admin only)
	mux.HandleFunc("GET /api/settings/transfer", s.withAuth(s.adminOnly(s.handleGetTransfer)))
	mux.HandleFunc("PUT /api/settings/transfer", s.withAuth(s.adminOnly(s.handlePutTransfer)))

	// Forwarder settings (admin only)
	if s.Forwarder != nil {
		mux.HandleFunc("GET /api/settings/forwarder", s.withAuth(s.adminOnly(s.handleGetForwarder)))
		mux.HandleFunc("PUT /api/settings/forwarder", s.withAuth(s.adminOnly(s.handlePutForwarder)))
	}

	// Template endpoints
	mux.HandleFunc("GET /api/templates", s.withAuth(s.handleListTemplates))
	mux.HandleFunc("GET /api/templates/{id}", s.withAuth(s.handleGetTemplate))
	mux.HandleFunc("POST /api/templates", s.withAuth(s.adminOnly(s.handleCreateTemplate)))
	mux.HandleFunc("PUT /api/templates/{id}", s.withAuth(s.adminOnly(s.handleUpdateTemplate)))
	mux.HandleFunc("DELETE /api/templates/{id}", s.withAuth(s.adminOnly(s.handleDeleteTemplate)))

	// Blocklist (admin only)
	if s.Blocklist != nil {
		mux.HandleFunc("GET /api/blocklist/config", s.withAuth(s.adminOnly(s.handleGetBlocklistConfig)))
		mux.HandleFunc("PUT /api/blocklist/config", s.withAuth(s.adminOnly(s.handlePutBlocklistConfig)))
		mux.HandleFunc("GET /api/blocklist/lists", s.withAuth(s.adminOnly(s.handleGetBlocklistLists)))
		mux.HandleFunc("POST /api/blocklist/lists", s.withAuth(s.adminOnly(s.handleAddBlocklistList)))
		mux.HandleFunc("PUT /api/blocklist/lists/{id}", s.withAuth(s.adminOnly(s.handleUpdateBlocklistList)))
		mux.HandleFunc("DELETE /api/blocklist/lists/{id}", s.withAuth(s.adminOnly(s.handleDeleteBlocklistList)))
		mux.HandleFunc("POST /api/blocklist/lists/{id}/update", s.withAuth(s.adminOnly(s.handleForceUpdateBlocklistList)))
		mux.HandleFunc("POST /api/blocklist/update", s.withAuth(s.adminOnly(s.handleForceUpdateAllBlocklists)))
		mux.HandleFunc("GET /api/blocklist/whitelist", s.withAuth(s.adminOnly(s.handleGetWhitelist)))
		mux.HandleFunc("PUT /api/blocklist/whitelist", s.withAuth(s.adminOnly(s.handlePutWhitelist)))
		mux.HandleFunc("GET /api/blocklist/stats", s.withAuth(s.adminOnly(s.handleBlocklistStats)))
		mux.HandleFunc("POST /api/blocklist/batch", s.withAuth(s.adminOnly(s.handleBatchToggleBlocklists)))
		mux.HandleFunc("GET /blocked", s.handleBlockedPage)
	}

	// Log history
	mux.HandleFunc("GET /api/logs/days", s.withAuth(s.adminOnly(s.handleLogDays)))
	mux.HandleFunc("GET /api/logs/{date}", s.withAuth(s.adminOnly(s.handleLogByDate)))

	// Audit log
	mux.HandleFunc("GET /api/audit", s.withAuth(s.adminOnly(s.handleGetAuditLog)))

	// Backup / Restore
	mux.HandleFunc("GET /api/backup", s.withAuth(s.adminOnly(s.handleBackup)))
	mux.HandleFunc("POST /api/restore", s.withAuth(s.adminOnly(s.handleRestore)))

	// Query log export
	mux.HandleFunc("GET /api/logs/{date}/export", s.withAuth(s.adminOnly(s.handleExportCSV)))

	// Version
	mux.HandleFunc("GET /api/version", s.handleVersion)
	mux.HandleFunc("GET /api/version/check", s.withAuth(s.adminOnly(s.handleVersionCheck)))

	// Health / Ready
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /ready", s.handleReady)

	// Server status (DoH/DoT/RRL)
	mux.HandleFunc("GET /api/settings/server-status", s.withAuth(s.adminOnly(s.handleServerStatus)))

	// Zone search
	mux.HandleFunc("GET /api/zones/search", s.withAuth(s.handleZoneSearch))

	// BIND import/export
	mux.HandleFunc("GET /api/zones/{zone}/export-bind", s.withAuth(s.handleExportBIND))
	mux.HandleFunc("POST /api/zones/import-bind", s.withAuth(s.adminOnly(s.zoneWrite(s.handleImportBIND))))

	// Hourly stats for dashboard charts
	mux.HandleFunc("GET /api/stats/hourly", s.withAuth(s.handleHourlyStats))

	// Webhooks (admin only)
	mux.HandleFunc("GET /api/webhooks", s.withAuth(s.adminOnly(s.handleGetWebhooks)))
	mux.HandleFunc("POST /api/webhooks", s.withAuth(s.adminOnly(s.handleAddWebhook)))
	mux.HandleFunc("PUT /api/webhooks/{id}", s.withAuth(s.adminOnly(s.handleUpdateWebhook)))
	mux.HandleFunc("DELETE /api/webhooks/{id}", s.withAuth(s.adminOnly(s.handleDeleteWebhook)))
	mux.HandleFunc("POST /api/webhooks/test", s.withAuth(s.adminOnly(s.handleTestWebhook)))

	// Client policies (admin only)
	mux.HandleFunc("GET /api/policies", s.withAuth(s.adminOnly(s.handleGetPolicies)))
	mux.HandleFunc("POST /api/policies", s.withAuth(s.adminOnly(s.handleAddPolicy)))
	mux.HandleFunc("PUT /api/policies/{id}", s.withAuth(s.adminOnly(s.handleUpdatePolicy)))
	mux.HandleFunc("DELETE /api/policies/{id}", s.withAuth(s.adminOnly(s.handleDeletePolicy)))

	// Family profiles (admin only)
	if s.Profiles != nil {
		mux.HandleFunc("GET /api/profiles", s.withAuth(s.adminOnly(s.handleGetProfiles)))
		mux.HandleFunc("POST /api/profiles", s.withAuth(s.adminOnly(s.handleAddProfile)))
		mux.HandleFunc("PUT /api/profiles/{id}", s.withAuth(s.adminOnly(s.handleUpdateProfile)))
		mux.HandleFunc("DELETE /api/profiles/{id}", s.withAuth(s.adminOnly(s.handleDeleteProfile)))
		mux.HandleFunc("GET /api/profiles/categories", s.withAuth(s.adminOnly(s.handleGetProfileCategories)))
	}

	// TOTP / 2FA
	mux.HandleFunc("GET /api/auth/totp/status", s.withAuth(s.handleTOTPStatus))
	mux.HandleFunc("POST /api/auth/totp/setup", s.withAuth(s.handleTOTPSetup))
	mux.HandleFunc("POST /api/auth/totp/enable", s.withAuth(s.handleTOTPEnable))
	mux.HandleFunc("POST /api/auth/totp/disable", s.withAuth(s.handleTOTPDisable))

	// DDNS
	mux.HandleFunc("GET /api/ddns/update", s.zoneWrite(s.handleDDNSUpdate))  // no auth, uses API key
	mux.HandleFunc("POST /api/ddns/update", s.zoneWrite(s.handleDDNSUpdate)) // no auth, uses API key
	mux.HandleFunc("GET /api/ddns/keys", s.withAuth(s.handleGetDDNSKeys))
	mux.HandleFunc("POST /api/ddns/keys", s.withAuth(s.handleAddDDNSKey))
	mux.HandleFunc("DELETE /api/ddns/keys/{id}", s.withAuth(s.handleDeleteDDNSKey))

	// Auto PTR
	mux.HandleFunc("POST /api/tools/auto-ptr", s.withAuth(s.adminOnly(s.zoneWrite(s.handleAutoCreatePTR))))

	// Blocklist categories
	if s.Blocklist != nil {
		mux.HandleFunc("GET /api/blocklist/categories", s.withAuth(s.adminOnly(s.handleGetBlocklistCategories)))
	}

	// Serve web UI (SPA)
	if webFS != nil {
		fileServer := http.FileServerFS(webFS)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			// Block page: if the browser reached us through a blocked host name
			// (block page IP configured), show the block page instead of the UI.
			if s.Blocklist != nil && s.Blocklist.Enabled() {
				host := r.Host
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				if net.ParseIP(host) == nil && s.Blocklist.Matches(host) {
					s.handleBlockedPage(w, r)
					return
				}
			}

			path := r.URL.Path
			if strings.HasPrefix(path, "/api/") {
				jsonError(w, "not found", http.StatusNotFound)
				return
			}
			// Prevent browser caching of JS/CSS/HTML so updates are always reflected
			if strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".html") || path == "/" {
				w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			}
			// Try to serve the file directly
			if path == "/" {
				path = "/index.html"
			}
			// Check if the file exists
			f, err := webFS.Open(strings.TrimPrefix(path, "/"))
			if err != nil {
				// SPA fallback: serve index.html for non-API routes
				r.URL.Path = "/"
				fileServer.ServeHTTP(w, r)
				return
			}
			f.Close()
			fileServer.ServeHTTP(w, r)
		})
	}

	return mux
}

// Middleware

// zoneWrite rejects zone modifications on cluster slaves: their zones are
// replaced by the master on the next sync.
func (s *Server) zoneWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isReadOnlySlave() {
			jsonError(w, "this node is a cluster slave; edit zones on the master", http.StatusConflict)
			return
		}
		next(w, r)
	}
}

// MaxBodySize limits request body to 1MB for JSON endpoints.
const MaxBodySize = 1 * 1024 * 1024

func (s *Server) limitBody(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Method != http.MethodGet {
			r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
		}
		next.ServeHTTP(w, r)
	}
}

type contextKey string

const claimsKey contextKey = "claims"

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Limit request body size for non-GET requests (restore has its own limit)
		if r.Body != nil && r.Method != http.MethodGet {
			switch r.URL.Path {
			case "/api/restore":
			case "/api/zones/import-bind":
				r.Body = http.MaxBytesReader(w, r.Body, 10*MaxBodySize)
			default:
				r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
			}
		}
		claims, err := s.authenticate(r)
		if err != nil {
			if s.Logger != nil {
				s.Logger.Debug("request rejected", "path", r.URL.Path, "reason", err)
			}
			jsonError(w, "unauthorized", 401)
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// authenticate validates the bearer token and re-checks the user against the
// database, so deleted users, demoted admins and tokens issued before a
// password change are rejected immediately.
func (s *Server) authenticate(r *http.Request) (*auth.Claims, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, errors.New("missing token")
	}
	claims, err := s.JWT.Validate(strings.TrimPrefix(header, "Bearer "))
	if err != nil {
		return nil, err
	}
	if s.Users != nil {
		epoch, role, ok := s.Users.TokenEpoch(claims.UserID)
		if !ok {
			return nil, errors.New("user no longer exists")
		}
		if claims.Iat < epoch {
			return nil, errors.New("token revoked")
		}
		claims.Role = role
	}
	return claims, nil
}

// SecurityHeaders adds defensive HTTP headers to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := getClaims(r)
		if claims == nil || claims.Role != "admin" {
			jsonError(w, "forbidden", 403)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (s *Server) zoneAccess(r *http.Request, zoneFQDN string) bool {
	claims := getClaims(r)
	if claims == nil {
		return false
	}
	if claims.Role == "admin" {
		return true
	}
	return s.Users.UserCanAccessZone(claims.UserID, zoneFQDN)
}

// Helpers

func jsonOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func getClaims(r *http.Request) *auth.Claims {
	v := r.Context().Value(claimsKey)
	if v == nil {
		return nil
	}
	return v.(*auth.Claims)
}
