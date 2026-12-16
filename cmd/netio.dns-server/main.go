// Command netio.dns-server is an authoritative DNS server with an optional
// recursive resolver, DNS filtering and a web administration panel.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"netio.dns-server/internal/api"
	"netio.dns-server/internal/auth"
	"netio.dns-server/internal/blocklist"
	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/cache"
	"netio.dns-server/internal/cluster"
	"netio.dns-server/internal/dnsserver"
	"netio.dns-server/internal/forwarder"
	"netio.dns-server/internal/geo"
	logx "netio.dns-server/internal/log"
	"netio.dns-server/internal/querylog"
	"netio.dns-server/internal/watch"
	"netio.dns-server/internal/webhook"
	"netio.dns-server/internal/zone"
	"netio.dns-server/web"

	"github.com/miekg/dns"
)

// Environment variables keep the NETIODNS_ prefix of earlier releases so
// existing deployments continue to work.
func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func getenvBool(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	// DNS flags
	var listenUDP = flag.String("listen-udp", getenv("NETIODNS_LISTEN_UDP", ":53"), "UDP listen addr")
	var listenTCP = flag.String("listen-tcp", getenv("NETIODNS_LISTEN_TCP", ":53"), "TCP listen addr")
	var zonesDir = flag.String("zones-dir", getenv("NETIODNS_ZONES_DIR", "./dns"), "zones dir")
	var cacheSize = flag.Int("cache-size", atoi(getenv("NETIODNS_CACHE_SIZE", "100000"), 100000), "RR cache size")
	var logLevel = flag.String("log-level", getenv("NETIODNS_LOG_LEVEL", "info"), "log level (debug|info|warn|error)")
	var httpAddr = flag.String("http", getenv("NETIODNS_HTTP", ":8080"), "HTTP API and web UI addr")
	var metricsAddr = flag.String("metrics", getenv("NETIODNS_METRICS", ":9090"), "Prometheus metrics addr (empty to disable the separate listener)")
	var enableResolver = flag.Bool("resolver", getenvBool("NETIODNS_RESOLVER", false), "enable recursive resolution for non-authoritative names")
	var recursionAllow = flag.String("recursion-allow", getenv("NETIODNS_RECURSION_ALLOW", ""), "comma separated IPs/CIDRs allowed to use recursion (empty = everyone)")
	var axfrAllow = flag.String("axfr-allow", getenv("NETIODNS_AXFR_ALLOW", ""), "comma separated IPs/CIDRs allowed to transfer zones (AXFR)")
	var notifyTargets = flag.String("notify", getenv("NETIODNS_NOTIFY", ""), "comma separated secondaries (ip[:port]) to send DNS NOTIFY to")
	var dataDir = flag.String("data-dir", getenv("NETIODNS_DATA_DIR", "./data"), "data dir for users, config")
	var jwtSecret = flag.String("jwt-secret", getenv("NETIODNS_JWT_SECRET", ""), "JWT signing secret (generated and stored in data dir when empty)")
	var logDir = flag.String("log-dir", getenv("NETIODNS_LOG_DIR", "./logs"), "query log dir (empty to disable query log files)")
	var logRetention = flag.Int("log-retention-days", atoi(getenv("NETIODNS_LOG_RETENTION_DAYS", "30"), 30), "delete query log files older than N days (0 = keep forever)")
	var trustedProxies = flag.String("trusted-proxies", getenv("NETIODNS_TRUSTED_PROXIES", ""), "comma separated reverse proxy IPs/CIDRs whose X-Forwarded-For is trusted")
	var showVersion = flag.Bool("version", false, "print version and exit")

	// HTTPS flags
	var httpsAddr = flag.String("https", getenv("NETIODNS_HTTPS", ""), "HTTPS addr (e.g. :8443), empty to disable")
	var tlsCert = flag.String("tls-cert", getenv("NETIODNS_TLS_CERT", ""), "TLS certificate file path")
	var tlsKey = flag.String("tls-key", getenv("NETIODNS_TLS_KEY", ""), "TLS private key file path")
	var corsFlag = flag.String("cors-origin", getenv("NETIODNS_CORS_ORIGIN", "*"), "CORS allowed origin (* for all)")

	// DoH/DoT server flags
	var dohAddr = flag.String("doh", getenv("NETIODNS_DOH", ""), "DNS-over-HTTPS addr (e.g. :8443), empty to disable")
	var dotAddr = flag.String("dot", getenv("NETIODNS_DOT", ""), "DNS-over-TLS addr (e.g. :853), empty to disable")
	var dnsRRL = flag.Int("dns-rrl", atoi(getenv("NETIODNS_RRL", "0"), 0), "DNS response rate limit per IP per second (0=off)")

	// GeoDNS flags
	var geoipDB = flag.String("geoip-db", getenv("NETIODNS_GEOIP_DB", ""), "MaxMind GeoLite2 Country DB path")

	// Cluster flags
	var clusterRole = flag.String("cluster-role", getenv("NETIODNS_CLUSTER_ROLE", "standalone"), "standalone|master|slave")
	var masterURL = flag.String("master-url", getenv("NETIODNS_MASTER_URL", ""), "master URL (for slaves)")
	var syncKey = flag.String("sync-key", getenv("NETIODNS_SYNC_KEY", ""), "cluster sync key")
	var syncInterval = flag.String("sync-interval", getenv("NETIODNS_SYNC_INTERVAL", "30s"), "slave sync interval")
	var nodeID = flag.String("node-id", getenv("NETIODNS_NODE_ID", ""), "unique node identifier")
	var advertiseURL = flag.String("advertise-url", getenv("NETIODNS_ADVERTISE_URL", ""), "URL under which the master reaches this slave's HTTP API")

	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Name, buildinfo.Version)
		return
	}
	corsOrigin = *corsFlag

	logger := logx.New(*logLevel)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		fatal(logger, "create data dir", err)
	}

	// Auto-generate JWT secret if not provided
	if *jwtSecret == "" {
		secretPath := filepath.Join(*dataDir, ".jwt-secret")
		if data, err := os.ReadFile(secretPath); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
			*jwtSecret = strings.TrimSpace(string(data))
		} else {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				fatal(logger, "generate JWT secret", err)
			}
			*jwtSecret = hex.EncodeToString(b)
			if err := os.WriteFile(secretPath, []byte(*jwtSecret), 0o600); err != nil {
				logger.Warn("could not persist JWT secret; sessions will not survive a restart", "err", err)
			}
		}
	} else if len(*jwtSecret) < 32 {
		logger.Warn("JWT secret is shorter than 32 characters; use a longer random value")
	}

	// Load zones. A broken zone file is reported and skipped; it must not
	// take the whole server down.
	zonesMap, zoneErrs := zone.LoadZonesDir(*zonesDir)
	for _, e := range zoneErrs {
		logger.Error("zone file skipped", "err", e)
	}
	store := zone.NewStore()
	for _, zi := range zonesMap {
		store.SwapZone(zi)
	}

	// Cache
	rrcache, err := cache.NewRRCaches[*dns.Msg](*cacheSize)
	if err != nil {
		fatal(logger, "cache init", err)
	}

	// Query logger with file support
	qlog := querylog.NewWithFile(10000, *logDir)
	defer qlog.Close()
	if fl := qlog.FileLog(); fl != nil && *logRetention > 0 {
		go func() {
			for {
				if n := fl.Prune(*logRetention); n > 0 {
					logger.Info("old query logs removed", "files", n, "retention_days", *logRetention)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(6 * time.Hour):
				}
			}
		}()
	}

	// GeoIP — always non-nil
	geoResolver := geo.NewGeoResolver(*geoipDB, logger)
	defer geoResolver.Close()

	// Auto-load GeoIP from saved maxmind config if no CLI flag given
	if *geoipDB == "" {
		if data, err := os.ReadFile(filepath.Join(*dataDir, "maxmind.json")); err == nil {
			var mmCfg struct {
				DBPath string `json:"db_path"`
			}
			if json.Unmarshal(data, &mmCfg) == nil && mmCfg.DBPath != "" {
				if err := geoResolver.Reload(mmCfg.DBPath); err != nil {
					logger.Warn("geoip db load", "path", mmCfg.DBPath, "err", err)
				}
			}
		}
	}

	// Blocklist engine
	blockEngine := blocklist.NewEngine(*dataDir, logger)
	if err := blockEngine.LoadConfig(); err != nil {
		logger.Warn("blocklist config load", "err", err)
	}
	blockEngine.StartAutoUpdate()
	defer blockEngine.StopAutoUpdate()

	// Forwarder (DoH/DoT/UDP/TCP upstreams)
	fwd := forwarder.New(*dataDir, logger)
	if err := fwd.LoadConfig(); err != nil {
		logger.Warn("forwarder config load", "err", err)
	}

	// Client policies and family profiles
	policyMgr := blocklist.NewPolicyManager(*dataDir)
	profileMgr := blocklist.NewProfileManager(*dataDir)

	// DNS Response Rate Limiting
	var rrl *dnsserver.RRL
	if *dnsRRL > 0 {
		rrl = dnsserver.NewRRL(*dnsRRL, 1*time.Second)
		logger.Info("DNS RRL enabled", "rate", *dnsRRL)
	}

	// DNS Resolver
	res := dnsserver.NewResolver(logger, store, rrcache)
	res.QueryLog = qlog
	res.Geo = geoResolver
	res.Blocklist = blockEngine
	res.Forwarder = fwd
	res.RootServers = defaultRootServers()
	res.RRL = rrl
	res.Policies = policyMgr
	res.Profiles = profileMgr

	// Recursion: flags override data/resolver.json (managed from the UI)
	recCfg, _ := api.LoadResolverSettings(*dataDir)
	recursion := recCfg.Enabled
	if isFlagPassed("resolver") || os.Getenv("NETIODNS_RESOLVER") != "" {
		recursion = *enableResolver
	}
	allow := recCfg.AllowFrom
	if *recursionAllow != "" {
		allow = splitList(*recursionAllow)
	}
	res.SetRecursion(recursion)
	if bad := res.SetRecursionACL(allow); len(bad) > 0 {
		logger.Warn("invalid recursion ACL entries ignored", "entries", bad)
	}
	if recursion && len(allow) == 0 {
		logger.Warn("recursion is enabled for every client; restrict it with -recursion-allow to avoid running an open resolver")
	}

	// Zone transfers / NOTIFY: flags override data/transfer.json
	xfrCfg, _ := api.LoadTransferSettings(*dataDir)
	if *axfrAllow != "" {
		xfrCfg.Allow = splitList(*axfrAllow)
	}
	if *notifyTargets != "" {
		xfrCfg.Notify = splitList(*notifyTargets)
	}
	if bad := res.SetTransferACL(xfrCfg.Allow); len(bad) > 0 {
		logger.Warn("invalid AXFR ACL entries ignored", "entries", bad)
	}
	res.SetNotifyTargets(xfrCfg.Notify)

	// Start DNS server
	srv := dnsserver.NewServer(logger, *listenUDP, *listenTCP, res)
	if err := srv.Start(ctx); err != nil {
		fatal(logger, "dns server start", err)
	}

	// DoH server (optional)
	var dohSrv *dnsserver.DoHServer
	if *dohAddr != "" {
		if *tlsCert == "" || *tlsKey == "" {
			logger.Warn("DoH disabled: -tls-cert and -tls-key are required")
		} else {
			dohSrv = &dnsserver.DoHServer{
				Addr: *dohAddr, Cert: *tlsCert, Key: *tlsKey,
				Handler: res, Logger: logger,
			}
			if err := dohSrv.Start(); err != nil {
				logger.Error("doh server start", "err", err)
				dohSrv = nil
			}
		}
	}

	// DoT server (optional)
	var dotSrv *dnsserver.DoTServer
	if *dotAddr != "" {
		if *tlsCert == "" || *tlsKey == "" {
			logger.Warn("DoT disabled: -tls-cert and -tls-key are required")
		} else {
			dotSrv = &dnsserver.DoTServer{
				Addr: *dotAddr, Cert: *tlsCert, Key: *tlsKey,
				Handler: res, Logger: logger,
			}
			if err := dotSrv.Start(); err != nil {
				logger.Error("dot server start", "err", err)
				dotSrv = nil
			}
		}
	}

	// Seed default templates if not exist
	if err := zone.SeedDefaultTemplates(*dataDir); err != nil {
		logger.Warn("seed templates", "err", err)
	}

	// User store (SQLite)
	users, err := auth.NewUserStore(*dataDir)
	if err != nil {
		fatal(logger, "user store init", err)
	}
	defer users.Close()

	// JWT manager (24h token lifetime)
	jwtMgr := auth.NewJWTManager(*jwtSecret, 24*time.Hour)

	// Load persistent cluster config (file overrides defaults, CLI overrides file)
	clusterCfg := &cluster.PersistentConfig{Role: *clusterRole}
	if persistent, err := cluster.LoadPersistentConfig(*dataDir); err == nil && persistent != nil {
		if !isFlagPassed("cluster-role") && os.Getenv("NETIODNS_CLUSTER_ROLE") == "" && persistent.Role != "" {
			clusterCfg.Role = persistent.Role
		}
		clusterCfg.MasterURL = persistent.MasterURL
		clusterCfg.SyncKey = persistent.SyncKey
		clusterCfg.SyncInterval = persistent.SyncInterval
		clusterCfg.NodeID = persistent.NodeID
		clusterCfg.AdvertiseURL = persistent.AdvertiseURL
	}
	overrideIf := func(flagName, env string, dst *string, val string) {
		if isFlagPassed(flagName) || os.Getenv(env) != "" {
			*dst = val
		}
	}
	overrideIf("master-url", "NETIODNS_MASTER_URL", &clusterCfg.MasterURL, *masterURL)
	overrideIf("sync-key", "NETIODNS_SYNC_KEY", &clusterCfg.SyncKey, *syncKey)
	overrideIf("sync-interval", "NETIODNS_SYNC_INTERVAL", &clusterCfg.SyncInterval, *syncInterval)
	overrideIf("node-id", "NETIODNS_NODE_ID", &clusterCfg.NodeID, *nodeID)
	overrideIf("advertise-url", "NETIODNS_ADVERTISE_URL", &clusterCfg.AdvertiseURL, *advertiseURL)

	// Zone syncer (shared between startup cluster and runtime cluster activation)
	syncer := &zoneSyncer{store: store, cache: rrcache, zonesDir: *zonesDir, logger: logger}

	// Audit log, webhooks, DDNS keys
	auditLog := api.NewAuditLog(*dataDir)
	webhookMgr := webhook.NewManager(*dataDir, logger)
	ddnsKeys := api.NewDDNSKeyStore(*dataDir)

	if bad := api.SetTrustedProxies(splitList(*trustedProxies)); len(bad) > 0 {
		logger.Warn("invalid trusted proxy entries ignored", "entries", bad)
	}

	// API server
	apiSrv := &api.Server{
		Logger:     logger,
		Users:      users,
		JWT:        jwtMgr,
		Zones:      store,
		Cache:      rrcache,
		QueryLog:   qlog,
		ZonesDir:   *zonesDir,
		DataDir:    *dataDir,
		Geo:        geoResolver,
		Resolver:   res,
		Blocklist:  blockEngine,
		Forwarder:  fwd,
		ZoneSyncer: syncer,
		StartedAt:  time.Now(),
		Audit:      auditLog,
		Webhooks:   webhookMgr,
		Policies:   policyMgr,
		Profiles:   profileMgr,
		DDNSKeys:   ddnsKeys,
		DoHAddr:    addrIf(dohSrv != nil, *dohAddr),
		DoTAddr:    addrIf(dotSrv != nil, *dotAddr),
		RRLRate:    *dnsRRL,
		DNSAddr:    *listenUDP,
		HTTPAddr:   *httpAddr,
	}
	if a, ok := srv.AddrUDP(); ok {
		apiSrv.DNSAddr = a.String()
	}

	// Cluster (master / slave) after the API server knows its HTTP address
	switch cluster.Role(clusterCfg.Role) {
	case cluster.RoleMaster, cluster.RoleSlave:
		if len(clusterCfg.SyncKey) < 16 {
			logger.Warn("cluster sync key is shorter than 16 characters")
		}
		logger.Info("cluster", "status", apiSrv.ApplyClusterConfig(clusterCfg))
	}
	defer func() {
		if apiSrv.ClusterCancel != nil {
			apiSrv.ClusterCancel()
		}
	}()

	mux := apiSrv.Handler(web.FS)
	apiSrv.Mux = mux

	// Always register sync routes (withSyncKey middleware checks cluster state)
	apiSrv.SetupSyncRoutes(mux)

	// Prometheus metrics
	startedAt := time.Now()
	metricsHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		cs := rrcache.Stats()
		fmt.Fprintf(w, "# TYPE netiodns_build_info gauge\nnetiodns_build_info{name=%q,version=%q} 1\n", buildinfo.Name, buildinfo.Version)
		fmt.Fprintf(w, "# TYPE netiodns_uptime_seconds gauge\nnetiodns_uptime_seconds %.0f\n", time.Since(startedAt).Seconds())
		fmt.Fprintf(w, "# TYPE netiodns_zones gauge\nnetiodns_zones %d\n", len(store.ZoneNames()))
		fmt.Fprintf(w, "# TYPE netiodns_requests_total counter\nnetiodns_requests_total %d\n", qlog.TotalQueries())
		fmt.Fprintf(w, "# TYPE netiodns_blocked_total counter\nnetiodns_blocked_total %d\n", qlog.BlockedQueries())
		fmt.Fprintf(w, "# TYPE netiodns_slow_total counter\nnetiodns_slow_total %d\n", qlog.SlowQueries())
		fmt.Fprintf(w, "# TYPE netiodns_cache_hits counter\nnetiodns_cache_hits %d\n", cs.Hits)
		fmt.Fprintf(w, "# TYPE netiodns_cache_misses counter\nnetiodns_cache_misses %d\n", cs.Misses)
		fmt.Fprintf(w, "# TYPE netiodns_cache_entries gauge\nnetiodns_cache_entries %d\n", cs.PositiveEntries+cs.NegativeEntries)
		writeLabeled(w, "netiodns_queries_by_type", "type", qlog.TypeDistribution())
		writeLabeled(w, "netiodns_queries_by_rcode", "rcode", qlog.RcodeDistribution())
	}
	mux.HandleFunc("GET /metrics", metricsHandler)

	handler := api.SecurityHeaders(corsWrap(apiSrv.RateLimitAPI(mux)))

	// HTTP server (API + Web UI). Bind synchronously so a busy port is fatal.
	httpLn, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		fatal(logger, "http listen", err)
	}
	httpSrv := newHTTPServer(handler)
	go func() {
		logger.Info("http server starting", "addr", httpLn.Addr().String())
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server", "err", err)
		}
	}()

	// HTTPS server (optional)
	var httpsSrv *http.Server
	if *httpsAddr != "" {
		if *tlsCert == "" || *tlsKey == "" {
			logger.Warn("HTTPS disabled: -tls-cert and -tls-key are required")
		} else if _, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey); err != nil {
			logger.Error("HTTPS disabled: cannot load certificate", "err", err)
		} else {
			httpsSrv = newHTTPServer(handler)
			httpsSrv.Addr = *httpsAddr
			httpsSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			go func() {
				logger.Info("https server starting", "addr", *httpsAddr)
				if err := httpsSrv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("https server", "err", err)
				}
			}()
		}
	}

	// Metrics on separate port if requested
	var metricsSrv *http.Server
	if *metricsAddr != "" && *metricsAddr != *httpAddr {
		metricsMux := http.NewServeMux()
		metricsMux.HandleFunc("GET /metrics", metricsHandler)
		metricsSrv = newHTTPServer(metricsMux)
		metricsSrv.Addr = *metricsAddr
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn("metrics server", "addr", *metricsAddr, "err", err)
			}
		}()
	}

	// Watch zones dir for external edits
	zr := &zoneReloader{logger: logger, store: store, cache: rrcache, resolver: res}
	go func() {
		if err := watch.WatchDir(ctx, *zonesDir, zr); err != nil {
			logger.Warn("zone directory watcher disabled", "err", err)
		}
	}()

	zoneNames := store.ZoneNames()
	logger.Info(buildinfo.Name+" started",
		"version", buildinfo.Version,
		"udp", *listenUDP,
		"tcp", *listenTCP,
		"http", *httpAddr,
		"https", *httpsAddr,
		"doh", apiSrv.DoHAddr,
		"dot", apiSrv.DoTAddr,
		"zones", len(zoneNames),
		"recursion", recursion,
		"geodns", geoResolver.Enabled(),
		"cluster", clusterCfg.Role,
	)
	logger.Debug("zones loaded", "zones", strings.Join(zoneNames, ","))

	// Fire server_start webhook
	webhookMgr.Fire(webhook.EventServerStart, buildinfo.Name+" "+buildinfo.Version+" started", nil)

	<-ctx.Done()
	logger.Info("shutting down gracefully...")

	// Graceful shutdown with 10s deadline
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		logger.Warn("http shutdown", "err", err)
	}
	if httpsSrv != nil {
		if err := httpsSrv.Shutdown(shutCtx); err != nil {
			logger.Warn("https shutdown", "err", err)
		}
	}
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutCtx)
	}
	if dohSrv != nil {
		dohSrv.Shutdown(5 * time.Second)
	}
	if dotSrv != nil {
		dotSrv.Shutdown(5 * time.Second)
	}
	srv.Wait()
	logger.Info("shutdown complete")
}

func fatal(logger *slog.Logger, msg string, err error) {
	logger.Error(msg, "err", err)
	os.Exit(1)
}

func addrIf(ok bool, addr string) string {
	if ok {
		return addr
	}
	return ""
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // backup restore uploads
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
}

func writeLabeled(w http.ResponseWriter, metric, label string, values map[string]int64) {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(w, "# TYPE %s counter\n", metric)
	for _, k := range keys {
		fmt.Fprintf(w, "%s{%s=%q} %d\n", metric, label, k, values[k])
	}
}

func isFlagPassed(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// zoneReloader applies zone files edited outside the API.
type zoneReloader struct {
	logger   *slog.Logger
	store    *zone.Store
	cache    *cache.RRCaches[*dns.Msg]
	resolver *dnsserver.Resolver
}

func (z *zoneReloader) OnZoneUpdated(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		z.logger.Warn("zone read", "path", path, "err", err)
		return
	}
	zf, err := zone.ParseZoneJSON(b)
	if err != nil {
		z.logger.Warn("zone parse", "path", path, "err", err)
		return
	}
	zi, err := zf.ToIndex()
	if err != nil {
		z.logger.Warn("zone index", "path", path, "err", err)
		return
	}
	unlock := z.store.LockZone(zi.ZoneFQDN)
	defer unlock()
	old, existed := z.store.GetZone(zi.ZoneFQDN)
	z.store.SwapZone(zi)
	z.cache.InvalidateZone(zi.ZoneFQDN)
	if existed && old.Serial == zi.Serial {
		// Typically our own API write; nothing new to announce.
		return
	}
	z.logger.Info("zone reloaded", "zone", zi.ZoneFQDN, "serial", zi.Serial)
	if existed && zi.Serial < old.Serial {
		z.logger.Warn("zone serial decreased; secondaries may ignore the change", "zone", zi.ZoneFQDN, "old", old.Serial, "new", zi.Serial)
	}
	api.NotifyClusterSlaves(zi.ZoneFQDN, zi.Serial)
	z.resolver.NotifyZone(zi.ZoneFQDN)
}

func (z *zoneReloader) OnZoneRemoved(zoneName string) {
	fqdn := dns.Fqdn(zoneName)
	if _, ok := z.store.GetZone(fqdn); !ok {
		return
	}
	z.store.RemoveZone(fqdn)
	z.cache.InvalidateZone(fqdn)
	z.logger.Info("zone removed", "zone", fqdn)
	api.NotifyClusterSlaves(fqdn, 0)
}

// zoneSyncer implements cluster.ZoneSyncer for slave mode
type zoneSyncer struct {
	store    *zone.Store
	cache    *cache.RRCaches[*dns.Msg]
	zonesDir string
	logger   *slog.Logger
}

func (s *zoneSyncer) SyncZone(data []byte) error {
	zf, err := zone.ParseZoneJSON(data)
	if err != nil {
		return err
	}
	if err := zone.ValidateZoneName(zf.Zone); err != nil {
		return err
	}
	zi, err := zf.ToIndex()
	if err != nil {
		return err
	}
	unlock := s.store.LockZone(zi.ZoneFQDN)
	defer unlock()
	if err := zone.SaveZoneFile(s.zonesDir, zf); err != nil {
		return fmt.Errorf("save zone %s: %w", zi.ZoneFQDN, err)
	}
	s.store.SwapZone(zi)
	s.cache.InvalidateZone(zi.ZoneFQDN)
	s.logger.Info("zone synced from master", "zone", zi.ZoneFQDN, "serial", zi.Serial)
	return nil
}

func (s *zoneSyncer) RemoveZone(zoneFQDN string) {
	unlock := s.store.LockZone(zoneFQDN)
	defer unlock()
	_ = zone.DeleteZoneFile(s.zonesDir, zoneFQDN)
	s.store.RemoveZone(zoneFQDN)
	s.cache.InvalidateZone(zoneFQDN)
}

func (s *zoneSyncer) GetSerials() []cluster.ZoneSerial {
	snapshot := s.store.Snapshot()
	out := make([]cluster.ZoneSerial, 0, len(snapshot))
	for _, zi := range snapshot {
		out = append(out, cluster.ZoneSerial{Zone: zi.ZoneFQDN, Serial: zi.Serial})
	}
	return out
}

var corsOrigin = "*"

func corsWrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corsOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", corsOrigin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Sync-Key")
			if corsOrigin != "*" {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Add("Vary", "Origin")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func atoi(s string, def int) int {
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

func defaultRootServers() []string {
	return []string{
		"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53",
		"199.7.91.13:53", "192.203.230.10:53", "192.5.5.241:53",
		"192.112.36.4:53", "198.97.190.53:53", "192.36.148.17:53",
		"192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53",
		"202.12.27.33:53",
	}
}
