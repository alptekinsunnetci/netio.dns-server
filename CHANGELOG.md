# Changelog

All notable changes to netio.dns-server are documented in this file.

## [0.2.0] - 2026-12-16

The project is now called **netio.dns-server** (Go module, binary, Docker image,
systemd unit and UI). Environment variables keep the `NETIODNS_` prefix and
metrics keep the `netiodns_` prefix, so existing deployments continue to work.

### Removed
- The commercial license check (license key, daily online validation, Settings → License card and
  `/api/license`). netio.dns-server is open source under the MIT license; leftover `license.json` and
  `license_cache.json` files in the data directory are ignored and can be deleted.

### Added
- Recursion access control (`-recursion-allow`, Settings → Recursive Resolver) and
  persistent resolver settings (`data/resolver.json`).
- Zone transfer settings in the UI/API: AXFR allow-list and NOTIFY targets
  (`-axfr-allow`, `-notify`, `data/transfer.json`).
- `-log-retention-days` (default 30) — old query log files are pruned automatically.
- `-trusted-proxies` — X-Forwarded-For is honoured only from these addresses.
- `-advertise-url` for cluster slaves; slaves re-register periodically.
- `-version` flag, `/api/version`, build info metric, version shown in the UI.
- Update check uses the GitHub Releases API of the project repository.
- Webhook HMAC-SHA256 signatures (`X-Netio-Signature`), retries with back-off.
- Multilingual block page (EN/TR/DE/RU, chosen from `Accept-Language`).
- Deep links in the web UI (`#/zone/example.com`, `#/settings` …), back button support.
- Dashboard forwarder status and top zones; zone kind column; BIND export button.
- Two-factor authentication for every user from the Profile page.
- Backups now contain zone files and a `users.db` snapshot; restore reloads zones
  immediately and applies the user database on the next start.
- Unit tests for the DNS handler, zones, query log, blocklist and backup/restore.

### Changed
- UI languages: English, Turkish, German and Russian.
- Queries for names outside the local zones are answered with REFUSED unless
  recursion (or the forwarder) is enabled for the client; recursion failures
  return SERVFAIL.
- Zone and record names are validated more strictly (hostname characters only).
- Minimum password length is 8 characters; changing a password revokes older tokens.
- DDNS keys are shown in full only once, when created.
- Cluster slaves are read-only: zone writes through the API return 409.
- Pure-Go build (`CGO_ENABLED=0`); Docker image runs as a non-root user with a health check.
- Google Fonts are no longer loaded; the UI uses system fonts and works offline.

### Fixed
- Zone matching on label boundaries (e.g. `notexample.com` no longer matches `example.com`).
- Wildcards (RFC 4592), empty non-terminals, delegations with glue, external CNAME targets,
  RFC 2308 negative TTLs, EDNS0 and UDP truncation, long TXT strings, ANY (RFC 8482).
- Races in the cache, forwarder and cluster state; slave sync worker never started;
  hard-coded `:8080` in cluster registration.
- Atomic writes for zones and configuration files; concurrent zone edits are serialised.
- Stored XSS in several UI tables; XSS in the block page.
- Path traversal in query log dates and template IDs; CSV injection in log exports.
- Login rate limiter bypass via spoofed X-Forwarded-For; last admin could be removed or demoted.
- Backup restore wrote to wrong paths and skipped zone files.
- GeoIP database update overwrote the memory-mapped file on Windows.
- File watcher lowercased paths and mis-detected remove/create sequences.
- Query log used unbounded memory when reading large days.
- Metrics listener started on an empty address; HTTP servers had no timeouts.

## [0.1.0] - 2026-03-21

### Added
- Full-featured authoritative DNS server with zone management
- Iterative DNS resolver via root servers
- Web-based management panel (SPA) with dark/light theme
- Zone CRUD with SOA, NS, A, AAAA, CNAME, MX, TXT, SRV, PTR, CAA support
- GeoDNS with MaxMind GeoLite2 Country database
- DDNS (Dynamic DNS) with API key authentication
- DNS-over-HTTPS (DoH) with RFC 8484 GET and POST support
- DNS-over-TLS (DoT) with RFC 7858 compliance
- Blocklist engine with multiple list sources and categories
- Family profiles with schedule-based filtering and safe search enforcement
- Client policy system (bypass/block per IP/subnet)
- Query logging with daily file rotation and CSV export
- LRU cache with positive and negative caching
- DNS Response Rate Limiting (RRL)
- Zone templates for quick zone creation
- BIND zone file import/export
- Automatic reverse PTR record creation
- Cluster replication (master/slave) with HMAC authentication
- JWT authentication with TOTP/2FA support
- Role-based access control (admin/user with zone-level permissions)
- Webhook notifications (server start, zone changes, blocklist updates)
- Backup and restore (ZIP archive)
- Audit logging
- Prometheus-compatible metrics endpoint
- Configurable forwarder with DoH/DoT upstream and circuit breaker
- Help page with usage guide and full API reference
- Internationalization: English, Turkish, German, Azerbaijani, Russian
- Docker and docker-compose support
- systemd service file for Linux deployment
- Auto-generated JWT secret on first run
- Forced password change for default admin credentials
