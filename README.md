# netio.dns-server

**English** · [Türkçe](README.tr.md)

An authoritative DNS server written in Go, with a built-in web management panel, GeoDNS,
ad/tracker blocking, family profiles, master/slave replication and an optional recursive
resolver. It ships as a single binary with no external dependencies.

The web panel is available in **English, Turkish, German and Russian**.

![Dashboard](docs/screenshots/dashboard.png)

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Zone files](#zone-files)
- [REST API](#rest-api)
- [Clustering](#clustering)
- [Monitoring](#monitoring)
- [Security notes](#security-notes)
- [Development](#development)

## Features

**DNS**
- Authoritative UDP/TCP server: EDNS0 (1232-byte buffer), UDP truncation with TCP retry, 0x20 case preservation
- Record types: A, AAAA, CNAME, MX, NS, TXT, SRV, PTR, CAA, DNAME, NAPTR, SSHFP, TLSA, URI, AFSDB, RP, HINFO, LOC, DS, DNSKEY and more
- Correct semantics: wildcards (RFC 4592), empty non-terminals, delegations with glue, CNAME chains,
  negative caching TTL from SOA (RFC 2308), minimal ANY answers (RFC 8482), long TXT strings split into 255-byte chunks
- Reverse zones for IPv4 (`in-addr.arpa`) and IPv6 (`ip6.arpa`), with a wizard that creates them from a CIDR and automatic PTR creation
- GeoDNS: per-country answers using MaxMind GeoLite2 Country
- Zone transfers: AXFR (TCP, IP allow-list) and DNS NOTIFY to secondaries
- DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858)
- Response rate limiting per client IP
- Optional iterative resolver (from the root servers) with a client allow-list, or a forwarder to DoH/DoT/UDP/TCP upstreams with a circuit breaker
- Zone files are reloaded automatically when they change on disk

**Filtering**
- Blocklists (hosts and domain-list formats) with automatic updates and a whitelist
- Block page served in the visitor's language (EN/TR/DE/RU)
- Family profiles: per-device filtering by category, time schedules, safe search (Google, Bing, YouTube, DuckDuckGo, Yandex)
- Client policies per subnet: `bypass`, `block` or normal filtering

**Management**
- Single-page web panel embedded in the binary: dark and light themes, mobile layout, deep links (`#/zone/example.com.`)
- Users with `admin` and `user` roles; users can be limited to specific zones
- JWT sessions, TOTP two-factor authentication, forced password change for the default account
- Zone templates, BIND zone file import/export, record search across all zones
- Dynamic DNS (DynDNS-compatible `/api/ddns/update` endpoint) with per-host keys
- Query log with live view, daily history, CSV export and automatic retention
- Backup and restore (ZIP archive: configuration, zones and user database)
- Webhooks signed with HMAC-SHA256, audit log, Prometheus metrics, health endpoints
- Master/slave replication with HMAC-authenticated sync

## Screenshots

| | |
|---|---|
| ![Zones](docs/screenshots/zones.png) | ![Zone detail](docs/screenshots/zone-detail.png) |
| **Zones**: forward and reverse zones | **Zone detail**: SOA, NS and records, BIND export |
| ![Query log](docs/screenshots/querylog.png) | ![Ad blocker](docs/screenshots/blocklist.png) |
| **Query log**: live view and history | **Ad blocker**: lists, statistics, update interval |
| ![Settings](docs/screenshots/settings.png) | ![DNS lookup](docs/screenshots/lookup.png) |
| **Settings**: resolver, zone transfer, forwarder… | **DNS lookup tool** |
| ![Light theme](docs/screenshots/zone-detail-light.png) | ![Login](docs/screenshots/login.png) |
| **Light theme** | **Login** |

**Languages:** [Türkçe](docs/screenshots/dashboard-tr.png) · [Deutsch](docs/screenshots/dashboard-de.png) ·
[Русский](docs/screenshots/dashboard-ru.png) · **Mobile:** [dashboard](docs/screenshots/mobile.png)

The screenshots use documentation-only domains and addresses (`example.com`, `192.0.2.0/24`, `2001:db8::/32`).

## Quick start

### Prebuilt binaries

Download a binary for Linux, Windows or macOS from the
[releases page](https://github.com/alptekinsunnetci/netio.dns-server/releases).

### From source

Requirements: Go 1.25 or newer. No C compiler is needed: the SQLite driver is pure Go.

```bash
git clone https://github.com/alptekinsunnetci/netio.dns-server.git
cd netio.dns-server
make build                     # -> bin/netio.dns-server
# or
CGO_ENABLED=0 go build -o bin/netio.dns-server ./cmd/netio.dns-server
```

Run it on unprivileged ports for a first look:

```bash
./bin/netio.dns-server -listen-udp :5353 -listen-tcp :5353 -http :8080
dig @127.0.0.1 -p 5353 example.com SOA
```

Open `http://localhost:8080` and sign in with **admin / admin**. You will be asked to choose a new
password (at least 8 characters) immediately.

Port 53 needs root on Linux (or `CAP_NET_BIND_SERVICE`) and Administrator rights on Windows.

### Docker

```bash
docker compose up -d --build
```

The image builds a static binary, runs as an unprivileged user (with the capability to bind port 53),
stores everything in the `/data` volume and has a health check on `/healthz`.

### Linux service (systemd)

```bash
make build
sudo bash deploy/install.sh
sudo systemctl start netio.dns-server
```

The installer creates the `netio-dns` system user and the directories `/var/lib/netio.dns-server`
(data), `/etc/netio.dns-server/zones` (zones) and `/var/log/netio.dns-server` (query logs).

## Configuration

Every flag can also be set with an environment variable. The `NETIODNS_` prefix is kept from earlier
releases so existing deployments keep working. See [.env.example](.env.example).

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `-listen-udp` | `NETIODNS_LISTEN_UDP` | `:53` | UDP listen address |
| `-listen-tcp` | `NETIODNS_LISTEN_TCP` | `:53` | TCP listen address |
| `-http` | `NETIODNS_HTTP` | `:8080` | Web panel and REST API |
| `-https` | `NETIODNS_HTTPS` | | HTTPS listener (needs `-tls-cert`/`-tls-key`) |
| `-tls-cert`, `-tls-key` | `NETIODNS_TLS_CERT`, `NETIODNS_TLS_KEY` | | Certificate for HTTPS, DoH and DoT |
| `-doh` | `NETIODNS_DOH` | | DNS-over-HTTPS address, e.g. `:443` (path `/dns-query`) |
| `-dot` | `NETIODNS_DOT` | | DNS-over-TLS address, e.g. `:853` |
| `-zones-dir` | `NETIODNS_ZONES_DIR` | `./dns` | Zone files (`<zone>.dns`) |
| `-data-dir` | `NETIODNS_DATA_DIR` | `./data` | Users, settings, blocklists, templates |
| `-log-dir` | `NETIODNS_LOG_DIR` | `./logs` | Daily query logs (empty = no log files) |
| `-log-retention-days` | `NETIODNS_LOG_RETENTION_DAYS` | `30` | Delete query logs older than N days (0 = keep) |
| `-log-level` | `NETIODNS_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `-cache-size` | `NETIODNS_CACHE_SIZE` | `100000` | Resolver cache entries |
| `-resolver` | `NETIODNS_RESOLVER` | `false` | Answer names outside the local zones recursively |
| `-recursion-allow` | `NETIODNS_RECURSION_ALLOW` | | IPs/CIDRs allowed to recurse (empty = everyone; loopback is always allowed) |
| `-axfr-allow` | `NETIODNS_AXFR_ALLOW` | | IPs/CIDRs allowed to transfer zones |
| `-notify` | `NETIODNS_NOTIFY` | | Secondaries (`ip[:port]`) that receive NOTIFY |
| `-dns-rrl` | `NETIODNS_RRL` | `0` | Responses per second per client IP (0 = off) |
| `-geoip-db` | `NETIODNS_GEOIP_DB` | | GeoLite2 Country database (can also be downloaded from Settings) |
| `-metrics` | `NETIODNS_METRICS` | `:9090` | Separate Prometheus listener (empty = only `/metrics` on the HTTP port) |
| `-jwt-secret` | `NETIODNS_JWT_SECRET` | | Token signing key (generated into `data/.jwt-secret` when empty) |
| `-cors-origin` | `NETIODNS_CORS_ORIGIN` | `*` | Allowed CORS origin for the API |
| `-trusted-proxies` | `NETIODNS_TRUSTED_PROXIES` | | Reverse proxies whose `X-Forwarded-For` is trusted |
| `-cluster-role` | `NETIODNS_CLUSTER_ROLE` | `standalone` | `standalone`, `master` or `slave` |
| `-master-url` | `NETIODNS_MASTER_URL` | | Master URL (slaves) |
| `-sync-key` | `NETIODNS_SYNC_KEY` | | Shared cluster key (at least 16 characters) |
| `-sync-interval` | `NETIODNS_SYNC_INTERVAL` | `30s` | Slave polling interval |
| `-node-id` | `NETIODNS_NODE_ID` | hostname | Node name shown in the cluster view |
| `-advertise-url` | `NETIODNS_ADVERTISE_URL` | | URL at which the master reaches this slave |
| `-version` | | | Print the version and exit |

Settings changed in the web panel (resolver, zone transfer, forwarder, blocklists, cluster…) are stored
as JSON files in the data directory and survive restarts. A flag that is passed explicitly overrides
the stored value.

### Recursion

By default the server is authoritative only: queries for names outside its zones are answered with
`REFUSED`. Enable the resolver (`-resolver` or **Settings → Recursive Resolver**) or the forwarder to
serve other names too, and restrict it to your own networks:

```bash
./netio.dns-server -resolver -recursion-allow 127.0.0.1,10.0.0.0/8,192.168.0.0/16
```

> Do not run an open resolver on the internet: it will be abused for amplification attacks.

## Zone files

Zones are JSON files named `<zone>.dns` in the zones directory. They can be edited in the web panel,
through the API or directly on disk; changes on disk are picked up automatically.

```json
{
  "zone": "example.com.",
  "serial": 2026121601,
  "ttl_default": 3600,
  "soa": {
    "mname": "ns1.example.com.",
    "rname": "hostmaster.example.com.",
    "refresh": 3600, "retry": 600, "expire": 1209600, "negative_ttl": 300
  },
  "ns": ["ns1.example.com.", "ns2.example.com."],
  "records": [
    {"name": "@",    "type": "A",     "values": ["203.0.113.10"]},
    {"name": "www",  "type": "CNAME", "value": "example.com."},
    {"name": "@",    "type": "MX",    "values": [{"preference": 10, "host": "mail.example.com."}]},
    {"name": "@",    "type": "TXT",   "values": ["v=spf1 mx -all"]},
    {"name": "_sip._tcp", "type": "SRV", "values": [{"priority": 10, "weight": 60, "port": 5060, "target": "sip.example.com."}]},
    {"name": "@",    "type": "CAA",   "values": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]},
    {"name": "*.dev", "type": "A",    "values": ["203.0.113.80"]},
    {"name": "api",  "type": "A", "ttl": 300, "values": ["203.0.113.50"],
     "geo": {"DE": ["198.51.100.50"], "TR": ["198.51.100.60"]}}
  ]
}
```

Rules:
- `@` is the zone apex; relative names are completed with the zone name.
- A name with a CNAME cannot have other records.
- Names may contain letters, digits, `-`, `_` and a leading `*.` wildcard label.
- Raise the `serial` when you edit a file by hand: secondaries and slaves are notified only when it changes.
  The panel and the API raise it for you.
- An invalid file is rejected and the last valid version keeps being served.

**GeoDNS:** a `geo` map overrides the answer for clients from the given countries (ISO 3166 codes).
Configure the MaxMind account ID and license key in **Settings → GeoIP Database** to download the database.

**Reverse zones:** `113.0.203.in-addr.arpa.` serves `203.0.113.0/24`; `0.1.0.0.8.b.d.0.1.0.0.2.ip6.arpa.`
serves `2001:db8:10::/48`. Use **Zones → + Reverse Zone** to create one from a CIDR.

## REST API

All endpoints except login, DDNS updates, version and health checks require a bearer token:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/zones
```

| Area | Endpoints |
|---|---|
| Authentication | `POST /api/auth/login`, `POST /api/auth/refresh`, `GET /api/auth/me`, `PUT /api/profile/password`, `/api/auth/totp/{status,setup,enable,disable}` |
| Zones | `GET/POST /api/zones`, `GET/PUT/DELETE /api/zones/{zone}`, `GET /api/zones/search?q=`, `GET /api/zones/{zone}/export-bind`, `POST /api/zones/import-bind` |
| Records | `GET/POST /api/zones/{zone}/records`, `PUT/DELETE /api/zones/{zone}/records/{idx}` |
| Templates | `GET/POST /api/templates`, `GET/PUT/DELETE /api/templates/{id}` |
| Statistics | `GET /api/stats`, `GET /api/stats/queries`, `GET /api/stats/hourly`, `GET /api/cache/stats`, `DELETE /api/cache` |
| Query logs | `GET /api/logs/days`, `GET /api/logs/{date}`, `GET /api/logs/{date}/export` (CSV) |
| Filtering | `/api/blocklist/*`, `/api/profiles`, `/api/policies` |
| Settings | `/api/settings/{resolver,transfer,forwarder,maxmind,server-status}` |
| Users | `GET/POST /api/users`, `PUT/DELETE /api/users/{id}` |
| DDNS | `GET/POST /api/ddns/update`, `GET/POST /api/ddns/keys`, `DELETE /api/ddns/keys/{id}` |
| System | `GET /api/backup`, `POST /api/restore`, `GET /api/audit`, `/api/webhooks`, `/api/cluster/config`, `GET /api/version`, `GET /api/version/check` |
| Health | `GET /healthz`, `GET /ready`, `GET /metrics` |

The **Help & Docs** page in the panel lists every endpoint with a description in all four languages.

**Dynamic DNS** clients (routers, ddclient…) can update a host with its key:

```bash
curl "http://dns.example.com:8080/api/ddns/update?hostname=home.example.com&myip=198.51.100.7" -u "ddns:<key>"
# or ...&key=<key>
```

**Webhooks** are sent as JSON `POST` requests with the headers `X-Netio-Event` and, when a secret is set,
`X-Netio-Signature: sha256=<hex HMAC-SHA256 of the body>`.

## Clustering

One **master** holds the writable zones; **slaves** pull them and serve them read-only.

```bash
# master
./netio.dns-server -cluster-role master -sync-key 'a-long-random-shared-key'

# slave
./netio.dns-server -cluster-role slave -master-url http://10.0.0.11:8080 \
  -sync-key 'a-long-random-shared-key' -node-id dns2
```

Slaves register with the master, which notifies them after every change; they also poll at
`-sync-interval`. Requests between nodes are authenticated with an HMAC of the shared key. On a slave,
zone changes through the panel or API are refused (HTTP 409). The cluster can also be configured from
**Administration → Cluster**.

For third-party secondaries (BIND, Knot, PowerDNS…) use AXFR with `-axfr-allow` and `-notify` instead.

## Monitoring

- `GET /healthz`: liveness, version and uptime
- `GET /ready`: readiness and number of loaded zones
- `GET /metrics`: Prometheus metrics (`netiodns_requests_total`, `netiodns_blocked_total`,
  `netiodns_queries_by_type`, `netiodns_queries_by_rcode`, cache counters, `netiodns_build_info`…)

## Security notes

- Change the default `admin` password at the first login (the panel enforces it) and enable 2FA in **Profile**.
- Put the panel behind HTTPS (`-https` or a reverse proxy). When you use a proxy, set `-trusted-proxies`
  so that rate limiting and audit logs see the real client address.
- Keep recursion limited to trusted networks (`-recursion-allow`).
- The data directory contains the user database, the JWT secret, DDNS keys and API keys: keep it
  private (files are written with mode `0600`) and include it in your backups.
- Changing a password or removing a user revokes that user's existing tokens. The last administrator
  cannot be deleted or demoted.
- Login attempts are rate limited per client IP.
- The server does not phone home. Outbound connections are made only for features you enable: the
  resolver/forwarder, blocklist and GeoIP downloads, webhooks, cluster sync, NOTIFY, and the
  **Check for Updates** button (GitHub Releases API).

## Data layout

| Path | Contents |
|---|---|
| `dns/<zone>.dns` | Zone files (JSON) |
| `data/users.db` | Users (SQLite) |
| `data/.jwt-secret` | Generated token signing key |
| `data/*.json` | Settings: resolver, transfer, forwarder, blocklist, profiles, policies, cluster, webhooks, DDNS keys, audit log |
| `data/templates/` | Zone templates |
| `data/GeoLite2-Country.mmdb` | GeoIP database (when downloaded) |
| `logs/<YYYY-MM-DD>.log` | Query logs (JSON lines) |

## Development

```bash
make test        # unit tests
make test-race   # with the race detector (needs a C compiler)
make lint        # go vet + gofmt check
make run         # run on :5353 / :8080
```

Project layout:

```
cmd/netio.dns-server/   entry point, flags, wiring
internal/api/           REST API, web panel handlers, backup, DDNS, cluster endpoints
internal/auth/          users (SQLite), JWT, TOTP
internal/blocklist/     blocklists, profiles, client policies
internal/cache/         DNS cache
internal/cluster/       master/slave replication
internal/dnsserver/     DNS handler, resolver, AXFR/NOTIFY, DoH/DoT
internal/forwarder/     upstream forwarder (DoH/DoT/UDP/TCP)
internal/geo/           MaxMind GeoIP
internal/querylog/      statistics and daily log files
internal/zone/          zone model, validation, storage, templates
internal/watch/         zone file watcher
web/                    embedded web panel (vanilla JS, i18n in web/js/i18n.js)
```

To add a language to the panel, add a block to `translations` in `web/js/i18n.js` and register it in
`i18n.langs`.

## License

MIT. See [LICENSE](LICENSE).
