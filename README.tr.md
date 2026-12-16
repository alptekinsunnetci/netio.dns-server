# netio.dns-server

[English](README.md) · **Türkçe**

Go ile yazılmış, yetkili (authoritative) bir DNS sunucusu. Yerleşik web yönetim paneli, GeoDNS,
reklam/izleyici engelleme, aile profilleri, ana/alt düğüm (master/slave) çoğaltma ve isteğe bağlı
özyinelemeli çözümleyici içerir. Harici bağımlılığı olmayan tek bir çalıştırılabilir dosya olarak gelir.

Web paneli **Türkçe, İngilizce, Almanca ve Rusça** kullanılabilir.

![Gösterge paneli](docs/screenshots/dashboard-tr.png)

## İçindekiler

- [Özellikler](#özellikler)
- [Ekran görüntüleri](#ekran-görüntüleri)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Yapılandırma](#yapılandırma)
- [Zone dosyaları](#zone-dosyaları)
- [REST API](#rest-api)
- [Küme (cluster)](#küme-cluster)
- [İzleme](#i̇zleme)
- [Güvenlik notları](#güvenlik-notları)
- [Geliştirme](#geliştirme)

## Özellikler

**DNS**
- UDP/TCP yetkili sunucu: EDNS0 (1232 bayt tampon), UDP kesme (TC) ve TCP'ye geçiş, 0x20 büyük/küçük harf korunumu
- Kayıt türleri: A, AAAA, CNAME, MX, NS, TXT, SRV, PTR, CAA, DNAME, NAPTR, SSHFP, TLSA, URI, AFSDB, RP, HINFO, LOC, DS, DNSKEY ve diğerleri
- Doğru DNS davranışı: joker kayıtlar (RFC 4592), boş ara düğümler (ENT), glue kayıtlı yetki devri,
  CNAME zincirleri, SOA'dan negatif önbellek TTL'i (RFC 2308), ANY için kısa yanıt (RFC 8482),
  255 baytı aşan TXT kayıtlarının bölünmesi
- IPv4 (`in-addr.arpa`) ve IPv6 (`ip6.arpa`) ters zone'lar; CIDR'den ters zone oluşturma sihirbazı ve otomatik PTR
- GeoDNS: MaxMind GeoLite2 Country ile ülkeye göre farklı yanıt
- Zone transferi: AXFR (yalnızca TCP, IP izin listesi) ve ikincil sunuculara DNS NOTIFY
- DNS-over-HTTPS (RFC 8484) ve DNS-over-TLS (RFC 7858)
- İstemci IP'si başına yanıt hız sınırı (RRL)
- İsteğe bağlı özyinelemeli çözümleyici (kök sunuculardan) ve istemci izin listesi; ya da DoH/DoT/UDP/TCP
  üst sunuculara devre kesicili yönlendirici (forwarder)
- Diskteki zone dosyaları değiştiğinde otomatik yeniden yükleme

**Filtreleme**
- Engel listeleri (hosts ve alan adı listesi biçimleri), otomatik güncelleme ve beyaz liste
- Ziyaretçinin dilinde (TR/EN/DE/RU) engelleme sayfası
- Aile profilleri: cihaz bazında kategori filtreleme, zaman çizelgesi, güvenli arama (Google, Bing, YouTube, DuckDuckGo, Yandex)
- Alt ağ bazlı istemci politikaları: `bypass` (atla), `block` (reddet) veya normal filtreleme

**Yönetim**
- Çalıştırılabilir dosyaya gömülü tek sayfa web paneli: koyu/açık tema, mobil görünüm, doğrudan bağlantılar (`#/zone/example.com.`)
- `admin` ve `user` rolleri; kullanıcılar belirli zone'larla sınırlandırılabilir
- JWT oturumları, TOTP iki faktörlü doğrulama, varsayılan hesap için zorunlu şifre değişikliği
- Zone şablonları, BIND zone dosyası içe/dışa aktarma, tüm zone'larda kayıt arama
- Dinamik DNS (DynDNS uyumlu `/api/ddns/update`), ana bilgisayar başına anahtar
- Sorgu günlüğü: canlı görünüm, günlük geçmiş, CSV dışa aktarma ve otomatik saklama süresi
- Yedekleme ve geri yükleme (ZIP: ayarlar, zone'lar ve kullanıcı veritabanı)
- HMAC-SHA256 imzalı webhook'lar, denetim kaydı, Prometheus metrikleri, sağlık uç noktaları
- HMAC ile doğrulanan ana/alt düğüm çoğaltma

## Ekran görüntüleri

| | |
|---|---|
| ![Zone'lar](docs/screenshots/zones-tr.png) | ![Zone ayrıntısı](docs/screenshots/zone-detail-tr.png) |
| **Bölgeler**: ileri ve ters zone'lar | **Zone ayrıntısı**: SOA, NS, kayıtlar, BIND dışa aktarma |
| ![Ayarlar](docs/screenshots/settings-tr.png) | ![Giriş](docs/screenshots/login-tr.png) |
| **Ayarlar**: çözümleyici, zone transferi, yönlendirici… | **Giriş ekranı** |
| ![Sorgu günlüğü](docs/screenshots/querylog.png) | ![Reklam engelleyici](docs/screenshots/blocklist.png) |
| **Sorgu günlüğü** (EN) | **Reklam engelleyici** (EN) |

**Diğer diller:** [English](docs/screenshots/dashboard.png) · [Deutsch](docs/screenshots/dashboard-de.png) ·
[Русский](docs/screenshots/dashboard-ru.png) · **Açık tema:** [zone ayrıntısı](docs/screenshots/zone-detail-light.png) ·
**Mobil:** [gösterge paneli](docs/screenshots/mobile.png)

Ekran görüntülerinde yalnızca dokümantasyon amaçlı alan adları ve adresler kullanılmıştır
(`example.com`, `192.0.2.0/24`, `2001:db8::/32`).

## Hızlı başlangıç

### Hazır derlenmiş sürümler

Linux, Windows ve macOS için çalıştırılabilir dosyaları
[sürümler sayfasından](https://github.com/alptekinsunnetci/netio.dns-server/releases) indirebilirsiniz.

### Kaynaktan derleme

Gereksinim: Go 1.25 veya üstü. C derleyicisi gerekmez; SQLite sürücüsü saf Go'dur.

```bash
git clone https://github.com/alptekinsunnetci/netio.dns-server.git
cd netio.dns-server
make build                     # -> bin/netio.dns-server
# veya
CGO_ENABLED=0 go build -o bin/netio.dns-server ./cmd/netio.dns-server
```

İlk deneme için ayrıcalık gerektirmeyen portlarda çalıştırın:

```bash
./bin/netio.dns-server -listen-udp :5353 -listen-tcp :5353 -http :8080
dig @127.0.0.1 -p 5353 example.com SOA
```

`http://localhost:8080` adresini açıp **admin / admin** ile giriş yapın. Hemen yeni bir şifre
(en az 8 karakter) belirlemeniz istenir.

53 numaralı port Linux'ta root (veya `CAP_NET_BIND_SERVICE`), Windows'ta yönetici yetkisi gerektirir.

Windows örneği:

```powershell
.\bin\netio.dns-server.exe -listen-udp :53 -listen-tcp :53 -http :8080
```

### Docker

```bash
docker compose up -d --build
```

İmaj statik bir ikili dosya derler, ayrıcalıksız bir kullanıcıyla çalışır (53. porta bağlanma yetkisiyle),
tüm verileri `/data` biriminde tutar ve `/healthz` üzerinden sağlık denetimi yapar.

### Linux servisi (systemd)

```bash
make build
sudo bash deploy/install.sh
sudo systemctl start netio.dns-server
```

Kurulum betiği `netio-dns` sistem kullanıcısını ve şu dizinleri oluşturur: `/var/lib/netio.dns-server`
(veri), `/etc/netio.dns-server/zones` (zone'lar), `/var/log/netio.dns-server` (sorgu günlükleri).

## Yapılandırma

Her bayrak bir ortam değişkeniyle de ayarlanabilir. Mevcut kurulumlar çalışmaya devam etsin diye
önceki sürümlerdeki `NETIODNS_` öneki korunmuştur. Örnek için [.env.example](.env.example) dosyasına bakın.

| Bayrak | Ortam değişkeni | Varsayılan | Açıklama |
|---|---|---|---|
| `-listen-udp` | `NETIODNS_LISTEN_UDP` | `:53` | UDP dinleme adresi |
| `-listen-tcp` | `NETIODNS_LISTEN_TCP` | `:53` | TCP dinleme adresi |
| `-http` | `NETIODNS_HTTP` | `:8080` | Web paneli ve REST API |
| `-https` | `NETIODNS_HTTPS` | | HTTPS dinleyicisi (`-tls-cert`/`-tls-key` gerekir) |
| `-tls-cert`, `-tls-key` | `NETIODNS_TLS_CERT`, `NETIODNS_TLS_KEY` | | HTTPS, DoH ve DoT sertifikası |
| `-doh` | `NETIODNS_DOH` | | DNS-over-HTTPS adresi, ör. `:443` (yol: `/dns-query`) |
| `-dot` | `NETIODNS_DOT` | | DNS-over-TLS adresi, ör. `:853` |
| `-zones-dir` | `NETIODNS_ZONES_DIR` | `./dns` | Zone dosyaları (`<zone>.dns`) |
| `-data-dir` | `NETIODNS_DATA_DIR` | `./data` | Kullanıcılar, ayarlar, engel listeleri, şablonlar |
| `-log-dir` | `NETIODNS_LOG_DIR` | `./logs` | Günlük sorgu kayıtları (boş = dosyaya yazma) |
| `-log-retention-days` | `NETIODNS_LOG_RETENTION_DAYS` | `30` | N günden eski sorgu kayıtlarını sil (0 = sakla) |
| `-log-level` | `NETIODNS_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `-cache-size` | `NETIODNS_CACHE_SIZE` | `100000` | Çözümleyici önbellek kapasitesi |
| `-resolver` | `NETIODNS_RESOLVER` | `false` | Yerel zone'lar dışındaki adları özyinelemeli çöz |
| `-recursion-allow` | `NETIODNS_RECURSION_ALLOW` | | Özyinelemeye izinli IP/CIDR'ler (boş = herkes; loopback her zaman izinli) |
| `-axfr-allow` | `NETIODNS_AXFR_ALLOW` | | Zone transferine izinli IP/CIDR'ler |
| `-notify` | `NETIODNS_NOTIFY` | | NOTIFY gönderilecek ikincil sunucular (`ip[:port]`) |
| `-dns-rrl` | `NETIODNS_RRL` | `0` | İstemci IP'si başına saniyedeki yanıt sayısı (0 = kapalı) |
| `-geoip-db` | `NETIODNS_GEOIP_DB` | | GeoLite2 Country veritabanı (Ayarlar'dan da indirilebilir) |
| `-metrics` | `NETIODNS_METRICS` | `:9090` | Ayrı Prometheus dinleyicisi (boş = yalnızca HTTP portunda `/metrics`) |
| `-jwt-secret` | `NETIODNS_JWT_SECRET` | | Token imzalama anahtarı (boşsa `data/.jwt-secret` içine üretilir) |
| `-cors-origin` | `NETIODNS_CORS_ORIGIN` | `*` | API için izinli CORS kaynağı |
| `-trusted-proxies` | `NETIODNS_TRUSTED_PROXIES` | | `X-Forwarded-For` başlığına güvenilen ters vekil sunucular |
| `-cluster-role` | `NETIODNS_CLUSTER_ROLE` | `standalone` | `standalone`, `master` veya `slave` |
| `-master-url` | `NETIODNS_MASTER_URL` | | Ana düğüm adresi (alt düğümler için) |
| `-sync-key` | `NETIODNS_SYNC_KEY` | | Paylaşılan küme anahtarı (en az 16 karakter) |
| `-sync-interval` | `NETIODNS_SYNC_INTERVAL` | `30s` | Alt düğüm yoklama aralığı |
| `-node-id` | `NETIODNS_NODE_ID` | ana bilgisayar adı | Küme görünümünde düğüm adı |
| `-advertise-url` | `NETIODNS_ADVERTISE_URL` | | Ana düğümün bu alt düğüme ulaşacağı adres |
| `-version` | | | Sürümü yazdır ve çık |

Web panelinden değiştirilen ayarlar (çözümleyici, zone transferi, yönlendirici, engel listeleri, küme…)
veri dizininde JSON dosyalarında saklanır ve yeniden başlatmadan sonra da geçerlidir. Açıkça verilen
bir bayrak kayıtlı değerin önüne geçer.

### Özyineleme

Sunucu varsayılan olarak yalnızca yetkili sunucu gibi davranır: kendi zone'ları dışındaki adlara
`REFUSED` döner. Başka adları da yanıtlamak için çözümleyiciyi (`-resolver` veya
**Ayarlar → Özyinelemeli Çözümleyici**) ya da yönlendiriciyi açın ve erişimi kendi ağlarınızla sınırlayın:

```bash
./netio.dns-server -resolver -recursion-allow 127.0.0.1,10.0.0.0/8,192.168.0.0/16
```

> İnternete açık bir çözümleyici çalıştırmayın; DNS yükseltme (amplification) saldırılarında kötüye kullanılır.

## Zone dosyaları

Zone'lar, zone dizininde `<zone>.dns` adlı JSON dosyalarıdır. Web panelinden, API üzerinden ya da
doğrudan diskte düzenlenebilir; diskteki değişiklikler otomatik olarak algılanır.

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

Kurallar:
- `@` zone tepesini (apex) gösterir; göreli adlar zone adıyla tamamlanır.
- CNAME bulunan bir adda başka kayıt olamaz.
- Adlarda harf, rakam, `-`, `_` ve baştaki `*.` joker etiketi kullanılabilir.
- Dosyayı elle düzenlediğinizde `serial` değerini artırın: ikincil sunucular ve alt düğümler yalnızca
  seri değiştiğinde bilgilendirilir. Panel ve API seriyi kendisi artırır.
- Geçersiz bir dosya reddedilir ve son geçerli sürüm sunulmaya devam eder.

**GeoDNS:** `geo` alanı, belirtilen ülkelerden (ISO 3166 kodları) gelen istemcilere farklı yanıt verir.
Veritabanını indirmek için **Ayarlar → GeoIP Veritabanı** bölümüne MaxMind hesap kimliğinizi ve lisans anahtarınızı girin.

**Ters zone'lar:** `113.0.203.in-addr.arpa.` `203.0.113.0/24` bloğunu, `0.1.0.0.8.b.d.0.1.0.0.2.ip6.arpa.`
ise `2001:db8:10::/48` bloğunu sunar. CIDR'den oluşturmak için **Bölgeler → + Ters Bölge** düğmesini kullanın.

## REST API

Giriş, DDNS güncelleme, sürüm ve sağlık uç noktaları dışındaki tüm istekler bir bearer token gerektirir:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<şifre>"}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/zones
```

| Alan | Uç noktalar |
|---|---|
| Kimlik doğrulama | `POST /api/auth/login`, `POST /api/auth/refresh`, `GET /api/auth/me`, `PUT /api/profile/password`, `/api/auth/totp/{status,setup,enable,disable}` |
| Zone'lar | `GET/POST /api/zones`, `GET/PUT/DELETE /api/zones/{zone}`, `GET /api/zones/search?q=`, `GET /api/zones/{zone}/export-bind`, `POST /api/zones/import-bind` |
| Kayıtlar | `GET/POST /api/zones/{zone}/records`, `PUT/DELETE /api/zones/{zone}/records/{idx}` |
| Şablonlar | `GET/POST /api/templates`, `GET/PUT/DELETE /api/templates/{id}` |
| İstatistikler | `GET /api/stats`, `GET /api/stats/queries`, `GET /api/stats/hourly`, `GET /api/cache/stats`, `DELETE /api/cache` |
| Sorgu günlükleri | `GET /api/logs/days`, `GET /api/logs/{date}`, `GET /api/logs/{date}/export` (CSV) |
| Filtreleme | `/api/blocklist/*`, `/api/profiles`, `/api/policies` |
| Ayarlar | `/api/settings/{resolver,transfer,forwarder,maxmind,server-status}` |
| Kullanıcılar | `GET/POST /api/users`, `PUT/DELETE /api/users/{id}` |
| DDNS | `GET/POST /api/ddns/update`, `GET/POST /api/ddns/keys`, `DELETE /api/ddns/keys/{id}` |
| Sistem | `GET /api/backup`, `POST /api/restore`, `GET /api/audit`, `/api/webhooks`, `/api/cluster/config`, `GET /api/version`, `GET /api/version/check` |
| Sağlık | `GET /healthz`, `GET /ready`, `GET /metrics` |

Paneldeki **Yardım & Belgeler** sayfası tüm uç noktaları dört dilde açıklamalarıyla listeler.

**Dinamik DNS** istemcileri (modemler, ddclient…) bir ana bilgisayarı anahtarıyla güncelleyebilir:

```bash
curl "http://dns.example.com:8080/api/ddns/update?hostname=home.example.com&myip=198.51.100.7" -u "ddns:<anahtar>"
# veya ...&key=<anahtar>
```

**Webhook'lar** JSON `POST` isteği olarak gönderilir; `X-Netio-Event` başlığını ve bir gizli anahtar
tanımlıysa `X-Netio-Signature: sha256=<gövdenin HMAC-SHA256 değeri (hex)>` başlığını taşır.

## Küme (cluster)

Yazılabilir zone'lar bir **ana düğümde** (master) tutulur; **alt düğümler** (slave) bunları çekip salt okunur olarak sunar.

```bash
# ana düğüm
./netio.dns-server -cluster-role master -sync-key 'uzun-rastgele-ortak-anahtar'

# alt düğüm
./netio.dns-server -cluster-role slave -master-url http://10.0.0.11:8080 \
  -sync-key 'uzun-rastgele-ortak-anahtar' -node-id dns2
```

Alt düğümler ana düğüme kaydolur; ana düğüm her değişiklikten sonra onları bilgilendirir, ayrıca
alt düğümler `-sync-interval` aralığıyla yoklama yapar. Düğümler arası istekler ortak anahtarın HMAC'i
ile doğrulanır. Alt düğümde panel veya API üzerinden zone değişikliği reddedilir (HTTP 409). Küme
**Yönetim → Küme** sayfasından da yapılandırılabilir.

Üçüncü taraf ikincil sunucular (BIND, Knot, PowerDNS…) için bunun yerine `-axfr-allow` ve `-notify` ile AXFR kullanın.

## İzleme

- `GET /healthz`: canlılık, sürüm ve çalışma süresi
- `GET /ready`: hazır olma durumu ve yüklü zone sayısı
- `GET /metrics`: Prometheus metrikleri (`netiodns_requests_total`, `netiodns_blocked_total`,
  `netiodns_queries_by_type`, `netiodns_queries_by_rcode`, önbellek sayaçları, `netiodns_build_info`…)

## Güvenlik notları

- Varsayılan `admin` şifresini ilk girişte değiştirin (panel bunu zorunlu tutar) ve **Profil** sayfasından 2FA'yı açın.
- Paneli HTTPS arkasında yayınlayın (`-https` veya ters vekil). Ters vekil kullanıyorsanız hız sınırlama
  ve denetim kayıtları gerçek istemci adresini görsün diye `-trusted-proxies` ayarlayın.
- Özyinelemeyi güvendiğiniz ağlarla sınırlayın (`-recursion-allow`).
- Veri dizini kullanıcı veritabanını, JWT anahtarını, DDNS ve API anahtarlarını içerir: erişimi kısıtlı
  tutun (dosyalar `0600` izniyle yazılır) ve yedeklerinize dahil edin.
- Şifre değiştirmek veya kullanıcıyı silmek o kullanıcının mevcut token'larını geçersiz kılar. Son yönetici
  silinemez ve rolü düşürülemez.
- Giriş denemeleri istemci IP'si başına sınırlandırılır.
- Sunucu kendiliğinden dışarıya bağlanmaz. Dış bağlantılar yalnızca açtığınız özellikler için yapılır:
  çözümleyici/yönlendirici, engel listesi ve GeoIP indirmeleri, webhook'lar, küme senkronizasyonu, NOTIFY
  ve **Güncellemeleri Kontrol Et** düğmesi (GitHub Releases API).

## Veri yerleşimi

| Yol | İçerik |
|---|---|
| `dns/<zone>.dns` | Zone dosyaları (JSON) |
| `data/users.db` | Kullanıcılar (SQLite) |
| `data/.jwt-secret` | Üretilen token imzalama anahtarı |
| `data/*.json` | Ayarlar: çözümleyici, transfer, yönlendirici, engel listesi, profiller, politikalar, küme, webhook'lar, DDNS anahtarları, denetim kaydı |
| `data/templates/` | Zone şablonları |
| `data/GeoLite2-Country.mmdb` | GeoIP veritabanı (indirildiyse) |
| `logs/<YYYY-AA-GG>.log` | Sorgu günlükleri (JSON satırları) |

## Geliştirme

```bash
make test        # birim testleri
make test-race   # yarış dedektörüyle (C derleyicisi gerekir)
make lint        # go vet + gofmt denetimi
make run         # :5353 / :8080 üzerinde çalıştır
```

Proje yapısı:

```
cmd/netio.dns-server/   giriş noktası, bayraklar
internal/api/           REST API, panel işleyicileri, yedekleme, DDNS, küme uç noktaları
internal/auth/          kullanıcılar (SQLite), JWT, TOTP
internal/blocklist/     engel listeleri, profiller, istemci politikaları
internal/cache/         DNS önbelleği
internal/cluster/       ana/alt düğüm çoğaltma
internal/dnsserver/     DNS işleyici, çözümleyici, AXFR/NOTIFY, DoH/DoT
internal/forwarder/     üst sunucu yönlendirici (DoH/DoT/UDP/TCP)
internal/geo/           MaxMind GeoIP
internal/querylog/      istatistikler ve günlük dosyaları
internal/zone/          zone modeli, doğrulama, depolama, şablonlar
internal/watch/         zone dosyası izleyici
web/                    gömülü web paneli (saf JS, çeviriler web/js/i18n.js içinde)
```

Panele yeni bir dil eklemek için `web/js/i18n.js` dosyasındaki `translations` nesnesine bir blok ekleyin
ve dili `i18n.langs` içine kaydedin.

## Lisans

MIT. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
