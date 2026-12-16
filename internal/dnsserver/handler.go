package dnsserver

import (
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"netio.dns-server/internal/blocklist"
	"netio.dns-server/internal/buildinfo"
	"netio.dns-server/internal/cache"
	"netio.dns-server/internal/forwarder"
	"netio.dns-server/internal/geo"
	"netio.dns-server/internal/querylog"
	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

// maxUDPSize is the largest UDP payload this server advertises and sends
// (DNS flag day 2020 recommendation).
const maxUDPSize = 1232

type Resolver struct {
	Logger      *slog.Logger
	Zones       *zone.Store
	Cache       *cache.RRCaches[*dns.Msg]
	RootServers []string
	Geo         *geo.GeoResolver
	QueryLog    *querylog.Logger
	Blocklist   *blocklist.Engine
	Forwarder   *forwarder.Forwarder
	RRL         *RRL
	Policies    *blocklist.PolicyManager
	Profiles    *blocklist.ProfileManager

	recursion    atomic.Bool
	recursionACL atomic.Pointer[[]*net.IPNet]
	transferACL  atomic.Pointer[[]*net.IPNet]
	notifyTo     atomic.Pointer[[]string]
	deleg        *delegationCache
	// exchange performs a single upstream DNS exchange; replaceable in tests.
	exchange func(m *dns.Msg, server string, tcp bool) (*dns.Msg, error)
}

func NewResolver(l *slog.Logger, zs *zone.Store, c *cache.RRCaches[*dns.Msg]) *Resolver {
	r := &Resolver{Logger: l, Zones: zs, Cache: c, deleg: newDelegationCache(20000)}
	r.exchange = defaultExchange
	return r
}

// SetRecursion enables or disables the built-in iterative resolver.
func (r *Resolver) SetRecursion(enabled bool) { r.recursion.Store(enabled) }

// RecursionEnabled reports whether the built-in iterative resolver is enabled.
func (r *Resolver) RecursionEnabled() bool { return r.recursion.Load() }

// SetRecursionACL restricts recursive service to the given networks (CIDR or
// plain IP). An empty list allows every client. Invalid entries are returned.
func (r *Resolver) SetRecursionACL(entries []string) []string {
	nets, bad := ParseNetList(entries)
	r.recursionACL.Store(&nets)
	return bad
}

// SetTransferACL sets which clients may request AXFR. Empty = nobody.
func (r *Resolver) SetTransferACL(entries []string) []string {
	nets, bad := ParseNetList(entries)
	r.transferACL.Store(&nets)
	return bad
}

// SetNotifyTargets sets the secondaries that receive DNS NOTIFY on zone changes.
func (r *Resolver) SetNotifyTargets(targets []string) {
	cp := make([]string, 0, len(targets))
	for _, t := range targets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		norm, err := NormalizeNotifyTarget(t)
		if err != nil {
			if r.Logger != nil {
				r.Logger.Warn("ignoring invalid NOTIFY target", "target", t, "err", err)
			}
			continue
		}
		cp = append(cp, norm)
	}
	r.notifyTo.Store(&cp)
}

// NormalizeNotifyTarget validates "ip" or "ip:port" / "[ipv6]:port" and
// returns it in host:port form (default port 53).
func NormalizeNotifyTarget(t string) (string, error) {
	t = strings.TrimSpace(t)
	host, port := t, "53"
	if h, p, err := net.SplitHostPort(t); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) == nil {
		return "", fmt.Errorf("invalid NOTIFY target %q: must be an IP address, optionally with :port", t)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port in NOTIFY target %q", t)
	}
	return net.JoinHostPort(host, port), nil
}

// ParseNetList parses CIDRs and single IPs.
func ParseNetList(entries []string) (nets []*net.IPNet, bad []string) {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		cidr := e
		if !strings.Contains(e, "/") {
			if ip := net.ParseIP(e); ip != nil {
				if ip.To4() != nil {
					cidr += "/32"
				} else {
					cidr += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			bad = append(bad, e)
			continue
		}
		nets = append(nets, n)
	}
	return nets, bad
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// canRecurse reports whether any recursive backend (forwarder or iterative) is on.
func (r *Resolver) canRecurse() bool {
	return r.RecursionEnabled() || (r.Forwarder != nil && r.Forwarder.Enabled())
}

// recursionAllowed reports whether clientIP may use recursive service.
func (r *Resolver) recursionAllowed(clientIP net.IP) bool {
	if !r.canRecurse() {
		return false
	}
	acl := r.recursionACL.Load()
	if acl == nil || len(*acl) == 0 {
		return true
	}
	if clientIP == nil || clientIP.IsLoopback() {
		return true
	}
	return inNets(clientIP, *acl)
}

// safeSearchCNAMEs maps domains to their safe-search equivalents.
var safeSearchCNAMEs = func() map[string]string {
	m := map[string]string{
		"www.bing.com":             "strict.bing.com.",
		"bing.com":                 "strict.bing.com.",
		"www.youtube.com":          "restrict.youtube.com.",
		"m.youtube.com":            "restrict.youtube.com.",
		"youtube.com":              "restrict.youtube.com.",
		"youtubei.googleapis.com":  "restrict.youtube.com.",
		"youtube.googleapis.com":   "restrict.youtube.com.",
		"www.youtube-nocookie.com": "restrict.youtube.com.",
		"duckduckgo.com":           "safe.duckduckgo.com.",
		"www.duckduckgo.com":       "safe.duckduckgo.com.",
		"start.duckduckgo.com":     "safe.duckduckgo.com.",
		"yandex.com":               "familysearch.yandex.ru.",
		"www.yandex.com":           "familysearch.yandex.ru.",
		"yandex.ru":                "familysearch.yandex.ru.",
		"www.yandex.ru":            "familysearch.yandex.ru.",
		"yandex.com.tr":            "familysearch.yandex.ru.",
		"www.yandex.com.tr":        "familysearch.yandex.ru.",
		"pixabay.com":              "safesearch.pixabay.com.",
		"www.pixabay.com":          "safesearch.pixabay.com.",
	}
	for _, tld := range []string{
		"com", "com.tr", "co.uk", "de", "fr", "ru", "az", "nl", "it", "es", "at", "ch",
		"be", "pl", "com.au", "ca", "co.in", "com.br", "co.jp", "com.ua", "kz", "by",
	} {
		m["www.google."+tld] = "forcesafesearch.google.com."
		m["google."+tld] = "forcesafesearch.google.com."
	}
	return m
}()

func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	defer func() {
		if rv := recover(); rv != nil {
			r.Logger.Error("DNS handler panic", "err", rv)
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
		}
	}()
	start := time.Now()
	clientIP := extractClientIP(w.RemoteAddr())

	if req.Response {
		return // never answer responses
	}
	if req.Opcode == dns.OpcodeNotify {
		r.handleIncomingNotify(w, req)
		return
	}
	if req.Opcode != dns.OpcodeQuery {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNotImplemented)
		r.reply(w, req, m)
		return
	}
	if len(req.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}
	if opt := req.IsEdns0(); opt != nil && opt.Version() != 0 {
		m := new(dns.Msg)
		m.SetReply(req)
		m.SetEdns0(maxUDPSize, false)
		m.Rcode = dns.RcodeBadVers
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	qname := dns.Fqdn(q.Name)
	qtype := q.Qtype

	// Version banner: version.bind. / version.server. CH TXT
	if q.Qclass == dns.ClassCHAOS {
		m := new(dns.Msg)
		m.SetReply(req)
		lower := strings.ToLower(qname)
		if qtype == dns.TypeTXT && (lower == "version.bind." || lower == "version.server.") {
			m.Authoritative = true
			txt := &dns.TXT{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{buildinfo.Name + " " + buildinfo.Version}}
			m.Answer = append(m.Answer, txt)
		} else {
			m.Rcode = dns.RcodeRefused
		}
		r.reply(w, req, m)
		return
	}

	// DNS Response Rate Limiting
	if r.RRL != nil && !r.RRL.Allow(w.RemoteAddr()) {
		_ = w.WriteMsg(RateLimitedMsg(req))
		return
	}

	if qtype == dns.TypeAXFR || qtype == dns.TypeIXFR {
		r.handleTransfer(w, req, clientIP, start)
		return
	}

	// Client-based policy check
	var profileID string
	bypass := false
	if r.Policies != nil && clientIP != nil {
		action, _ := r.Policies.GetAction(clientIP)
		switch action {
		case blocklist.PolicyBypass:
			bypass = true
		case blocklist.PolicyBlock:
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeRefused)
			r.reply(w, req, m)
			r.logQuery(clientIP, qname, qtype, dns.RcodeRefused, 0, "", start, true, "")
			return
		}
	}

	if !bypass {
		// Family profile check — schedule + safe search + category filtering
		if r.Profiles != nil && clientIP != nil {
			if prof := r.Profiles.GetProfileForIP(clientIP); prof != nil {
				profileID = prof.ID
				if !blocklist.IsInSchedule(prof) {
					m := new(dns.Msg)
					m.SetRcode(req, dns.RcodeRefused)
					r.reply(w, req, m)
					r.logQuery(clientIP, qname, qtype, dns.RcodeRefused, 0, "", start, true, profileID)
					return
				}
				if prof.SafeSearch && (qtype == dns.TypeA || qtype == dns.TypeAAAA) {
					domain := strings.ToLower(strings.TrimSuffix(qname, "."))
					if target, ok := safeSearchCNAMEs[domain]; ok {
						m := r.safeSearchReply(req, qname, qtype, target, clientIP)
						r.reply(w, req, m)
						r.logQuery(clientIP, qname, qtype, m.Rcode, len(m.Answer), "", start, false, profileID)
						return
					}
				}
				if r.Blocklist != nil {
					catSet, blacklist, whitelist := r.Profiles.GetParsedSets(prof.ID)
					if len(catSet) > 0 || len(blacklist) > 0 {
						if blocked, _ := r.Blocklist.IsBlockedByCategories(qname, catSet, blacklist, whitelist); blocked {
							m := r.blockedReply(req, qname, qtype)
							r.reply(w, req, m)
							r.logQuery(clientIP, qname, qtype, m.Rcode, len(m.Answer), "", start, true, profileID)
							return
						}
					}
				}
			}
		}

		// Global blocklist
		if r.Blocklist != nil {
			if blocked, _ := r.Blocklist.IsBlocked(qname); blocked {
				m := r.blockedReply(req, qname, qtype)
				r.reply(w, req, m)
				r.logQuery(clientIP, qname, qtype, m.Rcode, len(m.Answer), "", start, true, profileID)
				return
			}
		}
	}

	// Authoritative data
	if zi, _ := r.Zones.GetZoneForName(qname); zi != nil {
		m := r.answerAuthoritative(req, zi, qname, qtype, clientIP)
		r.reply(w, req, m)
		r.logQuery(clientIP, qname, qtype, m.Rcode, len(m.Answer), zi.ZoneFQDN, start, false, profileID)
		return
	}

	// Not authoritative: recurse or refuse (never claim NXDOMAIN for foreign names).
	if !req.RecursionDesired || !r.recursionAllowed(clientIP) {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		m.RecursionAvailable = r.recursionAllowed(clientIP)
		r.reply(w, req, m)
		r.logQuery(clientIP, qname, qtype, dns.RcodeRefused, 0, "", start, false, profileID)
		return
	}

	doBit := false
	if opt := req.IsEdns0(); opt != nil {
		doBit = opt.Do()
	}
	res, err := r.resolveRecursive(qname, qtype, doBit, clientIP)
	var m *dns.Msg
	if err != nil || res == nil {
		m = new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		m.RecursionAvailable = true
		r.Logger.Debug("recursive resolution failed", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
	} else {
		m = adaptReply(req, res)
		if !doBit {
			m.Answer = stripDNSSECRRs(m.Answer)
			m.Ns = stripDNSSECRRs(m.Ns)
			m.Extra = stripDNSSECRRs(m.Extra)
		}
	}
	r.reply(w, req, m)
	r.logQuery(clientIP, qname, qtype, m.Rcode, len(m.Answer), "", start, false, profileID)
}

// reply finalises a response (EDNS0 echo, UDP truncation) and writes it.
func (r *Resolver) reply(w dns.ResponseWriter, req, m *dns.Msg) {
	// Drop any OPT record coming from upstream; we add our own below.
	if len(m.Extra) > 0 {
		extra := make([]dns.RR, 0, len(m.Extra))
		for _, rr := range m.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		m.Extra = extra
	}
	size := dns.MinMsgSize
	if opt := req.IsEdns0(); opt != nil {
		size = int(opt.UDPSize())
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
		if size > maxUDPSize {
			size = maxUDPSize
		}
		m.SetEdns0(maxUDPSize, opt.Do())
	}
	if isUDP(w) {
		m.Truncate(size)
	} else {
		m.Compress = true
	}
	if err := w.WriteMsg(m); err != nil {
		r.Logger.Debug("dns write failed", "err", err)
	}
}

func isUDP(w dns.ResponseWriter) bool {
	if a := w.RemoteAddr(); a != nil {
		_, ok := a.(*net.UDPAddr)
		return ok
	}
	return false
}

// adaptReply turns a cached or upstream response into a reply for req.
func adaptReply(req, res *dns.Msg) *dns.Msg {
	m := res.Copy()
	m.Id = req.Id
	m.Response = true
	m.Opcode = req.Opcode
	m.RecursionDesired = req.RecursionDesired
	m.RecursionAvailable = true
	m.CheckingDisabled = req.CheckingDisabled
	m.Authoritative = false
	m.Question = []dns.Question{req.Question[0]}
	return m
}

func (r *Resolver) blockedReply(req *dns.Msg, qname string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	bp := ""
	if r.Blocklist != nil {
		bp = r.Blocklist.BlockPageIP()
	}
	bpIP := net.ParseIP(strings.TrimSpace(bp))
	switch qtype {
	case dns.TypeA:
		ip := net.IPv4zero.To4()
		if bpIP != nil && bpIP.To4() != nil {
			ip = bpIP.To4()
		}
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip})
	case dns.TypeAAAA:
		ip := net.IPv6zero
		if bpIP != nil && bpIP.To4() == nil {
			ip = bpIP
		}
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: ip})
	default:
		m.Rcode = dns.RcodeNameError
	}
	return m
}

func (r *Resolver) safeSearchReply(req *dns.Msg, qname string, qtype uint16, target string, clientIP net.IP) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target})
	// Stub resolvers expect the full chain, so resolve the target as well.
	if r.canRecurse() {
		if res, err := r.resolveRecursive(target, qtype, false, clientIP); err == nil && res != nil {
			m.Answer = append(m.Answer, res.Answer...)
			if res.Rcode != dns.RcodeSuccess {
				m.Rcode = res.Rcode
			}
		}
	}
	return m
}

// answerAuthoritative builds the response for a name inside one of our zones.
func (r *Resolver) answerAuthoritative(req *dns.Msg, zi *zone.ZoneIndex, qname string, qtype uint16, clientIP net.IP) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = r.recursionAllowed(clientIP)
	name := strings.ToLower(qname)

	// Delegated sub-zone: send a referral (DS lives in the parent, so answer it here).
	if cut := zi.FindCut(name); cut != "" && !(qtype == dns.TypeDS && name == cut) {
		m.Authoritative = false
		ns := toRR(cut, zi.ByName[cut][zone.TypeNS])
		m.Ns = append(m.Ns, ns...)
		m.Extra = append(m.Extra, r.addAdditionals(zi, ns)...)
		return m
	}

	switch qtype {
	case dns.TypeSOA:
		if name == zi.ZoneFQDN {
			m.Answer = append(m.Answer, r.makeSOA(zi))
			return m
		}
	case dns.TypeANY:
		// RFC 8482: answer ANY with a minimal synthesized HINFO record.
		if _, _, exists := resolveOwner(zi, name); exists {
			m.Answer = append(m.Answer, &dns.HINFO{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: zi.TTLDef}, Cpu: "RFC8482"})
			return m
		}
		m.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, r.makeSOA(zi))
		return m
	}

	ans, addl, rcode, chased := r.lookupWithGeo(zi, name, qtype, clientIP)
	m.Rcode = rcode
	// Answers carry the owner name exactly as the client asked for the first RR set.
	for _, rr := range ans {
		if strings.EqualFold(rr.Header().Name, qname) {
			rr.Header().Name = qname
		}
	}
	m.Answer = ans
	m.Extra = append(m.Extra, addl...)

	// CNAME chain leaving the zone: complete it for recursive clients.
	if chased != "" && rcode == dns.RcodeSuccess && req.RecursionDesired && r.recursionAllowed(clientIP) {
		doBit := false
		if opt := req.IsEdns0(); opt != nil {
			doBit = opt.Do()
		}
		if res, err := r.resolveRecursive(chased, qtype, doBit, clientIP); err == nil && res != nil {
			m.Answer = append(m.Answer, res.Answer...)
			if res.Rcode != dns.RcodeSuccess {
				m.Rcode = res.Rcode
			}
		}
	}

	if len(m.Answer) == 0 || m.Rcode == dns.RcodeNameError {
		// NXDOMAIN or NODATA: SOA in authority (RFC 2308).
		m.Ns = append(m.Ns, r.makeSOA(zi))
	}
	return m
}

func extractClientIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	}
	host, _, _ := net.SplitHostPort(addr.String())
	return net.ParseIP(host)
}

func (r *Resolver) logQuery(clientIP net.IP, qname string, qtype uint16, rcode int, answerCount int, zoneFQDN string, start time.Time, blocked bool, profileID string) {
	if r.QueryLog == nil {
		return
	}
	ipStr := ""
	if clientIP != nil {
		ipStr = clientIP.String()
	}
	typ := dns.TypeToString[qtype]
	if typ == "" {
		typ = "TYPE" + strconv.Itoa(int(qtype))
	}
	r.QueryLog.Add(querylog.Entry{
		Timestamp:   start,
		ClientIP:    ipStr,
		Domain:      qname,
		Type:        typ,
		Rcode:       dns.RcodeToString[rcode],
		AnswerCount: answerCount,
		DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		Zone:        zoneFQDN,
		Blocked:     blocked,
		ProfileID:   profileID,
	})
}

// stripDNSSECRRs removes DNSSEC signature/proof records (RRSIG, NSEC, NSEC3,
// NSEC3PARAM) when the client did not set the DO bit. DNSKEY and DS stay, as
// they are ordinary answers when explicitly queried.
func stripDNSSECRRs(rrs []dns.RR) []dns.RR {
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
			continue
		default:
			out = append(out, rr)
		}
	}
	return out
}

// resolveOwner finds where the data for name lives, following RFC 4592: an
// existing name (or empty non-terminal) is used as-is; otherwise the wildcard
// at the closest encloser is the source of synthesis. It returns the record
// types, the owner name the data is stored under and whether the name exists
// (directly, as an empty non-terminal or via a wildcard).
func resolveOwner(zi *zone.ZoneIndex, name string) (map[zone.RRType]*zone.RRSet, string, bool) {
	if m, ok := zi.ByName[name]; ok {
		return m, name, true
	}
	if zi.NameExists(name) {
		return nil, name, true // empty non-terminal: NODATA, never wildcard
	}
	ce := name
	for ce != zi.ZoneFQDN {
		i := strings.IndexByte(ce, '.')
		if i < 0 || i == len(ce)-1 {
			return nil, "", false
		}
		ce = ce[i+1:]
		if zi.NameExists(ce) {
			break
		}
	}
	wc := "*." + ce
	if m, ok := zi.ByName[wc]; ok {
		return m, wc, true
	}
	return nil, "", false
}

// lookupWithGeo resolves name/qtype inside zi, applying GeoDNS overrides.
// chased is set to the out-of-zone target when the CNAME chain leaves the zone.
func (r *Resolver) lookupWithGeo(zi *zone.ZoneIndex, name string, qtype uint16, clientIP net.IP) (ans, addl []dns.RR, rcode int, chased string) {
	country := ""
	if r.Geo != nil && len(zi.GeoByName) > 0 && clientIP != nil && r.Geo.Enabled() {
		country = r.Geo.CountryCode(clientIP)
	}
	rt := toRRType(qtype)
	cur := name
	visited := map[string]bool{}
	for hop := 0; hop < 10; hop++ {
		if hop > 0 {
			if cur != zi.ZoneFQDN && !strings.HasSuffix(cur, "."+zi.ZoneFQDN) {
				return ans, addl, dns.RcodeSuccess, cur // chain left the zone
			}
			if zi.FindCut(cur) != "" {
				return ans, addl, dns.RcodeSuccess, "" // chain enters a delegated sub-zone
			}
		}
		if visited[cur] {
			return nil, nil, dns.RcodeServerFailure, "" // CNAME loop
		}
		visited[cur] = true

		types, owner, exists := resolveOwner(zi, cur)
		if !exists {
			// RFC 6604: the rcode reflects the last name in the chain.
			return ans, addl, dns.RcodeNameError, ""
		}
		if rt != "" {
			if set := r.geoOverride(zi, owner, rt, country); set != nil {
				rrs := toRR(cur, set)
				ans = append(ans, rrs...)
				addl = append(addl, r.addAdditionals(zi, rrs)...)
				return ans, addl, dns.RcodeSuccess, ""
			}
			if set, ok := types[rt]; ok {
				rrs := toRR(cur, set)
				ans = append(ans, rrs...)
				addl = append(addl, r.addAdditionals(zi, rrs)...)
				return ans, addl, dns.RcodeSuccess, ""
			}
		}
		if set, ok := types[zone.TypeCNAME]; ok && qtype != dns.TypeCNAME {
			ans = append(ans, toRR(cur, set)...)
			cur = strings.ToLower(dns.Fqdn(set.CNAME))
			continue
		}
		return ans, addl, dns.RcodeSuccess, "" // NODATA
	}
	return nil, nil, dns.RcodeServerFailure, ""
}

func (r *Resolver) geoOverride(zi *zone.ZoneIndex, owner string, rt zone.RRType, country string) *zone.RRSet {
	if len(zi.GeoByName) == 0 || r.Geo == nil || !r.Geo.Enabled() {
		return nil
	}
	cm := zi.GeoByName[owner][rt]
	if cm == nil {
		return nil
	}
	if country != "" {
		if set, ok := cm[country]; ok {
			return set
		}
	}
	if set, ok := cm["DEFAULT"]; ok {
		return set
	}
	return nil
}

func (r *Resolver) addAdditionals(zi *zone.ZoneIndex, answers []dns.RR) []dns.RR {
	var extra []dns.RR
	seen := map[string]bool{}
	add := func(host string) {
		host = strings.ToLower(dns.Fqdn(host))
		if seen[host] {
			return
		}
		seen[host] = true
		extra = append(extra, r.lookupAorAAAA(zi, host)...)
	}
	for _, rr := range answers {
		switch x := rr.(type) {
		case *dns.MX:
			add(x.Mx)
		case *dns.NS:
			add(x.Ns)
		case *dns.SRV:
			add(x.Target)
		}
	}
	return extra
}

func (r *Resolver) lookupAorAAAA(zi *zone.ZoneIndex, name string) []dns.RR {
	var out []dns.RR
	if m := zi.ByName[name]; m != nil {
		if rr, ok := m[zone.TypeA]; ok {
			out = append(out, toRR(name, rr)...)
		}
		if rr, ok := m[zone.TypeAAAA]; ok {
			out = append(out, toRR(name, rr)...)
		}
	}
	return out
}

func (r *Resolver) makeSOA(zi *zone.ZoneIndex) dns.RR {
	soa := new(dns.SOA)
	ttl := zi.TTLDef
	if zi.SOA.NegativeTTL > 0 && (ttl == 0 || zi.SOA.NegativeTTL < ttl) {
		ttl = zi.SOA.NegativeTTL // RFC 2308 §3
	}
	soa.Hdr = dns.RR_Header{Name: zi.ZoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl}
	soa.Ns = strings.ToLower(dns.Fqdn(zi.SOA.MName))
	soa.Mbox = RnameToMbox(zi.SOA.RName)
	soa.Serial = zi.Serial
	soa.Refresh = zi.SOA.Refresh
	soa.Retry = zi.SOA.Retry
	soa.Expire = zi.SOA.Expire
	soa.Minttl = zi.SOA.NegativeTTL
	return soa
}

// RnameToMbox converts "hostmaster@example.com" to "hostmaster.example.com."
// (dots in the local part are escaped as required by RFC 1035).
func RnameToMbox(rname string) string {
	rname = strings.TrimSpace(rname)
	if at := strings.IndexByte(rname, '@'); at >= 0 {
		local := strings.ReplaceAll(rname[:at], ".", `\.`)
		rname = local + "." + rname[at+1:]
	}
	return dns.Fqdn(rname)
}
