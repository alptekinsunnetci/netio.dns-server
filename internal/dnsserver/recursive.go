package dnsserver

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maxCNAMEHops     = 10
	maxReferrals     = 24
	maxNSLookupDepth = 4
	minCacheTTL      = 5 * time.Second
	maxCacheTTL      = 24 * time.Hour
	maxNegCacheTTL   = time.Hour
)

var errResolve = errors.New("resolution failed")

// resolveRecursive answers qname/qtype using the cache, local zones (for CNAME
// targets), the configured forwarder or the built-in iterative resolver.
// The returned message must be treated as read-only.
func (r *Resolver) resolveRecursive(qname string, qtype uint16, doBit bool, clientIP net.IP) (*dns.Msg, error) {
	return r.resolveRecursiveDepth(qname, qtype, doBit, 0)
}

func (r *Resolver) resolveRecursiveDepth(qname string, qtype uint16, doBit bool, depth int) (*dns.Msg, error) {
	qname = dns.Fqdn(qname)
	if r.Cache != nil {
		if v, age, ok := r.Cache.GetPositiveAged(qname, qtype); ok {
			return ageMsg(v, age), nil
		}
	}

	// Names we are authoritative for (CNAME targets, safe-search targets...).
	if zi, _ := r.Zones.GetZoneForName(qname); zi != nil && depth < maxCNAMEHops {
		name := strings.ToLower(qname)
		if zi.FindCut(name) == "" {
			ans, _, rcode, chased := r.lookupWithGeo(zi, name, qtype, nil)
			m := new(dns.Msg)
			m.SetQuestion(qname, qtype)
			m.Response = true
			m.Rcode = rcode
			m.Answer = ans
			if chased != "" && rcode == dns.RcodeSuccess {
				if res, err := r.resolveRecursiveDepth(chased, qtype, doBit, depth+1); err == nil {
					m.Answer = append(m.Answer, res.Answer...)
					m.Rcode = res.Rcode
				}
			}
			return m, nil
		}
	}

	var res *dns.Msg
	var err error = errResolve
	if r.Forwarder != nil && r.Forwarder.Enabled() {
		res, _, err = r.Forwarder.Resolve(qname, qtype, doBit)
		if err == nil && res != nil && res.Rcode == dns.RcodeServerFailure {
			err = errResolve
		}
	}
	if (err != nil || res == nil) && r.RecursionEnabled() {
		res, err = r.iterate(qname, qtype, 0)
	}
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errResolve
	}
	if res.Rcode == dns.RcodeSuccess || res.Rcode == dns.RcodeNameError {
		if ttl := cacheTTL(res); ttl > 0 && r.Cache != nil {
			r.Cache.PutPositive(qname, qtype, res.Copy(), ttl)
		}
	}
	return res, nil
}

// cacheTTL computes how long a response may be cached.
func cacheTTL(m *dns.Msg) time.Duration {
	var ttl uint32
	first := true
	consider := func(t uint32) {
		if first || t < ttl {
			ttl = t
			first = false
		}
	}
	negative := m.Rcode == dns.RcodeNameError || len(m.Answer) == 0
	if negative {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				consider(soa.Hdr.Ttl)
				consider(soa.Minttl)
			}
		}
		if first {
			return minCacheTTL * 6 // 30s when no SOA was provided
		}
		d := time.Duration(ttl) * time.Second
		if d > maxNegCacheTTL {
			d = maxNegCacheTTL
		}
		if d < minCacheTTL {
			d = minCacheTTL
		}
		return d
	}
	for _, rr := range m.Answer {
		consider(rr.Header().Ttl)
	}
	d := time.Duration(ttl) * time.Second
	if d > maxCacheTTL {
		d = maxCacheTTL
	}
	if d < minCacheTTL {
		d = minCacheTTL
	}
	return d
}

// ageMsg returns a copy of a cached message with TTLs reduced by age.
func ageMsg(m *dns.Msg, age time.Duration) *dns.Msg {
	c := m.Copy()
	sec := uint32(age / time.Second)
	for _, sect := range [][]dns.RR{c.Answer, c.Ns, c.Extra} {
		for _, rr := range sect {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > sec {
				h.Ttl -= sec
			} else {
				h.Ttl = 0
			}
		}
	}
	return c
}

// ---------------------------------------------------------------------------
// Iterative resolver
// ---------------------------------------------------------------------------

// iterate resolves qname/qtype starting from the closest known delegation and
// follows CNAME chains across zones. The result contains the full CNAME chain.
func (r *Resolver) iterate(qname string, qtype uint16, nsDepth int) (*dns.Msg, error) {
	if len(r.RootServers) == 0 {
		return nil, errors.New("no root servers configured")
	}
	name := dns.Fqdn(qname)
	var chain []dns.RR
	seen := map[string]bool{}
	for hop := 0; hop < maxCNAMEHops; hop++ {
		lname := strings.ToLower(name)
		if seen[lname] {
			return nil, fmt.Errorf("CNAME loop at %s", name)
		}
		seen[lname] = true

		resp, err := r.iterateOne(name, qtype, nsDepth)
		if err != nil {
			if len(chain) > 0 {
				return nil, err
			}
			return nil, err
		}
		final, next, cnames := followChain(resp.Answer, name, qtype)
		chain = append(chain, cnames...)
		if len(final) > 0 {
			out := new(dns.Msg)
			out.SetQuestion(dns.Fqdn(qname), qtype)
			out.Response = true
			out.Answer = append(chain, final...)
			return out, nil
		}
		if next != "" && !strings.EqualFold(next, name) {
			name = next // chain continues in another zone
			continue
		}
		// Negative answer (NXDOMAIN / NODATA) for the current name.
		out := new(dns.Msg)
		out.SetQuestion(dns.Fqdn(qname), qtype)
		out.Response = true
		out.Rcode = resp.Rcode
		out.Answer = chain
		for _, rr := range resp.Ns {
			if rr.Header().Rrtype == dns.TypeSOA {
				out.Ns = append(out.Ns, rr)
			}
		}
		return out, nil
	}
	return nil, errors.New("too many CNAME hops")
}

// followChain extracts the CNAME chain and final RRset for name from answers.
func followChain(answers []dns.RR, name string, qtype uint16) (final []dns.RR, next string, cnames []dns.RR) {
	cur := name
	for i := 0; i < maxCNAMEHops; i++ {
		var matched []dns.RR
		for _, rr := range answers {
			h := rr.Header()
			if strings.EqualFold(h.Name, cur) && (h.Rrtype == qtype || (h.Rrtype == dns.TypeRRSIG && qtype != dns.TypeRRSIG)) {
				matched = append(matched, rr)
			}
		}
		hasData := false
		for _, rr := range matched {
			if rr.Header().Rrtype == qtype {
				hasData = true
			}
		}
		if hasData {
			return matched, "", cnames
		}
		var cname *dns.CNAME
		for _, rr := range answers {
			if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, cur) {
				cname = c
				break
			}
		}
		if cname == nil || qtype == dns.TypeCNAME {
			return nil, cur, cnames
		}
		cnames = append(cnames, cname)
		cur = dns.Fqdn(cname.Target)
	}
	return nil, cur, cnames
}

// iterateOne performs referral-following resolution for a single name
// (no cross-zone CNAME chasing).
func (r *Resolver) iterateOne(name string, qtype uint16, nsDepth int) (*dns.Msg, error) {
	zoneCut, servers := r.closestServers(name)
	for i := 0; i < maxReferrals; i++ {
		resp, err := r.queryServers(servers, name, qtype)
		if err != nil {
			// A cached delegation may be stale: retry once from the root.
			if zoneCut != "." {
				r.deleg.remove(zoneCut)
				zoneCut, servers = ".", r.rootServers()
				continue
			}
			return nil, err
		}
		if resp.Rcode == dns.RcodeNameError || len(resp.Answer) > 0 {
			return resp, nil
		}
		cut, nsNames, nsTTL, ok := referral(resp, name, zoneCut)
		if !ok {
			return resp, nil // NODATA
		}
		next := glueFor(resp, nsNames, zoneCut)
		if len(next) == 0 {
			if nsDepth >= maxNSLookupDepth {
				return nil, fmt.Errorf("NS lookup depth exceeded for %s", cut)
			}
			for _, ns := range nsNames {
				// Avoid the trivial loop of resolving an in-zone NS without glue.
				if strings.HasSuffix(strings.ToLower(ns), "."+strings.ToLower(cut)) || strings.EqualFold(ns, cut) {
					continue
				}
				next = append(next, r.lookupNSAddrs(ns, nsDepth+1)...)
				if len(next) >= 2 {
					break
				}
			}
		}
		if len(next) == 0 {
			return nil, fmt.Errorf("no usable nameservers for %s", cut)
		}
		r.deleg.put(cut, next, time.Duration(nsTTL)*time.Second)
		zoneCut, servers = cut, next
	}
	return nil, errors.New("too many referrals")
}

// referral checks whether resp is a referral to a zone closer to name than
// current. It returns the new zone cut, the NS names and the NS TTL.
func referral(resp *dns.Msg, name, current string) (cut string, nsNames []string, ttl uint32, ok bool) {
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) > 0 {
		return "", nil, 0, false
	}
	for _, rr := range resp.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			return "", nil, 0, false
		}
	}
	lname := strings.ToLower(name)
	lcur := strings.ToLower(current)
	for _, rr := range resp.Ns {
		ns, isNS := rr.(*dns.NS)
		if !isNS {
			continue
		}
		owner := strings.ToLower(ns.Hdr.Name)
		if !(lname == owner || strings.HasSuffix(lname, "."+owner)) {
			continue // not an ancestor of the name we are resolving
		}
		if !(lcur == "." || owner == lcur || strings.HasSuffix(owner, "."+lcur)) || owner == lcur {
			continue // must be strictly below the current zone cut
		}
		if cut == "" {
			cut = owner
			ttl = ns.Hdr.Ttl
		}
		if owner == cut {
			nsNames = append(nsNames, ns.Ns)
			if ns.Hdr.Ttl < ttl {
				ttl = ns.Hdr.Ttl
			}
		}
	}
	return cut, nsNames, ttl, cut != "" && len(nsNames) > 0
}

// glueFor returns server addresses from in-bailiwick glue records.
func glueFor(resp *dns.Msg, nsNames []string, bailiwick string) []string {
	want := map[string]bool{}
	for _, n := range nsNames {
		want[strings.ToLower(dns.Fqdn(n))] = true
	}
	lb := strings.ToLower(bailiwick)
	var v4, v6 []string
	for _, rr := range resp.Extra {
		owner := strings.ToLower(rr.Header().Name)
		if !want[owner] {
			continue
		}
		if lb != "." && owner != lb && !strings.HasSuffix(owner, "."+lb) {
			continue // out-of-bailiwick glue is not trusted
		}
		switch a := rr.(type) {
		case *dns.A:
			v4 = append(v4, net.JoinHostPort(a.A.String(), "53"))
		case *dns.AAAA:
			v6 = append(v6, net.JoinHostPort(a.AAAA.String(), "53"))
		}
	}
	return append(v4, v6...)
}

// lookupNSAddrs resolves a nameserver host name to server addresses.
func (r *Resolver) lookupNSAddrs(host string, nsDepth int) []string {
	var out []string
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		var res *dns.Msg
		if r.Cache != nil {
			if v, _, ok := r.Cache.GetPositiveAged(dns.Fqdn(host), qt); ok {
				res = v
			}
		}
		if res == nil {
			m, err := r.iterate(host, qt, nsDepth)
			if err != nil {
				continue
			}
			res = m
			if ttl := cacheTTL(m); ttl > 0 && r.Cache != nil && m.Rcode == dns.RcodeSuccess {
				r.Cache.PutPositive(dns.Fqdn(host), qt, m.Copy(), ttl)
			}
		}
		for _, rr := range res.Answer {
			switch a := rr.(type) {
			case *dns.A:
				out = append(out, net.JoinHostPort(a.A.String(), "53"))
			case *dns.AAAA:
				out = append(out, net.JoinHostPort(a.AAAA.String(), "53"))
			}
		}
		if len(out) > 0 {
			break // IPv4 is enough; skip AAAA lookups
		}
	}
	return out
}

func (r *Resolver) rootServers() []string {
	return append([]string(nil), r.RootServers...)
}

// closestServers returns the deepest cached delegation for name.
func (r *Resolver) closestServers(name string) (string, []string) {
	cur := strings.ToLower(dns.Fqdn(name))
	for {
		if servers, ok := r.deleg.get(cur); ok {
			return cur, servers
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 || i == len(cur)-1 {
			break
		}
		cur = cur[i+1:]
	}
	return ".", r.rootServers()
}

// queryServers asks each server in turn until one gives a usable answer.
func (r *Resolver) queryServers(servers []string, name string, qtype uint16) (*dns.Msg, error) {
	ordered := append([]string(nil), servers...)
	// Prefer IPv4: many hosts have no working IPv6 route.
	sort.SliceStable(ordered, func(i, j int) bool {
		return !strings.HasPrefix(ordered[i], "[") && strings.HasPrefix(ordered[j], "[")
	})
	if len(ordered) > 6 {
		ordered = ordered[:6]
	}
	var lastErr error = errResolve
	for _, srv := range ordered {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		m.RecursionDesired = false
		m.SetEdns0(maxUDPSize, false)
		resp, err := r.exchange(m, srv, false)
		if err == nil && resp != nil && resp.Truncated {
			resp, err = r.exchange(m, srv, true)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil || len(resp.Question) == 0 || !strings.EqualFold(resp.Question[0].Name, name) {
			lastErr = errors.New("mismatched response")
			continue
		}
		switch resp.Rcode {
		case dns.RcodeSuccess, dns.RcodeNameError:
			return resp, nil
		default:
			lastErr = fmt.Errorf("%s answered %s", srv, dns.RcodeToString[resp.Rcode])
		}
	}
	return nil, lastErr
}

func defaultExchange(m *dns.Msg, server string, tcp bool) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: maxUDPSize}
	if tcp {
		c = &dns.Client{Net: "tcp", Timeout: 4 * time.Second}
	}
	resp, _, err := c.Exchange(m, server)
	return resp, err
}

// ---------------------------------------------------------------------------
// Delegation cache
// ---------------------------------------------------------------------------

type delegationEntry struct {
	servers []string
	expires time.Time
}

type delegationCache struct {
	mu   sync.RWMutex
	max  int
	data map[string]delegationEntry
}

func newDelegationCache(max int) *delegationCache {
	return &delegationCache{max: max, data: make(map[string]delegationEntry)}
}

func (c *delegationCache) get(zone string) ([]string, bool) {
	c.mu.RLock()
	e, ok := c.data[zone]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.expires) {
		return nil, false
	}
	return e.servers, true
}

func (c *delegationCache) put(zone string, servers []string, ttl time.Duration) {
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > 48*time.Hour {
		ttl = 48 * time.Hour
	}
	c.mu.Lock()
	if len(c.data) >= c.max {
		c.data = make(map[string]delegationEntry) // simple bulk eviction
	}
	c.data[strings.ToLower(zone)] = delegationEntry{servers: servers, expires: time.Now().Add(ttl)}
	c.mu.Unlock()
}

func (c *delegationCache) remove(zone string) {
	c.mu.Lock()
	delete(c.data, zone)
	c.mu.Unlock()
}

// Flush clears the delegation cache.
func (c *delegationCache) Flush() {
	c.mu.Lock()
	c.data = make(map[string]delegationEntry)
	c.mu.Unlock()
}

// FlushDelegations clears cached zone cuts learned by the iterative resolver.
func (r *Resolver) FlushDelegations() { r.deleg.Flush() }
