package dnsserver

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"netio.dns-server/internal/zone"

	"github.com/miekg/dns"
)

// transferAllowed reports whether clientIP may request zone transfers.
func (r *Resolver) transferAllowed(clientIP net.IP) bool {
	acl := r.transferACL.Load()
	if acl == nil || len(*acl) == 0 || clientIP == nil {
		return false
	}
	return inNets(clientIP, *acl)
}

// handleTransfer serves AXFR (IXFR is answered with a full AXFR, RFC 1995 §4).
func (r *Resolver) handleTransfer(w dns.ResponseWriter, req *dns.Msg, clientIP net.IP, start time.Time) {
	q := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(q.Name))
	refuse := func(rcode int) {
		m := new(dns.Msg)
		m.SetRcode(req, rcode)
		_ = w.WriteMsg(m)
		r.logQuery(clientIP, q.Name, q.Qtype, rcode, 0, "", start, false, "")
	}
	if isUDP(w) {
		refuse(dns.RcodeRefused) // transfers require TCP
		return
	}
	zi, ok := r.Zones.GetZone(qname)
	if !ok {
		refuse(dns.RcodeNotAuth)
		return
	}
	if !r.transferAllowed(clientIP) {
		r.Logger.Warn("zone transfer refused", "zone", qname, "client", clientIP)
		refuse(dns.RcodeRefused)
		return
	}

	rrs := ZoneRRs(zi, r.makeSOA(zi))
	ch := make(chan *dns.Envelope)
	tr := new(dns.Transfer)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := tr.Out(w, req, ch); err != nil {
			r.Logger.Warn("zone transfer failed", "zone", qname, "err", err)
		}
	}()
	const chunk = 200
	for i := 0; i < len(rrs); i += chunk {
		end := i + chunk
		if end > len(rrs) {
			end = len(rrs)
		}
		ch <- &dns.Envelope{RR: rrs[i:end]}
	}
	close(ch)
	wg.Wait()
	_ = w.Close()
	r.Logger.Info("zone transferred", "zone", qname, "client", clientIP, "records", len(rrs))
	r.logQuery(clientIP, q.Name, q.Qtype, dns.RcodeSuccess, len(rrs), zi.ZoneFQDN, start, false, "")
}

// ZoneRRs returns every record of the zone in AXFR order (SOA first and last).
// GeoDNS overrides are not transferred; secondaries get the default data.
func ZoneRRs(zi *zone.ZoneIndex, soa dns.RR) []dns.RR {
	names := make([]string, 0, len(zi.ByName))
	for n := range zi.ByName {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		// apex first, then canonical-ish order by label count and name
		if names[i] == zi.ZoneFQDN {
			return true
		}
		if names[j] == zi.ZoneFQDN {
			return false
		}
		return names[i] < names[j]
	})
	out := []dns.RR{soa}
	for _, n := range names {
		types := zi.ByName[n]
		keys := make([]string, 0, len(types))
		for t := range types {
			keys = append(keys, string(t))
		}
		sort.Strings(keys)
		for _, t := range keys {
			out = append(out, toRR(n, types[zone.RRType(t)])...)
		}
	}
	return append(out, dns.Copy(soa))
}

// NotifyZone sends DNS NOTIFY (RFC 1996) for zoneFQDN to the configured
// secondaries. It runs asynchronously and only logs failures.
func (r *Resolver) NotifyZone(zoneFQDN string) {
	targets := r.notifyTo.Load()
	if targets == nil || len(*targets) == 0 {
		return
	}
	zi, ok := r.Zones.GetZone(zoneFQDN)
	if !ok {
		return
	}
	soa := r.makeSOA(zi)
	for _, t := range *targets {
		go func(target string) {
			m := new(dns.Msg)
			m.SetNotify(zi.ZoneFQDN)
			m.Answer = []dns.RR{soa}
			c := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
			for attempt := 0; attempt < 3; attempt++ {
				resp, _, err := c.Exchange(m, target)
				if err == nil && resp != nil {
					r.Logger.Debug("notify sent", "zone", zi.ZoneFQDN, "target", target, "rcode", dns.RcodeToString[resp.Rcode])
					return
				}
				time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
			}
			r.Logger.Warn("notify failed", "zone", zi.ZoneFQDN, "target", target)
		}(t)
	}
}

// handleIncomingNotify acknowledges NOTIFY messages (this server is a primary,
// so there is nothing to refresh; acknowledging keeps peers from retrying).
func (r *Resolver) handleIncomingNotify(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Opcode = dns.OpcodeNotify
	if len(req.Question) == 1 {
		if _, ok := r.Zones.GetZone(req.Question[0].Name); ok {
			m.Authoritative = true
		} else {
			m.Rcode = dns.RcodeNotAuth
		}
	} else {
		m.Rcode = dns.RcodeFormatError
	}
	_ = w.WriteMsg(m)
}
