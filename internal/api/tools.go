package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type recordResult struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

func toRecordResults(rrs []dns.RR) []recordResult {
	out := make([]recordResult, 0, len(rrs))
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		out = append(out, recordResult{
			Name:  rr.Header().Name,
			Type:  dns.TypeToString[rr.Header().Rrtype],
			TTL:   rr.Header().Ttl,
			Value: rrValue(rr),
		})
	}
	return out
}

// defaultLookupServer returns the address of this server's own DNS listener.
func (s *Server) defaultLookupServer() string {
	host, port, err := net.SplitHostPort(s.DNSAddr)
	if err != nil || port == "" {
		return "127.0.0.1:53"
	}
	ip := net.ParseIP(host)
	if host == "" || (ip != nil && ip.IsUnspecified()) {
		// ":53" / "0.0.0.0:53" / "[::]:53" all accept IPv4 loopback traffic
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// normalizeServer turns "1.1.1.1", "1.1.1.1:5353", "2606:4700::1111",
// "[2606:4700::1111]:53" or "dns.example" into host:port form.
func normalizeServer(srv string) string {
	srv = strings.TrimSpace(srv)
	if _, _, err := net.SplitHostPort(srv); err == nil {
		return srv
	}
	return net.JoinHostPort(strings.Trim(srv, "[]"), "53")
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
		Server string `json:"server"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", 400)
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Domain == "" {
		jsonError(w, "domain required", 400)
		return
	}
	if _, ok := dns.IsDomainName(req.Domain); !ok {
		jsonError(w, "invalid domain name", 400)
		return
	}
	if req.Type == "" {
		req.Type = "A"
	}
	server := s.defaultLookupServer()
	if strings.TrimSpace(req.Server) != "" {
		server = normalizeServer(req.Server)
	}

	qtype := parseQType(req.Type)
	if qtype == 0 {
		jsonError(w, "unsupported query type", 400)
		return
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(req.Domain), qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)

	c := &dns.Client{Timeout: 5 * time.Second}
	resp, rtt, err := c.Exchange(m, server)
	if err == nil && resp != nil && resp.Truncated {
		tc := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		if tr, trtt, terr := tc.Exchange(m, server); terr == nil {
			resp, rtt = tr, rtt+trtt
		}
	}
	if err != nil {
		jsonError(w, "lookup failed: "+err.Error(), 502)
		return
	}

	jsonOK(w, map[string]any{
		"server":     server,
		"rcode":      dns.RcodeToString[resp.Rcode],
		"aa":         resp.Authoritative,
		"rd":         resp.RecursionDesired,
		"ra":         resp.RecursionAvailable,
		"tc":         resp.Truncated,
		"answers":    toRecordResults(resp.Answer),
		"authority":  toRecordResults(resp.Ns),
		"additional": toRecordResults(resp.Extra),
		"rtt_ms":     rtt.Milliseconds(),
	})
}

var lookupTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true,
	"SRV": true, "SOA": true, "PTR": true, "CAA": true, "DNAME": true, "NAPTR": true,
	"SSHFP": true, "TLSA": true, "URI": true, "AFSDB": true, "RP": true, "HINFO": true,
	"LOC": true, "MINFO": true, "MB": true, "MG": true, "MR": true, "DNSKEY": true,
	"DS": true, "RRSIG": true, "NSEC": true, "NSEC3": true, "HTTPS": true, "SVCB": true,
	"ANY": true,
}

func parseQType(s string) uint16 {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !lookupTypes[s] {
		return 0
	}
	return dns.StringToType[s]
}

// rrValue returns the RDATA part of an RR in presentation format.
func rrValue(rr dns.RR) string {
	full := rr.String()
	hdr := rr.Header().String()
	if strings.HasPrefix(full, hdr) {
		return strings.TrimSpace(full[len(hdr):])
	}
	return full
}
