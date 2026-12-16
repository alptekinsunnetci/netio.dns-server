package forwarder

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type UpstreamType string

const (
	TypeDoH UpstreamType = "doh"
	TypeDoT UpstreamType = "dot"
	TypeUDP UpstreamType = "udp" // classic DNS over UDP with TCP fallback
	TypeTCP UpstreamType = "tcp"
)

type Upstream struct {
	Name    string       `json:"name"`
	Address string       `json:"address"`
	Type    UpstreamType `json:"type"`
}

type Config struct {
	Enabled   bool       `json:"enabled"`
	Upstreams []Upstream `json:"upstreams"`
	DNSSEC    bool       `json:"dnssec"`
	ECS       bool       `json:"ecs"`
}

// Circuit breaker constants
const (
	cbFailThreshold = 3                // consecutive failures to open circuit
	cbOpenDuration  = 30 * time.Second // how long to skip a failing upstream
)

type upstreamState struct {
	failures  int
	openUntil time.Time
}

type Forwarder struct {
	mu         sync.RWMutex
	config     Config
	dataDir    string
	logger     *slog.Logger
	httpClient *http.Client

	// Circuit breaker state per upstream address
	cbMu     sync.Mutex
	cbStates map[string]*upstreamState
}

func New(dataDir string, logger *slog.Logger) *Forwarder {
	return &Forwarder{
		dataDir:  dataDir,
		logger:   logger,
		cbStates: make(map[string]*upstreamState),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
				MaxIdleConns:        20,
				MaxIdleConnsPerHost: 5,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

func (f *Forwarder) configPath() string {
	return filepath.Join(f.dataDir, "forwarder.json")
}

func (f *Forwarder) LoadConfig() error {
	data, err := os.ReadFile(f.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	f.mu.Lock()
	f.config = cfg
	f.mu.Unlock()
	return nil
}

func (f *Forwarder) SaveConfig() error {
	f.mu.RLock()
	data, err := json.MarshalIndent(f.config, "", "  ")
	f.mu.RUnlock()
	if err != nil {
		return err
	}
	return os.WriteFile(f.configPath(), data, 0o644)
}

func (f *Forwarder) Enabled() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.config.Enabled && len(f.config.Upstreams) > 0
}

func (f *Forwarder) DNSSECEnabled() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.config.DNSSEC
}

func (f *Forwarder) GetConfig() Config {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cfg := f.config
	cfg.Upstreams = make([]Upstream, len(f.config.Upstreams))
	copy(cfg.Upstreams, f.config.Upstreams)
	return cfg
}

// ValidateConfig checks upstream definitions.
func ValidateConfig(cfg Config) error {
	for i, us := range cfg.Upstreams {
		switch us.Type {
		case TypeDoH:
			if !strings.HasPrefix(us.Address, "https://") {
				return fmt.Errorf("upstream %d: DoH address must start with https://", i+1)
			}
		case TypeDoT, TypeUDP, TypeTCP:
			if strings.TrimSpace(us.Address) == "" {
				return fmt.Errorf("upstream %d: address is required", i+1)
			}
		default:
			return fmt.Errorf("upstream %d: unknown type %q (doh, dot, udp, tcp)", i+1, us.Type)
		}
	}
	return nil
}

func (f *Forwarder) SetConfig(cfg Config) {
	f.mu.Lock()
	f.config = cfg
	f.mu.Unlock()
	f.cbMu.Lock()
	f.cbStates = make(map[string]*upstreamState)
	f.cbMu.Unlock()
}

// Circuit breaker helpers

func (f *Forwarder) isOpen(addr string) bool {
	f.cbMu.Lock()
	defer f.cbMu.Unlock()
	st := f.cbStates[addr]
	if st == nil {
		return false
	}
	if st.failures >= cbFailThreshold && time.Now().Before(st.openUntil) {
		return true
	}
	return false
}

func (f *Forwarder) recordSuccess(addr string) {
	f.cbMu.Lock()
	defer f.cbMu.Unlock()
	delete(f.cbStates, addr)
}

func (f *Forwarder) recordFailure(addr string) {
	f.cbMu.Lock()
	defer f.cbMu.Unlock()
	st := f.cbStates[addr]
	if st == nil {
		st = &upstreamState{}
		f.cbStates[addr] = st
	}
	st.failures++
	if st.failures >= cbFailThreshold {
		st.openUntil = time.Now().Add(cbOpenDuration)
	}
}

// ResolveWithECS sends a DNS query with EDNS Client Subnet support.
func (f *Forwarder) ResolveWithECS(qname string, qtype uint16, doBit bool, clientIP net.IP) (*dns.Msg, uint32, error) {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(qname), qtype)
	req.RecursionDesired = true

	opt := req.IsEdns0()
	if opt == nil {
		req.SetEdns0(1232, doBit || f.DNSSECEnabled())
		opt = req.IsEdns0()
	}

	// Add ECS option if client IP is available
	if clientIP != nil && opt != nil {
		ecs := &dns.EDNS0_SUBNET{
			Code:        dns.EDNS0SUBNET,
			SourceScope: 0,
		}
		if ip4 := clientIP.To4(); ip4 != nil {
			ecs.Family = 1 // IPv4
			ecs.SourceNetmask = 24
			ecs.Address = ip4.Mask(net.CIDRMask(24, 32))
		} else {
			ecs.Family = 2 // IPv6
			ecs.SourceNetmask = 48
			ecs.Address = clientIP.Mask(net.CIDRMask(48, 128))
		}
		opt.Option = append(opt.Option, ecs)
	}

	return f.resolveWithMsg(req)
}

// Resolve sends a DNS query to configured upstream servers (DoH/DoT).
// Returns the response message, minimum TTL from answers, and error.
func (f *Forwarder) Resolve(qname string, qtype uint16, doBit bool) (*dns.Msg, uint32, error) {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(qname), qtype)
	req.RecursionDesired = true
	req.SetEdns0(1232, doBit || f.DNSSECEnabled())
	return f.resolveWithMsg(req)
}

func (f *Forwarder) resolveWithMsg(req *dns.Msg) (*dns.Msg, uint32, error) {
	f.mu.RLock()
	upstreams := append([]Upstream(nil), f.config.Upstreams...)
	f.mu.RUnlock()
	for _, us := range upstreams {
		// Circuit breaker: skip upstream if open
		if f.isOpen(us.Address) {
			f.logger.Debug("circuit breaker open, skipping upstream", "upstream", us.Name)
			continue
		}

		var resp *dns.Msg
		var err error
		switch us.Type {
		case TypeDoH:
			resp, err = f.resolveDoH(us.Address, req)
		case TypeDoT:
			resp, err = f.resolveDoT(us.Address, req)
		case TypeUDP, TypeTCP:
			resp, err = f.resolvePlain(us.Address, req, us.Type == TypeTCP)
		default:
			continue
		}
		if err != nil {
			f.recordFailure(us.Address)
			f.logger.Warn("forwarder upstream error", "upstream", us.Name, "type", us.Type, "err", err)
			continue
		}
		if resp != nil && resp.Rcode == dns.RcodeServerFailure {
			f.recordFailure(us.Address)
			continue
		}
		if resp != nil {
			f.recordSuccess(us.Address)
			ttl := extractMinTTL(resp)
			return resp, ttl, nil
		}
	}
	return nil, 0, fmt.Errorf("all upstreams failed")
}

// resolvePlain sends a classic DNS query (UDP with TCP fallback, or TCP only).
func (f *Forwarder) resolvePlain(addr string, req *dns.Msg, tcpOnly bool) (*dns.Msg, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	if !tcpOnly {
		c := &dns.Client{Net: "udp", Timeout: 3 * time.Second, UDPSize: 1232}
		resp, _, err := c.Exchange(req, addr)
		if err == nil && resp != nil && !resp.Truncated {
			return resp, nil
		}
		if err != nil && resp == nil {
			// fall through to TCP only on truncation; report UDP errors
			if !strings.Contains(err.Error(), "truncat") {
				return nil, err
			}
		}
	}
	c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	resp, _, err := c.Exchange(req, addr)
	return resp, err
}

// resolveDoH sends a DNS query over HTTPS (wire format POST).
func (f *Forwarder) resolveDoH(url string, req *dns.Msg) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequest("POST", url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")
	httpReq.Header.Set("User-Agent", "netio.dns-server")

	resp, err := f.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, err
	}
	return msg, nil
}

// resolveDoT sends a DNS query over TLS (DNS-over-TLS).
func (f *Forwarder) resolveDoT(addr string, req *dns.Msg) (*dns.Msg, error) {
	// Ensure addr has port
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "853"
	}
	address := net.JoinHostPort(host, port)

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		address,
		&tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		},
	)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	dnsConn := &dns.Conn{Conn: conn}
	if err := dnsConn.WriteMsg(req); err != nil {
		return nil, err
	}
	resp, err := dnsConn.ReadMsg()
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func extractMinTTL(m *dns.Msg) uint32 {
	ttl := uint32(0)
	for _, s := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range s {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			t := rr.Header().Ttl
			if ttl == 0 || t < ttl {
				ttl = t
			}
		}
	}
	if ttl == 0 {
		ttl = 60
	}
	return ttl
}
