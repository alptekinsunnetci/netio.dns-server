package dnsserver

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// RRL implements DNS Response Rate Limiting to mitigate amplification attacks.
type RRL struct {
	mu      sync.Mutex
	buckets map[string]*rrlBucket
	rate    int           // max responses per window per IP
	window  time.Duration // sliding window
}

type rrlBucket struct {
	count   int
	resetAt time.Time
}

func NewRRL(rate int, window time.Duration) *RRL {
	r := &RRL{
		buckets: make(map[string]*rrlBucket),
		rate:    rate,
		window:  window,
	}
	go r.cleanup()
	return r
}

// Allow returns true if the client IP is within rate limits.
func (r *RRL) Allow(addr net.Addr) bool {
	ip := extractIP(addr)
	if ip == "" {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	b := r.buckets[ip]
	if b == nil || now.After(b.resetAt) {
		r.buckets[ip] = &rrlBucket{count: 1, resetAt: now.Add(r.window)}
		return true
	}
	b.count++
	return b.count <= r.rate
}

func (r *RRL) cleanup() {
	for {
		time.Sleep(30 * time.Second)
		r.mu.Lock()
		now := time.Now()
		for k, b := range r.buckets {
			if now.After(b.resetAt) {
				delete(r.buckets, k)
			}
		}
		r.mu.Unlock()
	}
}

func extractIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.IP.String()
	case *net.TCPAddr:
		return v.IP.String()
	}
	host, _, _ := net.SplitHostPort(addr.String())
	return host
}

func newTimeoutCtx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// RateLimitedMsg returns a minimal REFUSED response for rate-limited queries.
func RateLimitedMsg(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeRefused)
	return m
}
