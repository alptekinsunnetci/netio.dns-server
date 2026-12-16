package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// rateLimiter implements a per-IP sliding window rate limiter for login attempts.
type rateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	max      int
	window   time.Duration
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	rl := &rateLimiter{
		attempts: make(map[string][]time.Time),
		max:      max,
		window:   window,
	}
	// Cleanup old entries periodically
	go func() {
		for {
			time.Sleep(5 * time.Minute)
			rl.cleanup()
		}
	}()
	return rl
}

// blocked reports whether ip has reached the limit, without recording anything.
func (rl *rateLimiter) blocked(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-rl.window)
	n := 0
	for _, t := range rl.attempts[ip] {
		if t.After(cutoff) {
			n++
		}
	}
	return n >= rl.max
}

// record adds a (failed) attempt for ip.
func (rl *rateLimiter) record(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.attempts[ip] = append(rl.attempts[ip], time.Now())
}

// reset forgets all attempts for ip (e.g. after a successful login).
func (rl *rateLimiter) reset(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.attempts, ip)
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.window)

	// Filter expired attempts
	valid := rl.attempts[ip][:0]
	for _, t := range rl.attempts[ip] {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	rl.attempts[ip] = valid

	if len(valid) >= rl.max {
		return false
	}
	rl.attempts[ip] = append(rl.attempts[ip], now)
	return true
}

func (rl *rateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-rl.window)
	for ip, attempts := range rl.attempts {
		valid := attempts[:0]
		for _, t := range attempts {
			if t.After(cutoff) {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(rl.attempts, ip)
		} else {
			rl.attempts[ip] = valid
		}
	}
}

// loginRateLimit limits failed logins: 10 failures per 15 minutes per IP.
// Successful logins reset the counter.
var loginRateLimit = newRateLimiter(10, 15*time.Minute)

func (s *Server) rateLimitLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if loginRateLimit.blocked(clientIP(r)) {
			w.Header().Set("Retry-After", "900")
			jsonError(w, "too many failed login attempts, try again later", 429)
			return
		}
		next.ServeHTTP(w, r)
	}
}

// apiRateLimit is the global API rate limiter for unauthenticated requests: 300 requests per minute per IP.
var apiRateLimit = newRateLimiter(300, 1*time.Minute)

// RateLimitAPI is a middleware that rate limits API endpoints per IP.
// Requests carrying a valid token are exempt. Non-API requests (static files)
// are also exempt.
func (s *Server) RateLimitAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only rate-limit /api/ paths
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") && s.JWT != nil {
			if _, err := s.JWT.Validate(strings.TrimPrefix(authHeader, "Bearer ")); err == nil {
				next.ServeHTTP(w, r)
				return
			}
		}
		ip := clientIP(r)
		if !apiRateLimit.allow(ip) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(429)
			w.Write([]byte(`{"error":"rate limit exceeded, try again later"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// trustedProxies lists the networks whose X-Forwarded-For / X-Real-IP headers
// are believed. By default only loopback is trusted, so remote clients cannot
// spoof their address (and bypass the login rate limit) with a header.
var trustedProxies atomic.Pointer[[]*net.IPNet]

// SetTrustedProxies configures which reverse proxies may set the client IP.
func SetTrustedProxies(cidrs []string) []string {
	var nets []*net.IPNet
	var bad []string
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if ip := net.ParseIP(c); ip != nil && ip.To4() != nil {
				c += "/32"
			} else {
				c += "/128"
			}
		}
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		} else {
			bad = append(bad, c)
		}
	}
	trustedProxies.Store(&nets)
	return bad
}

func isTrustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if p := trustedProxies.Load(); p != nil {
		for _, n := range *p {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// clientIP extracts the client IP from the request. Forwarding headers are
// only honoured when the direct peer is a trusted proxy.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if isTrustedProxy(peer) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// Walk from the right and return the first address that is not a trusted proxy.
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				candidate := strings.TrimSpace(parts[i])
				ip := net.ParseIP(candidate)
				if ip == nil {
					break
				}
				if !isTrustedProxy(ip) || i == 0 {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}
