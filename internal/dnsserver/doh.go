package dnsserver

import (
	"crypto/tls"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DoHServer serves DNS-over-HTTPS (RFC 8484).
type DoHServer struct {
	Addr    string
	Cert    string
	Key     string
	Handler dns.Handler
	Logger  *slog.Logger
	srv     *http.Server
}

func (d *DoHServer) Start() error {
	if _, err := tls.LoadX509KeyPair(d.Cert, d.Key); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", d.handleDoH)

	d.srv = &http.Server{
		Addr:    d.Addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		d.Logger.Info("DoH server starting", "addr", d.Addr)
		var err error
		if d.Cert != "" && d.Key != "" {
			err = d.srv.ListenAndServeTLS(d.Cert, d.Key)
		} else {
			err = d.srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			d.Logger.Error("doh server", "err", err)
		}
	}()
	return nil
}

func (d *DoHServer) Shutdown(timeout time.Duration) {
	if d.srv == nil {
		return
	}
	ctx, cancel := newTimeoutCtx(timeout)
	defer cancel()
	_ = d.srv.Shutdown(ctx)
}

func (d *DoHServer) handleDoH(w http.ResponseWriter, r *http.Request) {
	var wireMsg []byte

	switch r.Method {
	case http.MethodPost:
		ct := r.Header.Get("Content-Type")
		if ct != "application/dns-message" {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		wireMsg = body

	case http.MethodGet:
		// RFC 8484 Section 4.1: GET with ?dns= base64url parameter
		dnsParam := r.URL.Query().Get("dns")
		if dnsParam == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(dnsParam, "="))
		if err != nil {
			http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
			return
		}
		wireMsg = decoded

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(wireMsg); err != nil {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}

	// Create a buffered response writer
	rw := &dohResponseWriter{remoteAddr: r.RemoteAddr}
	d.Handler.ServeDNS(rw, msg)

	if rw.msg == nil {
		http.Error(w, "no response", http.StatusInternalServerError)
		return
	}

	wire, err := rw.msg.Pack()
	if err != nil {
		http.Error(w, "pack error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	// RFC 8484 §5.1: freshness lifetime should not exceed the smallest TTL.
	minTTL := uint32(0)
	first := true
	for _, sect := range [][]dns.RR{rw.msg.Answer, rw.msg.Ns} {
		for _, rr := range sect {
			if first || rr.Header().Ttl < minTTL {
				minTTL = rr.Header().Ttl
				first = false
			}
		}
	}
	if !first {
		w.Header().Set("Cache-Control", "max-age="+strconv.FormatUint(uint64(minTTL), 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wire)
}

// dohResponseWriter captures the DNS response for HTTP delivery.
type dohResponseWriter struct {
	msg        *dns.Msg
	remoteAddr string
}

func (w *dohResponseWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

func (w *dohResponseWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	w.msg = m
	return len(b), nil
}

func (w *dohResponseWriter) Close() error        { return nil }
func (w *dohResponseWriter) TsigStatus() error   { return nil }
func (w *dohResponseWriter) TsigTimersOnly(bool) {}
func (w *dohResponseWriter) Hijack()             {}
func (w *dohResponseWriter) LocalAddr() net.Addr { return nil }

// RemoteAddr reports a TCP address: DoH is stream based, so responses must
// never be truncated to UDP sizes.
func (w *dohResponseWriter) RemoteAddr() net.Addr {
	if host, port, err := net.SplitHostPort(w.remoteAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			p, _ := strconv.Atoi(port)
			return &net.TCPAddr{IP: ip, Port: p}
		}
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

// DoTServer serves DNS-over-TLS (RFC 7858).
type DoTServer struct {
	Addr    string
	Cert    string
	Key     string
	Handler dns.Handler
	Logger  *slog.Logger
	srv     *dns.Server
}

func (d *DoTServer) Start() error {
	cert, err := tls.LoadX509KeyPair(d.Cert, d.Key)
	if err != nil {
		return err
	}

	d.srv = &dns.Server{
		Addr: d.Addr,
		Net:  "tcp-tls",
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		},
		Handler: d.Handler,
	}

	go func() {
		d.Logger.Info("DoT server starting", "addr", d.Addr)
		if err := d.srv.ListenAndServe(); err != nil {
			d.Logger.Error("dot server", "err", err)
		}
	}()
	return nil
}

func (d *DoTServer) Shutdown(timeout time.Duration) {
	if d.srv == nil {
		return
	}
	ctx, cancel := newTimeoutCtx(timeout)
	defer cancel()
	_ = d.srv.ShutdownContext(ctx)
}
