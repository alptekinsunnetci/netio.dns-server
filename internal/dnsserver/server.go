package dnsserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Server struct {
	Logger  *slog.Logger
	UDPAddr string
	TCPAddr string
	Handler dns.Handler

	udpSrv *dns.Server
	tcpSrv *dns.Server
	wg     sync.WaitGroup
}

func NewServer(l *slog.Logger, udp, tcp string, h dns.Handler) *Server {
	return &Server{Logger: l, UDPAddr: udp, TCPAddr: tcp, Handler: h}
}

// Start binds the UDP and TCP listeners. It returns an error if either socket
// cannot be bound (e.g. port 53 already in use), instead of silently running
// without a DNS listener.
func (s *Server) Start(ctx context.Context) error {
	mux := dns.NewServeMux()
	mux.Handle(".", s.Handler)

	started := make(chan struct{}, 2)
	failed := make(chan error, 2)

	s.udpSrv = &dns.Server{Addr: s.UDPAddr, Net: "udp", UDPSize: maxUDPSize, Handler: mux,
		NotifyStartedFunc: func() { started <- struct{}{} }}
	s.tcpSrv = &dns.Server{Addr: s.TCPAddr, Net: "tcp", Handler: mux,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: func() time.Duration { return 10 * time.Second },
		NotifyStartedFunc: func() { started <- struct{}{} }}

	for _, srv := range []*dns.Server{s.udpSrv, s.tcpSrv} {
		s.wg.Add(1)
		go func(srv *dns.Server) {
			defer s.wg.Done()
			if err := srv.ListenAndServe(); err != nil {
				failed <- fmt.Errorf("%s listener on %s: %w", srv.Net, srv.Addr, err)
			}
		}(srv)
	}

	timeout := time.After(5 * time.Second)
	for n := 0; n < 2; {
		select {
		case <-started:
			n++
		case err := <-failed:
			s.shutdown()
			return err
		case <-timeout:
			s.shutdown()
			return fmt.Errorf("dns listeners did not start within 5s")
		}
	}
	s.Logger.Info("dns listeners started", "udp", s.UDPAddr, "tcp", s.TCPAddr)

	go func() {
		select {
		case <-ctx.Done():
		case err := <-failed:
			s.Logger.Error("dns listener stopped", "err", err)
			<-ctx.Done()
		}
		s.shutdown()
	}()
	return nil
}

func (s *Server) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.udpSrv != nil {
		_ = s.udpSrv.ShutdownContext(ctx)
	}
	if s.tcpSrv != nil {
		_ = s.tcpSrv.ShutdownContext(ctx)
	}
}

func (s *Server) AddrUDP() (net.Addr, bool) {
	if s.udpSrv != nil && s.udpSrv.PacketConn != nil {
		return s.udpSrv.PacketConn.LocalAddr(), true
	}
	return nil, false
}

func (s *Server) AddrTCP() (net.Addr, bool) {
	if s.tcpSrv != nil && s.tcpSrv.Listener != nil {
		return s.tcpSrv.Listener.Addr(), true
	}
	return nil, false
}

func (s *Server) Wait() { s.wg.Wait() }
