package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"k8s.io/klog/v2"
)

func startTelnetServer(
	ctx context.Context,
	deck *holodeck.Holodeck,
	sshState *sshPersonaState,
	persona env.Persona,
	systemdLn net.Listener,
) (*telnetServer, error) {
	if systemdLn == nil && *telnetPortFlag <= 0 {
		return nil, nil //nolint:nilnil // Telnet disabled when neither socket-activated nor configured
	}
	telnetAddr := ""
	if *telnetPortFlag > 0 {
		telnetAddr = net.JoinHostPort(*listenFlag, strconv.Itoa(*telnetPortFlag))
	}
	srv := newTelnetServer(deck, sshState, telnetAddr, systemdLn)
	if err := srv.start(ctx, persona); err != nil {
		return nil, err
	}
	return srv, nil
}

// telnetServer manages the incoming Telnet TCP listener lifecycle across
// startup, systemd socket activation, and live OS persona rotations.
type telnetServer struct {
	deck      *holodeck.Holodeck
	sshState  *sshPersonaState
	systemdLn net.Listener
	ln        net.Listener
	addr      string
	mu        sync.Mutex
	closed    bool
}

func newTelnetServer(deck *holodeck.Holodeck, sshState *sshPersonaState, addr string, systemdLn net.Listener) *telnetServer {
	return &telnetServer{
		deck:      deck,
		sshState:  sshState,
		addr:      addr,
		systemdLn: systemdLn,
	}
}

func (s *telnetServer) start(ctx context.Context, persona env.Persona) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	systemdLn := s.systemdLn
	s.mu.Unlock()

	if systemdLn != nil {
		if persona != nil && persona.Info().SupportsTelnet() {
			log.Printf("Telnet listening on %s (systemd socket activation) as %s", systemdLn.Addr(), persona.Info().Name)
		} else {
			name := ""
			if persona != nil {
				name = persona.Info().Name
			}
			log.Printf("Telnet socket %s (systemd socket activation) armed; active persona %q does not support Telnet (rejecting until rotated)",
				systemdLn.Addr(), name)
		}
		go s.serve(ctx, systemdLn)
		return nil
	}
	return s.syncPersona(ctx, persona)
}

func (s *telnetServer) syncPersona(ctx context.Context, persona env.Persona) error {
	if s == nil {
		return nil
	}
	supports := persona != nil && persona.Info().SupportsTelnet()
	name := ""
	if persona != nil {
		name = persona.Info().Name
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.systemdLn != nil {
		if supports {
			log.Printf("Telnet active on %s for %s", s.systemdLn.Addr(), name)
		} else {
			log.Printf("Telnet inactive for %s (resetting connections on %s)", name, s.systemdLn.Addr())
		}
		return nil
	}
	if s.addr == "" {
		return nil
	}
	if supports {
		if s.ln != nil {
			log.Printf("Telnet active on %s for %s", s.ln.Addr(), name)
			return nil
		}
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", s.addr)
		if err != nil {
			return fmt.Errorf("listen telnet %s: %w", s.addr, err)
		}
		s.ln = ln
		log.Printf("Telnet listening on %s as %s", ln.Addr(), name)
		go s.serve(ctx, ln)
		return nil
	}
	if s.ln != nil {
		addr := s.ln.Addr().String()
		_ = s.ln.Close() //nolint:errcheck // stop listening while rotated to non-Telnet persona
		s.ln = nil
		log.Printf("Telnet stopped on %s (%s does not support incoming Telnet)", addr, name)
	} else {
		log.Printf("Telnet disabled for %s (OS does not support incoming Telnet)", name)
	}
	return nil
}

func (s *telnetServer) activePort(persona env.Persona) int {
	if s == nil || persona == nil || !persona.Info().SupportsTelnet() {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0
	}
	ln := s.systemdLn
	if ln == nil {
		ln = s.ln
	}
	if ln == nil {
		return 0
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); ok && ta.Port > 0 {
		return ta.Port
	}
	return 0
}

func (s *telnetServer) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	s.ln = nil
	systemdLn := s.systemdLn
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close() //nolint:errcheck // best-effort shutdown
	}
	if systemdLn != nil {
		_ = systemdLn.Close() //nolint:errcheck // best-effort shutdown
	}
}

func (s *telnetServer) serve(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			klog.V(1).Infof("telnet accept error: %v", err)
			return
		}
		untrack := s.sshState.trackConn(conn)
		go func(c net.Conn) {
			defer func() {
				if untrack != nil {
					untrack()
				}
				if r := recover(); r != nil {
					klog.Errorf("panic recovered in Telnet session handler from %s: %v", c.RemoteAddr(), r)
				}
			}()
			if err := s.deck.HandleTelnetConn(ctx, c); err != nil {
				klog.V(1).Infof("telnet handler error from=%s: %v", c.RemoteAddr(), err)
			}
		}(conn)
	}
}
