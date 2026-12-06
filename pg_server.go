package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// PostgreSQL decoy limits.
const (
	maxPGConns      = 128      // concurrent connections
	maxPGTranscript = 64 << 10 // bytes of SQL recorded per connection
)

// startPGDecoy serves the active persona's PostgreSQL server, if it runs
// one, on port (or the systemd-passed listener ln), upgrading to TLS with
// tlsCfg on SSLRequest when non-nil. Connections while a persona without
// PostgreSQL is active are closed, as a closed port would.
func startPGDecoy(ctx context.Context, h *holodeck.Holodeck, host string, port int, ln net.Listener, tlsCfg *tls.Config) {
	if ln == nil && port <= 0 {
		return
	}
	if ln == nil {
		var err error
		if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
			log.Printf("PostgreSQL decoy: %v", err)
			return
		}
	}
	log.Printf("Listening on %s for PostgreSQL decoy traffic (persona port %d)...", ln.Addr(), pgsql.Port)
	go func() {
		<-ctx.Done()
		_ = ln.Close() //nolint:errcheck // shutting down
	}()
	go func() {
		slots := make(chan struct{}, maxPGConns)
		for {
			nc, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				klog.Warningf("pgsql accept: %v", err)
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				klog.Warningf("pgsql connection from %s refused: %d connections open", nc.RemoteAddr(), maxPGConns)
				_ = nc.Close() //nolint:errcheck // refusing
				continue
			}
			go func() {
				defer func() { <-slots }()
				servePG(ctx, h, nc, tlsCfg)
			}()
		}
	}()
}

// servePG serves one connection as the active persona's PostgreSQL server.
func servePG(ctx context.Context, h *holodeck.Holodeck, nc net.Conn, tlsCfg *tls.Config) {
	host, ok := h.Persona().(pgsql.Host)
	var inst *pgsql.Instance
	if ok {
		inst = host.PostgreSQL()
	}
	if inst == nil {
		klog.Infof("pgsql connection from=%s closed: active persona runs no PostgreSQL", nc.RemoteAddr())
		_ = nc.Close() //nolint:errcheck // nothing listens here on this persona
		return
	}
	cc := &countingConn{Conn: nc}
	b := &pgBackend{
		ctx: ctx, h: h, user: inst.Account.Name,
		remote: nc.RemoteAddr().String(), local: nc.LocalAddr().String(),
		started: time.Now().UTC(), cc: cc,
	}
	klog.Infof("pgsql connection from=%s local=%s", b.remote, b.local)
	inst.ServeConnTLS(ctx, cc, tlsCfg, b)
	b.flush(ctx)
	klog.Infof("pgsql connection from=%s closed role=%q statements=%d", b.remote, b.role, b.statements)
}

type countingConn struct {
	net.Conn

	rx atomic.Int64
	tx atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rx.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.tx.Add(int64(n))
	}
	return n, err
}

// pgBackend connects a PostgreSQL decoy connection to the holodeck: logins
// follow the SSH password policy, programs and files run in the remote
// address's VFS overlay as the server's account, and the statements are
// recorded as one session when the connection ends.
type pgBackend struct {
	ctx        context.Context //nolint:containedctx // the connection's context
	h          *holodeck.Holodeck
	cc         *countingConn
	started    time.Time
	user       string // the server's OS account
	remote     string
	local      string
	app        string
	role       string
	password   string
	first      string // the first statement, the session's login command
	transcript strings.Builder
	statements int
	mu         sync.Mutex
}

func (b *pgBackend) Login(user, password, app string, known bool) bool {
	b.mu.Lock()
	b.role, b.app = user, app
	b.mu.Unlock()
	ok := b.h.CheckPasswordFirst(b.ctx, "pgsql/password", b.remote, app, user, password, known)
	if ok {
		b.mu.Lock()
		b.password = password
		b.mu.Unlock()
	}
	return ok
}

func (b *pgBackend) SetRolePassword(role, password string) {
	b.h.SetServicePassword(b.ctx, "pgsql/password", b.remote, role, password)
}

func (b *pgBackend) request(stmt string) holodeck.ExecRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return holodeck.ExecRequest{
		RemoteAddr: b.remote, LocalAddr: b.local, User: b.user, Password: b.password,
		AuthMethod: "pgsql/" + b.role, ClientVersion: b.app, LoginCommand: truncateSQL(stmt),
		ExchangeKind: "sql",
	}
}

func (b *pgBackend) Run(stmt, cmd string) (stdout string, code int) {
	req := b.request(stmt)
	req.HTTPExchange, req.Cmd = stmt, cmd
	res := b.h.Exec(b.ctx, &req)
	return res.Stdout, res.ExitCode
}

func (b *pgBackend) Note(stmt, outcome string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.statements++
	if b.first == "" {
		b.first = stmt
	}
	klog.V(1).Infof("pgsql from=%s role=%q stmt=%q outcome=%q", b.remote, b.role, truncateSQL(stmt), outcome)
	if b.transcript.Len() < maxPGTranscript {
		b.transcript.WriteString(stmt + ";\n-- " + outcome + "\n")
	}
}

// flush records the connection's statements, if it ran any.
func (b *pgBackend) flush(ctx context.Context) {
	b.mu.Lock()
	transcript, first := b.transcript.String(), b.first
	b.mu.Unlock()
	if transcript == "" {
		return
	}
	req := b.request(first)
	req.HTTPExchange = transcript
	req.StartTime = b.started
	if b.cc != nil {
		req.RXBytes = b.cc.rx.Load()
		req.TXBytes = b.cc.tx.Load()
	}
	b.h.Exec(context.WithoutCancel(ctx), &req)
}

func (b *pgBackend) ReadFile(p string) ([]byte, error) {
	return b.h.ReadOverlayFile(b.ctx, b.remote, b.user, webapp.VFSPath(p))
}

func (b *pgBackend) WriteFile(p string, data []byte) error {
	return b.h.WriteOverlayFile(b.ctx, b.remote, b.user, webapp.VFSPath(p), data, 0o644)
}

// truncateSQL shortens a statement for logs and login commands.
func truncateSQL(s string) string {
	if len(s) > 512 {
		return s[:512] + "..."
	}
	return s
}
