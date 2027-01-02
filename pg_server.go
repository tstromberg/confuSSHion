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

	"github.com/tstromberg/confuSSHion/pkg/clock"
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
	ctx = context.WithValue(ctx, clock.HoldKey{}, cc.hold)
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

// hold keeps the connection from timing out while a command sleeps for d.
func (c *countingConn) hold(d time.Duration) {
	if err := c.SetDeadline(time.Now().Add(min(d, clock.MaxSession) + 5*time.Minute)); err != nil {
		klog.V(2).Infof("hold connection from=%s: %v", c.RemoteAddr(), err)
	}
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

// pgPendingCmd holds a shell command executed by a SQL statement until Note
// records the triggering SQL statement, keeping SQL and cmd events ordered.
type pgPendingCmd struct {
	cmd      string
	output   string
	exitCode int
}

// pgBackend connects a PostgreSQL decoy connection to the holodeck: logins
// follow the SSH password policy, programs and files run in the remote
// address's VFS overlay as the server's account, and the entire connection's
// SQL statements, shell commands, and dropped files are recorded under one
// unified session in chronological order.
type pgBackend struct {
	ctx             context.Context //nolint:containedctx // the connection's context
	h               *holodeck.Holodeck
	cc              *countingConn
	ss              *holodeck.ServiceSession
	started         time.Time
	user            string // the server's OS account
	remote          string
	local           string
	app             string
	role            string
	database        string
	password        string
	pendingSQLInput string
	pendingSQL      strings.Builder
	pendingSQLError bool
	pendingCmds     []pgPendingCmd
	sqlRecorded     int
	statements      int
	mu              sync.Mutex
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

func (b *pgBackend) SetDatabase(database string) {
	b.mu.Lock()
	b.database = database
	b.mu.Unlock()
}

func (b *pgBackend) ensureSession(firstStmt string) *holodeck.ServiceSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ss != nil {
		return b.ss
	}
	req := holodeck.ExecRequest{
		StartTime:     b.started,
		RemoteAddr:    b.remote,
		LocalAddr:     b.local,
		User:          b.user,
		Password:      b.password,
		AuthMethod:    "pgsql/" + b.role,
		ClientVersion: b.app,
		LoginCommand:  truncateSQL("-- database: " + strconv.Quote(b.database) + "\n" + pgsql.RedactRolePasswords(firstStmt)),
		ExchangeKind:  "sql",
	}
	b.ss = b.h.StartServiceSession(b.ctx, &req)
	return b.ss
}

func (b *pgBackend) Run(stmt, cmd string) (stdout string, code int) {
	return b.RunStdin(stmt, cmd, "")
}

func (b *pgBackend) RunStdin(stmt, cmd, stdin string) (stdout string, code int) {
	ss := b.ensureSession(stmt)
	res := ss.RunCommand(b.ctx, cmd, []byte(stdin))
	b.mu.Lock()
	b.pendingCmds = append(b.pendingCmds, pgPendingCmd{
		cmd:      cmd,
		output:   res.Stdout + res.Stderr,
		exitCode: res.ExitCode,
	})
	b.mu.Unlock()
	return res.Stdout, res.ExitCode
}

func (b *pgBackend) Note(stmt, outcome string) {
	b.h.WaitForCPU(b.ctx, b.remote)
	stmt = pgsql.RedactRolePasswords(stmt)
	ss := b.ensureSession(stmt)
	var entry strings.Builder
	entry.WriteString(stmt)
	entry.WriteString(";\n")
	if outcome != "" {
		for line := range strings.SplitSeq(outcome, "\n") {
			entry.WriteString("-- ")
			entry.WriteString(line)
			entry.WriteByte('\n')
		}
	}

	b.mu.Lock()
	b.statements++
	klog.V(1).Infof("pgsql from=%s role=%q db=%q stmt=%q outcome=%q", b.remote, b.role, b.database, truncateSQL(stmt), truncateSQL(outcome))
	if b.sqlRecorded < maxPGTranscript {
		if b.pendingSQLInput == "" {
			b.pendingSQLInput = truncateSQL(stmt)
		}
		b.pendingSQL.WriteString(entry.String())
		b.pendingSQLError = b.pendingSQLError || strings.HasPrefix(outcome, "ERROR:  ")
		b.sqlRecorded += entry.Len()
	}
	var flushSQL, flushInput string
	var exitCode int
	var cmds []pgPendingCmd
	if len(b.pendingCmds) > 0 {
		flushSQL, flushInput, exitCode = b.takePendingSQL()
		cmds = b.pendingCmds
		b.pendingCmds = nil
	}
	b.mu.Unlock()

	if flushSQL != "" {
		ss.RecordEvent(b.ctx, "sql", flushInput, flushSQL, exitCode)
	}
	for _, c := range cmds {
		ss.RecordEvent(b.ctx, "cmd", c.cmd, c.output, c.exitCode)
	}
}

// takePendingSQL drains the transcript batch. The caller holds b.mu.
func (b *pgBackend) takePendingSQL() (output, input string, exitCode int) {
	output, input = b.pendingSQL.String(), b.pendingSQLInput
	if b.pendingSQLError {
		exitCode = 1
	}
	b.pendingSQL.Reset()
	b.pendingSQLInput = ""
	b.pendingSQLError = false
	return output, input, exitCode
}

// flush records any remaining SQL statements and closes the connection's
// unified session.
func (b *pgBackend) flush(ctx context.Context) {
	b.mu.Lock()
	ss := b.ss
	sqlText, sqlInput, exitCode := b.takePendingSQL()
	cmds := b.pendingCmds
	b.pendingCmds = nil
	b.mu.Unlock()

	if ss == nil {
		return
	}
	bg := context.WithoutCancel(ctx)
	if sqlText != "" {
		ss.RecordEvent(bg, "sql", sqlInput, sqlText, exitCode)
	}
	for _, c := range cmds {
		ss.RecordEvent(bg, "cmd", c.cmd, c.output, c.exitCode)
	}
	var rx, tx int64
	if b.cc != nil {
		rx = b.cc.rx.Load()
		tx = b.cc.tx.Load()
	}
	ss.Close(bg, rx, tx)
}

func (b *pgBackend) ReadFile(p string) ([]byte, error) {
	b.mu.Lock()
	ss := b.ss
	b.mu.Unlock()
	if ss != nil {
		return ss.ReadFile(b.ctx, webapp.VFSPath(p), "pgsql-read "+p)
	}
	return b.h.ReadOverlayFile(b.ctx, b.remote, b.user, webapp.VFSPath(p))
}

func (b *pgBackend) WriteFile(p string, data []byte) error {
	ss := b.ensureSession("WRITE " + p)
	return ss.WriteFile(b.ctx, webapp.VFSPath(p), data, 0o644, "pgsql-write "+p)
}

// truncateSQL shortens a statement for logs and login commands.
func truncateSQL(s string) string {
	if len(s) > 512 {
		return s[:512] + "..."
	}
	return s
}
