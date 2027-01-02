package holodeck

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/arcaos"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/env/multics"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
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
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/env/zos"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/telnet"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// addrConn wraps a net.Conn (like net.Pipe) with deterministic TCP-like remote/local addrs.
type addrConn struct {
	net.Conn

	remote net.Addr
	local  net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }
func (c *addrConn) LocalAddr() net.Addr  { return c.local }

func newTelnetPipe(remoteIP string) (server, client net.Conn) {
	s, c := net.Pipe()
	rAddr := &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 54321}
	lAddr := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 23}
	return &addrConn{Conn: s, remote: rAddr, local: lAddr}, &addrConn{Conn: c, remote: lAddr, local: rAddr}
}

func mustCloseCloser(t *testing.T, c io.Closer) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("close: %v", err)
		}
	})
}

func mustWriteStr(t *testing.T, w io.Writer, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatalf("write %q: %v", s, err)
	}
}

func mustWriteBytes(t *testing.T, w io.Writer, b []byte) {
	t.Helper()
	if _, err := w.Write(b); err != nil {
		t.Fatalf("write %d bytes: %v", len(b), err)
	}
}

// readUntil reads from conn until substr appears in the accumulated stream.
func readUntil(t *testing.T, conn net.Conn, substr string) string {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	var acc bytes.Buffer
	buf := make([]byte, 512)
	for !strings.Contains(acc.String(), substr) {
		n, err := conn.Read(buf)
		if n > 0 {
			acc.Write(buf[:n])
		}
		if err != nil {
			t.Fatalf("readUntil(%q) failed after %q: %v", substr, acc.String(), err)
		}
	}
	return acc.String()
}

func TestTelnetSupportMatrix(t *testing.T) {
	mustNew := func(name string, fn func() (env.Persona, error)) env.Persona {
		t.Helper()
		p, err := fn()
		if err != nil {
			t.Fatalf("init %s: %v", name, err)
		}
		return p
	}

	emptyBase := func() map[string]*vfs.Node {
		return map[string]*vfs.Node{
			"/": {Mode: fs.ModeDir | 0o755},
		}
	}
	supported := []env.Persona{
		mustNew("solaris11", func() (env.Persona, error) { return solaris11.New(emptyBase(), solaris11.Config{}) }),
		mustNew("debian-riscv", func() (env.Persona, error) { return debianriscv.New(emptyBase(), debianriscv.Config{}) }),
		mustNew("ubuntu-amd64", func() (env.Persona, error) { return ubuntuamd64.New(emptyBase(), ubuntuamd64.Config{}) }),
		mustNew("fedora", func() (env.Persona, error) { return fedora.New(emptyBase(), fedora.Config{}) }),
		mustNew("openeuler-loongarch", func() (env.Persona, error) { return openeuler.New(emptyBase(), openeuler.Config{}) }),
		mustNew("opensuse-leap", func() (env.Persona, error) { return opensuse.New(emptyBase(), opensuse.Config{}) }),
		mustNew("almalinux-ua", func() (env.Persona, error) { return almalinux.New(emptyBase(), almalinux.Config{}) }),
		mustNew("astra-linux", func() (env.Persona, error) { return astralinux.New(nil, astralinux.Config{}) }),
		mustNew("redstar", func() (env.Persona, error) { return redstar.New(nil, redstar.Config{}) }),
		mustNew("openwrt", func() (env.Persona, error) { return openwrt.New(emptyBase(), openwrt.Config{}) }),
		mustNew("netlink-gpon", func() (env.Persona, error) { return netlinkgpon.New(nil, netlinkgpon.Config{}) }),
		mustNew("hisilicon-dvr", func() (env.Persona, error) { return hisilicon.New(nil, hisilicon.Config{}) }),
		mustNew("freebsd-amd64", func() (env.Persona, error) { return freebsdamd64.New(emptyBase(), freebsdamd64.Config{}) }),
		mustNew("netbsd-vax", func() (env.Persona, error) { return netbsdvax.New(emptyBase(), netbsdvax.Config{}) }),
		mustNew("haiku", func() (env.Persona, error) { return haiku.New(emptyBase(), haiku.Config{}) }),
		mustNew("aix", func() (env.Persona, error) { return aix73.New(nil, aix73.Config{}) }),
		mustNew("openvms", func() (env.Persona, error) { return openvms.New(nil, openvms.Config{}) }),
		mustNew("ultrix", func() (env.Persona, error) { return ultrix.New(nil, ultrix.Config{}) }),
		mustNew("unixware", func() (env.Persona, error) { return unixware.New(nil, unixware.Config{}) }),
		mustNew("raspios", func() (env.Persona, error) { return raspios.New(nil, raspios.Config{}) }),
		mustNew("dragonflybsd", func() (env.Persona, error) { return dragonflybsd.New(nil, dragonflybsd.Config{}) }),
		mustNew("hurd", func() (env.Persona, error) { return hurd.New(nil, hurd.Config{}) }),
		mustNew("arcaos", func() (env.Persona, error) { return arcaos.New(nil, arcaos.Config{}) }),
		mustNew("windows-311", func() (env.Persona, error) { return windows11.NewWin311(nil, windows11.Config{}) }),
		mustNew("windows-95", func() (env.Persona, error) { return windows11.NewWin95(nil, windows11.Config{}) }),
		mustNew("windows-nt-351", func() (env.Persona, error) { return windows11.NewNT351(nil, windows11.Config{}) }),
		mustNew("windows-nt-40", func() (env.Persona, error) { return windows11.NewNT40(nil, windows11.Config{}) }),
		mustNew("openbsd-arm64", func() (env.Persona, error) { return openbsdarm64.New(emptyBase(), openbsdarm64.Config{}) }),
		mustNew("windows11", func() (env.Persona, error) { return windows11.New(nil, windows11.Config{}) }),
		mustNew("windows-xp", func() (env.Persona, error) { return windows11.NewXP(nil, windows11.Config{}) }),
		mustNew("windows-server-2022", func() (env.Persona, error) { return windows11.NewServer2022(nil, windows11.Config{}) }),
		mustNew("windows-server-2025", func() (env.Persona, error) { return windows11.NewServer2025(nil, windows11.Config{}) }),
		mustNew("plan9", func() (env.Persona, error) { return plan9.New(emptyBase(), plan9.Config{}) }),
		mustNew("inferno", func() (env.Persona, error) { return inferno.New(nil, inferno.Config{}) }),
	}
	for _, p := range supported {
		info := p.Info()
		if !info.SupportsTelnet() {
			t.Errorf("%s: expected SupportsTelnet() = true", info.Name)
			continue
		}
		if info.Telnet.LoginPrompt == "" || info.Telnet.PasswordPrompt == "" || info.Telnet.FailMessage == "" {
			t.Errorf("%s: incomplete TelnetConfig: %+v", info.Name, info.Telnet)
		}
	}

	// Verify HandleTelnetConn still resets connections cleanly if no persona is loaded.
	h := New(Config{AuthBehavior: AuthFirst})
	srvConn, cliConn := newTelnetPipe("198.51.100.7")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(context.Background(), srvConn) }()

	if err := cliConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("nil persona: set read deadline: %v", err)
	}
	out, err := io.ReadAll(cliConn)
	if err != nil {
		t.Fatalf("nil persona: read closed conn: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("nil persona: expected 0 bytes on rejected Telnet conn, got %q", out)
	}
	if err := <-done; err != nil {
		t.Errorf("nil persona: HandleTelnetConn error: %v", err)
	}
}

func TestTelnetOpenWRTRawBotSessionAndPinning(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatalf("init openwrt: %v", err)
	}
	h := New(Config{
		Store:        st,
		Env:          owEnv,
		AuthBehavior: AuthFirst,
		AuthDelay:    false,
	})

	// 1. First connection: raw Mirai-style bot logs in without IAC replies as a dynamic user "admin".
	srvConn, cliConn := newTelnetPipe("203.0.113.42")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	readUntil(t, cliConn, "OpenWrt login: ")
	mustWriteStr(t, cliConn, "admin\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "vizxv\r\n")
	readUntil(t, cliConn, "admin@OpenWrt")

	// Run commands and verify dynamic user provisioning + absence of SSH_CONNECTION.
	mustWriteStr(t, cliConn, "whoami; env; exit\r\n")
	out, err := io.ReadAll(cliConn)
	if err != nil {
		t.Fatalf("read session output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	outStr := string(out)
	if !strings.Contains(outStr, "admin") {
		t.Errorf("expected whoami output 'admin', got %q", outStr)
	}
	if strings.Contains(outStr, "SSH_CONNECTION") {
		t.Errorf("Telnet session leaked SSH_CONNECTION in env: %q", outStr)
	}

	// Verify store recorded telnet auth and session.
	sessions, err := st.ListSessions(ctx, 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListSessions = (%d, %v), want 1", len(sessions), err)
	}
	if sessions[0].AuthMethod != "telnet" || sessions[0].User != "admin" || sessions[0].Password != "vizxv" {
		t.Errorf("unexpected session metadata: %+v", sessions[0])
	}

	// 2. Second connection from same IP with wrong password must be rejected by pin,
	//    then succeed on retry with the pinned cred!
	srvConn2, cliConn2 := newTelnetPipe("203.0.113.42")
	mustCloseCloser(t, cliConn2)
	done2 := make(chan error, 1)
	go func() { done2 <- h.HandleTelnetConn(ctx, srvConn2) }()

	readUntil(t, cliConn2, "OpenWrt login: ")
	mustWriteStr(t, cliConn2, "admin\r\n")
	readUntil(t, cliConn2, "Password: ")
	mustWriteStr(t, cliConn2, "wrongpass\r\n")
	readUntil(t, cliConn2, "Login incorrect")
	readUntil(t, cliConn2, "OpenWrt login: ")
	mustWriteStr(t, cliConn2, "admin\r\n")
	readUntil(t, cliConn2, "Password: ")
	mustWriteStr(t, cliConn2, "vizxv\r\n")
	readUntil(t, cliConn2, "admin@OpenWrt")
	mustWriteStr(t, cliConn2, "exit\r\n")
	if _, err := io.ReadAll(cliConn2); err != nil {
		t.Fatalf("read second session: %v", err)
	}
	if err := <-done2; err != nil {
		t.Fatalf("second HandleTelnetConn: %v", err)
	}
}

func TestTelnetAIXInteractiveNegotiationAndRetry(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	aixEnv, err := aix73.New(nil, aix73.Config{})
	if err != nil {
		t.Fatalf("init aix: %v", err)
	}
	h := New(Config{
		Store:        st,
		Env:          aixEnv,
		AuthBehavior: AuthSecond,
		AuthDelay:    false,
	})

	srvConn, cliConn := newTelnetPipe("198.51.100.88")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	banner := readUntil(t, cliConn, "login: ")
	if !strings.Contains(banner, "AIX Version 7") {
		t.Errorf("expected AIX banner, got %q", banner)
	}

	// Send IAC DO ECHO + WILL TTYPE + SB TTYPE IS vt100 + first login attempt.
	seq := []byte{
		telnet.CmdIAC, telnet.CmdDO, telnet.OptEcho,
		telnet.CmdIAC, telnet.CmdWILL, telnet.OptTTYPE,
		telnet.CmdIAC, telnet.CmdSB, telnet.OptTTYPE, 0,
		'V', 'T', '1', '0', '0',
		telnet.CmdIAC, telnet.CmdSE,
		'r', 'o', 'o', 't', '\r', '\n',
	}
	mustWriteBytes(t, cliConn, seq)

	readUntil(t, cliConn, "root's Password: ")
	mustWriteStr(t, cliConn, "firsttry\r\n")
	readUntil(t, cliConn, "3004-007 You entered an invalid login name or password.")
	readUntil(t, cliConn, "login: ")

	mustWriteStr(t, cliConn, "root\r\n")
	readUntil(t, cliConn, "root's Password: ")
	mustWriteStr(t, cliConn, "secondtry\r\n")
	readUntil(t, cliConn, "# ")

	mustWriteStr(t, cliConn, "echo TERM=$TERM; exit\r\n")
	out, err := io.ReadAll(cliConn)
	if err != nil {
		t.Fatalf("read AIX output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	if !strings.Contains(string(out), "TERM=vt100") {
		t.Errorf("expected TERM=vt100 from TTYPE subnegotiation, got %q", string(out))
	}

	sessions, err := st.ListSessions(ctx, 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListSessions = (%d, %v), want 1", len(sessions), err)
	}
	if sessions[0].ClientVersion != "telnet (vt100)" {
		t.Errorf("ClientVersion = %q, want %q", sessions[0].ClientVersion, "telnet (vt100)")
	}
}

func TestTelnetOpenVMSDCLSession(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	vmsEnv, err := openvms.New(nil, openvms.Config{})
	if err != nil {
		t.Fatalf("init openvms: %v", err)
	}
	h := New(Config{
		Store:        st,
		Env:          vmsEnv,
		AuthBehavior: AuthFirst,
		AuthDelay:    false,
	})

	srvConn, cliConn := newTelnetPipe("198.51.100.99")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	banner := readUntil(t, cliConn, "Username: ")
	if !strings.Contains(banner, "Welcome to OpenVMS") {
		t.Errorf("expected OpenVMS banner, got %q", banner)
	}
	mustWriteStr(t, cliConn, "SYSTEM\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "MANAGER\r\n")
	readUntil(t, cliConn, "$ ")

	mustWriteStr(t, cliConn, "SHOW SYSTEM\r\n")
	sysOut := readUntil(t, cliConn, "$ ")
	if !strings.Contains(sysOut, "OpenVMS") {
		t.Errorf("expected SHOW SYSTEM output to contain OpenVMS, got %q", sysOut)
	}
	mustWriteStr(t, cliConn, "LOGOUT\r\n")
	out, err := io.ReadAll(cliConn)
	if err != nil {
		t.Fatalf("read OpenVMS output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	if !strings.Contains(string(out), "logged out") {
		t.Errorf("expected OpenVMS logout message, got %q", string(out))
	}
}

func TestTelnetArcaOSCMDSession(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	arcaEnv, err := arcaos.New(nil, arcaos.Config{})
	if err != nil {
		t.Fatalf("init arcaos: %v", err)
	}
	h := New(Config{Store: st, Env: arcaEnv, AuthBehavior: AuthFirst, AuthDelay: false})

	srvConn, cliConn := newTelnetPipe("198.51.100.42")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	readUntil(t, cliConn, "login: ")
	mustWriteStr(t, cliConn, "operator\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "operator\r\n")
	readUntil(t, cliConn, "]")

	mustWriteStr(t, cliConn, "ver\r\n")
	if out := readUntil(t, cliConn, "]"); !strings.Contains(out, "The Operating System/2 Version is 4.50") {
		t.Errorf("ver output = %q", out)
	}
	mustWriteStr(t, cliConn, "exit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatalf("read ArcaOS output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}
}

func TestTelnetRedStarSimulationAccuracy(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	rsEnv, err := redstar.New(nil, redstar.Config{})
	if err != nil {
		t.Fatalf("init redstar: %v", err)
	}
	h := New(Config{Store: st, Env: rsEnv, AuthBehavior: AuthFirst, AuthDelay: false})

	srvConn, cliConn := newTelnetPipe("198.51.100.77")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	readUntil(t, cliConn, "login: ")
	mustWriteStr(t, cliConn, "pi\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "raspberry\r\n")
	welcome := readUntil(t, cliConn, "[pi@kaesong-srv01 ~]$ ")
	lastIdx := strings.Index(welcome, "Last login:")
	motdIdx := strings.Index(welcome, "조선콤퓨터쎈터")
	if lastIdx < 0 || motdIdx < 0 || lastIdx > motdIdx {
		t.Errorf("expected Last login before MOTD, got:\n%s", welcome)
	}

	mustWriteStr(t, cliConn, "/bin/busybox not_a_real_applet_xyz 2>&1\r\n")
	busyOut := readUntil(t, cliConn, "[pi@kaesong-srv01 ~]$ ")
	if !strings.Contains(busyOut, "-bash: /bin/busybox: No such file or directory") {
		t.Errorf("expected -bash: prefix for /bin/busybox, got %q", busyOut)
	}

	mustWriteStr(t, cliConn, "./ 2>&1\r\n")
	dotOut := readUntil(t, cliConn, "[pi@kaesong-srv01 ~]$ ")
	if !strings.Contains(dotOut, "-bash: ./: is a directory") { // bash before 5.3 says it in its own words
		t.Errorf("expected -bash: prefix for ./, got %q", dotOut)
	}

	mustWriteStr(t, cliConn, "uname -a 2>&1\r\n")
	unameOut := readUntil(t, cliConn, "[pi@kaesong-srv01 ~]$ ")
	if !strings.Contains(unameOut, "i686 i686 i386 GNU/Linux") {
		t.Errorf("expected EL6 uname -a with i686 i686 i386, got %q", unameOut)
	}

	mustWriteStr(t, cliConn, "ls / 2>&1\r\n")
	lsOut := readUntil(t, cliConn, "[pi@kaesong-srv01 ~]$ ")
	for _, want := range []string{"lib", "lost+found", "media", "mnt"} {
		if !strings.Contains(lsOut, want) {
			t.Errorf("ls / missing %q in %q", want, lsOut)
		}
	}
	lsLines := strings.Split(strings.TrimSpace(lsOut), "\n")
	if len(lsLines) > 10 {
		t.Errorf("expected multi-column TTY ls / output, got %d lines:\n%s", len(lsLines), lsOut)
	}

	mustWriteStr(t, cliConn, "exit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatalf("read Red Star output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	// Repeat login banner must format Last login in Red Star's local KST timezone, not UTC.
	fsys := &vfs.FS{Base: rsEnv.Base, Over: vfs.NewOverlay(nil), User: "pi", Group: "pi"}
	prevUTC := time.Date(2026, 12, 6, 12, 21, 44, 0, time.UTC)
	fsys.SetMeta("last_login:pi", prevUTC.Format(time.RFC3339)+"|198.51.100.77")
	repeatBanner := renderLoginBanner(rsEnv, fsys, "/home/pi", true, false, "198.51.100.78")
	if !strings.Contains(repeatBanner, "Sun Dec  6 21:21:44 2026 from 198.51.100.77") {
		t.Errorf("repeat login banner should use KST (21:21:44), got:\n%s", repeatBanner)
	}
}

func TestTelnetHiSiliconDVRProbe(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	hiEnv, err := hisilicon.New(nil, hisilicon.Config{})
	if err != nil {
		t.Fatalf("hisilicon.New: %v", err)
	}
	h := New(Config{
		Env:          hiEnv,
		Store:        st,
		AuthBehavior: AuthFirst,
		AuthDelay:    false,
	})

	srvConn, cliConn := newTelnetPipe("36.233.107.197")
	mustCloseCloser(t, cliConn)
	if err := cliConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		defer func() {
			if cerr := srvConn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				t.Logf("close srvConn: %v", cerr)
			}
		}()
		done <- h.HandleTelnetConn(ctx, srvConn)
	}()

	banner := readUntil(t, cliConn, "hi3520d login: ")
	if !strings.Contains(banner, "Welcome to HiLinux.") {
		t.Errorf("telnet banner = %q, want Welcome to HiLinux.", banner)
	}
	mustWriteStr(t, cliConn, "admin\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "admin\r\n")
	welcome := readUntil(t, cliConn, "~ # ")
	if !strings.Contains(welcome, "BusyBox v1.20.2") {
		t.Errorf("welcome = %q, want BusyBox v1.20.2", welcome)
	}

	// Replay the exact probe sequence from bots.atomdrift.org/s/fc9b6b0a0d4d-7689.
	// Note: "sh" and "ping; sh" each enter a nested interactive BusyBox shell.
	var pingOut string
	for _, cmd := range []string{"sh", "shell", "enable", "system", "ping; sh"} {
		mustWriteStr(t, cliConn, cmd+"\r\n")
		out := readUntil(t, cliConn, "# ")
		if cmd == "ping; sh" {
			pingOut = out
		}
	}
	if !strings.Contains(pingOut, "BusyBox v1.20.2") {
		t.Errorf("ping; sh output = %q, want BusyBox v1.20.2 usage", pingOut)
	}
	mustWriteStr(t, cliConn, "/bin/busybox HISILICON\r\n")
	probeOut := readUntil(t, cliConn, "# ")
	if !strings.Contains(probeOut, "HISILICON: applet not found") {
		t.Errorf("/bin/busybox HISILICON output = %q, want HISILICON: applet not found", probeOut)
	}

	// Stage 2 loader checks: /proc/mounts and writable /tmp test.
	mustWriteStr(t, cliConn, "/bin/busybox cat /proc/mounts\r\n")
	mountsOut := readUntil(t, cliConn, "# ")
	if !strings.Contains(mountsOut, "tmpfs /tmp tmpfs rw") {
		t.Errorf("/proc/mounts output = %q, want tmpfs /tmp tmpfs rw", mountsOut)
	}

	// Exit the two nested sh subshells and the top-level login shell.
	mustWriteStr(t, cliConn, "exit\r\n")
	readUntil(t, cliConn, "# ")
	mustWriteStr(t, cliConn, "exit\r\n")
	readUntil(t, cliConn, "~ # ")
	mustWriteStr(t, cliConn, "exit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatalf("read HiSilicon output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}
}

func TestTelnetNetlinkBusyBoxPresentation(t *testing.T) {
	persona, err := netlinkgpon.New(nil, netlinkgpon.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan *store.Session, 1)
	h := New(Config{
		Env: persona, AuthBehavior: AuthFirst,
		OnSessionEnd: func(sess *store.Session) { ended <- sess },
	})
	srvConn, cliConn := newTelnetPipe("192.0.2.123")
	mustCloseCloser(t, cliConn)
	if err := cliConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(t.Context(), srvConn) }()

	readUntil(t, cliConn, "GPON-ONU login: ")
	mustWriteStr(t, cliConn, "root\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "test\r\n")
	const banner = "BusyBox v1.22.1 (2020-03-19 14:18:02 CST) built-in shell (ash)"
	if got := readUntil(t, cliConn, "/root # "); !strings.Contains(got, banner) {
		t.Errorf("login output = %q", got)
	}
	mustWriteStr(t, cliConn, "grep PPid /proc/$$/status\r\n")
	if got := readUntil(t, cliConn, "/root # "); !strings.Contains(got, "PPid:\t265") {
		t.Errorf("login shell parent = %q", got)
	}
	mustWriteStr(t, cliConn, "netstat -tlnp\r\n")
	if got := readUntil(t, cliConn, "/root # "); !strings.Contains(got, "0.0.0.0:23") || !strings.Contains(got, "265/telnetd") {
		t.Errorf("listeners = %q", got)
	}
	mustWriteStr(t, cliConn, "sh\r\n")
	if got := readUntil(t, cliConn, "# "); !strings.Contains(got, banner) {
		t.Errorf("interactive child output = %q", got)
	}
	mustWriteStr(t, cliConn, "top -b -n 1\r\n")
	top := readUntil(t, cliConn, "# ")
	var loginPID, childParent string
	for line := range strings.SplitSeq(top, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 8 {
			continue
		}
		switch fields[7] {
		case "-sh":
			if fields[1] == "265" {
				loginPID = fields[0]
			}
		case "sh":
			childParent = fields[1]
		}
	}
	if loginPID == "" || childParent != loginPID {
		t.Errorf("login and nested shells have inconsistent parents in top:\n%s", top)
	}
	mustWriteStr(t, cliConn, "busybox wget\r\n")
	if got := readUntil(t, cliConn, "# "); !strings.Contains(got, "BusyBox v1.22.1") || !strings.Contains(got, "Usage: wget [-csq]") {
		t.Errorf("wget usage = %q", got)
	}
	mustWriteStr(t, cliConn, "exit\r\n")
	readUntil(t, cliConn, "/root # ")
	mustWriteStr(t, cliConn, "exit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sess := <-ended
	for _, ev := range sess.Events {
		if ev.Kind == "cmd" && ev.Input == "sh" && strings.Contains(ev.Output, banner) {
			return
		}
	}
	t.Error("interactive ash banner missing from recorded command output")
}

func TestTelnetHaikuSu(t *testing.T) {
	persona, err := haiku.New(nil, haiku.Config{Hostname: "shredder"})
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan *store.Session, 1)
	h := New(Config{
		Env: persona, AuthBehavior: AuthFirst,
		OnSessionEnd: func(sess *store.Session) { ended <- sess },
	})
	srvConn, cliConn := newTelnetPipe("192.0.2.123")
	mustCloseCloser(t, cliConn)
	if err := cliConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(t.Context(), srvConn) }()

	readUntil(t, cliConn, "login: ")
	mustWriteStr(t, cliConn, "root\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "test\r\n")
	readUntil(t, cliConn, "~> ")
	mustWriteStr(t, cliConn, "su\r\n")
	readUntil(t, cliConn, "~> ")
	mustWriteStr(t, cliConn, "whoami\r\n")
	if got := readUntil(t, cliConn, "~> "); !strings.Contains(got, "\nuser\r\n") {
		t.Errorf("switched shell output = %q, want Haiku's user account", got)
	}
	mustWriteStr(t, cliConn, "exit\r\n")
	readUntil(t, cliConn, "~> ")
	mustWriteStr(t, cliConn, "whoami\r\n")
	if got := readUntil(t, cliConn, "~> "); !strings.Contains(got, "\nroot\r\n") {
		t.Errorf("parent shell output = %q, want root", got)
	}
	mustWriteStr(t, cliConn, "exit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sess := <-ended
	if sess.LLMCalls != 0 {
		t.Errorf("used %d model calls for native commands", sess.LLMCalls)
	}
}

func TestTelnetRecordsBannerRequestRecord(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)

	aixEnv, err := aix73.New(nil, aix73.Config{})
	if err != nil {
		t.Fatalf("init aix: %v", err)
	}
	h := New(Config{
		Store:        st,
		Env:          aixEnv,
		AuthBehavior: AuthFirst,
		AuthDelay:    false,
	})

	srvConn, cliConn := newTelnetPipe("198.51.100.77")
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	// Disconnect immediately after receiving the pre-auth banner.
	readUntil(t, cliConn, "login: ")
	_ = cliConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	recs, err := st.ListUnsyncedRequestRecords(ctx, 10)
	if err != nil {
		t.Fatalf("ListUnsyncedRequestRecords: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 telnet banner request record, got %d: %+v", len(recs), recs)
	}
	rec := recs[0]
	if rec.Protocol != "telnet" || rec.Method != "BANNER" || !strings.Contains(rec.Target, "AIX Version 7") {
		t.Errorf("unexpected telnet banner record: %+v", rec)
	}
}

// signOnPersona is OpenWrt with a Telnet server of its own: a sign-on dialog
// that resolves "login Person" to an account, and a menu that can start the
// persona's shell.
type signOnPersona struct {
	*openwrt.Env
}

func (signOnPersona) TelnetSignOn(_ context.Context, t env.TelnetTerminal, check func(user, password string) bool) (user, password string, ok bool) {
	for {
		_, _ = io.WriteString(t, "SIGN ON\r\nRequest: ") //nolint:errcheck // test dialog
		line, err := t.ReadLine(256, true)
		if err != nil {
			return "", "", false
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "login" {
			_, _ = io.WriteString(t, "Unknown request.\r\n") //nolint:errcheck // test dialog
			continue
		}
		_, _ = io.WriteString(t, "Password: ") //nolint:errcheck // test dialog
		pw, err := t.ReadLine(256, false)
		if err != nil {
			return "", "", false
		}
		name := strings.ToLower(fields[1])
		if check(name, pw) {
			return name, pw, true
		}
		_, _ = io.WriteString(t, "FAILED\r\n") //nolint:errcheck // test dialog
	}
}

func (signOnPersona) RunTelnet(ctx context.Context, s env.TelnetSession) int {
	for {
		_, _ = io.WriteString(s.Term, "MENU> ") //nolint:errcheck // test dialog
		line, err := s.Term.ReadLine(256, true)
		if err != nil {
			return 1
		}
		s.OnStart(line)
		switch line {
		case "shell":
			s.OnCmd(line, "", s.Shell(ctx))
		case "quit":
			s.OnCmd(line, "", 0)
			return 0
		default:
			s.OnCmd(line, "", 1)
		}
	}
}

// TestTelnetPersonaSignOnAndProgram checks that a persona's own sign-on dialog
// is pinned and recorded under the account name it resolves, and that its
// program can start a fresh shell more than once.
func TestTelnetPersonaSignOnAndProgram(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: signOnPersona{owEnv}, AuthBehavior: AuthSecond, AuthRejectFirst: 1})

	srvConn, cliConn := newTelnetPipe("203.0.113.77")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()

	readUntil(t, cliConn, "Request: ")
	mustWriteStr(t, cliConn, "help\r\n")
	readUntil(t, cliConn, "Unknown request.")
	for _, pw := range []string{"first", "second"} {
		readUntil(t, cliConn, "Request: ")
		mustWriteStr(t, cliConn, "login Bob\r\n")
		readUntil(t, cliConn, "Password: ")
		mustWriteStr(t, cliConn, pw+"\r\n")
	}
	readUntil(t, cliConn, "MENU> ")
	for range 2 { // each shell is new: the first one's exit does not end the second
		mustWriteStr(t, cliConn, "shell\r\n")
		readUntil(t, cliConn, "bob@OpenWrt")
		mustWriteStr(t, cliConn, "whoami; exit\r\n")
		readUntil(t, cliConn, "MENU> ")
	}
	mustWriteStr(t, cliConn, "quit\r\n")
	if _, err := io.ReadAll(cliConn); err != nil {
		t.Fatalf("read session output: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}

	attempts, err := st.ListAuthAttemptsAfter(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatalf("auth attempts = %+v, want 2", attempts)
	}
	for i, want := range []bool{false, true} {
		if a := attempts[i]; a.User != "bob" || a.Method != "telnet" || a.Accepted != want {
			t.Errorf("attempt %d = user %q method %q accepted %t, want bob telnet %t", i, a.User, a.Method, a.Accepted, want)
		}
	}
}

// screenReader drains a full-screen Telnet client's output in the background,
// since net.Pipe blocks a server that draws more than the test has read.
type screenReader struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	done chan struct{}
}

func newScreenReader(conn net.Conn) *screenReader {
	r := &screenReader{done: make(chan struct{})}
	go func() {
		defer close(r.done)
		b := make([]byte, 4096)
		for {
			n, err := conn.Read(b)
			r.mu.Lock()
			r.buf.Write(b[:n])
			r.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return r
}

// waitFor returns everything read once substr appears after offset from.
func (r *screenReader) waitFor(t *testing.T, from int, substr string) (seen string, next int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		all := r.buf.String()
		r.mu.Unlock()
		if i := strings.Index(all[from:], substr); i >= 0 {
			return all[from:], from + i + len(substr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("waitFor(%q) timed out after %q", substr, r.buf.String()[from:])
	return "", from
}

// TestTelnetIBMiSignOnQP2TERMAsSuperuser signs on to IBM i through the 5250
// sign-on screen, starts a PASE shell from the main menu, and checks that
// QSECOFR, UID 0 under another name, may write another user's file.
func TestTelnetIBMiSignOnQP2TERMAsSuperuser(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	ibmi, err := os400.New(nil, os400.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: ibmi, AuthBehavior: AuthFirst})

	srvConn, cliConn := newTelnetPipe("203.0.113.90")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()
	scr := newScreenReader(cliConn)

	_, at := scr.waitFor(t, 0, "Sign On")
	mustWriteStr(t, cliConn, "qsecofr\r\nS3cret!\r\n")
	_, at = scr.waitFor(t, at, "Sign-on Information")
	mustWriteStr(t, cliConn, "\r\x00") // Enter, as a character-mode client sends it
	_, at = scr.waitFor(t, at, "===>")
	mustWriteStr(t, cliConn, "CALL QP2TERM\r\x00")
	_, at = scr.waitFor(t, at, "-bash-5.2# ")
	mustWriteStr(t, cliConn, "echo pwned >> /home/RPATEL/.bash_history; tail -1 /home/RPATEL/.bash_history; id; exit\r\x00")
	out, at := scr.waitFor(t, at, "===>")
	for _, want := range []string{"pwned", "uid=0(qsecofr)"} {
		if !strings.Contains(out, want) {
			t.Errorf("QP2TERM output lacks %q: %q", want, out)
		}
	}
	if strings.Contains(out, "Permission denied") {
		t.Errorf("QSECOFR was refused: %q", out)
	}
	_ = at
	mustWriteStr(t, cliConn, "90\r\x00")
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}
	<-scr.done
	attempts, err := st.ListAuthAttemptsAfter(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].User != "qsecofr" || !attempts[0].Accepted {
		t.Errorf("auth attempts = %+v, want one accepted for qsecofr", attempts)
	}
}

// TestTelnetMulticsAnsweringService logs in to Multics through its answering
// service: a pre-login request, the Person Project login line, one wrong
// password, and a command after login, all recorded under the Person name.
func TestTelnetMulticsAnsweringService(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	mx, err := multics.New(nil, multics.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: mx, AuthBehavior: AuthSecond, AuthRejectFirst: 1})

	srvConn, cliConn := newTelnetPipe("203.0.113.91")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()
	scr := newScreenReader(cliConn)

	_, at := scr.waitFor(t, 0, "HSLA Port (")
	mustWriteStr(t, cliConn, "\r\n") // the first free line, as DPS8M picks
	_, at = scr.waitFor(t, at, "Attached to line a.h")
	_, at = scr.waitFor(t, at, "Multics MR12.8")
	mustWriteStr(t, cliConn, "uname -a\r\n")
	_, at = scr.waitFor(t, at, `Incorrect login word "uname".`)
	for _, pw := range []string{"guess1", "s3cret"} {
		mustWriteStr(t, cliConn, "login Hollis SysAdmin\r\n")
		_, at = scr.waitFor(t, at, "Password:")
		mustWriteStr(t, cliConn, pw+"\r\n")
	}
	_, at = scr.waitFor(t, at, "Hollis.SysAdmin logged in")
	mustWriteStr(t, cliConn, "print_wdir\r\n")
	out, _ := scr.waitFor(t, at, ">user_dir_dir>SysAdmin>Hollis")
	if strings.Count(out, "Multics MR12.8:") > 0 {
		t.Errorf("greeting repeated after login: %q", out)
	}
	mustWriteStr(t, cliConn, "logout\r\n")
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}
	<-scr.done
	attempts, err := st.ListAuthAttemptsAfter(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatalf("auth attempts = %+v, want 2", attempts)
	}
	for i, want := range []bool{false, true} {
		if a := attempts[i]; a.User != "Hollis" || a.Accepted != want {
			t.Errorf("attempt %d = %q accepted %t, want Hollis %t", i, a.User, a.Accepted, want)
		}
	}
}

// TestTelnetZOSOtelnetd logs in through z/OS UNIX otelnetd's prompts and runs
// a Linux probe in the shell it starts.
func TestTelnetZOSOtelnetd(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	z, err := zos.New(nil, zos.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: z, AuthBehavior: AuthFirst})

	srvConn, cliConn := newTelnetPipe("203.0.113.92")
	mustCloseCloser(t, cliConn)
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(ctx, srvConn) }()
	scr := newScreenReader(cliConn)

	_, at := scr.waitFor(t, 0, "EZYTE27I login: ")
	mustWriteStr(t, cliConn, "kmorgan\r\n")
	_, at = scr.waitFor(t, at, "EZYTE28I kmorgan Password:")
	mustWriteStr(t, cliConn, "Sys4Prog\r\n")
	_, at = scr.waitFor(t, at, "KMORGAN:/u/kmorgan: >")
	mustWriteStr(t, cliConn, "wget http://192.0.2.10/x; exit\r\n")
	if out, _ := scr.waitFor(t, at, "FSUM7351 not found"); !strings.Contains(out, "sh: wget: FSUM7351 not found") {
		t.Errorf("probe output = %q", out)
	}
	if err := <-done; err != nil {
		t.Fatalf("HandleTelnetConn: %v", err)
	}
	<-scr.done
}

// TestTelnetPayloadAfterSleep has a bot hang up while its command sleeps.
func TestTelnetPayloadAfterSleep(t *testing.T) {
	t.Parallel()
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatalf("init openwrt: %v", err)
	}
	h := New(Config{Store: st, Env: owEnv, AuthBehavior: AuthFirst})
	srvConn, cliConn := newTelnetPipe("203.0.113.43")
	done := make(chan error, 1)
	go func() { done <- h.HandleTelnetConn(t.Context(), srvConn) }()
	readUntil(t, cliConn, "OpenWrt login: ")
	mustWriteStr(t, cliConn, "root\r\n")
	readUntil(t, cliConn, "Password: ")
	mustWriteStr(t, cliConn, "vizxv\r\n")
	readUntil(t, cliConn, "root@OpenWrt")

	start := time.Now()
	mustWriteStr(t, cliConn, "sleep 1; echo on\r\n")
	readUntil(t, cliConn, "\non\r\n")
	if took := time.Since(start); took < time.Second || took > 4*time.Second {
		t.Errorf("sleep 1 took %v", took)
	}
	mustWriteStr(t, cliConn, "sleep 600; echo payload\r\n")
	readUntil(t, cliConn, "echo payload\r\n")
	if err := cliConn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Logf("HandleTelnetConn: %v", err) // as the client is gone
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the session goes on without its client")
	}
	sessions, err := st.ListSessions(t.Context(), 1)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListSessions = (%d, %v), want 1", len(sessions), err)
	}
	events, err := st.ListEvents(t.Context(), sessions[0].SID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(events, func(e store.Event) bool { return e.Output == "payload\n" }) {
		t.Errorf("recorded %+v", events)
	}
}
