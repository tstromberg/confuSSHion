package unixcmd

import (
	"context"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newMonitorTestShell(t *testing.T, cmd shell.Command) (*shell.Shell, net.Conn, *sync.Mutex, *strings.Builder, *[]string) {
	t.Helper()
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":            {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/top": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 2000, "/", map[string]string{"PATH": "/usr/bin", "TERM": "xterm-256color"})
	sh.Cmds = map[string]shell.Command{"/usr/bin/top": cmd}
	sh.Resize(80, 14)

	var recMu sync.Mutex
	var recorded []string
	sh.OnCommand = func(line, out string, _ int) {
		recMu.Lock()
		recorded = append(recorded, line+"|"+out)
		recMu.Unlock()
	}

	srv, cli := net.Pipe()
	var wireMu sync.Mutex
	var wire strings.Builder
	go func() {
		var buf [4096]byte
		for {
			n, rerr := cli.Read(buf[:])
			if n > 0 {
				wireMu.Lock()
				wire.Write(buf[:n])
				wireMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		sh.RunInteractive(t.Context(), srv, func(*shell.Shell) string { return "# " })
	}()
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
		<-done
	})
	return sh, cli, &wireMu, &wire, &recorded
}

func waitWireContains(t *testing.T, mu *sync.Mutex, buf *strings.Builder, sub string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		s := buf.String()
		mu.Unlock()
		if strings.Contains(s, sub) {
			return s
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	s := buf.String()
	mu.Unlock()
	t.Fatalf("timed out waiting for %q in wire output:\n%q", sub, s)
	return ""
}

func TestInteractiveTopAltScreenKeysAndTypeAhead(t *testing.T) {
	h := &Host{Boot: time.Now().Add(-2 * time.Hour), Hostname: "box", Load: [3]float64{0.12, 0.08, 0.05}, Style: Linux}
	mem := Memory{TotalKB: 8 << 20, FreeKB: 4 << 20, AvailableKB: 5 << 20, BuffersKB: 256 << 10, CachedKB: 1 << 20, SwapTotalKB: 2 << 20, SwapFreeKB: 2 << 20}
	procs := func(p *shell.Proc) []Proc {
		return []Proc{
			{PID: 1, PPID: 0, User: "root", Stat: "Ss", VSZKB: 12000, RSSKB: 4000, Cmd: "systemd", Args: "/sbin/init"},
			{PID: 812, PPID: 1, User: "root", Stat: "Ss", VSZKB: 18000, RSSKB: 6000, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D"},
			{PID: p.Sh.PID, PPID: 812, User: "root", Stat: "Ss", VSZKB: 10000, RSSKB: 3500, Cmd: "bash", Args: "-bash"},
			{PID: p.PID, PPID: p.Sh.PID, User: "root", Stat: "R+", VSZKB: 11000, RSSKB: 3800, Cmd: "top", Args: "top"},
		}
	}

	sh, cli, wireMu, wire, recorded := newMonitorTestShell(t, Top(h, mem, procs))
	waitWireContains(t, wireMu, wire, "# ")

	// Start interactive top.
	_, _ = io.WriteString(cli, "top\r")
	out := waitWireContains(t, wireMu, wire, "COMMAND")
	if !strings.Contains(out, "\x1b[?1049h\x1b[?25l") {
		t.Errorf("expected alt-screen + hide-cursor init, got %q", out)
	}
	if !strings.Contains(out, "\x1b[7m") {
		t.Errorf("expected reverse-video header highlight on modern procps top")
	}

	// Toggle per-CPU view with '1'.
	_, _ = io.WriteString(cli, "1")
	waitWireContains(t, wireMu, wire, "%Cpu0")

	// Open help screen with 'h', then dismiss with space.
	_, _ = io.WriteString(cli, "h")
	waitWireContains(t, wireMu, wire, "Help for Interactive Commands")
	_, _ = io.WriteString(cli, " ")
	waitWireContains(t, wireMu, wire, "MiB Mem")

	// Arrow key CSI sequence must be absorbed without quitting.
	_, _ = io.WriteString(cli, "\x1b[A")
	sh.Resize(100, 18)

	// Quit and immediately type-ahead the next command in the same write.
	_, _ = io.WriteString(cli, "qecho after-top\r")
	out = waitWireContains(t, wireMu, wire, "after-top")
	if !strings.Contains(out, "\x1b[?25h\x1b[?1049l") {
		t.Errorf("expected alt-screen restore on quit")
	}

	// Recorded transcript for top should be clean plain text (no alt-screen ANSI).
	if len(*recorded) == 0 {
		t.Fatal("expected recorded top command")
	}
	topRec := (*recorded)[0]
	if !strings.HasPrefix(topRec, "top|top -") {
		t.Errorf("unexpected top transcript prefix: %q", topRec[:min(len(topRec), 80)])
	}
	if strings.Contains(topRec, "\x1b[?1049h") || strings.Contains(topRec, "\x1b[2J") {
		t.Errorf("transcript should not contain ANSI screen-control escapes: %q", topRec)
	}
}

func TestInteractiveMonitorFiniteCountDoesNotStealNextInput(t *testing.T) {
	cmd := func(ctx context.Context, p *shell.Proc) int {
		return RunMonitor(ctx, p, MonitorConfig{
			Interval:  200 * time.Millisecond,
			MaxFrames: 2,
			AltScreen: false,
			Render: func(st MonitorState) string {
				return "FRAME " + string(rune('0'+st.Tick)) + "\n"
			},
		})
	}
	_, cli, wireMu, wire, _ := newMonitorTestShell(t, cmd)
	waitWireContains(t, wireMu, wire, "# ")

	_, _ = io.WriteString(cli, "top\r")
	out := waitWireContains(t, wireMu, wire, "FRAME 1")
	if strings.Contains(out, "\x1b[?1049h") {
		t.Errorf("AltScreen=false monitor should not emit alt-screen escape")
	}
	waitWireContains(t, wireMu, wire, "\x1b[?25h\r\n# ")

	// Subsequent command must not lose its first byte to a lingering reader.
	_, _ = io.WriteString(cli, "echo alive\r")
	waitWireContains(t, wireMu, wire, "alive")
}
