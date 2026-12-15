package unixcmd

import (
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

func newViTestShell(t *testing.T, user string, files map[string]*vfs.Node, flavor ViFlavor) (*shell.Shell, net.Conn, *sync.Mutex, *strings.Builder, *[]string) {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp":          {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root"},
		"/etc":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":      {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/vi":   {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/view": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	}
	for k, v := range files {
		nodes[k] = v
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user, Group: user}
	sh := shell.New(fsys, 2000, "/tmp", map[string]string{"PATH": "/usr/bin", "TERM": "xterm-256color"})
	handler := Vi(flavor)
	sh.Cmds = map[string]shell.Command{
		"/usr/bin/vi":   handler,
		"/usr/bin/view": handler,
	}
	sh.Resize(80, 16)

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
		sh.RunInteractive(t.Context(), srv, func(*shell.Shell) string { return "$ " })
	}()
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
		<-done
	})
	return sh, cli, &wireMu, &wire, &recorded
}

func TestViCreateInsertFastEscWQ(t *testing.T) {
	sh, cli, wireMu, wire, recorded := newViTestShell(t, "root", nil, ViVim)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /tmp/note.txt\r")
	waitWireContains(t, wireMu, wire, "[New File]")

	// Type two lines and immediately send Esc + :wq! in a single write.
	_, _ = io.WriteString(cli, "ihello world\rsecond line\x1b:wq!\r")
	out := waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	waitWireContains(t, wireMu, wire, "$ ")
	if !strings.Contains(out, "\x1b[?1049h") {
		t.Errorf("expected alt-screen enter in wire output")
	}

	data, err := sh.FS.ReadFile("/tmp/note.txt")
	if err != nil {
		t.Fatalf("ReadFile(/tmp/note.txt): %v", err)
	}
	want := "hello world\nsecond line\n"
	if string(data) != want {
		t.Errorf("/tmp/note.txt = %q, want %q", string(data), want)
	}

	// Next shell command works cleanly (no swallowed bytes).
	_, _ = io.WriteString(cli, "echo done-editing\r")
	waitWireContains(t, wireMu, wire, "done-editing")

	if len(*recorded) == 0 || !strings.Contains((*recorded)[0], "written") {
		t.Errorf("expected clean save status in recorded command output, got %v", *recorded)
	}
}

func TestViNavigationUndoDeleteAndZZ(t *testing.T) {
	seed := map[string]*vfs.Node{
		"/tmp/cfg.conf": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte("alpha\nbeta\ngamma\n"), Size: 17,
		},
	}
	sh, cli, wireMu, wire, _ := newViTestShell(t, "root", seed, ViBSD)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /tmp/cfg.conf\r")
	waitWireContains(t, wireMu, wire, "gamma")

	// Move down to beta, delete it (dd), undo (u), jump to end (G), open line below (o),
	// type "delta", Esc, then ZZ to save and exit.
	_, _ = io.WriteString(cli, "jdduGodelta")
	time.Sleep(40 * time.Millisecond)
	_, _ = io.WriteString(cli, "\x1b")
	time.Sleep(40 * time.Millisecond)
	_, _ = io.WriteString(cli, "ZZ")
	waitWireContains(t, wireMu, wire, "\x1b[?1049l")

	data, err := sh.FS.ReadFile("/tmp/cfg.conf")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	want := "alpha\nbeta\ngamma\ndelta\n"
	if string(data) != want {
		t.Errorf("/tmp/cfg.conf = %q, want %q", string(data), want)
	}
}

func TestViDirtyQuitGuardAndPermissions(t *testing.T) {
	seed := map[string]*vfs.Node{
		"/etc/secret": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte("root-only\n"), Size: 10,
		},
	}
	sh, cli, wireMu, wire, _ := newViTestShell(t, "ops", seed, ViVim)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /etc/secret\r")
	waitWireContains(t, wireMu, wire, "root-only")

	// Modify buffer, try :q (must be blocked by E37), try :wq! (must fail E212 on root-owned file), then :q!.
	_, _ = io.WriteString(cli, "iX\x1b:q\r")
	waitWireContains(t, wireMu, wire, "E37")

	_, _ = io.WriteString(cli, ":wq!\r")
	waitWireContains(t, wireMu, wire, "E212")

	_, _ = io.WriteString(cli, ":q!\r")
	waitWireContains(t, wireMu, wire, "\x1b[?1049l")

	data, err := sh.FS.ReadFile("/etc/secret")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != "root-only\n" {
		t.Errorf("/etc/secret modified by non-root: %q", string(data))
	}
}

func TestViSearchAndArrowKeys(t *testing.T) {
	seed := map[string]*vfs.Node{
		"/tmp/doc.txt": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte("one\ntwo\nneedle here\nfour\n"), Size: 25,
		},
	}
	sh, cli, wireMu, wire, _ := newViTestShell(t, "root", seed, ViClassic)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /tmp/doc.txt\r")
	waitWireContains(t, wireMu, wire, "needle here")

	// Search for "here", replace 'h' with 'H', move down with arrow key, append "!", save.
	_, _ = io.WriteString(cli, "/here\rrH\x1b[BA!\x1b:wq\r")
	waitWireContains(t, wireMu, wire, "\x1b[?1049l")

	data, err := sh.FS.ReadFile("/tmp/doc.txt")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	want := "one\ntwo\nneedle Here\nfour!\n"
	if string(data) != want {
		t.Errorf("/tmp/doc.txt = %q, want %q", string(data), want)
	}
}

func TestViSoftWrapAndSetNowrap(t *testing.T) {
	longLine := strings.Repeat("A", 80) + "TAILMARKER"
	seed := map[string]*vfs.Node{
		"/tmp/long.txt": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte(longLine + "\nsecond\n"), Size: int64(len(longLine) + 8),
		},
	}
	_, cli, wireMu, wire, _ := newViTestShell(t, "root", seed, ViVim)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /tmp/long.txt\r")
	out := waitWireContains(t, wireMu, wire, "TAILMARKER")
	if !strings.Contains(out, "second") {
		t.Errorf("expected wrapped continuation and second line on 80-col screen")
	}

	// Switch to :set nowrap and verify TAILMARKER disappears from the rendered frame.
	_, _ = io.WriteString(cli, ":set nowrap\r")
	waitWireContains(t, wireMu, wire, ":set nowrap")
	time.Sleep(40 * time.Millisecond)
	wireMu.Lock()
	wire.Reset()
	wireMu.Unlock()
	_, _ = io.WriteString(cli, "j")
	out = waitWireContains(t, wireMu, wire, "second")
	if strings.Contains(out, "TAILMARKER") {
		t.Errorf("expected TAILMARKER clipped off-screen under :set nowrap, got %q", out)
	}

	_, _ = io.WriteString(cli, ":q\r")
	waitWireContains(t, wireMu, wire, "\x1b[?1049l")
}

func TestViUpfrontReadOnlyAndFlavorMessages(t *testing.T) {
	seed := map[string]*vfs.Node{
		"/etc/hosts": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte("127.0.0.1 localhost\n"), Size: 20,
		},
	}

	t.Run("ViVim", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "ops", seed, ViVim)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi /etc/hosts\r")
		waitWireContains(t, wireMu, wire, "[readonly]")

		// Entering insert mode triggers W10 warning.
		_, _ = io.WriteString(cli, "i")
		waitWireContains(t, wireMu, wire, "W10: Warning: Changing a readonly file")

		// Trying :w without ! triggers E45.
		_, _ = io.WriteString(cli, "\x1b:w\r")
		waitWireContains(t, wireMu, wire, "E45:")

		_, _ = io.WriteString(cli, ":q!\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})

	t.Run("ViBSD", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "ops", seed, ViBSD)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi /etc/hosts\r")
		waitWireContains(t, wireMu, wire, "/etc/hosts: readonly, 1 lines, 20 characters")

		// Entering insert triggers nvi readonly notice; dirty :q uses nvi message (not E37).
		_, _ = io.WriteString(cli, "iX\x1b:q\r")
		out := waitWireContains(t, wireMu, wire, "File modified since last complete write")
		if strings.Contains(out, "E37:") {
			t.Errorf("ViBSD should use nvi message instead of Vim E37")
		}
		_, _ = io.WriteString(cli, ":q!\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})

	t.Run("ViClassic", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "ops", seed, ViClassic)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi /etc/hosts\r")
		waitWireContains(t, wireMu, wire, "[Read only]")

		_, _ = io.WriteString(cli, "i")
		waitWireContains(t, wireMu, wire, "WARNING: FILE IS READ ONLY")
		_, _ = io.WriteString(cli, "\x1b:q!\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})
}

func TestViSplashScreenPerFlavor(t *testing.T) {
	t.Run("ViVimShowsSplashAndDismissesOnInsert", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "root", nil, ViVim)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi\r")
		waitWireContains(t, wireMu, wire, "VIM - Vi IMproved")

		wireMu.Lock()
		wire.Reset()
		wireMu.Unlock()
		_, _ = io.WriteString(cli, "ihello")
		out := waitWireContains(t, wireMu, wire, "hello")
		if strings.Contains(out, "VIM - Vi IMproved") {
			t.Errorf("expected Vim splash to dismiss upon entering insert mode")
		}
		_, _ = io.WriteString(cli, "\x1b:q!\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})

	t.Run("ViBSDNoVimSplash", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "root", nil, ViBSD)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi\r")
		out := waitWireContains(t, wireMu, wire, "new file: line 1")
		if strings.Contains(out, "VIM - Vi IMproved") {
			t.Errorf("ViBSD must not display Vim splash screen")
		}
		_, _ = io.WriteString(cli, ":q\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})

	t.Run("ViBusyBoxStatusBar", func(t *testing.T) {
		_, cli, wireMu, wire, _ := newViTestShell(t, "root", nil, ViBusyBox)
		waitWireContains(t, wireMu, wire, "$ ")
		_, _ = io.WriteString(cli, "vi\r")
		out := waitWireContains(t, wireMu, wire, "- No file 1/1 100%")
		if strings.Contains(out, "VIM - Vi IMproved") {
			t.Errorf("ViBusyBox must not display Vim splash screen")
		}
		_, _ = io.WriteString(cli, ":q\r")
		waitWireContains(t, wireMu, wire, "\x1b[?1049l")
	})
}

func TestViWordOpsRedoVisualAndSubstitute(t *testing.T) {
	seed := map[string]*vfs.Node{
		"/tmp/work.txt": {
			Mode: 0o644, Owner: "root", Group: "root",
			Data: []byte("foo bar baz\nremove me 1\nremove me 2\nkeep foo here foo\n"), Size: 54,
		},
	}
	sh, cli, wireMu, wire, _ := newViTestShell(t, "root", seed, ViVim)
	waitWireContains(t, wireMu, wire, "$ ")

	_, _ = io.WriteString(cli, "vi /tmp/work.txt\r")
	waitWireContains(t, wireMu, wire, "keep foo here foo")

	// 1. dw deletes "foo ", undo (u), redo (Ctrl-R 0x12) -> line 0 is "bar baz".
	// 2. cw replaces "bar" with "qux" -> line 0 is "qux baz".
	_, _ = io.WriteString(cli, "dwu\x12cwqux")
	time.Sleep(40 * time.Millisecond)
	_, _ = io.WriteString(cli, "\x1b")
	time.Sleep(40 * time.Millisecond)

	// 3. Move down to "remove me 1", V + j + d deletes both "remove me" lines.
	_, _ = io.WriteString(cli, "jVjd")
	waitWireContains(t, wireMu, wire, "2 fewer lines")

	// 4. Visual char selection on "keep" -> yank + paste? Or let's test :%s/foo/FOO/g!
	_, _ = io.WriteString(cli, ":%s/foo/FOO/g\r")
	waitWireContains(t, wireMu, wire, "2 substitutions on 1 line")

	// 5. Visual char delete: move to "here" (w), v + e + d deletes "here", then :wq.
	_, _ = io.WriteString(cli, "02wved")
	time.Sleep(40 * time.Millisecond)
	_, _ = io.WriteString(cli, ":wq\r")
	waitWireContains(t, wireMu, wire, "\x1b[?1049l")

	data, err := sh.FS.ReadFile("/tmp/work.txt")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	want := "qux baz\nkeep FOO  FOO\n"
	if string(data) != want {
		t.Errorf("/tmp/work.txt = %q, want %q", string(data), want)
	}
}
