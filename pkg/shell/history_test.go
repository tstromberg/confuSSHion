package shell

import (
	"bytes"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestHistoryOutlivesTheSession(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                   {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/root":               {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root"},
		"/root/.bash_history": {Mode: 0o600, Owner: "root", Group: "root", Data: []byte("nvidia-smi\n"), Size: 11},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	session := func(lines ...string) []string {
		sh := New(fsys, 1200, "/root", map[string]string{"HOME": "/root", "PATH": "/usr/bin", "HISTCONTROL": "ignoreboth"})
		var out bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &out
		rw := struct {
			io.Reader
			io.Writer
		}{strings.NewReader(strings.Join(lines, "\n") + "\n"), &out}
		sh.RunInteractive(t.Context(), rw, func(*Shell) string { return "# " })
		data, err := fsys.ReadFile("/root/.bash_history")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	}
	if got, want := session("pwd", "pwd", " echo hidden", "exit"), []string{"nvidia-smi", "pwd", "exit"}; !slices.Equal(got, want) {
		t.Errorf("after the first session, history = %q, want %q", got, want)
	}
	if got := session("unset HISTFILE", "echo secret", "exit"); slices.Contains(got, "echo secret") {
		t.Errorf("history was saved without HISTFILE: %q", got)
	}
}

func TestHistoryLoadsNativeFiles(t *testing.T) {
	for _, tc := range []struct{ shellPath, file, data string }{
		{"/bin/csh", ".history", "uptime\ndf -h\n"},
		{"/bin/ash", ".ash_history", "uptime\ndf -h\n"},
		{"/usr/bin/ksh", ".sh_history", "\x81\x01uptime\n\x00df -h\n\x00\x00"},
		{"/bin/ksh", ".ksh_history", "\xab\xcd\xff\x00\x00\x00\x01uptime\x00\xff\x00\x00\x00\x02df -h\x00"},
	} {
		t.Run(tc.shellPath, func(t *testing.T) {
			base, err := vfs.NewBase(map[string]*vfs.Node{
				"/":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
				"/root":            {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root"},
				"/root/" + tc.file: {Mode: 0o600, Owner: "root", Group: "root", Data: []byte(tc.data)},
			})
			if err != nil {
				t.Fatal(err)
			}
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			sh := New(fsys, 1200, "/root", map[string]string{"HOME": "/root", "SHELL": tc.shellPath})
			sh.loadHistory()
			if !slices.Equal(sh.History, []string{"uptime", "df -h"}) {
				t.Errorf("loaded history = %q", sh.History)
			}
		})
	}
}
