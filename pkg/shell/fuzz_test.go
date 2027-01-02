package shell

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func FuzzShell(f *testing.F) {
	seeds := []string{
		`echo hello`,
		`x=1; echo $((x + 2 * 3)) $((++x))`,
		`[[ "abc" == a* && -e /etc/motd ]] && echo ok`,
		`for ((i=0; i<3; i++)); do echo $i; done`,
		`f() { local x=1; echo $x; }; f`,
		`export A=1 B+=2; echo ${A:-x} ${#B} ${B#1}`,
		`echo a > /tmp/f; cat < /tmp/f | cat`,
		`cat <<< "hi" &> /tmp/out`,
		`! false && echo yes`,
		`a=b; b=a; echo $((a))`,
		`f() { f; }; f`,
		`echo $'\x41\0101\n'`,
		`[ -f /etc/motd -a ! -d /etc/motd ]`,
		`case foo in *o) echo ok;; esac`,
		`while true; do break; done`,
		`()0`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512} }
	bin := func() *vfs.Node {
		return &vfs.Node{Mode: 0o555, Owner: "bin", Group: "bin", Size: 100, Source: bytes.NewReader(make([]byte, 100))}
	}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":            dir(),
		"/usr":         dir(),
		"/usr/bin":     dir(),
		"/usr/bin/cat": bin(),
		"/usr/bin/sh":  bin(),
		"/tmp":         {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/etc":         dir(),
		"/etc/motd":    {Mode: 0o644, Owner: "root", Group: "sys", Data: []byte("SunOS 5.11\n"), Size: 11},
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 4096 {
			return
		}
		for _, dialect := range []Dialect{DialectBash, DialectKsh} {
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			sh := New(fsys, 100, "/", map[string]string{"PATH": "/usr/bin", "HOME": "/"})
			sh.Dialect = dialect
			sh.Stdin = strings.NewReader("")
			sh.Stdout = io.Discard
			sh.Stderr = io.Discard
			sh.OnUnsupported = func(string, string) {}
			sh.Cmds = map[string]Command{
				"/usr/bin/cat": func(_ context.Context, p *Proc) int {
					io.Copy(io.Discard, p.Stdin) //nolint:errcheck // fuzz helper
					return 0
				},
				"/usr/bin/sh": Sh,
			}
			sh.Unknown = func(context.Context, *Proc) int { return 0 }
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			sh.RunCommand(ctx, src)
			if ctx.Err() != nil {
				cancel()
				t.Fatalf("slow input (%v): %q", dialect, src)
			}
			cancel()
			_ = sh.Incomplete(src)
		}
	})
}
