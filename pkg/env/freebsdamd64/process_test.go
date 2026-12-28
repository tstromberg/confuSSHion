package freebsdamd64

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestFreeBSDProcessUtilitiesWithoutFallback(t *testing.T) {
	nodes := map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"},
	}
	for _, name := range []string{
		"/usr/sbin/daemon", "/usr/bin/procstat", "/usr/bin/truss", "/usr/bin/ktrace",
		"/bin/sh", "/bin/echo", "/bin/pwd", "/usr/bin/false",
	} {
		nodes[name] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "wheel", Size: 1}
	}
	e, err := New(nodes, Config{ReferenceHost: "smaug"})
	if err != nil {
		t.Fatal(err)
	}
	node := e.NextJS()
	for _, tc := range []struct {
		name     string
		command  string
		out      string
		stderr   []string
		exitCode int
	}{
		{"procstat", fmt.Sprintf("procstat -f %d", node.PID), "", nil, 0},
		{"missing process", "procstat -f 99999999", "", []string{"No such process"}, 1},
		{"daemon appends", "printf 'before\\n' >/tmp/daemon.log; daemon -f -o /tmp/daemon.log /bin/echo hello; cat /tmp/daemon.log", "before\nhello\n", nil, 0},
		{"daemon working directory", "cd /tmp; daemon -c -f -o daemon.log /bin/pwd; cat /tmp/daemon.log", "/\n", nil, 0},
		{"daemon setup failure", "daemon -f -o /missing-dir/daemon.log /bin/echo hello", "", []string{"No such file or directory"}, 7},
		{"truss follows children", "truss -df /bin/sh -c '/bin/echo hello; exit 7'", "hello\n", []string{`execve("/bin/sh"`, `execve("/bin/echo"`, "rval = 7"}, 7},
		{"truss child stderr", "truss -o /tmp/trace /usr/bin/false", "", nil, 1},
		{"ktrace launches command", "ktrace -di -f /tmp/trace /bin/echo hello", "hello\n", nil, 0},
		{"ktrace missing executable", "ktrace -f /tmp/trace /missing-program", "", []string{"not found"}, 127},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, ok := e.LookupPersonaUser("root")
			if !ok {
				t.Fatal("root account unavailable")
			}
			fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user.Name, Group: user.Group}
			sh := shell.New(fsys, 1200, user.Home, e.InitialEnv(user.Name))
			sh.Cmds = e.Commands()
			sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
				t.Errorf("unexpected fallback for %s", proc.Path)
				return 126
			}
			var out, stderr bytes.Buffer
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &stderr
			code := sh.RunCommand(t.Context(), tc.command)
			if code != tc.exitCode {
				t.Fatalf("exit = %d, want %d (stdout %q, stderr %q)", code, tc.exitCode, out.String(), stderr.String())
			}
			if tc.name == "procstat" {
				for _, want := range []string{node.Node, node.Dir, node.Comm} {
					if !strings.Contains(out.String(), want) {
						t.Errorf("procstat output missing %q: %s", want, out.String())
					}
				}
			} else if out.String() != tc.out {
				t.Errorf("stdout = %q, want %q", out.String(), tc.out)
			}
			if len(tc.stderr) == 0 && stderr.Len() != 0 {
				t.Errorf("unexpected stderr: %s", stderr.String())
			}
			for _, want := range tc.stderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr missing %q: %s", want, stderr.String())
				}
			}
			switch tc.name {
			case "truss child stderr":
				data, err := fsys.ReadFile("/tmp/trace")
				if err != nil || !bytes.Contains(data, []byte("rval = 1")) {
					t.Errorf("trace = %q (%v)", data, err)
				}
			case "ktrace launches command", "ktrace missing executable":
				data, err := fsys.ReadFile("/tmp/trace")
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "ktrace launches command" {
					checkTraceRecords(t, data)
				} else if len(data) != 0 {
					t.Error("failed launch produced execution records")
				}
			}
		})
	}
}

func checkTraceRecords(t *testing.T, data []byte) {
	t.Helper()
	for _, want := range []struct {
		kind    uint16
		payload []byte
	}{
		{0x4003, []byte("/bin/echo")},
		{0x4010, []byte("/bin/echo\x00hello\x00")},
		{0x4001, []byte{1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
	} {
		const headerSize = 64
		if len(data) < headerSize {
			t.Fatalf("incomplete trace header (%d bytes)", len(data))
		}
		header := data[:headerSize]
		kind, version := binary.LittleEndian.Uint16(header[4:6]), binary.LittleEndian.Uint16(header[6:8])
		length := int(binary.LittleEndian.Uint32(header[:4]))
		data = data[headerSize:]
		if kind != want.kind || version != 1 || length != len(want.payload) || length > len(data) {
			t.Fatalf("record kind %#x, version %d, length %d", kind, version, length)
		}
		if !bytes.Equal(data[:length], want.payload) {
			t.Errorf("record %#x payload = %q, want %q", kind, data[:length], want.payload)
		}
		data = data[length:]
	}
	if len(data) != 0 {
		t.Errorf("trace has %d unexpected trailing bytes", len(data))
	}
}
