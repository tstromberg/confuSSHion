package kubeapi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// node is the machine a test cluster runs on, with a user's shell.
type node struct {
	app      *App
	fsys     *vfs.FS
	packages []string
	samples  map[string]string
}

func testNode(t *testing.T, a *App, user string) *node {
	t.Helper()
	nodes := map[string]*vfs.Node{}
	for _, d := range []string{"/", "/tmp", "/root", "/etc", "/home", "/home/u"} {
		nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o777, Owner: "root", Group: "root"}
	}
	nodes["/usr/bin"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	for _, f := range []string{"id", "echo", "cat"} {
		nodes["/usr/bin/"+f] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 30000}
	}
	nodes["/etc/hostname"] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", Data: []byte("lima-k3sref\n")}
	a.Seed(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{app: a, samples: map[string]string{}}
	n.fsys = &vfs.FS{
		Base: base, User: user, Group: user, OnPackage: func(p string) { n.packages = append(n.packages, p) },
		Over: vfs.NewOverlay(func(p string, data []byte, _ bool) { n.samples[p] = string(data) }),
	}
	return n
}

// run runs a command line and returns what a terminal shows of it.
func (n *node) run(ctx context.Context, line string) string {
	var out bytes.Buffer
	sh := shell.New(n.fsys, 4242, "/tmp", map[string]string{"HOME": "/root", "PATH": "/usr/local/bin:/usr/bin:/bin"})
	cmd := n.app.Command()
	sh.Cmds = map[string]shell.Command{
		"/usr/local/bin/k3s": cmd,
		"/usr/bin/id":        func(_ context.Context, p *shell.Proc) int { p.Printf("uid=0(root) gid=0(root)\n"); return 0 },
		"/usr/bin/echo":      func(_ context.Context, p *shell.Proc) int { p.Printf("%s\n", strings.Join(p.Args[1:], " ")); return 0 },
		"/usr/bin/cat":       func(_ context.Context, p *shell.Proc) int { _, _ = io.Copy(p.Stdout, p.Stdin); return 0 }, //nolint:errcheck // a test
	}
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		p.Errorf("unhandled %q", p.Args)
		return 1
	}
	fmt.Fprintf(&out, "\n[%d]", sh.RunCommand(ctx, line))
	return out.String()
}

// unsteady is what differs between runs of a command, by where it shows.
var unsteady = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), "UID"},
	{regexp.MustCompile(`[0-9a-f]{64}`), "HASH"},
	{regexp.MustCompile(`\b[0-9a-f]{13}\b`), "HASH13"},
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`), "TIME"},
	{regexp.MustCompile(`E\d{4} [\d:.]+ +\d+ `), "KLOG "},
	{regexp.MustCompile(`time="[^"]+"`), "TIME"},
	{regexp.MustCompile(`\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d [+-]\d{4}`), "DATE"},
	{regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`), "JWT"},
	{regexp.MustCompile(`10\.42\.0\.\d+`), "PODIP"},
	{regexp.MustCompile(`10\.43\.\d+\.\d+`), "SVCIP"},
	{regexp.MustCompile(`\b(dd|cj9|coredns|local-path-provisioner|metrics-server)-[0-9a-z]{8,10}(-[0-9a-z]{5})?\b`), "$1-ID"},
	{regexp.MustCompile(`\b(dd-ID|jb|kube-api-access|node-debugger-lima-k3sref)-[0-9a-z]{5}\b`), "$1-RAND"},
	{regexp.MustCompile(`pod-template-hash=\w+`), "pod-template-hash=ID"},
	{regexp.MustCompile(`:3\d{4}/TCP|  3\d{4}/TCP`), ":NODEPORT/TCP"},
	{regexp.MustCompile(`\d+(\.\d+)?m?s \(\d+(\.\d+)?m?s including waiting\)`), "TOOK"},
	{regexp.MustCompile(`\b(\d+[dhms])+( ago)?\b`), "AGE"},
	{regexp.MustCompile(`[\t ]+`), " "},
	{regexp.MustCompile(` ?\n+`), "\n"},
}

func settled(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	for _, v := range unsteady {
		s = v.re.ReplaceAllString(s, v.to)
	}
	return strings.TrimSpace(s)
}

// TestRecorded runs commands recorded on a real k3s v1.34.9 node.
func TestRecorded(t *testing.T) {
	files, err := filepath.Glob("testdata/cli/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no recordings: %v", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(path.Base(file), ".txt"), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(27 * 365 * 24 * time.Hour) // the bubble starts in 2000, before the release
				user := "root"
				if strings.HasPrefix(path.Base(file), "user") {
					user = "u"
				}
				n := testNode(t, testApp(t, 1), user)
				for part := range strings.SplitSeq("\n"+string(raw), "\n### ") {
					line, want, _ := strings.Cut(part, "\n")
					if line == "" {
						continue
					}
					line, setup := strings.CutPrefix(line, "setup: ") // for what the node had before
					if got := n.run(t.Context(), line); !setup && settled(got) != settled(want) {
						t.Errorf("%s:\n got %s\nwant %s", line, settled(got), settled(want))
					}
					time.Sleep(3 * time.Second)
				}
			})
		})
	}
}
