package livedin

import (
	"bytes"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestInfernoWalk logs in to the seeded node as an intruder would and looks
// for empty, missing, or contradictory spots.
func TestInfernoWalk(t *testing.T) {
	e, err := inferno.New(nil, inferno.Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	base := SeedBaseAt(e.Info(), now)
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "inferno", Group: "inferno"}
	run := func(cmd string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := e.RunExec(t.Context(), env.ExecRequest{FS: fsys, Home: "/usr/inferno", Cmd: cmd, Stdout: &out, Stderr: &errOut}); code != 0 {
			t.Errorf("%s: exit %d: %s", cmd, code, errOut.String())
		}
		return out.String()
	}
	for cmd, want := range map[string]string{
		"cat notes":                                         "/usr/akaur/src",
		"cat /usr/akaur/src/envd/envd.b":                    "implement Envd;",
		"cat /usr/dbarrett/todo":                            "gw-dock",
		"ndb/query sys gw-dock ip":                          "10.20.6.23\n",
		"ls /dis/grid":                                      "/dis/grid/envd.dis",
		"tail /services/logs/collect":                       "gw-north checked",
		"cd /tmp; limbo -gw /usr/akaur/src/envd/envd.b; ls": "envd.dis",
		"du -s /usr/akaur":                                  " /usr/akaur\n",
		"man ls":                                            "ls",
		"os cat /etc/passwd":                                "dbarrett:x:1001:",
		"os ps aux":                                         "/dis/sh.dis /usr/inferno/lib/collect",
		"os systemctl status inferno-collect":               "Main PID: 731",
		"os ps -ef":                                         "     731 ",
		"os journalctl -u inferno-styx":                     "Started inferno-styx.service",
		"os last":                                           "akaur    pts/0        10.20.6.2",
		"os w":                                              "10.20.6.2",
		"os crontab -l":                                     "trimlogs",
		"os cat /var/mail/inferno":                          "10.20.6.23",
		"os grep -i accepted /var/log/auth.log":             "from 10.20.6.2 port",
		"os find /usr/local/inferno/usr/akaur -name *.b": "/usr/local/inferno/usr/akaur/src/envd/envd.b\n",
		"os tail -n 1 /home/inferno/.bash_history":       "exit\n",
		"cat /lib/ndb/local":                             "sys=gw-south ip=10.20.6.22",
	} {
		if got := run(cmd); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want %q", cmd, got, want)
		}
	}

	var out, errOut bytes.Buffer
	guest := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "akaur", Group: "akaur"}
	e.RunExec(t.Context(), env.ExecRequest{FS: guest, Home: "/usr/akaur", Cmd: "os ls /home/dbarrett", Stdout: &out, Stderr: &errOut})
	if out.Len() != 0 || errOut.String() != "ls: cannot open directory '/home/dbarrett': Permission denied\n" {
		t.Errorf("os ls of another's home = %q %q", out.String(), errOut.String())
	}
	if banner, auth := e.LoginBanner(now), run("os head -n 20 /var/log/auth.log"); !strings.Contains(auth, "Accepted publickey for inferno") ||
		!strings.Contains(banner, "from 10.20.6.2") {
		t.Errorf("banner %q disagrees with auth.log %q", banner, auth)
	}

	// No account's home is empty, and every path the notes and histories name exists.
	for _, u := range e.Users {
		if names, err := fsys.ReadDir(u.Home); u.UID != 0 && (err != nil || len(names) < 4) {
			t.Errorf("%s = %q, %v; want a used home", u.Home, names, err)
		}
	}
	root := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	named := regexp.MustCompile(`(?:/usr/(?:inferno|akaur|dbarrett|mfell)|/services/logs|/dis/grid|/usr/local/bin|/var/log)[\w./-]*`)
	for _, f := range []string{
		"/usr/inferno/notes", "/usr/inferno/lib/collect", "/n/local/home/inferno/.bash_history",
		"/n/local/home/dbarrett/.bash_history", "/n/local/var/spool/cron/crontabs/inferno", "/n/local/usr/local/bin/trimlogs",
	} {
		data, err := root.ReadFile(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		for _, p := range named.FindAllString(string(data), -1) {
			p = path.Clean(strings.TrimRight(p, "."))
			if rel, ok := strings.CutPrefix(p, "/usr/local/inferno"); ok {
				p = rel
			} else if strings.HasPrefix(p, "/usr/local/bin") || strings.HasPrefix(p, "/var/") {
				p = "/n/local" + p
			}
			if _, err := root.Stat(p); err != nil {
				t.Errorf("%s names %s: %v", f, p, err)
			}
		}
	}

	// Files were written over months, all before now.
	days := map[string]bool{}
	for _, f := range []string{
		"/usr/inferno/notes", "/usr/akaur/src/hello.b", "/usr/mfell/old/push.sh", "/dis/grid/gate.dis",
		"/n/local/etc/passwd", "/n/local/var/log/auth.log.1", "/services/logs/collect.3.gz", "/usr/dbarrett/namespace",
	} {
		n, err := root.Stat(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if n.MTime.After(now) {
			t.Errorf("%s changed in the future: %v", f, n.MTime)
		}
		days[n.MTime.UTC().Format(time.DateOnly)] = true
	}
	if len(days) < 6 {
		t.Errorf("modification days = %v, want them spread out", days)
	}
}
