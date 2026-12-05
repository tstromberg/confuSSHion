package webapp

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestFormValue(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x?a=1&sendmail_path=/usr/sbin/sendmail;id;&b=%3B", http.NoBody)
	if got := FormValue(r, nil, "sendmail_path"); got != "/usr/sbin/sendmail;id;" {
		t.Errorf("query value = %q, want the semicolons kept", got)
	}
	if got := FormValue(r, []byte("x=1&b=from+body"), "b"); got != "from body" {
		t.Errorf("body value = %q, want the body first", got)
	}
	if got := FormValue(r, nil, "missing", "b"); got != ";" {
		t.Errorf("fallback key = %q", got)
	}
}

func TestServiceWrite(t *testing.T) {
	for _, init := range []Init{Systemd, FreeBSDRC, NetBSDRC, OpenBSDRC, SMF, AIXInittab, HaikuLaunch, OpenVMSStartup} {
		nodes := map[string]*vfs.Node{"/etc": {Mode: fs.ModeDir | 0o755, Group: "wheel"}}
		f := &Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: time.Now()}
		Service{
			Name: "demo", Description: "Demo", User: "demo", Group: "demo", Dir: "/opt/demo",
			Exec: "/opt/demo/bin/demo", Args: "-k start", Match: "demo", Init: init,
		}.Write(f)
		var all strings.Builder
		for p, n := range nodes {
			all.WriteString(p + "\n" + env.ReadNodeText(n) + "\n")
		}
		text := all.String()
		if !strings.Contains(text, "/opt/demo/bin/demo") {
			t.Errorf("init %d: no command in %q", init, text)
		}
		if strings.Contains(text, ">>  2>&1") || strings.Contains(text, "-o  ") || strings.Contains(text, "/OUTPUT=/") {
			t.Errorf("init %d: empty log file left a broken redirect: %q", init, text)
		}
	}
}

func TestFilesResolve(t *testing.T) {
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755}
	link := func(target string) *vfs.Node { return &vfs.Node{Mode: fs.ModeSymlink | 0o777, Target: target} }
	f := Files{Nodes: map[string]*vfs.Node{
		"/": dir, "/var": dir, "/run": dir, "/boot": dir, "/boot/cache": dir,
		"/var/run": link("../run"),
		"/tmp":     link("/boot/cache"),
		"/loop":    link("/loop"),
	}}
	for in, want := range map[string]string{
		"/var/run/postgresql": "/run/postgresql",
		"/var/run":            "/run",
		"/tmp":                "/boot/cache",
		"/tmp/.s.PGSQL.5432":  "/boot/cache/.s.PGSQL.5432",
		"/var/lib/pgsql/data": "/var/lib/pgsql/data",
		"/srv/missing/../x":   "/srv/x",
		"/loop/x":             "/loop/x",
	} {
		if got := f.Resolve(in); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", in, got, want)
		}
	}
}
