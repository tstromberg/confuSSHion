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

func TestEntryAppAndSelectDaemons(t *testing.T) {
	for in, want := range map[string]string{
		"http/geoserver-exploit": "geoserver",
		"https/kestra-flow":      "kestra",
		"http/metabase-validate": "metabase",
		"http/nextjs-rsc":        "nextjs",
		"password":               "",
		"publickey":              "",
		"telnet":                 "",
	} {
		if got := EntryApp(in); got != want {
			t.Errorf("EntryApp(%q) = %q, want %q", in, got, want)
		}
	}

	ds := []Daemon{
		{App: "metabase", Comm: "java", Args: "java -jar /opt/metabase/metabase.jar", Ports: []int{80, 443}, PID: 1051, PPID: 1},
		{App: "nextjs", Comm: "next-server", Args: "next-server (v15.2.2)", Ports: []int{3000}, PID: 1097, PPID: 1},
		{App: "kestra", Comm: "java", Args: "java -jar /opt/kestra/kestra server standalone", Ports: []int{8080, 8081}, PID: 1125, PPID: 1},
		{App: "geoserver", Comm: "java", Args: "java -jar /opt/geoserver/start.jar", Ports: []int{8080}, PID: 1134, PPID: 1},
	}

	// Default (SSH / no web entry): primary port-8080 daemon (kestra) wins; geoserver is hidden.
	sshFS := &vfs.FS{Over: vfs.NewOverlay(nil)}
	sshKept := SelectDaemons(ds, sshFS)
	if len(sshKept) != 3 {
		t.Fatalf("SSH SelectDaemons len = %d, want 3: %+v", len(sshKept), sshKept)
	}
	for _, d := range sshKept {
		if d.App == "geoserver" {
			t.Errorf("SSH SelectDaemons unexpectedly kept geoserver alongside kestra on :8080")
		}
	}

	// GeoServer entry: geoserver wins port 8080 and kestra is hidden; distinct-port apps remain.
	geoFS := &vfs.FS{Over: vfs.NewOverlay(nil)}
	geoFS.SetMeta(env.MetaEntryApp, "geoserver")
	geoKept := SelectDaemons(ds, geoFS)
	if len(geoKept) != 3 {
		t.Fatalf("GeoServer SelectDaemons len = %d, want 3: %+v", len(geoKept), geoKept)
	}
	var sawGeo, sawKestra bool
	for _, d := range geoKept {
		if d.App == "geoserver" {
			sawGeo = true
		}
		if d.App == "kestra" {
			sawKestra = true
		}
	}
	if !sawGeo || sawKestra {
		t.Errorf("GeoServer SelectDaemons: sawGeo=%v sawKestra=%v, want true/false", sawGeo, sawKestra)
	}
}
