package macos

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestLegacyWebApps(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	usr, ok := e.LookupPersonaUser(e.Profile.User)
	if !ok {
		t.Fatal("missing workstation account")
	}
	f := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	for file, want := range map[string]string{
		e.next.Dir + "/node_modules/next/package.json": nextjs.Version,
		e.maps.ConfigFile: metabase.Version,
		usr.Home + "/Library/LaunchAgents/local.studio-portal.plist": e.next.Node,
		usr.Home + "/Library/LaunchAgents/local.metabase.plist":      "<string>3001</string>",
	} {
		got, err := f.ReadFile(file)
		if err != nil || !bytes.Contains(got, []byte(want)) {
			t.Errorf("%s missing %q: %v", file, want, err)
		}
	}
	var out bytes.Buffer
	sh := shell.New(f, 999, usr.Home, e.InitialEnv(usr.Name))
	sh.Cmds, sh.Stdout, sh.Stderr = e.Commands(), &out, &out
	if rc := sh.RunCommand(t.Context(), "node -p process.platform"); rc != 0 || out.String() != "darwin\n" {
		t.Errorf("node platform = %d %q", rc, out.String())
	}
	for _, site := range []struct {
		port       int
		path, want string
	}{
		{nextjs.Port, "/admin.rsc", "Administration"},
		{metabasePort, "/api/session/properties", metabase.Version},
	} {
		svc, ok := webapp.SiteAt(e, site.port)
		if !ok {
			t.Fatalf("no listener on %d", site.port)
		}
		req := httptest.NewRequest(http.MethodGet, site.path, http.NoBody)
		resp := svc.App.Respond(req, nil, nil)
		if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), site.want) {
			t.Errorf("%s = %d %q", site.path, resp.Status, resp.Body)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/latest/meta-data/iam/security-credentials/", http.NoBody)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	if resp := e.next.Respond(req, nil, nil); resp.Status != http.StatusNotFound {
		t.Errorf("non-cloud Mac exposed metadata: %d", resp.Status)
	}
}

func TestRedis(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	usr, ok := e.LookupPersonaUser(e.Profile.User)
	if !ok {
		t.Fatal("missing workstation account")
	}
	f := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	var out bytes.Buffer
	sh := shell.New(f, 999, usr.Home, e.InitialEnv(usr.Name))
	sh.Cmds, sh.Stdout, sh.Stderr = e.Commands(), &out, &out
	for cmd, want := range map[string]string{
		"ps auxww":             "/usr/local/opt/redis/bin/redis-server *:6379",
		"ls -l /usr/local/opt": "redis -> ../Cellar/redis/6.2.6",
		"netstat -an":          "*.6379 ",
		"cat ~/Library/LaunchAgents/homebrew.mxcl.redis.plist": "<string>/usr/local/etc/redis.conf</string>",
		"ls /usr/local/opt/redis/bin/":                         "redis-server",
	} {
		out.Reset()
		sh.RunCommand(t.Context(), cmd)
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q missing %q:\n%s", cmd, want, out.String())
		}
	}
}
