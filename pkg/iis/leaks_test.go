package iis

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestLeakedFiles(t *testing.T) {
	app := New(&Install{
		Started: time.Date(2026, 10, 8, 21, 0, 0, 0, time.UTC), Hostname: "APP-SRV01",
		Leaks: &Leaks{AppName: "intranet", DeployUser: "ops", DBPort: 5432},
	})
	nodes := map[string]*vfs.Node{}
	app.Seed(nodes, app.Started)
	disk := map[string][]byte{}
	for p, n := range nodes {
		if strings.HasPrefix(p, "/C/inetpub/wwwroot/") && n.Data != nil {
			disk[p] = n.Data
		}
	}
	if len(disk["/C/inetpub/wwwroot/backup.zip"]) == 0 || len(disk["/C/inetpub/wwwroot/config.json"]) == 0 {
		t.Fatalf("leaks not seeded: %v", len(disk))
	}
	get := func(target string, files map[string][]byte) webapp.Response {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.Host, req.RemoteAddr = "192.0.2.20", "198.51.100.44:5555"
		req = webapp.WithFileReader(req, func(_, p string) ([]byte, error) {
			if d, ok := files[p]; ok {
				return d, nil
			}
			return nil, vfs.ErrNotExist
		})
		return app.Respond(req, nil, nil)
	}

	zr, err := zip.NewReader(bytes.NewReader(get("/backup.zip", disk).Body), int64(len(get("/backup.zip", disk).Body)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("intranet/Web.config")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := io.ReadAll(f) //nolint:errcheck // in memory
	m := regexp.MustCompile(`Password=(\w+)"`).FindSubmatch(cfg)
	if m == nil || !bytes.Contains(cfg, []byte("Host=192.0.2.20;Port=5432")) {
		t.Fatalf("Web.config =\n%s", cfg)
	}
	if h, ok := leak.Parse(string(m[1])); !ok || h.IP.String() != "198.51.100.44" || h.Kind != leak.KindWebConfig {
		t.Errorf("password %s parses as %+v, %t", m[1], h, ok)
	}
	if cj := get("/config.json", disk); cj.Status != http.StatusOK || !strings.Contains(string(cj.Body), `"user": "ops"`) {
		t.Errorf("config.json => %d %s", cj.Status, cj.Body)
	}

	// A file the visitor replaced is served as they left it.
	changed := map[string][]byte{"/C/inetpub/wwwroot/config.json": []byte(`{"x":1}`)}
	if got := string(get("/config.json", changed).Body); got != `{"x":1}` {
		t.Errorf("changed config.json => %q", got)
	}
}
