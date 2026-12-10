package laravel

import (
	"io/fs"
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

func testApp() *App {
	return New(&Install{
		Started: time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC), Hostname: "ml-node-01", AppName: "portal",
		User: "www-data", Group: "www-data", PHPVersion: "8.3.6", ServerHeader: "nginx/1.24.0 (Ubuntu)",
		FPMComm: "php-fpm8.3", FPMConf: "/etc/php/8.3/fpm/php-fpm.conf", DeployUser: "deploy",
		PHPIni: "/etc/php/8.3/fpm/php.ini",
		FPMBin: "/usr/sbin/php-fpm8.3", FPMSocket: "/run/php/php8.3-fpm.sock", NginxSite: "/etc/nginx/sites-enabled/portal", NginxPort: 8088,
		NginxPID: 1200, FPMPID: 1240, DBPort: 5432, RedisPort: 6379, DockerPort: 2375,
	})
}

func TestLeakedEnv(t *testing.T) {
	a := testApp()
	nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	a.Seed(nodes, a.Started)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	get := func(target string) webapp.Response {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.Host = "192.0.2.10"
		req.RemoteAddr = "198.51.100.33:40000"
		req = webapp.WithFileReader(req, func(_, p string) ([]byte, error) { return fsys.ReadFile(p) })
		return a.Respond(req, nil, nil)
	}

	env := get("/.env")
	body := string(env.Body)
	if env.Status != http.StatusOK || !strings.Contains(body, "DB_HOST=192.0.2.10") || !strings.Contains(body, "REDIS_PORT=6379") ||
		!strings.Contains(body, "DOCKER_HOST=tcp://192.0.2.10:2375") || strings.Contains(body, seedMarker) {
		t.Fatalf("GET /.env => %d\n%s", env.Status, body)
	}
	pw := regexp.MustCompile(`(?m)^DB_PASSWORD=(\S+)$`).FindStringSubmatch(body)
	if pw == nil {
		t.Fatalf("no DB_PASSWORD in\n%s", body)
	}
	h, ok := leak.Parse(pw[1])
	if !ok || h.IP.String() != "198.51.100.33" || h.Kind != leak.KindEnv {
		t.Errorf("DB_PASSWORD %q parses as %+v, %t", pw[1], h, ok)
	}

	for _, tt := range []struct {
		target string
		status int
		want   string
	}{
		{"/.git/config", http.StatusOK, "deploy@ml-node-01:repos/portal.git"},
		{"/storage/logs/laravel.log", http.StatusOK, "production.ERROR"},
		{"/.env.production", http.StatusNotFound, "Not Found"},
		{"/.env.backup", http.StatusOK, "DB_PASSWORD="},
		{"/info.php", http.StatusNotFound, "File not found."},
		{"/", http.StatusOK, "Laravel v11.31.0 (PHP v8.3.6)"},
	} {
		resp := get(tt.target)
		if resp.Status != tt.status || !strings.Contains(string(resp.Body), tt.want) {
			t.Errorf("GET %s => %d, want %d containing %q", tt.target, resp.Status, tt.status, tt.want)
		}
	}
	if root := get("/"); len(root.Header["Set-Cookie"]) != 2 || root.Header.Get("X-Powered-By") != "PHP/8.3.6" {
		t.Errorf("app headers = %v", root.Header)
	}
}

func TestEvidenceKept(t *testing.T) {
	a := testApp()
	var artifacts []webapp.Artifact
	var submitted string
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x=1"))
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "eyJpdiI6IkEifQ%3D%3D"})
	req = webapp.WithArtifactRecorder(req, func(art webapp.Artifact) { artifacts = append(artifacts, art) })
	req = webapp.WithSubmissionRecorder(req, func(_, _, s string) { submitted = s })
	resp := a.Respond(req, []byte("x=1"), nil)
	if resp.Status != 419 || len(artifacts) != 1 || submitted != "POST /" {
		t.Errorf("status=%d artifacts=%d submitted=%q", resp.Status, len(artifacts), submitted)
	}
}

// phpinfoPassword returns the DB_PASSWORD a phpinfo() page shows in its
// environment table.
func phpinfoPassword(t *testing.T, body string) leak.Harvest {
	t.Helper()
	m := regexp.MustCompile(`<td class="e">DB_PASSWORD </td><td class="v">(\w+) </td>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no DB_PASSWORD row in phpinfo()")
	}
	h, ok := leak.Parse(m[1])
	if !ok {
		t.Fatalf("DB_PASSWORD %q is not a leaked credential", m[1])
	}
	return h
}

func TestPHPInfoLeftover(t *testing.T) {
	a := testApp()
	req := httptest.NewRequest(http.MethodGet, "/phpinfo.php", http.NoBody)
	req.Host = "192.0.2.10"
	req.RemoteAddr = "198.51.100.34:40000"
	resp := a.Respond(req, nil, nil)
	body := string(resp.Body)
	if resp.Status != http.StatusOK || !strings.Contains(body, "<title>PHP 8.3.6 - phpinfo()</title>") ||
		!strings.Contains(body, "FPM/FastCGI") || !strings.Contains(body, "/etc/php/8.3/fpm/php.ini") {
		t.Fatalf("GET /phpinfo.php => %d\n%s", resp.Status, body)
	}
	if h := phpinfoPassword(t, body); h.IP.String() != "198.51.100.34" || h.Kind != leak.KindPHPInfo {
		t.Errorf("DB_PASSWORD parses as %+v", h)
	}
	if len(resp.Header["Set-Cookie"]) != 0 || resp.Header.Get("X-Powered-By") != "PHP/8.3.6" {
		t.Errorf("phpinfo headers = %v", resp.Header)
	}
}

// TestIISDeployment checks the project as IIS serves it: Windows paths,
// IIS's headers, a missing script rewritten to Laravel's 404, the .env
// issued per visitor through Issue, and php-cgi.exe under w3wp.exe.
func TestIISDeployment(t *testing.T) {
	a := New(&Install{
		Started: time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC), Hostname: "srv-files-01", AppName: "backoffice",
		Root: `C:\inetpub\wwwroot`, IIS: true, User: "DefaultAppPool", Group: "IIS_IUSRS", DeployUser: "ops",
		PHPVersion: "8.3.14", ServerHeader: "Microsoft-IIS/10.0", FPMComm: "php-cgi.exe",
		FPMBin: `C:\Program Files\PHP\v8.3\php-cgi.exe`, PHPIni: `C:\Program Files\PHP\v8.3\php.ini`,
		System:    "Windows NT SRV-FILES-01 10.0 build 20348 (Windows Server 2022) AMD64",
		WorkerPID: 3348, FPMPID: 5120, DBPort: 5432,
	})
	nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "SYSTEM", Group: "Administrators"}}
	a.Seed(nodes, a.Started)
	for _, p := range []string{
		"/C/inetpub/wwwroot/.env", "/C/inetpub/wwwroot/web.config", "/C/inetpub/wwwroot/phpinfo.php",
		"/C/Program Files/PHP/v8.3/php-cgi.exe", "/C/Program Files/PHP/v8.3/php.ini",
	} {
		if nodes[p] == nil {
			t.Errorf("%s not seeded", p)
		}
	}
	if log := a.files()["storage/logs/laravel.log"]; !strings.Contains(log, `C:\\inetpub\\wwwroot\\vendor\\laravel`) {
		t.Errorf("laravel.log paths:\n%s", log)
	}
	get := func(target string) webapp.Response {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.Host = "192.0.2.11"
		req.RemoteAddr = "198.51.100.35:40000"
		return a.Respond(req, nil, nil)
	}
	if resp := get("/missing.php"); resp.Status != http.StatusNotFound || !strings.Contains(string(resp.Body), "<title>Not Found</title>") ||
		resp.Header.Get("Server") != "Microsoft-IIS/10.0" || len(resp.Header["X-Powered-By"]) != 2 {
		t.Errorf("GET /missing.php => %d %v", resp.Status, resp.Header)
	}
	info := get("/phpinfo.php")
	if body := string(info.Body); !strings.Contains(body, "CGI/FastCGI") || !strings.Contains(body, "Windows Server 2022") ||
		!strings.Contains(body, "APP_POOL_ID") {
		t.Errorf("IIS phpinfo():\n%s", body)
	}
	if h := phpinfoPassword(t, string(info.Body)); h.Kind != leak.KindPHPInfo {
		t.Errorf("DB_PASSWORD parses as %+v", h)
	}
	req := httptest.NewRequest(http.MethodGet, "/.env", http.NoBody)
	req.Host = "192.0.2.11"
	req.RemoteAddr = "198.51.100.35:40000"
	env := string(a.Issue(req, []byte(a.files()[".env"])))
	if strings.Contains(env, seedMarker) || !strings.Contains(env, "DEPLOY_PATH=C:\\inetpub\\wwwroot") {
		t.Errorf("issued .env:\n%s", env)
	}
	if ds := a.Daemons(); len(ds) != 2 || ds[0].Comm != "php-cgi.exe" || ds[0].PPID != 3348 {
		t.Errorf("daemons = %+v", ds)
	}
}
