package windows11

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestWindowsXPFlavor(t *testing.T) {
	e, err := NewXP(nil, Config{})
	if err != nil {
		t.Fatalf("NewXP: %v", err)
	}
	info := e.Info()
	if info.Name != "windows-xp" || info.Arch != "i386" || info.Hostname != "OFFICE-XP01" {
		t.Fatalf("unexpected Info: %+v", info)
	}
	if e.IIS() != nil || e.PostgreSQL() != nil || e.GeoServer() != nil || e.Docker() != nil {
		t.Fatalf("windows-xp should only serve Apache 2.2, not IIS/PG/GeoServer/Docker")
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	run := func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		s := e.newCmdSession(fsys, "/C/Documents and Settings/Administrator", nil)
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"ver", "Microsoft Windows XP [Version 5.1.2600]"},
		{"hostname", "OFFICE-XP01"},
		{`systeminfo | findstr /i /c:"OS Name"`, "Microsoft Windows XP Professional"},
		{`systeminfo | findstr /i /c:"System Type"`, "X86-based PC"},
		{`dir "C:\Documents and Settings"`, "Administrator"},
		{"ipconfig /all", "Local Area Connection"},
		{"route print", "Broadcom NetXtreme 57xx Gigabit Controller"},
		{"netstat -ano", "192.168.10.2:52814"},
		{"net share", `C:\WINDOWS`},
		{"netsh firewall show state", "Standard profile configuration"},
		{"bitsadmin", "BITSADMIN version 2.0"},
		{"httpd -v", "Apache/2.2.25 (Win32)"},
		{"php -v", "PHP 5.3.28"},
		{"sc query", "SERVICE_NAME: Apache2.2"},
		{"tasklist", "httpd.exe"},
		{"wmic diskdrive", "WDC WD800JD-75MSA3"},
		{"wmic diskdrive get InterfaceType", "IDE"},
		{"reg query HKLM", "Microsoft Windows XP Professional"},
	} {
		code, out, errOut := run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}

	// PowerShell, curl, vaultcmd, docker, and nvidia-smi are not installed on stock Windows XP SP3.
	for _, missing := range []string{"powershell -c whoami", "nvidia-smi", "curl http://example.com", "vaultcmd /list", "docker ps"} {
		code, _, errOut := run(missing)
		if code == 0 || !strings.Contains(errOut, "is not recognized") {
			t.Errorf("%q => code=%d err=%q, want unrecognized command", missing, code, errOut)
		}
	}

	// DiskPart detail disk reflects MBR SATA disk on XP.
	var dpOut, dpErr bytes.Buffer
	s := e.newCmdSession(fsys, "/C/Documents and Settings/Administrator", nil)
	code := s.execLine(t.Context(), "diskpart", strings.NewReader("detail disk\nexit\n"), &dpOut, &dpErr)
	if code != 0 || !strings.Contains(dpOut.String(), "Disk ID: 9C3AE412") || !strings.Contains(dpOut.String(), "ATA(C00T00L00)") {
		t.Errorf("XP diskpart detail disk => code=%d out=%q err=%q", code, dpOut.String(), dpErr.String())
	}

	// Apache 2.2 listens on 80 and 443 and serves It works!, phpinfo.php, and PHP webshells.
	sites := e.WebSites()
	if len(sites) != 2 || sites[0].Port != 80 || sites[1].Port != 443 || !sites[1].TLS {
		t.Fatalf("windows-xp sites = %+v, want 80 + 443 TLS", sites)
	}
	app := sites[0].App
	resp := app.Respond(httptest.NewRequest(http.MethodGet, "http://office-xp01/", http.NoBody), nil, nil)
	if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "It works!") ||
		!strings.Contains(resp.Header.Get("Server"), "Apache/2.2.25 (Win32)") {
		t.Errorf("GET / => status=%d server=%q body=%q", resp.Status, resp.Header.Get("Server"), resp.Body)
	}
	if lm := resp.Header.Get("Last-Modified"); !strings.Contains(lm, "2013") {
		t.Errorf("XP Apache Last-Modified = %q, want 2013 period-authentic timestamp", lm)
	}
	infoResp := app.Respond(httptest.NewRequest(http.MethodGet, "http://office-xp01/phpinfo.php", http.NoBody), nil, nil)
	if infoResp.Status != http.StatusOK || !strings.Contains(string(infoResp.Body), "Windows XP Professional Service Pack 3") {
		t.Errorf("GET /phpinfo.php => status=%d body=%q", infoResp.Status, infoResp.Body)
	}
	connResp := app.Respond(httptest.NewRequest(http.MethodConnect, "http://example.invalid:443", http.NoBody), nil, nil)
	if connResp.Status != http.StatusMethodNotAllowed || connResp.Header.Get("Allow") == "" {
		t.Errorf("CONNECT => status=%d allow=%q body=%q", connResp.Status, connResp.Header.Get("Allow"), connResp.Body)
	}
	// Drop a PHP webshell into htdocs and invoke it.
	shellPath := webapp.VFSPath(xpApacheDocRoot + `\cmd.php`)
	if err := fsys.WriteFile(shellPath, []byte(`<?php system($_GET['c']); ?>`), 0o644, false); err != nil {
		t.Fatalf("write webshell: %v", err)
	}
	req := webapp.WithFileReader(httptest.NewRequest(http.MethodGet, "http://office-xp01/cmd.php?c=hostname", http.NoBody), func(_, p string) ([]byte, error) {
		return fsys.ReadFile(p)
	})
	var ranCmd string
	shResp := app.Respond(req, nil, func(_, _, cmd string) (string, string) {
		ranCmd = cmd
		_, out, errOut := run(cmd)
		return out, errOut
	})
	if ranCmd != "hostname" || !strings.Contains(string(shResp.Body), "OFFICE-XP01") {
		t.Errorf("webshell => cmd=%q body=%q", ranCmd, shResp.Body)
	}
	// URL-encoded POST webshell parameter and CVE-2012-1823 PHP-CGI probe.
	postReq := webapp.WithFileReader(httptest.NewRequest(http.MethodPost, "http://office-xp01/cmd.php", http.NoBody), func(_, p string) ([]byte, error) {
		return fsys.ReadFile(p)
	})
	postResp := app.Respond(postReq, []byte("c=echo%20xp-post-ok"), func(_, _, cmd string) (string, string) {
		_, out, errOut := run(cmd)
		return out, errOut
	})
	if !strings.Contains(string(postResp.Body), "xp-post-ok") {
		t.Errorf("POST webshell => body=%q, want xp-post-ok", postResp.Body)
	}
	cgiReq := httptest.NewRequest(http.MethodPost, "http://office-xp01/index.php?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input", http.NoBody)
	cgiResp := app.Respond(cgiReq, []byte(`<?php system("ver"); ?>`), func(_, _, cmd string) (string, string) {
		_, out, errOut := run(cmd)
		return out, errOut
	})
	if !strings.Contains(string(cgiResp.Body), "Windows XP [Version 5.1.2600]") {
		t.Errorf("PHP-CGI probe => body=%q", cgiResp.Body)
	}
	// Apache 2.2 quirks: 403 on /.htaccess, TRACE echo, /server-info, CVE-2012-1823 -s source view, and VFS index.html overwrite.
	if ht := app.Respond(httptest.NewRequest(http.MethodGet, "http://office-xp01/.htaccess", http.NoBody), nil, nil); ht.Status != http.StatusForbidden {
		t.Errorf("GET /.htaccess => %d, want 403", ht.Status)
	}
	if tr := app.Respond(httptest.NewRequest(http.MethodTrace, "http://office-xp01/", http.NoBody), nil, nil); tr.Status != http.StatusOK || tr.Header.Get("Content-Type") != "message/http" {
		t.Errorf("TRACE / => status=%d ct=%q", tr.Status, tr.Header.Get("Content-Type"))
	}
	if si := app.Respond(httptest.NewRequest(http.MethodGet, "http://office-xp01/server-info", http.NoBody), nil, nil); si.Status != http.StatusOK || !strings.Contains(string(si.Body), "mod_php5.c") {
		t.Errorf("GET /server-info => status=%d body=%q", si.Status, si.Body)
	}
	if src := app.Respond(httptest.NewRequest(http.MethodGet, "http://office-xp01/phpinfo.php?%2ds", http.NoBody), nil, nil); src.Status != http.StatusOK || !strings.Contains(string(src.Body), "phpinfo()") {
		t.Errorf("GET /phpinfo.php?%%2ds => status=%d body=%q", src.Status, src.Body)
	}
	if err := fsys.WriteFile(webapp.VFSPath(xpApacheDocRoot+`\index.html`), []byte("<html><body>xp-defaced</body></html>"), 0o644, false); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	defReq := webapp.WithFileReader(httptest.NewRequest(http.MethodGet, "http://office-xp01/", http.NoBody), func(_, p string) ([]byte, error) {
		return fsys.ReadFile(p)
	})
	if defResp := app.Respond(defReq, nil, nil); !strings.Contains(string(defResp.Body), "xp-defaced") || defResp.Header.Get("Accept-Ranges") != "bytes" {
		t.Errorf("Apache VFS overwrite => body=%q headers=%v", defResp.Body, defResp.Header)
	}
}

func TestWindowsServer2022Flavor(t *testing.T) {
	e, err := NewServer2022(nil, Config{})
	if err != nil {
		t.Fatalf("NewServer2022: %v", err)
	}
	info := e.Info()
	if info.Name != "windows-server-2022" || info.Arch != "amd64" || info.Hostname != "APP-SRV01" {
		t.Fatalf("unexpected Info: %+v", info)
	}
	if e.IIS() == nil || e.PostgreSQL() == nil || e.PostgreSQL().Major != 16 {
		t.Fatalf("expected IIS 10 + PostgreSQL 16 on Server 2022")
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	run := func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		s := e.newCmdSession(fsys, "/C/Users/Administrator", nil)
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"ver", "Microsoft Windows [Version 10.0.20348.2849]"},
		{`systeminfo | findstr /i /c:"OS Name"`, "Microsoft Windows Server 2022 Standard"},
		{`systeminfo | findstr /i /c:"System Model"`, "PowerEdge R650"},
		{"route print", "Broadcom NetXtreme Gigabit Ethernet"},
		{"ipconfig /all", "fe80::d28e:79ff:fea4:126c%8"},
		{"netstat -ano", "10.20.4.2:52814"},
		{`powershell -c "$PSVersionTable"`, "5.1.20348.2849"},
		{`powershell -c "Get-Partition"`, "prod_perc_h755_front"},
		{"curl http://localhost/", "<title>IIS Windows Server</title>"},
		{"sc query", "SERVICE_NAME: W3SVC"},
		{"sc query", "SERVICE_NAME: docker"},
		{"sc query", "SERVICE_NAME: postgresql-x64-16"},
		{"docker ps", "erp-worker"},
		{"docker exec erp-worker cmd.exe /c hostname", "APP-SRV01"},
		{"sc qc docker", `dockerd.exe" --run-service`},
		{"curl http://localhost:2375/info", `"Isolation":"process"`},
		{"wmic path win32_videocontroller get name", "Matrox G200eW3"},
		{"reg query HKLM", "Microsoft Windows Server 2022 Standard"},
	} {
		code, out, errOut := run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}
	// No NVIDIA GPU on Server 2022 PowerEdge R650.
	if code, _, errOut := run("nvidia-smi"); code == 0 || !strings.Contains(errOut, "is not recognized") {
		t.Errorf("nvidia-smi on Server 2022 => code=%d err=%q, want unrecognized", code, errOut)
	}
}

func TestWindowsServer2025Flavor(t *testing.T) {
	e, err := NewServer2025(nil, Config{})
	if err != nil {
		t.Fatalf("NewServer2025: %v", err)
	}
	info := e.Info()
	if info.Name != "windows-server-2025" || info.Arch != "amd64" || info.Hostname != "WEB-DC02" {
		t.Fatalf("unexpected Info: %+v", info)
	}
	if e.IIS() == nil || e.PostgreSQL() == nil || e.PostgreSQL().Major != 17 {
		t.Fatalf("expected IIS 10 + PostgreSQL 17 on Server 2025")
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	run := func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		s := e.newCmdSession(fsys, "/C/Users/Administrator", nil)
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"ver", "Microsoft Windows [Version 10.0.26100.2894]"},
		{`systeminfo | findstr /i /c:"OS Name"`, "Microsoft Windows Server 2025 Datacenter"},
		{`systeminfo | findstr /i /c:"System Model"`, "ProLiant DL380 Gen11"},
		{"route print", "Intel(R) Ethernet Network Adapter E810-XXV-2"},
		{"ipconfig /all", "fe80::9edc:71ff:fe54:8830%8"},
		{"netstat -ano", "10.30.8.2:52814"},
		{`powershell -c "$PSVersionTable"`, "5.1.26100.2894"},
		{`powershell -c "Get-Partition"`, "prod_mr416i-o_gen11"},
		{"curl http://localhost/", "<title>IIS Windows Server</title>"},
		{"nvidia-smi --query-gpu=name --format=csv,noheader", "NVIDIA L40S"},
		{"sc query", "SERVICE_NAME: W3SVC"},
		{"sc query", "SERVICE_NAME: docker"},
		{"sc query", "SERVICE_NAME: postgresql-x64-17"},
		{"docker ps", "telemetry-sync"},
		{"docker exec telemetry-sync cmd.exe /c hostname", "WEB-DC02"},
		{"sc qc docker", `dockerd.exe" --run-service`},
		{"curl http://localhost:2375/version", `"Version":"28.3.3"`},
		{"wmic diskdrive", "HPE MR416i-o Gen11"},
	} {
		code, out, errOut := run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}
}

// TestServer2022ScreenConnect checks that ScreenConnect shares IIS's ports
// by path and runs as a service on its own port.
func TestServer2022ScreenConnect(t *testing.T) {
	e, err := NewServer2022(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	site, ok := webapp.SiteAt(e, 443)
	if !ok {
		t.Fatal("no site on 443")
	}
	for target, want := range map[string]string{
		"/SetupWizard.aspx/": "ctl00$Main$userNameBox",
		"/iisstart.htm":      "IIS Windows Server",
	} {
		resp := site.App.Respond(httptest.NewRequest(http.MethodGet, target, http.NoBody), nil, nil)
		if !strings.Contains(string(resp.Body), want) {
			t.Errorf("GET %s => %d %.120q, want %q", target, resp.Status, resp.Body, want)
		}
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	if _, out, _ := runWin(e, fsys, "netstat -ano", nil); !strings.Contains(out, "0.0.0.0:8040") {
		t.Errorf("netstat -ano lacks ScreenConnect's port:\n%s", out)
	}
	if _, out, _ := runWin(e, fsys, "tasklist", nil); !strings.Contains(out, "ScreenConnect.Service.exe") {
		t.Errorf("tasklist lacks ScreenConnect:\n%s", out)
	}
}

// TestServer2022Redis checks the Redis service in the process, socket, and
// service listings.
func TestServer2022Redis(t *testing.T) {
	e, err := NewServer2022(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Redis() == nil || e.Redis().Version != "3.0.504" {
		t.Fatalf("Redis() = %+v", e.Redis())
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	for cmd, want := range map[string]string{
		"netstat -ano":   "0.0.0.0:6379",
		"tasklist /v":    "redis-server.exe",
		"sc query Redis": "RUNNING",
	} {
		if _, out, _ := runWin(e, fsys, cmd, nil); !strings.Contains(out, want) {
			t.Errorf("%s lacks %q:\n%s", cmd, want, out)
		}
	}
	if xp, err := NewXP(nil, Config{}); err != nil || xp.Redis() != nil {
		t.Errorf("Windows XP runs Redis: %v", err)
	}
}

// TestServer2022FrontDoor checks what IIS's ports serve on Server 2022 by
// path: the back office's .env and phpinfo.php, issued per visitor, and the
// AI gateway's MCP and LiteLLM routes, whose tool calls run cmd.exe commands,
// Metabase, with and without its /metabase/ prefix, and the Telerik handler
// the old intranet left registered.
func TestServer2022FrontDoor(t *testing.T) {
	e, err := NewServer2022(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	site, ok := webapp.SiteAt(e, 80)
	if !ok {
		t.Fatal("no site on port 80")
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	var ran []string
	run := func(_, user, cmd string) (string, string) {
		ran = append(ran, user+": "+cmd)
		return "", ""
	}
	do := func(method, target, body string) webapp.Response {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Host = "192.0.2.20"
		req.RemoteAddr = "198.51.100.40:40000"
		req = webapp.WithFileReader(req, func(_, p string) ([]byte, error) { return fsys.ReadFile(p) })
		return site.App.Respond(req, []byte(body), run)
	}
	if resp := do(http.MethodGet, "/.env", ""); resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "DB_HOST=192.0.2.20") ||
		strings.Contains(string(resp.Body), "LEAKED_CREDENTIAL") {
		t.Errorf("GET /.env => %d %q", resp.Status, resp.Body)
	}
	if resp := do(http.MethodGet, "/phpinfo.php", ""); !strings.Contains(string(resp.Body), "Windows Server 2022") {
		t.Errorf("GET /phpinfo.php => %d", resp.Status)
	}
	if resp := do(http.MethodGet, "/health/liveliness", ""); string(resp.Body) != "\"I'm alive!\"\n" {
		t.Errorf("GET /health/liveliness => %d %q", resp.Status, resp.Body)
	}
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"C:\\inetpub\\wwwroot\\.env"}}}`
	if resp := do(http.MethodPost, "/mcp", call); resp.Status != http.StatusOK ||
		len(ran) != 1 || ran[0] != `ops: type "C:\inetpub\wwwroot\.env"` {
		t.Errorf("MCP read_file => %d, ran %q", resp.Status, ran)
	}
	for _, target := range []string{"/api/session/properties", "/metabase/api/session/properties"} {
		if resp := do(http.MethodGet, target, ""); resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), `"application-name":"Metabase"`) {
			t.Errorf("GET %s => %d %.200q", target, resp.Status, resp.Body)
		}
	}
	if resp := do(http.MethodGet, "/public/.env", ""); strings.Contains(string(resp.Body), "Metabase") {
		t.Errorf("GET /public/.env reached Metabase: %d", resp.Status)
	}
	if resp := do(http.MethodGet, "/Telerik.Web.UI.WebResource.axd?type=rau", ""); !strings.Contains(string(resp.Body), "RadAsyncUpload handler is registered") {
		t.Errorf("Telerik RAU probe => %d %q", resp.Status, resp.Body)
	}
	if dll, err := fsys.Stat("/C/inetpub/wwwroot/bin/Telerik.Web.UI.dll"); err != nil || dll.Size == 0 {
		t.Errorf("bin/Telerik.Web.UI.dll: %v", err)
	}
	conf, err := fsys.ReadFile("/C/inetpub/wwwroot/web.config")
	if err != nil || !strings.Contains(string(conf), `<rule name="AI gateway"`) || !strings.Contains(string(conf), `<rule name="Metabase API"`) ||
		!strings.Contains(string(conf), `type="Telerik.Web.UI.WebResource"`) || !strings.Contains(string(conf), "public/index.php") {
		t.Errorf("web.config:\n%s", conf)
	}
}
