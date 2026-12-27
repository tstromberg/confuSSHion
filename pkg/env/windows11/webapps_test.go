package windows11

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestWindowsCurlProgress(t *testing.T) {
	e, fsys := newTestFS(t)
	const curl = "curl.exe http://localhost/ -o-"
	const meter = "% Total"
	for _, tc := range []struct {
		cmd      string
		progress bool
	}{
		{curl + " | findstr IIS", true},
		{curl + " --no-progress-meter | findstr IIS", false},
		{curl + " -sS | findstr IIS", false},
	} {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if code != 0 || !strings.Contains(stdout, "IIS Windows") || strings.Contains(stdout, meter) ||
			strings.Contains(stderr, meter) != tc.progress {
			t.Errorf("%q: exit=%d stdout=%q stderr=%q, want IIS response and progress=%v", tc.cmd, code, stdout, stderr, tc.progress)
		}
	}
	var output bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{strings.NewReader(curl + "\rexit\r"), &output}
	e.RunInteractive(t.Context(), fsys, "/C/Users/Administrator", rw, nil, nil, nil)
	if !strings.Contains(output.String(), "IIS Windows") || strings.Contains(output.String(), meter) {
		t.Errorf("interactive curl output = %q, want IIS response without a progress meter", output.String())
	}
}

func TestWindowsNodeUsesVirtualFiles(t *testing.T) {
	e, fsys := newTestFS(t)
	s := e.newCmdSession(fsys, "/C/Users/Administrator", nil)
	const source = `require("node:fs").writeFileSync("C:/Users/Administrator/node-note.txt", "virtual note")`
	var stdout, stderr bytes.Buffer
	if code := s.cmdNode([]string{"-e", source}, &stdout, &stderr); code != 0 {
		t.Fatalf("node write=%d stderr=%q", code, stderr.String())
	}
	code, result, errOut := runWin(e, fsys, `type C:\Users\Administrator\node-note.txt`, nil)
	if code != 0 || !strings.Contains(result, "virtual note") {
		t.Fatalf("cmd read=%d stdout=%q stderr=%q", code, result, errOut)
	}
	if code := s.cmdNode([]string{"-p", "process.platform"}, &stdout, &stderr); code != 0 || stdout.String() != "win32\n" {
		t.Fatalf("node platform=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestWindows11WebApps(t *testing.T) {
	e, fsys := newTestFS(t)
	cases := []struct{ cmd, want string }{
		{"tasklist", "w3wp.exe"},
		{"tasklist", "dockerd.exe"},
		{"tasklist", "node.exe"},
		{"tasklist", "httpd.exe"},
		{"tasklist", "kestra-service.exe"},
		{"tasklist", "portal-service.exe"},
		{"tasklist /v", `IIS APPPOOL\DefaultAppPool`},
		{"netstat -ano", "0.0.0.0:80"},
		{"netstat -ano", "0.0.0.0:443"},
		{"netstat -ano", "0.0.0.0:2375"},
		{"netstat -ano", "0.0.0.0:3000"},
		{"netstat -ano", "0.0.0.0:8000"},
		{"netstat -ano", "0.0.0.0:8080"},
		{"netstat -ano", "0.0.0.0:8081"},
		{"sc query W3SVC", "World Wide Web Publishing Service"},
		{"sc query WAS", "Windows Process Activation Service"},
		{"sc query Apache2.4", "RUNNING"},
		{"sc query docker", "Docker Engine"},
		{"sc qc docker", `dockerd.exe" --run-service`},
		{"net start", "Docker Engine"},
		{"sc query kestra", "Kestra workflow orchestrator"},
		{"sc query portal", "Field Service Portal (Next.js)"},
		{"powershell Get-Service", "W3SVC"},
		{"powershell Get-Service", "Apache2.4"},
		{"node -v", "v22.20.0"},
		{`C:\Apache24\bin\httpd.exe -v`, "Apache/2.4.65 (Win64)"},
		{"perl -v", "MSWin32-x64-multi-thread"},
		{`"C:\Program Files\Eclipse Adoptium\jdk-21.0.8.9-hotspot\bin\java.exe" -version`, "Temurin-21.0.8+9"},
		{"java -version", "Temurin-17"},
		{`dir C:\inetpub\wwwroot`, "iisstart.htm"},
		{`dir C:\Windows\System32\inetsrv`, "w3wp.exe"},
		{`dir C:\inetpub\portal`, "package.json"},
		{`dir C:\kestra`, "application.yaml"},
		{`dir C:\Apache24\cgi-bin\mt`, "mt-wizard.cgi"},
		{"curl http://localhost/", "IIS Windows"},
		{"curl http://localhost:3000/", "Field Service Portal"},
		{"curl http://127.0.0.1:8080/api/v1/configs", `"edition":"OSS"`},
		{"curl http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", "Welcome to Movable Type"},
		{"curl http://localhost:8000/nope", "Apache/2.4.65 (Win64) Server at localhost Port 8000"},
		{"curl http://localhost:2375/version", `"Os":"windows"`},
		{"curl http://localhost:2375/containers/json", `"/field-agent"`},
		{"docker version", "OS/Arch:           windows/amd64"},
		{"docker info", "Storage Driver: windowsfilter"},
		{"docker ps", "field-agent"},
		{"docker exec field-agent cmd.exe /c hostname", "WORKSTATION-01"},
		{`docker run mcr.microsoft.com/windows/nanoserver:ltsc2022 cmd.exe /c echo win-container-ok`, "win-container-ok"},
		{`powershell -c "docker ps"`, "field-agent"},
		{`type C:\ProgramData\docker\config\daemon.json`, "tcp://0.0.0.0:2375"},
		{`dir "C:\Program Files\Docker"`, "dockerd.exe"},
		{`cmd.exe /c hostname`, "WORKSTATION-01"},
		{`cmd /c "hostname && echo ok-cmd"`, "ok-cmd"},
		{"route print", "IPv4 Route Table"},
		{"route print", defaultGateway},
	}
	for _, tc := range cases {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if !strings.Contains(stdout+stderr, tc.want) {
			t.Errorf("%s => %d, want %q in:\n%s%s", tc.cmd, code, tc.want, stdout, stderr)
		}
	}

	// Verify IIS DefaultAppPool identity formatting in whoami.
	poolFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "DefaultAppPool", Group: "IIS_IUSRS"}
	code, stdout, stderr := runWin(e, poolFS, "whoami", nil)
	if code != 0 || !strings.Contains(stdout, `iis apppool\defaultapppool`) {
		t.Errorf("whoami as DefaultAppPool => %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runWin(e, poolFS, "whoami /priv", nil)
	if code != 0 || !strings.Contains(stdout, "SeImpersonatePrivilege") {
		t.Errorf("whoami /priv as DefaultAppPool => %d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// A wizard submission from inside the persona is answered but runs nothing.
	_, stdout, _ = runWin(e, fsys, `curl "http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=x%3Becho%20win-42-local"`, nil)
	if strings.HasPrefix(stdout, "win-42-local") || !strings.Contains(stdout, "Mail Configuration") {
		t.Errorf("local wizard submission ran a command or failed:\n%s", stdout)
	}
	if code, _, stderr := runWin(e, fsys, `node C:\inetpub\portal\node_modules\next\dist\bin\next start -p 3000`, nil); code != 1 ||
		!strings.Contains(stderr, "EADDRINUSE") {
		t.Errorf("second next start => %d %q", code, stderr)
	}
}

// TestAppPoolTemp checks that the application pool, which loads no user
// profile, has LocalSystem's environment with %TEMP% in C:\Windows\TEMP, as
// NemesIIS's w3wp reports it, and may write there but not list it.
func TestAppPoolTemp(t *testing.T) {
	e, _ := newTestFS(t)
	poolFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "DefaultAppPool", Group: "IIS_IUSRS"}
	for _, tc := range []struct{ cmd, stdout, stderr string }{
		{
			`echo %TEMP% %TMP% %USERNAME% %USERPROFILE%`,
			"C:\\Windows\\TEMP C:\\Windows\\TEMP WORKSTATION-01$ C:\\Windows\\System32\\config\\systemprofile\r\n", "",
		},
		{`echo hi > %TEMP%\a.txt && type %TEMP%\a.txt`, "hi\r\n", ""},
		{`powershell -c "Set-Content $env:TEMP\b.txt x; Get-Content $env:TEMP\b.txt"`, "x\r\n", ""},
		{`dir /b C:\Windows\Temp`, "", "File Not Found\r\n"},
	} {
		_, stdout, stderr := runWin(e, poolFS, tc.cmd, nil)
		if stdout != tc.stdout || stderr != tc.stderr {
			t.Errorf("%s => stdout=%q stderr=%q, want %q %q", tc.cmd, stdout, stderr, tc.stdout, tc.stderr)
		}
	}
}
