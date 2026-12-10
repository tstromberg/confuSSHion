package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// TestDockerSupportAcrossAllLinuxAndWindowsPersonas verifies that every
// plausible Linux and Windows flavor simulates a consistent Docker Engine API
// (port 2375) and CLI, and that hardware- or era-implausible flavors do not.
func TestDockerSupportAcrossAllLinuxAndWindowsPersonas(t *testing.T) {
	// Embedded appliances (<=64 MiB RAM / Linux 3.0.8) and pre-container Windows editions.
	implausible := map[string]bool{
		"netlink-gpon":   true,
		"hisilicon-dvr":  true,
		"windows-xp":     true,
		"windows-311":    true,
		"windows-95":     true,
		"windows-nt-351": true,
		"windows-nt-40":  true,
	}

	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	all := slices.Concat(linuxPersonas, windowsPersonas)

	for _, dist := range all {
		t.Run(dist, func(t *testing.T) {
			p := loadTestPersona(t, dist, root)
			isWin := slices.Contains(windowsPersonas, dist)

			if implausible[dist] {
				assertNoDocker(t, p, isWin)
				return
			}
			assertDockerComplete(t, p, isWin)
		})
	}
}

func loadTestPersona(t *testing.T, dist string, root map[string]*vfs.Node) env.Persona {
	t.Helper()
	p, err := loadSyntheticPersona(dist, nil)
	if p == nil && err == nil {
		p, err = buildTreePersona(dist, root, nil)
	}
	if err != nil || p == nil {
		t.Fatalf("load persona %s: %v", dist, err)
	}
	return p
}

func assertNoDocker(t *testing.T, p env.Persona, isWin bool) {
	t.Helper()
	if host, ok := p.(webapp.Host); ok {
		if _, found := webapp.SiteAt(host, dockerapi.Port); found {
			t.Errorf("%s unexpectedly exposes port %d", p.Info().Name, dockerapi.Port)
		}
	}
	if dp, ok := p.(interface{ Docker() *dockerapi.App }); ok && dp.Docker() != nil {
		t.Errorf("%s unexpectedly returns non-nil Docker()", p.Info().Name)
	}
	code, out, errOut := runPersonaCmd(t, p, isWin, "docker ps")
	if code == 0 {
		t.Errorf("%s: docker ps succeeded unexpectedly (out=%q err=%q)", p.Info().Name, out, errOut)
	}
}

func assertDockerComplete(t *testing.T, p env.Persona, isWin bool) {
	t.Helper()
	info := p.Info()
	wantOS := "linux"
	if isWin {
		wantOS = "windows"
	}

	host, ok := p.(webapp.Host)
	if !ok {
		t.Fatalf("%s does not implement webapp.Host", info.Name)
	}
	site, found := webapp.SiteAt(host, dockerapi.Port)
	if !found {
		t.Fatalf("%s does not expose Docker Engine API on port %d", info.Name, dockerapi.Port)
	}
	app, ok := site.App.(*dockerapi.App)
	if !ok || app == nil {
		t.Fatalf("%s port %d site app = %T, want *dockerapi.App", info.Name, dockerapi.Port, site.App)
	}
	dp, ok := p.(interface{ Docker() *dockerapi.App })
	if !ok || dp.Docker() != app {
		t.Errorf("%s missing consistent Docker() accessor", info.Name)
	}

	// API: /_ping, /version, /info, /containers/json, /images/json.
	ping := dockerReq(t, app, http.MethodGet, "/_ping", "", nil)
	if ping.Status != http.StatusOK || string(ping.Body) != "OK" {
		t.Fatalf("GET /_ping => %d %q", ping.Status, ping.Body)
	}

	verResp := dockerReq(t, app, http.MethodGet, "/version", "", nil)
	var ver struct {
		Os         string `json:"Os"`
		Arch       string `json:"Arch"`
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if verResp.Status != http.StatusOK || json.Unmarshal(verResp.Body, &ver) != nil {
		t.Fatalf("GET /version => %d %q", verResp.Status, verResp.Body)
	}
	if ver.Os != wantOS || ver.Arch == "" || ver.Version == "" || ver.APIVersion == "" {
		t.Errorf("GET /version = %+v, want Os=%q and non-empty Arch/Version/ApiVersion", ver, wantOS)
	}

	infoResp := dockerReq(t, app, http.MethodGet, "/info", "", nil)
	var dinfo struct {
		OSType            string `json:"OSType"`
		Name              string `json:"Name"`
		DockerRootDir     string `json:"DockerRootDir"`
		ContainersRunning int    `json:"ContainersRunning"`
		Images            int    `json:"Images"`
	}
	if infoResp.Status != http.StatusOK || json.Unmarshal(infoResp.Body, &dinfo) != nil {
		t.Fatalf("GET /info => %d %q", infoResp.Status, infoResp.Body)
	}
	if dinfo.OSType != wantOS || dinfo.Name != info.Hostname || dinfo.ContainersRunning < 1 || dinfo.Images < 1 || dinfo.DockerRootDir == "" {
		t.Errorf("GET /info = %+v (want OSType=%q Name=%q running>=1 images>=1)", dinfo, wantOS, info.Hostname)
	}

	imgsResp := dockerReq(t, app, http.MethodGet, "/images/json", "", nil)
	var imgs []struct {
		RepoTags []string `json:"RepoTags"`
	}
	if imgsResp.Status != http.StatusOK || json.Unmarshal(imgsResp.Body, &imgs) != nil || len(imgs) == 0 || len(imgs[0].RepoTags) == 0 {
		t.Fatalf("GET /images/json => %d %q", imgsResp.Status, imgsResp.Body)
	}

	// End-to-end API container create -> start -> logs through Holodeck.
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory test store
	deck := holodeck.New(holodeck.Config{Store: st, Env: p})
	runner := func(method, user, cmd string) (string, string) {
		res := deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: "198.51.100.77:54321",
			LocalAddr:  "127.0.0.1:2375",
			AuthMethod: "http/" + method,
			User:       user,
			Cmd:        cmd,
		})
		return res.Stdout, res.Stderr
	}
	cmdArgv := []string{"/bin/sh", "-c", "echo docker-api-ok"}
	if isWin {
		cmdArgv = []string{"cmd.exe", "/c", "echo docker-api-ok"}
	}
	createBody, err := json.Marshal(map[string]any{
		"Image": imgs[0].RepoTags[0],
		"Cmd":   cmdArgv,
		"Tty":   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	created := dockerReq(t, app, http.MethodPost, "/containers/create", string(createBody), runner)
	var cid struct {
		ID string `json:"Id"`
	}
	if created.Status != http.StatusCreated || json.Unmarshal(created.Body, &cid) != nil || cid.ID == "" {
		t.Fatalf("POST /containers/create => %d %q", created.Status, created.Body)
	}
	started := dockerReq(t, app, http.MethodPost, "/containers/"+cid.ID+"/start", "", runner)
	if started.Status != http.StatusNoContent {
		t.Fatalf("POST /containers/%s/start => %d %q", cid.ID, started.Status, started.Body)
	}
	logs := dockerReq(t, app, http.MethodGet, "/containers/"+cid.ID+"/logs?stdout=1", "", runner)
	if logs.Status != http.StatusOK || !strings.Contains(string(logs.Body), "docker-api-ok") {
		t.Errorf("GET /containers/%s/logs => %d %q, want docker-api-ok", cid.ID, logs.Status, logs.Body)
	}

	// CLI: docker version, docker info, docker ps, docker images.
	for _, tc := range []struct{ cmd, want string }{
		{"docker version", "OS/Arch:           " + wantOS + "/"},
		{"docker info", "Docker Root Dir: " + dinfo.DockerRootDir},
		{"docker ps", "CONTAINER ID"},
		{"docker images", "REPOSITORY"},
	} {
		code, out, errOut := runPersonaCmd(t, p, isWin, tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%s %q => code=%d out=%q err=%q, want %q", info.Name, tc.cmd, code, out, errOut, tc.want)
		}
	}
}

func dockerReq(t *testing.T, app *dockerapi.App, method, target, body string, run webapp.Runner) webapp.Response {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:2375"+target, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.77:54321"
	return app.Respond(req, []byte(body), run)
}

func runPersonaCmd(t *testing.T, p env.Persona, isWin bool, cmd string) (code int, stdout, stderr string) {
	t.Helper()
	user := "root"
	if isWin {
		user = "Administrator"
	}
	usr, ok := p.LookupPersonaUser(user)
	if !ok {
		usr = env.User{Name: user, Group: user, Home: "/"}
	}
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	var outBuf, errBuf bytes.Buffer
	if sr, ok := p.(env.ShellRunner); ok {
		code = sr.RunExec(t.Context(), env.ExecRequest{
			FS: fsys, Home: usr.Home, Cmd: cmd, Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}
	sh := shell.New(fsys, 1200, usr.Home, p.InitialEnv(usr.Name))
	sh.Cmds = p.Commands()
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &outBuf, &errBuf
	sh.Unknown = func(context.Context, *shell.Proc) int { return 127 }
	code = sh.RunCommand(t.Context(), cmd)
	return code, outBuf.String(), errBuf.String()
}
