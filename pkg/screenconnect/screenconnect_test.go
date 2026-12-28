package screenconnect

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type staticApp string

func (s staticApp) Respond(*http.Request, []byte, webapp.Runner) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Body: []byte(s)}
}

func TestSetupLoginAndUploads(t *testing.T) {
	app := New(&Install{Started: time.Now(), Dir: `C:\Program Files (x86)\ScreenConnect`, PID: 3712})
	front := webapp.FrontDoor(append([]webapp.Site{{App: staticApp("iis"), Port: 443}}, app.Sites()...), nil)
	srv := front[0].App
	var subs []string
	var artifacts [][]byte
	do := func(method, target, body string, cookie *http.Cookie) webapp.Response {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.77:4000"
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req = webapp.WithSubmissionRecorder(req, func(kind, _, detail string) { subs = append(subs, kind+": "+detail) })
		req = webapp.WithArtifactRecorder(req, func(a webapp.Artifact) { artifacts = append(artifacts, a.Data) })
		return srv.Respond(req, []byte(body), nil)
	}

	if got := string(do(http.MethodGet, "/", "", nil).Body); got != "iis" {
		t.Errorf("GET / => %q, want IIS", got)
	}
	msi := do(http.MethodGet, "/Bin/ScreenConnect.ClientSetup.msi", "", nil)
	if !bytes.HasPrefix(msi.Body, []byte("\xd0\xcf\x11\xe0")) || !bytes.Contains(msi.Body, []byte(Version)) {
		t.Fatalf("installer = %.40q", msi.Body)
	}
	if len(msi.Body) < 512 {
		t.Fatalf("installer has no complete compound file header")
	}
	sectorShift := binary.LittleEndian.Uint16(msi.Body[30:32])
	if sectorShift != 9 && sectorShift != 12 {
		t.Fatalf("invalid installer sector shift %d", sectorShift)
	}
	directorySector := binary.LittleEndian.Uint32(msi.Body[48:52])
	root := (uint64(directorySector) + 1) << sectorShift
	// Compound file directory entries use object type 5 for the root storage.
	if root+128 > uint64(len(msi.Body)) || msi.Body[root+66] != 5 {
		t.Fatalf("installer has no compound file root storage")
	}
	form := url.Values{"ctl00$Main$userNameBox": {"pwn"}, "ctl00$Main$passwordBox": {"Passw0rd!"}}.Encode()
	if r := do(http.MethodPost, "/SetupWizard.aspx/", form, nil); r.Status != http.StatusFound {
		t.Errorf("setup => %d", r.Status)
	}
	login := do(http.MethodPost, "/Login", form, nil)
	if login.Status != http.StatusFound || len(login.Header["Set-Cookie"]) == 0 {
		t.Fatalf("login with the created account => %d %v", login.Status, login.Header)
	}
	if r := do(http.MethodPost, "/Login", url.Values{"ctl00$Main$userNameBox": {"admin"}, "ctl00$Main$passwordBox": {"x"}}.Encode(), nil); r.Status != http.StatusOK {
		t.Errorf("login with a wrong password => %d", r.Status)
	}
	auth := &http.Cookie{Name: ".ASPXAUTH", Value: "A1"}
	ext := "PK\x03\x04extension"
	if r := do(http.MethodPost, "/Services/ExtensionService.ashx/InstallExtension", ext, auth); r.Status != http.StatusOK {
		t.Errorf("extension upload => %d", r.Status)
	}
	if len(artifacts) != 1 || string(artifacts[0]) != ext {
		t.Errorf("artifacts = %q", artifacts)
	}
	if len(subs) != 5 || !strings.HasPrefix(subs[0], "screenconnect-probe: ") || !strings.Contains(subs[1], "administrator pwn password Passw0rd!") {
		t.Errorf("submissions = %q", subs)
	}
}
