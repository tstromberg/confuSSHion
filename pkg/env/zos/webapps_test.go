package zos

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestWebSites(t *testing.T) {
	e := newEnv(t)
	apps := map[int]webapp.App{}
	for _, s := range e.WebSites() {
		apps[s.Port] = s.App
	}
	if len(apps) != 3 || apps[443] == nil || apps[80] == nil || apps[7554] == nil {
		t.Fatalf("WebSites ports = %v, want 80, 443 and 7554", apps)
	}

	type call struct{ method, user string }
	var calls []call
	var artifacts []webapp.Artifact
	do := func(port int, method, target, body string, hdr ...string) webapp.Response {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		r = webapp.WithArtifactRecorder(r, func(a webapp.Artifact) { artifacts = append(artifacts, a) })
		run := func(method, user, _ string) (stdout, stderr string) {
			calls = append(calls, call{method, user})
			return "", ""
		}
		return apps[port].Respond(r, []byte(body), run)
	}

	resp := do(443, http.MethodGet, "/zosmf/info", "")
	var info map[string]any
	if err := json.Unmarshal(resp.Body, &info); err != nil || resp.Status != http.StatusOK {
		t.Fatalf("/zosmf/info: %d %v %s", resp.Status, err, resp.Body)
	}
	for k, want := range map[string]string{
		"zos_version": "04.29.00", "zosmf_version": "29", "zosmf_hostname": "sysa.corp.internal", "zosmf_saf_realm": "SAFRealm",
	} {
		if info[k] != want {
			t.Errorf("/zosmf/info %s = %v, want %q", k, info[k], want)
		}
	}
	if ps, ok := info["plugins"].([]any); !ok || len(ps) == 0 {
		t.Errorf("/zosmf/info lacks plugins: %v", info["plugins"])
	}

	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("IBMUSER:SYS1"))
	resp = do(443, http.MethodGet, "/zosmf/restjobs/jobs", "", "Authorization", basic)
	if resp.Status != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `realm="SAFRealm"`) {
		t.Errorf("restjobs without valid credentials: %d %v", resp.Status, resp.Header)
	}
	jcl := "//PWN JOB (1),CLASS=A\n//S1 EXEC PGM=BPXBATCH,PARM='SH id'\n"
	do(443, http.MethodPut, "/zosmf/restjobs/jobs", jcl, "Authorization", basic, "Content-Type", "text/plain")
	var kept bool
	for _, a := range artifacts {
		kept = kept || strings.Contains(string(a.Data), "BPXBATCH")
	}
	if !kept {
		t.Errorf("JCL submitted to z/OSMF not recorded: %v", artifacts)
	}
	if len(calls) == 0 || calls[0] != (call{"zosmf-login", "IBMUSER"}) {
		t.Errorf("z/OSMF login not recorded: %v", calls)
	}

	resp = do(80, http.MethodGet, "/hod/HODMain.html", "")
	if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "Host On-Demand") {
		t.Errorf("HODMain.html: %d %s", resp.Status, resp.Body)
	}
	resp = do(80, http.MethodGet, "/hod/HOD.html", "")
	if !strings.Contains(string(resp.Body), `CODE="com.ibm.eNetwork.HOD.HostOnDemand.class"`) || !strings.Contains(string(resp.Body), "ha3270.jar") {
		t.Errorf("HOD.html lacks the applet tag:\n%s", resp.Body)
	}
	if resp = do(80, http.MethodGet, "/hod/habase.jar", ""); !strings.HasPrefix(string(resp.Body), "PK\x03\x04") {
		t.Errorf("habase.jar is not a jar: %q", resp.Body[:min(8, len(resp.Body))])
	}
	if resp = do(80, http.MethodGet, "/hod/HODAdmin.html", "", "Authorization", basic); resp.Status != http.StatusUnauthorized {
		t.Errorf("HODAdmin.html = %d", resp.Status)
	}
	if resp = do(80, http.MethodGet, "/nope", ""); resp.Status != http.StatusNotFound || resp.Header.Get("Server") != ihsServer {
		t.Errorf("IHS 404: %d %s", resp.Status, resp.Body)
	}

	resp = do(7554, http.MethodPost, "/gateway/api/v1/auth/login", `{"username":"KMORGAN","password":"guess"}`, "Content-Type", "application/json")
	if resp.Status != http.StatusUnauthorized || !strings.Contains(string(resp.Body), "ZWEAG120E") {
		t.Errorf("Zowe login: %d %s", resp.Status, resp.Body)
	}
	if last := calls[len(calls)-1]; last != (call{"zowe-login", "KMORGAN"}) {
		t.Errorf("Zowe login recorded as %v", last)
	}
}
