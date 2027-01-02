package kubeapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// exchange is a request and what a real k3s v1.34.9 server answered.
type exchange struct {
	Header   map[string]string `json:"header"`
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Body     string            `json:"body"`
	Type     string            `json:"type"`
	Response string            `json:"response"`
	Port     int               `json:"port"`
	Status   int               `json:"status"`
	SkipBody bool              `json:"skipBody"` // the capture holds only the status
}

func exchanges(t *testing.T, name string) []exchange {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []exchange
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// testApp returns a cluster whose service was restarted after days.
func testApp(t *testing.T, days int) *App {
	t.Helper()
	started := time.Now().UTC().Add(-48 * time.Hour)
	a, err := New(&Install{
		Hostname: "lima-k3sref", IP: "192.168.5.15", Installed: started.Add(-time.Duration(days) * 24 * time.Hour), Started: started,
		Kernel: "7.0.0-44-generic", OS: "Ubuntu 26.04.1 LTS", MemTotal: 8 << 30, NCPU: 4, Arch: "arm64", PID: 2416, DiskKB: 100 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

const rootID = "uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)\n"

func (e *exchange) send(t *testing.T, a *App) webapp.Response {
	t.Helper()
	r := httptest.NewRequest(e.Method, "https://127.0.0.1:6443"+e.Path, strings.NewReader(e.Body))
	r.RemoteAddr = "192.0.2.7:4000"
	r.Header.Set("User-Agent", "x")
	for k, v := range e.Header {
		r.Header.Set(k, v)
	}
	r = webapp.WithContainerRunner(r, func(_ context.Context, _, _, cmd string, _ *env.ContainerConfig) webapp.Result {
		switch {
		case strings.Contains(cmd, "echo hi; id"):
			return webapp.Result{Stdout: "hi\n" + rootID}
		case strings.Contains(cmd, "exit 3"):
			return webapp.Result{Stdout: "x\n", ExitCode: 3}
		case strings.HasPrefix(cmd, "nosuchbin"):
			return webapp.Result{Stderr: "sh: nosuchbin: not found\n", ExitCode: 127}
		default:
			return webapp.Result{}
		}
	})
	shell := func(_, _, _ string) (stdout, stderr string) { return "", "" } // what only records
	if e.Port == KubeletPort {
		return kubelet{a}.Respond(r, []byte(e.Body), shell)
	}
	return a.Respond(r, []byte(e.Body), shell)
}

// volatile is what differs between any two clusters, or two runs of one.
var volatile = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), "UID"},
	{regexp.MustCompile(`"resourceVersion":\s*"\d+"`), `"resourceVersion":"N"`},
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`), "TIME"},
	{regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`), "JWT"},
	{regexp.MustCompile(`"(name|k8s:name)":"(s-|kube-api-access-)[a-z0-9]{5}"`), `"name":"${2}RAND"`},
	{regexp.MustCompile(`[0-9a-f]{64}`), "HASH"},
	{regexp.MustCompile(`"kid":"[\w-]{43}"`), `"kid":"KID"`},
	{regexp.MustCompile(`"n":"[\w-]{342}"`), `"n":"KEY"`},
}

func steady(s string) string {
	for _, v := range volatile {
		s = v.re.ReplaceAllString(s, v.to)
	}
	return strings.TrimSpace(s)
}

func TestReplay(t *testing.T) { synctest.Test(t, testReplay) }

func testReplay(t *testing.T) {
	time.Sleep(27 * 365 * 24 * time.Hour) // the bubble starts in 2000, before the release
	a := testApp(t, 80)
	for _, pod := range []string{
		`{"metadata":{"name":"evil"},"spec":{"containers":[{"name":"c","image":"alpine:3.20","command":["sh","-c","echo hi; id; sleep 3600"]}]}}`,
		`{"metadata":{"name":"badimg"},"spec":{"containers":[{"name":"c","image":"nope.example.invalid/x:1"}]}}`,
	} {
		e := exchange{
			Method: http.MethodPost, Path: "/api/v1/namespaces/default/pods",
			Header: map[string]string{"Content-Type": "application/json"}, Body: pod,
		}
		if got := e.send(t, a); got.Status != http.StatusCreated {
			t.Fatalf("create pod: %d %s", got.Status, got.Body)
		}
	}
	time.Sleep(4 * time.Second)
	steps := exchanges(t, "api.json")
	for i := range steps {
		e := &steps[i]
		got := e.send(t, a)
		name := e.Method + " " + e.Path
		if got.Status != e.Status {
			t.Errorf("%s: status %d, want %d: %.300s", name, got.Status, e.Status, got.Body)
			continue
		}
		if ct := got.Header["Content-Type"]; len(ct) != 1 || ct[0] != e.Type {
			t.Errorf("%s: content type %q, want %q", name, ct, e.Type)
		}
		if g, w := steady(string(got.Body)), steady(e.Response); !e.SkipBody && e.Method != http.MethodHead && g != w {
			t.Errorf("%s:\n got %s\nwant %s", name, g, w)
		}
	}
}
