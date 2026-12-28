package kestra

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const flowYAML = `id: probe
namespace: company.team
tasks:
  - id: commands
    type: io.kestra.plugin.scripts.shell.Commands
    commands:
      - echo kestra-ok
triggers:
  - id: now
    type: io.kestra.plugin.core.trigger.Schedule
    cron: "* * * * *"
`

func TestRespond(t *testing.T) {
	a := New(&Install{Started: time.Now().Add(-time.Hour), Account: webapp.Account{Name: "kestra"}, Hostname: "wf-01", Dir: "/opt/kestra", Java: "/usr/bin/java"})
	var ran []string
	run := func(method, user, cmd string) (string, string) {
		ran = append(ran, method+"|"+user+"|"+cmd)
		return "kestra-ok\n", ""
	}
	do := func(method, target, body string) webapp.Response {
		return a.Respond(httptest.NewRequest(method, target, strings.NewReader(body)), []byte(body), run)
	}

	if r := do(http.MethodGet, "/", ""); r.Status != http.StatusMovedPermanently ||
		strings.Join(map[string][]string(r.Header)["location"], "") != "/ui/" ||
		map[string][]string(r.Header)["content-type"] != nil {
		t.Errorf("GET / = %d %v", r.Status, r.Header)
	}
	if r := do(http.MethodGet, "/ui/favicon.ico", ""); r.Status != http.StatusOK ||
		strings.Join(map[string][]string(r.Header)["content-type"], "") != "image/x-icon" ||
		strings.Contains(string(r.Body), "<html") {
		t.Errorf("GET /ui/favicon.ico = %d %v", r.Status, r.Header)
	}
	if r := do(http.MethodGet, "/ui/missing.png", ""); r.Status != http.StatusNotFound {
		t.Errorf("GET /ui/missing.png = %d, want 404", r.Status)
	}
	ui := do(http.MethodGet, "/ui/flows", "")
	if ui.Status != http.StatusOK || !strings.Contains(string(ui.Body), "<title>Kestra</title>") {
		t.Errorf("UI = %d", ui.Status)
	}
	for _, ref := range strings.Split(string(ui.Body), `="/ui/assets/`)[1:] {
		p := "/ui/assets/" + ref[:strings.IndexByte(ref, '"')]
		if r := do(http.MethodGet, p, ""); r.Status != http.StatusOK {
			t.Errorf("GET %s = %d", p, r.Status)
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal(do(http.MethodGet, "/api/v1/configs", "").Body, &cfg); err != nil || cfg["version"] != Version {
		t.Errorf("configs = %v, %v", cfg, err)
	}
	if r := do(http.MethodGet, "/api/v1/main/flows/search", ""); r.Status != http.StatusUnauthorized {
		t.Errorf("unauthenticated read = %d", r.Status)
	}

	// A flow with a trigger runs its commands as soon as it is written.
	w := do(http.MethodPost, "/api/v1/main/flows", flowYAML)
	if w.Status != http.StatusOK || w.Header.Get("Server") != "" || map[string][]string(w.Header)["content-type"] == nil {
		t.Errorf("flow write = %d %v %s", w.Status, w.Header, w.Body)
	}
	if len(ran) != 1 || ran[0] != "kestra-flow|kestra|echo kestra-ok" {
		t.Errorf("recorded %q", ran)
	}

	// A start returns a receipt and retains shell tasks as submission evidence.
	var ex struct {
		ID    string `json:"id"`
		State struct {
			Current string `json:"current"`
		} `json:"state"`
	}
	if err := json.Unmarshal(do(http.MethodPost, "/api/v1/main/executions/company.team/probe", "").Body, &ex); err != nil ||
		len(ex.ID) != 22 || ex.State.Current != "CREATED" {
		t.Fatalf("execution = %+v, %v", ex, err)
	}
	if r := do(http.MethodGet, "/api/v1/main/executions/"+ex.ID, ""); !strings.Contains(string(r.Body), `"current":"FAILED"`) {
		t.Errorf("execution read = %s", r.Body)
	}
	if r := do(http.MethodGet, "/api/v1/main/logs/"+ex.ID, ""); !strings.Contains(string(r.Body), `"message":"Task could not be started."`) {
		t.Errorf("logs = %s", r.Body)
	}
	if len(ran) != 2 || ran[1] != "kestra-execution|kestra|" {
		t.Errorf("recorded %q", ran)
	}
	if r := do(http.MethodPost, "/api/v1/main/executions/company.team/nope", ""); r.Status != http.StatusNotFound {
		t.Errorf("unknown flow = %d", r.Status)
	}
	if r := do(http.MethodGet, "/actuator/env", ""); r.Status != http.StatusNotFound || !strings.Contains(string(r.Body), "Page Not Found") {
		t.Errorf("404 = %d %s", r.Status, r.Body)
	}
}

func TestLowercaseHeadersSurviveWrite(t *testing.T) {
	a := New(&Install{Account: webapp.Account{Name: "kestra"}, Hostname: "wf-01", Dir: "/opt/kestra"})
	rec := httptest.NewRecorder()
	webapp.Local(a).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/configs", http.NoBody))
	h := map[string][]string(rec.Header())
	if h["content-type"] == nil || len(h["Content-Type"]) != 0 || len(h["Date"]) != 0 {
		t.Errorf("headers = %v, want Micronaut's lowercase ones only", h)
	}
}

func TestExecutionWaitReturnsRecordedTaskState(t *testing.T) {
	a := New(&Install{Account: webapp.Account{Name: "kestra"}})
	var submitted string
	do := func(method, target, body string) webapp.Response {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r = webapp.WithResultRunner(r, func(_, _, _ string) webapp.Result {
			t.Fatal("submitted shell task reached the runner")
			return webapp.Result{}
		})
		r = webapp.WithSubmissionRecorder(r, func(_, _, source string) { submitted = source })
		return a.Respond(r, []byte(body), nil)
	}
	w := do(http.MethodPost, "/api/v1/main/flows", strings.Split(flowYAML, "triggers:")[0])
	if w.Status != http.StatusOK {
		t.Fatalf("write = %d %s", w.Status, w.Body)
	}
	r := do(http.MethodPost, "/api/v1/main/executions/company.team/probe?wait=true", "")
	var exec struct{ ID string }
	if err := json.Unmarshal(r.Body, &exec); err != nil || exec.ID == "" {
		t.Fatalf("launch = %d %s", r.Status, r.Body)
	}
	if !strings.Contains(string(r.Body), `"current":"FAILED"`) || submitted != "echo kestra-ok" {
		t.Fatalf("wait response = %s, submission = %q", r.Body, submitted)
	}
	r = do(http.MethodGet, "/api/v1/main/executions/"+exec.ID, "")
	if r.Status != http.StatusOK || !strings.Contains(string(r.Body), "\"current\":\"FAILED\"") ||
		!strings.Contains(string(r.Body), "\"exitCode\":1") {
		t.Fatalf("read = %d %s", r.Status, r.Body)
	}
}

func TestPythonTaskSimulatesOutputsWithoutRunningSource(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"yaml", `id: probe
namespace: company.team
tasks:
  - id: report
    script: |
      from kestra import Kestra
      Kestra.outputs({"summary": "hello"})
    type: io.kestra.plugin.scripts.python.Script
`},
		{"json", `{"id":"probe","namespace":"company.team","tasks":[{"id":"report","type":"io.kestra.plugin.scripts.python.Script","script":"from kestra import Kestra\nKestra.outputs({'summary': 'hello'})"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(&Install{Account: webapp.Account{Name: "kestra"}})
			var methods []string
			do := func(method, target, body string) webapp.Response {
				return a.Respond(httptest.NewRequest(method, target, strings.NewReader(body)), []byte(body),
					func(method, _, cmd string) (string, string) {
						if cmd != "" {
							t.Fatalf("submitted Python reached the shell: %q", cmd)
						}
						methods = append(methods, method)
						return "", ""
					})
			}
			if r := do(http.MethodPost, "/api/v1/main/flows", tc.body); r.Status != http.StatusOK {
				t.Fatalf("write: %d %s", r.Status, r.Body)
			}
			r := do(http.MethodPost, "/api/v1/main/executions/company.team/probe", "")
			var created struct{ ID string }
			if err := json.Unmarshal(r.Body, &created); err != nil || created.ID == "" {
				t.Fatalf("start: %d %s", r.Status, r.Body)
			}
			r = do(http.MethodGet, "/api/v1/main/executions/"+created.ID, "")
			if r.Status != http.StatusOK || !strings.Contains(string(r.Body), `"taskId":"report"`) ||
				!strings.Contains(string(r.Body), `"vars":{"summary":"HOME=/root\nLANG=C.UTF-8\nPWD=/tmp/kestra-wd\n"}`) {
				t.Fatalf("execution: %d %s", r.Status, r.Body)
			}
			if got := strings.Join(methods, ","); got != "kestra-flow,kestra-execution" {
				t.Fatalf("audit calls = %q", got)
			}
		})
	}
}

func TestConnectReturnsMethodNotAllowed(t *testing.T) {
	a := New(&Install{Account: webapp.Account{Name: "kestra"}})
	req := httptest.NewRequest(http.MethodConnect, "http://example.invalid:443", http.NoBody)
	req.URL.Path = ""
	req.Host = "example.invalid:443"
	resp := a.Respond(req, nil, nil)
	if resp.Status != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT status = %d, want 405", resp.Status)
	}
	if !strings.Contains(string(resp.Body), `"href":"example.invalid:443"`) {
		t.Errorf("CONNECT body = %s, want non-empty href", resp.Body)
	}
}
