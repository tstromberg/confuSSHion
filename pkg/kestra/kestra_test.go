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

	if r := do(http.MethodGet, "/", ""); r.Status != http.StatusMovedPermanently || strings.Join(map[string][]string(r.Header)["location"], "") != "/ui/" {
		t.Errorf("GET / = %d %v", r.Status, r.Header)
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

	// Executing it again runs it again, and the logs carry the output.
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
	if r := do(http.MethodGet, "/api/v1/main/executions/"+ex.ID, ""); !strings.Contains(string(r.Body), `"current":"SUCCESS"`) {
		t.Errorf("execution read = %s", r.Body)
	}
	if r := do(http.MethodGet, "/api/v1/main/logs/"+ex.ID, ""); !strings.Contains(string(r.Body), `"message":"kestra-ok"`) {
		t.Errorf("logs = %s", r.Body)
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
