// Package kestra simulates a standalone Kestra OSS server, the workflow
// orchestrator, whose flow API accepts unauthenticated writes
// (CVE-2026-49869): a flow with a trigger runs its shell tasks at once.
package kestra

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Emulated release and its ports: the API and UI, and management.
const (
	Version        = "1.3.18"
	Port           = 8080
	ManagementPort = 8081
	maxEntries     = 512
)

// Install describes how Kestra is deployed on one persona.
type Install struct {
	Started     time.Time
	Hostname    string
	Dir         string // holds the kestra executable jar, application.yaml, and plugins
	Java        string // java executable, created if missing
	JavaVersion string // what java -version prints
	LogFile     string
	Comm        string         // process name; defaults to java
	Account     webapp.Account // Home is ignored: it is Dir
	PID         int
	Init        webapp.Init
}

// App is one simulated Kestra server. Flows and executions submitted to it
// are kept in memory, bounded, so follow-up reads find them.
type App struct { //nolint:govet // Install leads, as embedded fields should
	Install

	flows map[string]flow
	execs map[string]execution
	mu    sync.Mutex
}

type flow struct{ namespace, id, cmd string }

type execution struct {
	created   time.Time
	id        string
	namespace string
	flowID    string
	output    string
}

// New returns the server described by in.
func New(in *Install) *App {
	a := &App{Install: *in, flows: map[string]flow{}, execs: map[string]execution{}}
	if a.Account.Group == "" {
		a.Account.Group = a.Account.Name
	}
	if a.Comm == "" {
		a.Comm = "java"
	}
	return a
}

// windows reports whether the persona is Windows.
func (a *App) windows() bool { return a.Init == webapp.WindowsService }

// join builds a path under Dir in the persona's style.
func (a *App) join(elem ...string) string {
	if a.windows() {
		return strings.TrimRight(a.Dir, `\`) + `\` + strings.Join(elem, `\`)
	}
	return strings.TrimRight(a.Dir, "/") + "/" + strings.Join(elem, "/")
}

// args returns the JVM's arguments.
func (a *App) args() string {
	return "-Xmx1g -XX:MaxRAMPercentage=50 -Dfile.encoding=UTF-8 -Djava.security.manager=allow -jar " +
		a.join("kestra") + " server standalone --config " + a.join("application.yaml")
}

// Cmdline returns the JVM's command line, as ps shows it.
func (a *App) Cmdline() string { return a.Java + " " + a.args() }

// Daemon returns the JVM, listening on the API and management ports.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		Started: a.Started, User: a.Account.Name, Comm: a.Comm, Args: a.Cmdline(), Ports: []int{Port, ManagementPort},
		CPU: max(time.Since(a.Started), 0) / 240, PID: a.PID, PPID: 1, RSSKB: 1_046_220, VSZKB: 6_912_304,
	}
}

// Sites returns the API and UI listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// hash returns a hex digest stable for this host and label.
func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte("kestra|" + label + "|" + a.Hostname))
	return hex.EncodeToString(h[:])
}

// Respond answers r as Kestra's Micronaut server does, recording flow writes
// and execution starts through run.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	api, isAPI := strings.CutPrefix(p, "/api/v1/")
	api = strings.TrimPrefix(api, "main/") // tenant-scoped routes
	switch {
	case p == "/" && get:
		h := header("text/plain")
		h["location"] = []string{"/ui/"}
		return webapp.Response{Status: http.StatusMovedPermanently, Header: h}
	case strings.HasPrefix(p, "/ui/assets/") && get:
		return a.asset(strings.TrimPrefix(p, "/ui/assets/"))
	case (p == "/ui" || strings.HasPrefix(p, "/ui/")) && get:
		return text(http.StatusOK, "text/html", a.index())
	case isAPI && api == "configs" && get:
		return jsonResponse(http.StatusOK, a.configs())
	case isAPI && (api == "flows" || strings.HasPrefix(api, "flows/")) && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		return a.writeFlow(api, body, run)
	case isAPI && strings.HasPrefix(api, "executions/") && r.Method == http.MethodPost:
		return a.startExecution(api, body, run)
	case isAPI && (strings.HasPrefix(api, "executions/") || strings.HasPrefix(api, "logs/")) && get:
		return a.readExecution(api)
	case isAPI || p == "/api/v1":
		h := header("application/json")
		h["www-authenticate"] = []string{`Basic realm="Kestra"`}
		return webapp.Response{Status: http.StatusUnauthorized, Header: h, Body: []byte(`{"message":"Unauthorized"}`)}
	default:
		return jsonResponse(http.StatusNotFound, map[string]any{
			"message":   "Not Found",
			"_links":    map[string]any{"self": map[string]any{"href": r.URL.Path, "templated": false}},
			"_embedded": map[string]any{"errors": []any{map[string]any{"message": "Page Not Found"}}},
		})
	}
}

func (a *App) configs() map[string]any {
	u := a.hash("uuid")
	return map[string]any{
		"uuid":                      u[:8] + "-" + u[8:12] + "-4" + u[13:16] + "-a" + u[17:20] + "-" + u[20:32],
		"version":                   Version,
		"commitId":                  a.hash("commit")[:7],
		"commitDate":                "2026-08-11T09:14:52Z",
		"isCustomDashboardsEnabled": true,
		"isTaskRunEnabled":          false,
		"isAnonymousUsageEnabled":   false,
		"isUiAnonymousUsageEnabled": false,
		"isTemplateEnabled":         false,
		"systemNamespace":           "system",
		"hiddenLabelsPrefixes":      []string{},
		"isAiEnabled":               false,
		"isBasicAuthInitialized":    true,
		"edition":                   "OSS",
	}
}

func (a *App) writeFlow(api string, body []byte, run webapp.Runner) webapp.Response {
	ns, id := pathIDs(strings.TrimPrefix(api, "flows"))
	def := parseFlow(body)
	if def.Namespace != "" {
		ns = def.Namespace
	}
	if def.ID != "" {
		id = def.ID
	}
	if ns == "" || id == "" {
		return jsonResponse(http.StatusUnprocessableEntity, map[string]any{
			"message": "Invalid entity: id: must not be null, namespace: must not be null",
		})
	}
	a.saveFlow(flow{namespace: ns, id: id, cmd: def.Cmd})
	cmd := ""
	if def.HasTriggers {
		cmd = def.Cmd
	}
	if run != nil {
		stdout, stderr := run("kestra-flow", a.Account.Name, cmd)
		if cmd != "" {
			a.saveExec(execution{id: newID(), namespace: ns, flowID: id, output: stdout + stderr, created: time.Now().UTC()})
		}
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"id": id, "namespace": ns, "revision": 1, "disabled": false, "deleted": false,
		"source": string(body),
	})
}

func (a *App) startExecution(api string, body []byte, run webapp.Runner) webapp.Response {
	ns, id := pathIDs(strings.TrimPrefix(strings.TrimPrefix(api, "executions/"), "trigger/"))
	cmd, ok := a.flowCmd(ns, id)
	if !ok {
		return jsonResponse(http.StatusNotFound, map[string]any{"message": "Flow '" + ns + "." + id + "' not found"})
	}
	if cmd == "" && len(body) > 0 {
		cmd = parseFlow(body).Cmd
	}
	var out string
	if run != nil {
		stdout, stderr := run("kestra-execution", a.Account.Name, cmd)
		out = stdout + stderr
	}
	ex := execution{id: newID(), namespace: ns, flowID: id, output: out, created: time.Now().UTC()}
	a.saveExec(ex)
	return jsonResponse(http.StatusOK, ex.json("CREATED"))
}

func (a *App) readExecution(api string) webapp.Response {
	logs := strings.HasPrefix(api, "logs/")
	rest := strings.TrimPrefix(strings.TrimPrefix(api, "executions/"), "logs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	ex, ok := a.lookupExec(parts[0])
	if !ok {
		return jsonResponse(http.StatusNotFound, map[string]any{"message": "Execution '" + parts[0] + "' not found"})
	}
	switch {
	case logs && len(parts) > 1 && parts[1] == "download":
		return text(http.StatusOK, "text/plain", ex.output)
	case logs:
		entries := []map[string]any{}
		for line := range strings.SplitSeq(strings.TrimRight(ex.output, "\n"), "\n") {
			if line != "" {
				entries = append(entries, map[string]any{
					"namespace": ex.namespace, "flowId": ex.flowID, "taskId": "commands", "executionId": ex.id,
					"taskRunId": ex.id[:21] + "1", "attemptNumber": 0, "timestamp": ex.created.Format(time.RFC3339Nano),
					"level": "INFO", "thread": "WorkerThread", "message": line, "deleted": false, "executionKind": "NORMAL",
				})
			}
		}
		return jsonResponse(http.StatusOK, entries)
	default:
		return jsonResponse(http.StatusOK, ex.json("SUCCESS"))
	}
}

// json renders the execution in state, with one finished shell task.
func (ex execution) json(state string) map[string]any {
	created := ex.created.Format(time.RFC3339Nano)
	histories := []map[string]any{{"state": "CREATED", "date": created}}
	taskRuns := []map[string]any{}
	if state == "SUCCESS" {
		end := ex.created.Add(1840 * time.Millisecond).Format(time.RFC3339Nano)
		histories = append(histories, map[string]any{"state": "RUNNING", "date": created}, map[string]any{"state": "SUCCESS", "date": end})
		taskRuns = append(taskRuns, map[string]any{
			"id": ex.id[:21] + "1", "executionId": ex.id, "namespace": ex.namespace, "flowId": ex.flowID, "taskId": "commands",
			"outputs": map[string]any{"exitCode": 0}, "state": map[string]any{"current": "SUCCESS", "startDate": created, "endDate": end},
		})
	}
	return map[string]any{
		"id": ex.id, "namespace": ex.namespace, "flowId": ex.flowID, "flowRevision": 1, "taskRunList": taskRuns,
		"state":    map[string]any{"current": state, "histories": histories, "startDate": created},
		"labels":   []map[string]string{{"key": "system.correlationId", "value": ex.id}},
		"metadata": map[string]any{"attemptNumber": 1, "originalCreatedDate": created},
		"deleted":  false, "kind": "NORMAL",
	}
}

func (a *App) saveFlow(f flow) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.flows) >= maxEntries {
		clear(a.flows)
	}
	a.flows[f.namespace+"/"+f.id] = f
}

// flowCmd returns the command of a submitted flow.
func (a *App) flowCmd(ns, id string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.flows[ns+"/"+id]
	return f.cmd, ok
}

func (a *App) saveExec(ex execution) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.execs) >= maxEntries {
		clear(a.execs)
	}
	a.execs[ex.id] = ex
}

func (a *App) lookupExec(id string) (execution, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ex, ok := a.execs[id]
	return ex, ok
}

// newID returns a Kestra identifier: a random UUID in 22 base-62 digits.
func newID() string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var b [16]byte
	_, _ = rand.Read(b[:])
	n := new(big.Int).SetBytes(b[:])
	base := big.NewInt(62)
	id := make([]byte, 22)
	for i := range id {
		var d big.Int
		n.DivMod(n, base, &d)
		id[21-i] = digits[d.Int64()]
	}
	return string(id)
}

// pathIDs splits "/namespace/id" from a flow route.
func pathIDs(rest string) (ns, id string) {
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

// header returns the headers Micronaut sends, in its lowercase.
func header(contentType string) http.Header {
	return http.Header{
		"content-type": {contentType},
		"date":         {time.Now().UTC().Format(http.TimeFormat)},
		"connection":   {"keep-alive"},
	}
}

func text(status int, contentType, body string) webapp.Response {
	return webapp.Response{Status: status, Header: header(contentType), Body: []byte(body)}
}

func jsonResponse(status int, v any) webapp.Response {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"message":"Internal Server Error"}`)
	}
	return text(status, "application/json", string(raw))
}
