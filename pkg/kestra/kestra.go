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

	flows map[string]flowDef
	execs map[string]execution
	mu    sync.Mutex
}

type execution struct {
	created   time.Time
	completed time.Time
	outputs   map[string]any
	id        string
	namespace string
	flowID    string
	output    string
	taskID    string
	exitCode  int
}

// New returns the server described by in.
func New(in *Install) *App {
	a := &App{Install: *in, flows: map[string]flowDef{}, execs: map[string]execution{}}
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
		Started: a.Started, App: "kestra", User: a.Account.Name, Comm: a.Comm, Args: a.Cmdline(), Ports: []int{Port, ManagementPort},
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
	if r.Method == http.MethodConnect {
		href := r.URL.Path
		if href == "" {
			href = r.Host
		}
		resp := jsonResponse(http.StatusMethodNotAllowed, map[string]any{
			"message": "Method Not Allowed",
			"_links":  map[string]any{"self": map[string]any{"href": href, "templated": false}},
			"_embedded": map[string]any{"errors": []any{map[string]any{
				"message": "Method [CONNECT] not allowed for URI [" + href + "].",
			}}},
		})
		resp.Header["allow"] = []string{"GET, HEAD, POST, PUT, DELETE, OPTIONS"}
		return resp
	}
	p := path.Clean("/" + r.URL.Path)
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	api, isAPI := strings.CutPrefix(p, "/api/v1/")
	api = strings.TrimPrefix(api, "main/") // tenant-scoped routes
	switch {
	case p == "/" && get:
		h := http.Header{
			"date":       {time.Now().UTC().Format(http.TimeFormat)},
			"connection": {"keep-alive"},
			"location":   {"/ui/"},
		}
		return webapp.Response{Status: http.StatusMovedPermanently, Header: h}
	case p == "/ui/favicon.ico" && get:
		return a.favicon()
	case strings.HasPrefix(p, "/ui/assets/") && get:
		return a.asset(strings.TrimPrefix(p, "/ui/assets/"))
	case (p == "/ui" || strings.HasPrefix(p, "/ui/")) && get && !isStaticAssetExt(p):
		return text(http.StatusOK, "text/html", a.index())
	case isAPI && api == "configs" && get:
		return jsonResponse(http.StatusOK, a.configs())
	case isAPI && (api == "flows" || strings.HasPrefix(api, "flows/")) && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		return a.writeFlow(r, api, body, run)
	case isAPI && strings.HasPrefix(api, "executions/") && r.Method == http.MethodPost:
		return a.startExecution(r, api, body, run)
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

func (a *App) writeFlow(r *http.Request, api string, body []byte, run webapp.Runner) webapp.Response {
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
	a.saveFlow(ns, id, def)
	recordKestraScript(r, id, def)
	if def.HasTriggers {
		ex := a.simulateExecution(r, ns, id, "kestra-flow", def, run)
		if def.Cmd != "" || def.Python != nil {
			a.saveExec(ex)
		}
	} else if run != nil {
		source := def.Cmd
		if def.Python != nil {
			source = def.Python.script
		}
		webapp.RecordSubmission(r, run, "kestra-flow", a.Account.Name, source)
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"id": id, "namespace": ns, "revision": 1, "disabled": false, "deleted": false,
		"source": string(body),
	})
}

func (a *App) startExecution(r *http.Request, api string, body []byte, run webapp.Runner) webapp.Response {
	ns, id := pathIDs(strings.TrimPrefix(strings.TrimPrefix(api, "executions/"), "trigger/"))
	def, ok := a.lookupFlow(ns, id)
	if !ok {
		return jsonResponse(http.StatusNotFound, map[string]any{"message": "Flow '" + ns + "." + id + "' not found"})
	}
	if def.Cmd == "" && def.Python == nil && len(body) > 0 {
		def = parseFlow(body)
	}
	recordKestraScript(r, id, def)
	ex := execution{id: newID(), namespace: ns, flowID: id, taskID: "commands", created: time.Now().UTC()}
	source := def.Cmd
	if def.Python != nil {
		source = def.Python.script
		if def.Python.id != "" {
			ex.taskID = def.Python.id
		}
		ex.outputs = def.Python.mockOutputs()
	} else if def.Cmd != "" {
		ex.exitCode = 1
		ex.output = "Task could not be started."
		ex.outputs = map[string]any{"exitCode": ex.exitCode}
	}
	// Store the submission as evidence and complete the simulated state
	// without starting a worker for an untrusted task.
	webapp.RecordSubmission(r, run, "kestra-execution", a.Account.Name, source)
	ex.completed = time.Now().UTC()
	a.saveExec(ex)
	if r.URL.Query().Get("wait") == "true" {
		return jsonResponse(http.StatusOK, ex.json(ex.finalState()))
	}
	return jsonResponse(http.StatusOK, ex.json("CREATED"))
}

func recordKestraScript(r *http.Request, id string, def flowDef) {
	stem := "kestra"
	if id != "" {
		stem = "kestra-" + id
	}
	if def.Python != nil && len(strings.TrimSpace(def.Python.script)) >= webapp.MinScriptBytes {
		webapp.RecordScript(r, stem+".py", []byte(def.Python.script))
		return
	}
	if len(strings.TrimSpace(def.Cmd)) >= webapp.MinScriptBytes && (strings.Contains(def.Cmd, "\n") || webapp.LooksLikeScript([]byte(def.Cmd))) {
		webapp.RecordScript(r, stem+".sh", []byte(def.Cmd))
	}
}

func (a *App) simulateExecution(r *http.Request, ns, id, method string, def flowDef, run webapp.Runner) execution {
	ex := execution{id: newID(), namespace: ns, flowID: id, taskID: "commands", created: time.Now().UTC()}
	if def.Python != nil {
		if def.Python.id != "" {
			ex.taskID = def.Python.id
		}
		ex.outputs = def.Python.mockOutputs()
		if run != nil {
			run(method, a.Account.Name, "") // record the HTTP request only
		}
		ex.completed = time.Now().UTC()
		return ex
	}
	result := webapp.RunResult(r, run, method, a.Account.Name, def.Cmd)
	ex.output = result.Stdout + result.Stderr
	ex.exitCode = result.ExitCode
	ex.outputs = map[string]any{"exitCode": ex.exitCode}
	ex.completed = time.Now().UTC()
	return ex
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
					"namespace": ex.namespace, "flowId": ex.flowID, "taskId": ex.taskID, "executionId": ex.id,
					"taskRunId": ex.id[:21] + "1", "attemptNumber": 0, "timestamp": ex.created.Format(time.RFC3339Nano),
					"level": "INFO", "thread": "WorkerThread", "message": line, "deleted": false, "executionKind": "NORMAL",
				})
			}
		}
		return jsonResponse(http.StatusOK, entries)
	default:
		return jsonResponse(http.StatusOK, ex.json(ex.finalState()))
	}
}

func (ex execution) finalState() string {
	if ex.exitCode != 0 {
		return "FAILED"
	}
	return "SUCCESS"
}

// json renders the execution in state, with one finished task.
func (ex execution) json(state string) map[string]any {
	created := ex.created.Format(time.RFC3339Nano)
	histories := []map[string]any{{"state": "CREATED", "date": created}}
	taskRuns := []map[string]any{}
	if state == "SUCCESS" || state == "FAILED" {
		end := ex.completed.Format(time.RFC3339Nano)
		histories = append(histories, map[string]any{"state": "RUNNING", "date": created}, map[string]any{"state": state, "date": end})
		taskRuns = append(taskRuns, map[string]any{
			"id": ex.id[:21] + "1", "executionId": ex.id, "namespace": ex.namespace, "flowId": ex.flowID, "taskId": ex.taskID,
			"outputs": ex.outputs, "state": map[string]any{"current": state, "startDate": created, "endDate": end},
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

func (a *App) saveFlow(ns, id string, f flowDef) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.flows) >= maxEntries {
		clear(a.flows)
	}
	a.flows[ns+"/"+id] = f
}

func (a *App) lookupFlow(ns, id string) (flowDef, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.flows[ns+"/"+id]
	return f, ok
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

func isStaticAssetExt(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".js", ".mjs", ".css", ".map", ".woff", ".woff2", ".ttf":
		return true
	default:
		return false
	}
}
