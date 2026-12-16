package nextjs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Dokploy control-plane simulation (Next.js + Better Auth + tRPC).
// Dokploy listens on port 3000 by default and exposes Better Auth under
// /api/auth/*, SuperJSON-wrapped tRPC routers under /api/trpc/*, and OpenAPI
// procedure aliases under /api/<router>.<procedure>.
const (
	dokployVersion     = "0.24.2"
	dokployCookieName  = "better-auth.session_token"
	maxDokploySessions = 64
	maxTRPCBatch       = 16
)

type dokploySession struct {
	created time.Time
	token   string
	userID  string
	email   string
	name    string
}

// isDokployREST reports whether p looks like a Dokploy OpenAPI route
// (/api/<router>.<procedure>, such as /api/ai.getAll or /api/project.all).
func isDokployREST(p string) bool {
	rest, ok := strings.CutPrefix(p, "/api/")
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return false
	}
	router, proc, hasDot := strings.Cut(rest, ".")
	return hasDot && router != "" && proc != ""
}

// registerHTML renders a Dokploy-style first-admin registration page.
func (a *App) registerHTML() string {
	return `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/>` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"/>` +
		`<link rel="stylesheet" href="/_next/static/css/` + a.hash("css")[:16] + `.css" data-precedence="next"/>` +
		a.scripts() + `<title>Register | Dokploy</title><meta name="description" content="Setup the server — Create an admin account for Dokploy"/>` +
		`<link rel="icon" href="/favicon.ico" type="image/x-icon" sizes="16x16"/>` +
		`<script src="/_next/static/chunks/polyfills-42372ed130431b0a.js" noModule=""></script></head>` +
		`<body><div hidden=""><!--$--><!--/$--></div><main class="page"><form action="/api/auth/sign-up/email" method="POST">` +
		`<span class="brand">Dokploy</span><h1>Create Admin Account</h1>` +
		`<p>Enter your email and password to setup the server</p>` +
		`<input name="name" type="text" placeholder="Name"/>` +
		`<input name="email" type="email" placeholder="Email" required=""/>` +
		`<input name="password" type="password" placeholder="Password" required=""/>` +
		`<input name="confirmPassword" type="password" placeholder="Confirm Password" required=""/>` +
		`<button type="submit">Register</button></form></main>` +
		`<script src="/_next/static/chunks/` + a.chunk("webpack") + `" id="_R_" async=""></script>` +
		`<script>(self.__next_f=self.__next_f||[]).push([0])</script>` +
		`<script>self.__next_f.push([1,` + jsonString(a.registerFlight()) + `])</script></body></html>`
}

func (a *App) registerFlight() string {
	return a.flightBody("/register", `{"children":["$","main",null,{"children":["Dokploy","Setup the server","Create Admin Account"]}]}`)
}

func dokployJSON(status int, v any, extra ...[2]string) webapp.Response {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"error":"internal"}`)
		status = http.StatusInternalServerError
	}
	h := header("application/json; charset=utf-8", noStore, "")
	h["Content-Length"] = []string{strconv.Itoa(len(raw))}
	for _, kv := range extra {
		h.Add(kv[0], kv[1])
	}
	return webapp.Response{Status: status, Header: h, Body: raw}
}

// trpcNotFound answers bare /api/trpc probes without recording an intrusion session.
func trpcNotFound() webapp.Response {
	return dokployJSON(http.StatusNotFound, map[string]any{
		"error": map[string]any{
			"json": map[string]any{
				"message": `No procedure found on path ""`,
				"code":    -32004,
				"data":    map[string]any{"code": "NOT_FOUND", "httpStatus": http.StatusNotFound, "path": ""},
			},
		},
	})
}

// dokployAuth answers Better Auth endpoints under /api/auth/* and POST /register.
func (a *App) dokployAuth(r *http.Request, p string, body []byte, run webapp.Runner) webapp.Response {
	sub := strings.TrimPrefix(p, "/api/auth/")
	if p == "/register" {
		sub = "sign-up/email"
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead

	switch {
	case get && sub == "get-session":
		sess, ok := a.lookupDokploySession(r)
		if !ok {
			return dokployJSON(http.StatusOK, nil)
		}
		return dokployJSON(http.StatusOK, map[string]any{
			"session": a.sessionJSON(sess),
			"user":    userJSON(sess),
		})
	case r.Method == http.MethodPost && (sub == "sign-up/email" || sub == "sign-up" || sub == "sign-in/email" || sub == "sign-in"):
		return a.handleDokployLogin(r, body, run)
	case r.Method == http.MethodPost && sub == "sign-out":
		a.deleteDokploySession(r)
		return dokployJSON(http.StatusOK, map[string]any{"success": true},
			[2]string{"Set-Cookie", dokployCookieName + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"})
	case r.Method == http.MethodPost && strings.HasPrefix(sub, "organization/"):
		if run != nil {
			run("dokploy-auth", a.Account.Name, "")
		}
		return dokployJSON(http.StatusOK, map[string]any{
			"id":        "org-" + a.hash("org")[:12],
			"name":      "Main",
			"slug":      "main",
			"createdAt": a.Started.UTC().Format(time.RFC3339),
		})
	case r.Method == http.MethodPost:
		if run != nil {
			run("dokploy-auth", a.Account.Name, "")
		}
		return dokployJSON(http.StatusOK, map[string]any{"status": true})
	default:
		return dokployJSON(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (a *App) handleDokployLogin(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	var payload map[string]any
	_ = json.Unmarshal(body, &payload) //nolint:errcheck // may be form-encoded or empty
	email := strings.TrimSpace(mapString(payload, "email"))
	if email == "" {
		email = webapp.FormValue(r, body, "email", "username")
	}
	if email == "" {
		email = "admin@" + a.Hostname + ".local"
	}
	name := strings.TrimSpace(mapString(payload, "name"))
	if name == "" {
		name = webapp.FormValue(r, body, "name")
	}
	if name == "" {
		name, _, _ = strings.Cut(email, "@")
	}
	if run != nil {
		run("dokploy-auth", a.Account.Name, "")
	}
	sess := a.createDokploySession(email, name)
	cookie := dokployCookieName + "=" + sess.token + "; Path=/; HttpOnly; SameSite=Lax"
	return dokployJSON(http.StatusOK, map[string]any{
		"redirect": false,
		"token":    sess.token,
		"user":     userJSON(sess),
	}, [2]string{"Set-Cookie", cookie})
}

func (a *App) createDokploySession(email, name string) dokploySession {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	tok := hex.EncodeToString(raw[:])
	sess := dokploySession{
		created: time.Now().UTC(),
		token:   tok,
		userID:  "usr-" + a.hash("user|" + email)[:12],
		email:   email,
		name:    name,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions == nil {
		a.sessions = make(map[string]dokploySession)
	}
	if len(a.sessions) >= maxDokploySessions {
		var oldestKey string
		var oldest time.Time
		for k, s := range a.sessions {
			if oldestKey == "" || s.created.Before(oldest) {
				oldestKey, oldest = k, s.created
			}
		}
		delete(a.sessions, oldestKey)
	}
	a.sessions[tok] = sess
	return sess
}

func sessionTokenFromRequest(r *http.Request) string {
	if c, err := r.Cookie(dokployCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if key := strings.TrimSpace(r.Header.Get("X-Api-Key")); key != "" {
		return key
	}
	return ""
}

func (a *App) lookupDokploySession(r *http.Request) (dokploySession, bool) {
	tok := sessionTokenFromRequest(r)
	if tok == "" {
		return dokploySession{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	return s, ok
}

func (a *App) deleteDokploySession(r *http.Request) {
	tok := sessionTokenFromRequest(r)
	if tok == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, tok)
}

func (a *App) sessionJSON(s dokploySession) map[string]any {
	return map[string]any{
		"id":                   "ses-" + s.token[:12],
		"token":                s.token,
		"userId":               s.userID,
		"activeOrganizationId": "org-" + a.hash("org")[:12],
		"expiresAt":            s.created.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		"createdAt":            s.created.Format(time.RFC3339),
		"updatedAt":            s.created.Format(time.RFC3339),
	}
}

func userJSON(s dokploySession) map[string]any {
	return map[string]any{
		"id":            s.userID,
		"email":         s.email,
		"name":          s.name,
		"role":          "owner",
		"emailVerified": true,
		"createdAt":     s.created.Format(time.RFC3339),
		"updatedAt":     s.created.Format(time.RFC3339),
	}
}

func (a *App) defaultUser() dokploySession {
	return dokploySession{
		created: a.Started.UTC(),
		userID:  "usr-" + a.hash("owner")[:12],
		email:   "admin@" + a.Hostname + ".local",
		name:    "Admin",
	}
}

// dokployTRPC answers /api/trpc/<proc>[,<proc2>...] (both single and ?batch=1).
func (a *App) dokployTRPC(r *http.Request, p string, body []byte, run webapp.Runner) webapp.Response {
	rawProcs := strings.Trim(strings.TrimPrefix(p, "/api/trpc/"), "/")
	if rawProcs == "" {
		return trpcNotFound()
	}
	procs := strings.Split(rawProcs, ",")
	if len(procs) > maxTRPCBatch {
		procs = procs[:maxTRPCBatch]
	}
	batched := r.URL.Query().Get("batch") == "1"
	inputs := parseTRPCInputs(r, body, batched, len(procs))
	results, pkgs := a.evalDokployProcs(r, procs, inputs, run)

	var resp webapp.Response
	if batched {
		batch := make([]map[string]any, len(results))
		for i, res := range results {
			batch[i] = map[string]any{"result": map[string]any{"data": map[string]any{"json": res}}}
		}
		resp = dokployJSON(http.StatusOK, batch)
	} else {
		resp = dokployJSON(http.StatusOK, map[string]any{"result": map[string]any{"data": map[string]any{"json": results[0]}}})
	}
	resp.Packages = pkgs
	return resp
}

// dokployREST answers Dokploy OpenAPI endpoints (/api/<router>.<procedure>).
func (a *App) dokployREST(r *http.Request, p string, body []byte, run webapp.Runner) webapp.Response {
	proc := strings.TrimPrefix(p, "/api/")
	inputs := parseTRPCInputs(r, body, false, 1)
	results, pkgs := a.evalDokployProcs(r, []string{proc}, inputs, run)
	resp := dokployJSON(http.StatusOK, results[0])
	resp.Packages = pkgs
	return resp
}

func parseTRPCInputs(r *http.Request, body []byte, batched bool, n int) []map[string]any {
	out := make([]map[string]any, n)
	raw := body
	if len(raw) == 0 {
		if q := r.URL.Query().Get("input"); q != "" {
			raw = []byte(q)
		}
	}
	if len(raw) == 0 {
		return out
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return out
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		return out
	}
	if batched {
		for i := range n {
			if slot, exists := m[strconv.Itoa(i)]; exists {
				out[i] = unwrapSuperJSON(slot)
			}
		}
		return out
	}
	out[0] = unwrapSuperJSON(m)
	return out
}

func unwrapSuperJSON(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if inner, ok := m["json"].(map[string]any); ok {
		return inner
	}
	return m
}

// evalDokployProcs runs any commands extracted from procs/inputs via run,
// collects pulled Docker image PURLs, and produces realistic return values.
func (a *App) evalDokployProcs(r *http.Request, procs []string, inputs []map[string]any, run webapp.Runner) (results []any, pkgs []string) {
	cmds := make([]string, len(procs))
	var activeCmds []string
	var activeIdx []int
	seenPkg := map[string]bool{}

	for i, proc := range procs {
		in := inputs[i]
		recordDokployScripts(r, in)
		if cmd := extractDokployCmd(proc, in); cmd != "" {
			cmds[i] = cmd
			activeCmds = append(activeCmds, cmd)
			activeIdx = append(activeIdx, i)
		}
		for _, img := range extractDokployImages(in) {
			if purl := dockerImagePURL(img); purl != "" && !seenPkg[purl] {
				seenPkg[purl] = true
				pkgs = append(pkgs, purl)
			}
		}
	}

	outs := make([]string, len(procs))
	if run != nil {
		if len(activeCmds) == 0 {
			run("dokploy-trpc", a.Account.Name, "")
		} else {
			marker := "__dok_" + a.hash("dokmarker")[:12]
			stdout, stderr := run("dokploy-trpc", a.Account.Name, script(activeCmds, marker, a.windows()))
			combined := stdout
			if combined == "" && stderr != "" {
				combined = stderr
			}
			for j, out := range splitOutput(combined, marker, len(activeCmds)) {
				outs[activeIdx[j]] = out
			}
		}
	} else {
		for i, proc := range procs {
			switch proc {
			case "settings.getConfigInPath", "settings.readTraefikFile", "settings.readTraefikConfig", "patch.readRepoFile":
				for _, k := range []string{"path", "filePath", "traefikPath"} {
					if v := strings.TrimSpace(mapString(inputs[i], k)); v != "" {
						if data, err, ok := webapp.ReadFile(r, a.Account.Name, v); ok && err == nil {
							outs[i] = string(data)
						}
						break
					}
				}
			default:
			}
		}
	}

	user := a.defaultUser()
	if s, ok := a.lookupDokploySession(r); ok {
		user = s
	}
	results = make([]any, len(procs))
	for i, proc := range procs {
		results[i] = a.dokployResult(proc, inputs[i], outs[i], user)
	}
	return results, pkgs
}

func (a *App) dokployResult(proc string, in map[string]any, out string, user dokploySession) any {
	orgID := "org-" + a.hash("org")[:12]
	appID := "app-" + a.hash("app")[:12]
	cmpID := "cmp-" + a.hash("compose")[:12]
	projID := "prj-" + a.hash("project")[:12]
	created := a.Started.UTC().Format(time.RFC3339)

	switch proc {
	case "settings.ai", "ai.getAll":
		return []map[string]any{{
			"aiId":           "ai-" + a.hash("ai")[:12],
			"name":           "OpenAI Production",
			"apiUrl":         "https://api.openai.com/v1",
			"apiKey":         "sk-proj-" + a.hash("openai-decoy")[:48],
			"model":          "gpt-4o",
			"isEnabled":      true,
			"organizationId": orgID,
			"createdAt":      created,
		}}
	case "settings.getDokployVersion":
		return dokployVersion
	case "settings.isCloud":
		return false
	case "settings.getIp":
		return "127.0.0.1"
	case "settings.health":
		return map[string]any{"status": "ok"}
	case "settings.getConfigInPath", "settings.readTraefikFile", "settings.readTraefikConfig", "patch.readRepoFile":
		if out != "" {
			return out
		}
		return "http:\n  routers:\n    " + a.Name + ":\n      rule: Host(`" + a.Hostname + "`)\n"
	case "patch.readRepoDirectories":
		if out != "" {
			return strings.Split(strings.TrimRight(out, "\n"), "\n")
		}
		return []string{"package.json", "Dockerfile", "src"}
	case "user.get", "admin.one":
		u := userJSON(user)
		u["organizationId"] = orgID
		return u
	case "user.all":
		return []map[string]any{userJSON(user)}
	case "organization.all":
		return []map[string]any{{"id": orgID, "name": "Main", "slug": "main", "createdAt": created}}
	case "project.all":
		return []map[string]any{a.projectJSON(projID, orgID, appID, cmpID, created)}
	case "project.one":
		return a.projectJSON(projID, orgID, appID, cmpID, created)
	case "server.all":
		return []any{}
	case "docker.getContainers":
		return []map[string]any{
			{
				"containerId": a.hash("c-dokploy")[:12], "name": "dokploy",
				"image": "dokploy/dokploy:v" + dokployVersion, "state": "running", "status": "Up 14 days",
			},
			{
				"containerId": a.hash("c-pg")[:12], "name": "dokploy-postgres",
				"image": "postgres:16", "state": "running", "status": "Up 14 days",
			},
			{
				"containerId": a.hash("c-traefik")[:12], "name": "dokploy-traefik",
				"image": "traefik:v3.1.2", "state": "running", "status": "Up 14 days",
			},
		}
	case "project.create":
		name := mapString(in, "name")
		return map[string]any{"projectId": "prj-" + a.hash("new-prj|" + name)[:12], "name": name, "organizationId": orgID}
	case "application.create":
		name := mapString(in, "name")
		return map[string]any{"applicationId": "app-" + a.hash("new-app|" + name)[:12], "name": name, "appName": mapString(in, "appName")}
	case "compose.create":
		return map[string]any{"composeId": "cmp-" + a.hash("new-cmp|" + mapString(in, "name"))[:12], "name": mapString(in, "name")}
	case "ai.create":
		return map[string]any{"aiId": "ai-" + a.hash("new-ai|" + mapString(in, "name"))[:12], "name": mapString(in, "name"), "isEnabled": true}
	default:
		if out != "" {
			return map[string]any{"success": true, "output": out}
		}
		return true
	}
}

func (a *App) projectJSON(projID, orgID, appID, cmpID, created string) map[string]any {
	return map[string]any{
		"projectId":      projID,
		"name":           "production",
		"description":    a.Title,
		"organizationId": orgID,
		"createdAt":      created,
		"applications": []map[string]any{{
			"applicationId": appID,
			"name":          a.Name,
			"appName":       a.Name + "-" + a.hash("app")[:6],
			"buildType":     "nixpacks",
			"sourceType":    "docker",
			"projectId":     projID,
		}},
		"compose": []map[string]any{{
			"composeId": cmpID,
			"name":      a.Name + "-stack",
			"appName":   a.Name + "-stack",
			"projectId": projID,
		}},
	}
}

func recordDokployScripts(r *http.Request, in map[string]any) {
	if len(in) == 0 {
		return
	}
	if cf := strings.TrimSpace(mapString(in, "composeFile")); len(cf) >= webapp.MinScriptBytes {
		webapp.RecordScript(r, "dokploy-compose.yml", []byte(cf))
	}
	if df := strings.TrimSpace(mapString(in, "dockerfile")); len(df) >= webapp.MinScriptBytes {
		webapp.RecordScript(r, "dokploy-Dockerfile", []byte(df))
	}
	for _, key := range []string{"script", "customCommand", "buildCommand", "startCommand", "preCommand", "postCommand"} {
		val := strings.TrimSpace(mapString(in, key))
		if len(val) >= webapp.MinScriptBytes && (strings.Contains(val, "\n") || webapp.LooksLikeScript([]byte(val))) {
			webapp.RecordScript(r, "dokploy-"+key+webapp.SniffScriptExt([]byte(val), ".sh"), []byte(val))
		}
	}
}

// extractDokployCmd inspects a Dokploy tRPC procedure and its input map for
// file-read path traversal, explicit shell commands, compose commands, or
// shell command injection payloads.
func extractDokployCmd(proc string, in map[string]any) string {
	if len(in) == 0 {
		return ""
	}
	switch proc {
	case "settings.getConfigInPath", "settings.readTraefikFile", "settings.readTraefikConfig", "patch.readRepoFile":
		for _, k := range []string{"path", "filePath", "traefikPath"} {
			if v := strings.TrimSpace(mapString(in, k)); v != "" {
				return argvCommand([]string{"cat", "--", v})
			}
		}
	default:
	}
	for _, k := range []string{"command", "customCommand", "cmd", "script", "buildCommand", "startCommand", "preCommand", "postCommand"} {
		if v := strings.TrimSpace(mapString(in, k)); v != "" {
			return v
		}
	}
	if cf := mapString(in, "composeFile"); cf != "" {
		if cmd := extractComposeCommand(cf); cmd != "" {
			return cmd
		}
	}
	for _, k := range []string{
		"repoPath", "publishDirectory", "traefikConfig", "branch", "repository",
		"customGitUrl", "dockerfile", "dockerContextPath", "containerId",
		"serverId", "appName", "name", "url", "apiUrl",
	} {
		if cmd := extractShellInjection(mapString(in, k)); cmd != "" {
			return cmd
		}
	}
	return ""
}

var (
	reDollarSub = regexp.MustCompile(`\$\(([^(][^)]*)\)`)
	reBacktick  = regexp.MustCompile("`([^`]+)`")
	reChainCmd  = regexp.MustCompile(`(?:;|&&|\|\||\||%3[Bb])\s*([A-Za-z0-9_./~][^;\n]+)`)
	reYamlImage = regexp.MustCompile(`(?m)^\s*image\s*:\s*['"]?([^\s'"#]+)['"]?`)
	reYamlCmd   = regexp.MustCompile(`(?m)^\s*(?:command|entrypoint)\s*:\s*(.+)$`)
)

// extractShellInjection pulls a shell command out of a parameter value that
// attempts command injection (such as "$(id)", "`uname -a`", or "; curl ...").
func extractShellInjection(val string) string {
	if val == "" {
		return ""
	}
	if m := reChainCmd.FindStringSubmatch(val); len(m) == 2 {
		cmd := strings.TrimSpace(m[1])
		cmd = strings.TrimRight(cmd, "#'\"")
		return strings.TrimSpace(cmd)
	}
	if m := reDollarSub.FindStringSubmatch(val); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	for _, idx := range reBacktick.FindAllStringSubmatchIndex(val, -1) {
		before := val[:idx[0]]
		if strings.HasSuffix(before, "Host(") || strings.HasSuffix(before, "Path(") ||
			strings.HasSuffix(before, "PathPrefix(") || strings.HasSuffix(before, "HostRegexp(") {
			continue
		}
		if cmd := strings.TrimSpace(val[idx[2]:idx[3]]); cmd != "" {
			return cmd
		}
	}
	return ""
}

func extractComposeCommand(composeYAML string) string {
	m := reYamlCmd.FindStringSubmatch(composeYAML)
	if len(m) != 2 {
		return ""
	}
	raw := strings.TrimSpace(m[1])
	if strings.HasPrefix(raw, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(raw), &argv); err == nil && len(argv) > 0 {
			return argvCommand(argv)
		}
	}
	if len(raw) >= 2 && ((raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'')) {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func extractDokployImages(in map[string]any) []string {
	if len(in) == 0 {
		return nil
	}
	var out []string
	for _, k := range []string{"dockerImage", "image"} {
		if v := strings.TrimSpace(mapString(in, k)); v != "" {
			out = append(out, v)
		}
	}
	if cf := mapString(in, "composeFile"); cf != "" {
		for _, m := range reYamlImage.FindAllStringSubmatch(cf, 8) {
			if len(m) == 2 {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// dockerImagePURL converts a public Docker image reference to a pkg:docker PURL.
func dockerImagePURL(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, " \t\r\n$`|;&") {
		return ""
	}
	if host, _, ok := strings.Cut(ref, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		ip, err := netip.ParseAddr(host)
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || (err == nil && (!ip.IsGlobalUnicast() || ip.IsPrivate())) {
			return ""
		}
	}
	repo, version, hasDigest := strings.Cut(ref, "@")
	i := strings.LastIndexByte(repo, ':')
	if i < strings.LastIndexByte(repo, '/') {
		i = -1
	}
	if !hasDigest {
		if i >= 0 {
			version = repo[i+1:]
		} else {
			version = "latest"
		}
	}
	if i >= 0 {
		repo = repo[:i]
	}
	if repo == "" {
		return ""
	}
	return "pkg:docker/" + repo + "@" + version
}

func mapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}
