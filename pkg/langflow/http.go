// Package langflow simulates Langflow endpoints that are useful to an
// internet-facing honeypot. Untrusted Python is parsed only for literal shell
// calls and is never evaluated by the sensor process.
package langflow

import (
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	validatePath   = "/api/v1/validate/code"
	validateMethod = "langflow-validate"
)

var (
	pythonShellCall = regexp.MustCompile(`(?:(?:os|__import__\(\s*["']os["']\s*\))\.(?:system|popen)|` +
		`(?:subprocess|__import__\(\s*["']subprocess["']\s*\))\.(?:run|Popen|call|check_output))\s*\(\s*["']((?:[^"'\\]|\\.)*)["']`)
	pythonShellArgs = regexp.MustCompile(`["'](?:/bin/)?(?:ba)?sh["']\s*,\s*["']-c["']\s*,\s*["']((?:[^"'\\]|\\.)*)["']`)
	pythonUnescape  = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`)
	raiseDouble     = regexp.MustCompile(`raise\s+(?:Exception|RuntimeError|ValueError)\s*\(\s*"((?:[^"\\]|\\.)*)"`)
	raiseSingle     = regexp.MustCompile(`raise\s+(?:Exception|RuntimeError|ValueError)\s*\(\s*'((?:[^'\\]|\\.)*)'`)
	raiseCall       = regexp.MustCompile(`raise\s+(?:Exception|RuntimeError|ValueError)\s*\(`)
)

// App is the universal Langflow validation surface.
type App struct {
	User string
}

// Handles reports whether r targets Langflow's Python validation endpoint.
func (a *App) Handles(r *http.Request) bool {
	return path.Clean("/"+r.URL.Path) == validatePath
}

// Respond safely simulates the vulnerable validation endpoint. The submitted
// source is retained as a sample. Literal shell calls run only in the
// honeypot's simulated shell; unresolved Python remains inert evidence.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodPost {
		return jsonResponse(http.StatusMethodNotAllowed, map[string]any{"detail": "Method Not Allowed"}, "POST")
	}

	var payload struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || strings.TrimSpace(payload.Code) == "" {
		return jsonResponse(http.StatusUnprocessableEntity, map[string]any{
			"detail": []map[string]any{{"type": "missing", "loc": []string{"body", "code"}, "msg": "Field required"}},
		}, "")
	}

	code := payload.Code
	webapp.RecordScript(r, "langflow-validate.py", []byte(code))
	cmd := pythonCommand(code)
	evidence := "Python validation decorator submitted; source retained without evaluation."
	var result webapp.Result
	if cmd != "" {
		result = webapp.RunObserved(r, run, validateMethod, a.user(), cmd, evidence)
	} else {
		webapp.RecordSubmission(r, run, validateMethod, a.user(), evidence)
	}

	if marker := raisedMessage(code); marker != "" {
		return jsonResponse(http.StatusInternalServerError, map[string]any{"detail": marker}, "")
	}
	if cmd != "" && raiseCall.MatchString(code) {
		detail := strings.TrimSpace(result.Stdout + result.Stderr)
		if detail == "" {
			detail = "Command returned no output"
		}
		return jsonResponse(http.StatusInternalServerError, map[string]any{"detail": detail}, "")
	}
	return jsonResponse(http.StatusOK, map[string]any{"valid": true, "errors": []any{}}, "")
}

func (a *App) user() string {
	if strings.TrimSpace(a.User) == "" {
		return "langflow"
	}
	return a.User
}

func pythonCommand(code string) string {
	if m := pythonShellArgs.FindStringSubmatch(code); len(m) == 2 {
		return strings.TrimSpace(pythonUnescape.Replace(m[1]))
	}
	if m := pythonShellCall.FindStringSubmatch(code); len(m) == 2 {
		return strings.TrimSpace(pythonUnescape.Replace(m[1]))
	}
	return ""
}

func raisedMessage(code string) string {
	for _, re := range []*regexp.Regexp{raiseDouble, raiseSingle} {
		if m := re.FindStringSubmatch(code); len(m) == 2 {
			return pythonUnescape.Replace(m[1])
		}
	}
	return ""
}

func jsonResponse(status int, value any, allow string) webapp.Response {
	body, _ := json.Marshal(value)
	body = append(body, '\n')
	header := http.Header{
		"Content-Type":   {"application/json"},
		"Content-Length": {strconv.Itoa(len(body))},
		"Server":         {"uvicorn"},
	}
	if allow != "" {
		header.Set("Allow", allow)
	}
	return webapp.Response{Status: status, Header: header, Body: body}
}
