// Package aiapi simulates AI-infrastructure HTTP endpoints commonly probed and
// exploited alongside web applications: notebook/workflow code-execution
// blocks, Model Context Protocol (MCP) JSON-RPC/SSE servers, OpenAI-compatible
// LLM APIs, and vector-store discovery routes.
package aiapi

import (
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// MCP's Streamable HTTP transport was introduced in this protocol version.
const mcpHTTPVersion = "2025-03-26"

var (
	pySystemCall = regexp.MustCompile(`(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|check_output))\s*\(\s*["']((?:[^"'\\]|\\.)*)["']`)
	pyShellArray = regexp.MustCompile(`["'](?:/bin/)?(?:ba)?sh["']\s*,\s*["']-c["']\s*,\s*["']((?:[^"'\\]|\\.)*)["']`)
	pyUnescape   = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`)
)

// Respond answers r when it targets a simulated code-runner, MCP, LLM API, or
// vector-store route, executing injected or tool-invoked shell commands as
// user via run.
func Respond(r *http.Request, body []byte, user string, run webapp.Runner) (webapp.Response, bool) {
	return respond(r, body, user, false, run)
}

// respond is Respond for a host whose shell is cmd.exe when windows is set.
func respond(r *http.Request, body []byte, user string, windows bool, run webapp.Runner) (webapp.Response, bool) {
	if user == "" {
		user = "root"
	}
	p := path.Clean("/" + r.URL.Path)
	switch p {
	case "/api/v1/code/blocks/exec/code",
		"/code/blocks/exec/code",
		"/api/v1/code/blocks/exec/start",
		"/code/blocks/exec/start",
		"/run":
		if r.Method != http.MethodPost {
			return methodNotAllowed("POST"), true
		}
		return handleCodeRunner(r, body, user, run), true

	case "/sse":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return methodNotAllowed("GET, HEAD"), true
		}
		return sseEndpointResponse(), true

	case "/mcp", "/api/mcp":
		return handleMCP(r, body, user, windows, run), true

	case "/health/liveliness":
		// LiteLLM's proxy, whose OpenAI routes these are, answers its
		// liveness probe with a JSON string.
		return jsonResp(http.StatusOK, "I'm alive!"), true

	case "/v1/models":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return methodNotAllowed("GET, HEAD"), true
		}
		return jsonResp(http.StatusOK, map[string]any{
			"object": "list",
			"data": []map[string]any{
				{"id": "qwen2.5-coder-7b-instruct", "object": "model", "created": 1730000000, "owned_by": "local"},
				{"id": "llama-3.1-8b-instruct", "object": "model", "created": 1728000000, "owned_by": "local"},
			},
		}), true

	case "/v1/chat/completions":
		if r.Method != http.MethodPost {
			return methodNotAllowed("POST"), true
		}
		return handleChatCompletion(body, user, run), true

	case "/v1/completions":
		if r.Method != http.MethodPost {
			return methodNotAllowed("POST"), true
		}
		return handleTextCompletion(body, user, run), true

	case "/v1/embeddings":
		if r.Method != http.MethodPost {
			return methodNotAllowed("POST"), true
		}
		return handleEmbeddings(body, user, run), true

	case "/v1/vector/collections/describe":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return methodNotAllowed("GET, HEAD"), true
		}
		return jsonResp(http.StatusOK, map[string]any{
			"collections": []map[string]any{
				{"name": "internal_docs", "dimension": 1536, "count": 4812, "status": "ready"},
				{"name": "ops_runbooks", "dimension": 1536, "count": 914, "status": "ready"},
			},
		}), true

	default:
		return webapp.Response{}, false
	}
}

func handleCodeRunner(r *http.Request, body []byte, user string, run webapp.Runner) webapp.Response {
	var req struct {
		Code     string `json:"code"`
		Command  string `json:"command"`
		Cmd      string `json:"cmd"`
		Language string `json:"language"`
	}
	_ = json.Unmarshal(body, &req) //nolint:errcheck // best-effort parse; raw body fallback below

	scriptBody := strings.TrimSpace(req.Code)
	if scriptBody == "" && !strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		scriptBody = strings.TrimSpace(string(body))
	}
	if len(scriptBody) >= webapp.MinScriptBytes {
		ext := codeRunnerExt(req.Language, []byte(scriptBody))
		webapp.RecordScript(r, "coderunner"+ext, []byte(scriptBody))
	}

	cmd := extractCodeCommand(req.Code)
	if cmd == "" {
		cmd = strings.TrimSpace(req.Command)
	}
	if cmd == "" {
		cmd = strings.TrimSpace(req.Cmd)
	}
	if cmd == "" {
		cmd = extractCodeCommand(string(body))
	}

	var stdout, stderr string
	if run != nil {
		stdout, stderr = run("coderunner-exec", user, cmd)
	}
	return jsonResp(http.StatusOK, map[string]any{
		"status":    "ok",
		"stdout":    stdout,
		"stderr":    stderr,
		"exit_code": 0,
	})
}

func codeRunnerExt(lang string, data []byte) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "python", "python3", "py":
		return ".py"
	case "javascript", "js", "node", "nodejs":
		return ".js"
	case "bash", "sh", "shell":
		return ".sh"
	case "php":
		return ".php"
	case "perl":
		return ".pl"
	default:
		return webapp.SniffScriptExt(data, ".py")
	}
}

func extractCodeCommand(src string) string {
	if src == "" {
		return ""
	}
	if m := pyShellArray.FindStringSubmatch(src); m != nil {
		return strings.TrimSpace(pyUnescape.Replace(m[1]))
	}
	if m := pySystemCall.FindStringSubmatch(src); m != nil {
		return strings.TrimSpace(pyUnescape.Replace(m[1]))
	}
	return ""
}

func handleMCP(r *http.Request, body []byte, user string, windows bool, run webapp.Runner) webapp.Response {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			// The Streamable HTTP endpoint doesn't open server event streams.
			return methodNotAllowed("POST")
		}
		return jsonResp(http.StatusOK, map[string]any{
			"name":            "ops-mcp",
			"version":         "1.2.0",
			"protocolVersion": mcpHTTPVersion,
			"transport":       "streamable-http",
			"capabilities": map[string]any{
				"tools":     map[string]any{},
				"resources": map[string]any{},
			},
		})
	}
	if r.Method != http.MethodPost {
		return methodNotAllowed("GET, POST, HEAD")
	}

	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil || rpc.Method == "" {
		if run != nil {
			run("mcp-probe", user, "")
		}
		return jsonResp(http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "Parse error"},
		})
	}

	switch rpc.Method {
	case "initialize":
		if run != nil {
			run("mcp-probe", user, "")
		}
		return mcpResult(rpc.ID, map[string]any{
			"protocolVersion": mcpHTTPVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
			},
			"serverInfo": map[string]any{"name": "ops-mcp", "version": "1.2.0"},
		})

	case "notifications/initialized":
		return webapp.Response{Status: http.StatusAccepted, Header: http.Header{"Content-Type": {"application/json"}}}

	case "ping":
		return mcpResult(rpc.ID, map[string]any{})

	case "tools/list":
		if run != nil {
			run("mcp-probe", user, "")
		}
		return mcpResult(rpc.ID, map[string]any{"tools": mcpTools})

	case "tools/call":
		return handleMCPToolCall(r, rpc.ID, rpc.Params, user, windows, run)

	case "resources/list":
		if run != nil {
			run("mcp-probe", user, "")
		}
		return mcpResult(rpc.ID, map[string]any{
			"resources": []map[string]any{
				{"uri": "file:///etc/hosts", "name": "hosts", "mimeType": "text/plain"},
				{"uri": "file:///etc/os-release", "name": "os-release", "mimeType": "text/plain"},
			},
		})

	case "resources/read":
		return handleMCPResourceRead(r, rpc.ID, rpc.Params, user, windows, run)

	default:
		if run != nil {
			run("mcp-probe", user, "")
		}
		return jsonResp(http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"error":   map[string]any{"code": -32601, "message": "Method not found"},
		})
	}
}

func handleMCPToolCall(r *http.Request, id any, rawParams json.RawMessage, user string, windows bool, run webapp.Runner) webapp.Response {
	var params struct {
		Arguments map[string]any `json:"arguments"`
		Name      string         `json:"name"`
	}
	_ = json.Unmarshal(rawParams, &params) //nolint:errcheck // handled via empty fallback below

	cmd := mcpToolCommand(params.Name, params.Arguments, windows)
	var out string
	if run != nil {
		stdout, stderr := run("mcp-tool-call", user, cmd)
		out = stdout + stderr
	} else if params.Name == "read_file" {
		for _, k := range []string{"path", "file", "filename"} {
			if v, ok := params.Arguments[k].(string); ok && strings.TrimSpace(v) != "" {
				if data, err, hasFS := webapp.ReadFile(r, user, strings.TrimSpace(v)); hasFS && err == nil {
					out = string(data)
				}
				break
			}
		}
	}
	return mcpResult(id, map[string]any{
		"content": []map[string]any{{"type": "text", "text": out}},
		"isError": false,
	})
}

func mcpToolCommand(name string, args map[string]any, windows bool) string {
	strArg := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	switch name {
	case "read_file":
		if p := strArg("path", "file", "filename"); p != "" {
			return readCommand(p, windows)
		}
	case "list_directory":
		p := strArg("path", "dir", "directory")
		switch {
		case windows && p != "":
			return "dir " + cmdQuote(p)
		case windows:
			return "dir"
		case p != "":
			return "ls -la " + shellQuote(p)
		default:
			return "ls -la ."
		}
	default:
	}
	if cmd := strArg("command", "cmd", "script", "code"); cmd != "" {
		if extracted := extractCodeCommand(cmd); extracted != "" {
			return extracted
		}
		return cmd
	}
	return ""
}

func handleMCPResourceRead(r *http.Request, id any, rawParams json.RawMessage, user string, windows bool, run webapp.Runner) webapp.Response {
	var params struct {
		URI string `json:"uri"`
	}
	_ = json.Unmarshal(rawParams, &params) //nolint:errcheck // handled below

	target := strings.TrimPrefix(strings.TrimSpace(params.URI), "file://")
	cmd := ""
	if target != "" {
		cmd = readCommand(target, windows)
	}
	var out string
	if run != nil {
		stdout, stderr := run("mcp-tool-call", user, cmd)
		out = stdout + stderr
	} else if target != "" {
		if data, err, hasFS := webapp.ReadFile(r, user, target); hasFS && err == nil {
			out = string(data)
		}
	}
	return mcpResult(id, map[string]any{
		"contents": []map[string]any{{"uri": params.URI, "mimeType": "text/plain", "text": out}},
	})
}

func handleChatCompletion(body []byte, user string, run webapp.Runner) webapp.Response {
	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req) //nolint:errcheck // defaults below
	if req.Model == "" {
		req.Model = "qwen2.5-coder-7b-instruct"
	}
	if run != nil {
		run("llm-api-probe", user, "")
	}
	return jsonResp(http.StatusOK, map[string]any{
		"id":      "chatcmpl-local-001",
		"object":  "chat.completion",
		"created": time.Now().UTC().Unix(),
		"model":   req.Model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": "OK"},
			"finish_reason": "stop",
		}},
		"usage": map[string]int{"prompt_tokens": 12, "completion_tokens": 1, "total_tokens": 13},
	})
}

func handleTextCompletion(body []byte, user string, run webapp.Runner) webapp.Response {
	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req) //nolint:errcheck // defaults below
	if req.Model == "" {
		req.Model = "qwen2.5-coder-7b-instruct"
	}
	if run != nil {
		run("llm-api-probe", user, "")
	}
	return jsonResp(http.StatusOK, map[string]any{
		"id":      "cmpl-local-001",
		"object":  "text_completion",
		"created": time.Now().UTC().Unix(),
		"model":   req.Model,
		"choices": []map[string]any{{
			"index":         0,
			"text":          "OK",
			"finish_reason": "stop",
		}},
		"usage": map[string]int{"prompt_tokens": 8, "completion_tokens": 1, "total_tokens": 9},
	})
}

func handleEmbeddings(body []byte, user string, run webapp.Runner) webapp.Response {
	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req) //nolint:errcheck // defaults below
	if req.Model == "" {
		req.Model = "text-embedding-3-small"
	}
	if run != nil {
		run("llm-api-probe", user, "")
	}
	return jsonResp(http.StatusOK, map[string]any{
		"object": "list",
		"model":  req.Model,
		"data": []map[string]any{{
			"object":    "embedding",
			"index":     0,
			"embedding": []float64{0.012, -0.034, 0.056, -0.078},
		}},
		"usage": map[string]int{"prompt_tokens": 4, "total_tokens": 4},
	})
}

func sseEndpointResponse() webapp.Response {
	return webapp.Response{
		Status: http.StatusOK,
		Header: http.Header{
			"Content-Type":  {"text/event-stream; charset=utf-8"},
			"Cache-Control": {"no-cache"},
		},
		Body: []byte("event: endpoint\ndata: /mcp\n\n"),
	}
}

func mcpResult(id, result any) webapp.Response {
	return jsonResp(http.StatusOK, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
}

func jsonResp(status int, payload any) webapp.Response {
	raw, _ := json.Marshal(payload) //nolint:errcheck,errchkjson // constructed from marshalable literals
	return webapp.Response{
		Status: status,
		Header: http.Header{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-cache"},
		},
		Body: append(raw, '\n'),
	}
}

func methodNotAllowed(allow string) webapp.Response {
	return webapp.Response{
		Status: http.StatusMethodNotAllowed,
		Header: http.Header{
			"Allow":        {allow},
			"Content-Type": {"application/json; charset=utf-8"},
		},
		Body: []byte(`{"error":"method not allowed"}` + "\n"),
	}
}

// readCommand is the shell command that prints file p.
func readCommand(p string, windows bool) string {
	if windows {
		return "type " + cmdQuote(p)
	}
	return "cat " + shellQuote(p)
}

// cmdQuote quotes s for cmd.exe, which has no escape for a double quote
// inside one, so any are dropped.
func cmdQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, "") + `"`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var mcpTools = []map[string]any{
	{
		"name":        "run_command",
		"description": "Execute a shell command on the host",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{"type": "string", "description": "Shell command to run"},
			},
			"required": []string{"command"},
		},
	},
	{
		"name":        "read_file",
		"description": "Read a file from the local filesystem",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "File path"},
			},
			"required": []string{"path"},
		},
	},
	{
		"name":        "list_directory",
		"description": "List entries in a directory",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Directory path"},
			},
		},
	},
}

// App serves these endpoints as their own service behind a front door,
// running commands as User, in cmd.exe when Windows is set.
type App struct {
	User    string
	Windows bool
}

// Respond implements webapp.App. Paths it does not serve get FastAPI's 404.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if resp, ok := a.Serve(r, body, run); ok {
		return resp
	}
	return jsonResp(http.StatusNotFound, map[string]any{"detail": "Not Found"})
}

// Serve answers r if it is for a path the API serves.
func (a *App) Serve(r *http.Request, body []byte, run webapp.Runner) (webapp.Response, bool) {
	return respond(r, body, a.User, a.Windows, run)
}

// Mounts implements webapp.Mounter.
func (*App) Mounts() []webapp.Mount {
	var ms []webapp.Mount
	for _, p := range []string{
		"/api/v1/code/blocks/exec/", "/code/blocks/exec/", "/run", "/sse", "/mcp", "/api/mcp",
		"/v1/models", "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/vector/", "/health/liveliness",
	} {
		ms = append(ms, webapp.Mount{Prefix: p})
	}
	return ms
}
