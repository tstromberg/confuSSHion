package webtrap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
)

const (
	kestraServerHeader = "Kestra/1.3.18"
	maxKestraEntries   = 512
)

type kestraFlow struct {
	Namespace string
	ID        string
	Cmd       string
}

type kestraExec struct {
	Created   time.Time
	ID        string
	Namespace string
	FlowID    string
	Output    string
}

type kestraDecoy struct {
	flows map[string]kestraFlow
	execs map[string]kestraExec
	mu    sync.Mutex
}

func newKestraDecoy() *kestraDecoy {
	return &kestraDecoy{
		flows: make(map[string]kestraFlow),
		execs: make(map[string]kestraExec),
	}
}

func (k *kestraDecoy) handle(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/v1/") {
		return Response{}, false
	}
	trimmed := strings.TrimPrefix(path, "/api/v1/")
	trimmed = strings.TrimPrefix(trimmed, "main/")

	switch {
	case r.Method == http.MethodGet && trimmed == "configs":
		return kestraJSON(http.StatusOK, map[string]any{
			"version":                   "1.3.18",
			"edition":                   "OSS",
			"isBasicAuthInitialized":    true,
			"isAnonymousUsageEnabled":   false,
			"isUiAnonymousUsageEnabled": false,
		}), true

	case (r.Method == http.MethodPost || r.Method == http.MethodPut) &&
		(trimmed == "flows" || strings.HasPrefix(trimmed, "flows/")):
		return k.handleFlowWrite(ctx, r, trimmed, body, run), true

	case r.Method == http.MethodPost && strings.HasPrefix(trimmed, "executions/"):
		return k.handleExecutionStart(ctx, r, trimmed, body, run), true

	case r.Method == http.MethodGet && (strings.HasPrefix(trimmed, "executions/") || strings.HasPrefix(trimmed, "logs/")):
		return k.handleExecutionRead(trimmed), true

	default:
		return Response{}, false
	}
}

func (k *kestraDecoy) handleFlowWrite(ctx context.Context, r *http.Request, trimmed string, body []byte, run Runner) Response {
	ns, flowID := parseKestraPathIDs(strings.TrimPrefix(trimmed, "flows"))
	parsed := parseKestraFlow(body)
	if parsed.Namespace != "" {
		ns = parsed.Namespace
	}
	if parsed.ID != "" {
		flowID = parsed.ID
	}
	if ns == "" {
		ns = "default"
	}
	if flowID == "" {
		flowID = "configs"
	}

	k.saveFlow(kestraFlow{
		Namespace: ns,
		ID:        flowID,
		Cmd:       parsed.Cmd,
	})

	if run != nil {
		cmd := ""
		if parsed.HasTriggers {
			cmd = parsed.Cmd
		}
		res := run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          "root",
			AuthMethod:    "http/kestra-flow",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.Path,
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
		if parsed.HasTriggers && cmd != "" {
			k.saveExec(kestraExec{
				ID:        newKestraExecID(),
				Namespace: ns,
				FlowID:    flowID,
				Output:    res.Stdout + res.Stderr,
				Created:   time.Now().UTC(),
			})
		}
	}

	return kestraJSON(http.StatusOK, map[string]any{
		"id":        flowID,
		"namespace": ns,
		"revision":  1,
		"disabled":  false,
	})
}

func (k *kestraDecoy) handleExecutionStart(ctx context.Context, r *http.Request, trimmed string, body []byte, run Runner) Response {
	rest := strings.TrimPrefix(trimmed, "executions/")
	rest = strings.TrimPrefix(rest, "trigger/")
	ns, flowID := parseKestraPathIDs(rest)
	if ns == "" {
		ns = "default"
	}
	if flowID == "" {
		flowID = "configs"
	}

	cmd := k.lookupFlowCmd(ns, flowID)
	if cmd == "" && len(body) > 0 {
		cmd = parseKestraFlow(body).Cmd
	}

	out := ""
	if run != nil {
		res := run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          "root",
			AuthMethod:    "http/kestra-rce",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.Path,
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
		out = res.Stdout + res.Stderr
	}

	execID := newKestraExecID()
	now := time.Now().UTC()
	k.saveExec(kestraExec{
		ID:        execID,
		Namespace: ns,
		FlowID:    flowID,
		Output:    out,
		Created:   now,
	})

	return kestraJSON(http.StatusOK, map[string]any{
		"id":        execID,
		"namespace": ns,
		"flowId":    flowID,
		"state": map[string]any{
			"current":   "SUCCESS",
			"startDate": now.Format(time.RFC3339),
			"endDate":   now.Format(time.RFC3339),
		},
		"outputs": map[string]any{
			"stdout": out,
		},
	})
}

func (k *kestraDecoy) handleExecutionRead(trimmed string) Response {
	isLogs := strings.HasPrefix(trimmed, "logs/")
	rest := strings.TrimPrefix(trimmed, "executions/")
	rest = strings.TrimPrefix(rest, "logs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	execID := ""
	if len(parts) > 0 {
		execID = parts[0]
	}

	ex, ok := k.lookupExec(execID)
	if !ok {
		return kestraJSON(http.StatusNotFound, map[string]any{
			"message": "Execution not found",
		})
	}

	if isLogs && len(parts) > 1 && parts[1] == "download" {
		return Response{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Headers:     map[string]string{"Server": kestraServerHeader},
			Body:        ex.Output,
		}
	}
	if isLogs {
		lines := strings.Split(strings.TrimRight(ex.Output, "\n"), "\n")
		entries := make([]map[string]any, 0, len(lines))
		for _, line := range lines {
			if line == "" {
				continue
			}
			entries = append(entries, map[string]any{
				"timestamp":   ex.Created.Format(time.RFC3339),
				"level":       "INFO",
				"executionId": ex.ID,
				"namespace":   ex.Namespace,
				"flowId":      ex.FlowID,
				"message":     line,
			})
		}
		return kestraJSON(http.StatusOK, entries)
	}

	return kestraJSON(http.StatusOK, map[string]any{
		"id":        ex.ID,
		"namespace": ex.Namespace,
		"flowId":    ex.FlowID,
		"state": map[string]any{
			"current":   "SUCCESS",
			"startDate": ex.Created.Format(time.RFC3339),
			"endDate":   ex.Created.Format(time.RFC3339),
		},
		"outputs": map[string]any{
			"stdout": ex.Output,
		},
	})
}

func (k *kestraDecoy) saveFlow(f kestraFlow) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.flows) >= maxKestraEntries {
		clear(k.flows)
	}
	k.flows[f.Namespace+"/"+f.ID] = f
}

func (k *kestraDecoy) lookupFlowCmd(ns, id string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if f, ok := k.flows[ns+"/"+id]; ok {
		return f.Cmd
	}
	for _, f := range k.flows {
		if f.ID == id {
			return f.Cmd
		}
	}
	return ""
}

func (k *kestraDecoy) saveExec(ex kestraExec) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.execs) >= maxKestraEntries {
		clear(k.execs)
	}
	k.execs[ex.ID] = ex
}

func (k *kestraDecoy) lookupExec(id string) (kestraExec, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ex, ok := k.execs[id]
	return ex, ok
}

func kestraJSON(status int, payload any) Response {
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{"message":"internal error"}`)
	}
	return Response{
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Headers:     map[string]string{"Server": kestraServerHeader},
		Body:        string(raw) + "\n",
	}
}

func newKestraExecID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func parseKestraPathIDs(rest string) (ns, flowID string) {
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1]
	}
	if len(parts) == 1 && parts[0] != "" {
		return "default", parts[0]
	}
	return "", ""
}

type parsedKestraFlow struct {
	Namespace   string
	ID          string
	Cmd         string
	HasTriggers bool
}

// parseKestraFlow extracts flow metadata and shell script/commands from either
// YAML or JSON Kestra flow definitions using pure Go stdlib parsing.
func parseKestraFlow(body []byte) parsedKestraFlow {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return parsedKestraFlow{}
	}
	if strings.HasPrefix(trimmed, "{") {
		if pf, ok := parseKestraFlowJSON(body); ok {
			return pf
		}
	}
	return parseKestraFlowYAML(trimmed)
}

func parseKestraFlowJSON(body []byte) (parsedKestraFlow, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return parsedKestraFlow{}, false
	}
	var out parsedKestraFlow
	if v, ok := doc["id"].(string); ok {
		out.ID = strings.TrimSpace(v)
	}
	if v, ok := doc["namespace"].(string); ok {
		out.Namespace = strings.TrimSpace(v)
	}
	if _, ok := doc["triggers"]; ok {
		out.HasTriggers = true
	}
	var cmds []string
	collectJSONCommands(doc, &cmds)
	out.Cmd = strings.TrimSpace(strings.Join(cmds, "\n"))
	return out, true
}

func collectJSONCommands(v any, cmds *[]string) {
	switch cur := v.(type) {
	case map[string]any:
		if s, ok := cur["script"].(string); ok && strings.TrimSpace(s) != "" {
			*cmds = append(*cmds, strings.TrimSpace(s))
		}
		if list, ok := cur["commands"].([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					*cmds = append(*cmds, strings.TrimSpace(s))
				}
			}
		}
		for _, child := range cur {
			collectJSONCommands(child, cmds)
		}
	case []any:
		for _, child := range cur {
			collectJSONCommands(child, cmds)
		}
	default:
	}
}

func parseKestraFlowYAML(src string) parsedKestraFlow {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out parsedKestraFlow
	var cmds []string

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(line)

		if indent == 0 {
			switch {
			case strings.HasPrefix(trimmed, "id:"):
				out.ID = unquoteYAMLValue(strings.TrimPrefix(trimmed, "id:"))
			case strings.HasPrefix(trimmed, "namespace:"):
				out.Namespace = unquoteYAMLValue(strings.TrimPrefix(trimmed, "namespace:"))
			case strings.HasPrefix(trimmed, "triggers:"):
				out.HasTriggers = true
			default:
			}
			continue
		}

		noList := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		switch {
		case strings.HasPrefix(noList, "script:"):
			val := strings.TrimSpace(strings.TrimPrefix(noList, "script:"))
			if val == "|" || val == "|-" || val == "|+" || val == ">" || val == ">-" || val == ">+" {
				block, nextIdx := readYAMLBlock(lines, i+1, indent)
				if block != "" {
					cmds = append(cmds, block)
				}
				i = nextIdx - 1
			} else if cleaned := unquoteYAMLValue(val); cleaned != "" {
				cmds = append(cmds, cleaned)
			}

		case strings.HasPrefix(noList, "commands:"):
			inline := strings.TrimSpace(strings.TrimPrefix(noList, "commands:"))
			if strings.HasPrefix(inline, "[") && strings.HasSuffix(inline, "]") {
				inner := strings.TrimSuffix(strings.TrimPrefix(inline, "["), "]")
				for item := range strings.SplitSeq(inner, ",") {
					if cleaned := unquoteYAMLValue(item); cleaned != "" {
						cmds = append(cmds, cleaned)
					}
				}
				continue
			}
			listItems, nextIdx := readYAMLList(lines, i+1, indent)
			cmds = append(cmds, listItems...)
			i = nextIdx - 1
		default:
		}
	}

	out.Cmd = strings.TrimSpace(strings.Join(cmds, "\n"))
	return out
}

// readYAMLBlock reads the block scalar starting at lines[start], returning
// its text and the index of the first line after it.
func readYAMLBlock(lines []string, start, parentIndent int) (block string, next int) {
	var collected []string
	blockIndent := -1
	i := start
	for ; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			if blockIndent >= 0 {
				collected = append(collected, "")
			}
			continue
		}
		ind := leadingSpaces(line)
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		strip := min(blockIndent, len(line))
		collected = append(collected, line[strip:])
	}
	return strings.TrimSpace(strings.Join(collected, "\n")), i
}

// readYAMLList reads the "- item" list starting at lines[start], returning
// its items and the index of the first line after it.
func readYAMLList(lines []string, start, parentIndent int) (items []string, next int) {
	i := start
	for ; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if leadingSpaces(line) <= parentIndent {
			break
		}
		if !strings.HasPrefix(trimmed, "- ") {
			break
		}
		if val := unquoteYAMLValue(strings.TrimPrefix(trimmed, "- ")); val != "" {
			items = append(items, val)
		}
	}
	return items, i
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && (s[n] == ' ' || s[n] == '\t') {
		n++
	}
	return n
}

func unquoteYAMLValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
