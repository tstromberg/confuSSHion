package web

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type httpEndpoint struct {
	Method, Path string
	CVE, Name    string
	NextStage    bool
}

type httpRequestCard struct {
	httpEndpoint

	Time           time.Time
	Gap            string // elapsed between request starts, only shown above 1s
	Latency        string // elapsed until the response was recorded
	Status         int
	Reply          httpReply
	Actions        []httpAction
	UnresolvedCall string // observed JavaScript call without a recorded shell command
}

func requestGap(previous, current time.Time) string {
	gap := current.Sub(previous)
	switch {
	case previous.IsZero() || current.IsZero() || gap <= time.Second:
		return ""
	case gap < 1050*time.Millisecond:
		// A tenth of a second would round this back to the cutoff.
		return max(1001*time.Millisecond, gap.Round(time.Millisecond)).String()
	case gap < 10*time.Second:
		return gap.Round(100 * time.Millisecond).String()
	default:
		return gap.Round(time.Second).String()
	}
}

type httpAction struct {
	Label, Detail, Code string
}

type transcriptBlock struct {
	Request    *httpRequestCard
	Term       *termView
	Omitted    int                // events left out at this point
	Unresolved []*httpRequestCard // consecutive unresolved requests in the browser view
}

type webShellView struct {
	browserTheme
	Location, Name, CVE string
	PlainHTTP           bool
	Rows                []transcriptBlock
}

// Keep gaps, errors and individual captures available in chronological order.
// A command, a different endpoint or an omission always starts a new run.
func shellRows(blocks []transcriptBlock) []transcriptBlock {
	var rows []transcriptBlock
	for _, block := range blocks {
		req := block.Request
		if req == nil || req.UnresolvedCall == "" || block.Term != nil {
			rows = append(rows, block)
			continue
		}
		if len(rows) > 0 {
			last := &rows[len(rows)-1]
			if group := last.Unresolved; len(group) > 0 && group[0].httpEndpoint == req.httpEndpoint &&
				group[0].UnresolvedCall == req.UnresolvedCall && group[0].Status == req.Status && group[0].Reply == req.Reply {
				last.Unresolved = append(group, req)
				continue
			}
		}
		rows = append(rows, transcriptBlock{Unresolved: []*httpRequestCard{req}})
	}
	return rows
}

// Use the first identified shell request for the window, skipping probes
// that didn't produce commands. Keep ordinary HTTP sessions unframed.
func webShell(sess *store.Session, blocks []transcriptBlock) *webShellView {
	var first *httpRequestCard
	for _, block := range blocks {
		req := block.Request
		if req == nil || block.Term == nil {
			continue
		}
		if first == nil {
			first = req
		}
		if req.Name != "" || req.CVE != "" {
			first = req
			break
		}
	}
	if first == nil {
		return nil
	}
	view := &webShellView{
		browserTheme: webBrowserTheme(sess.Env, sess.OS),
		Name:         first.Name,
		CVE:          first.CVE,
		Location:     "about:blank",
		Rows:         shellRows(blocks),
	}
	host := sanitizePublicHost(sess.Hostname)
	if host == "" {
		return view
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	scheme := "http"
	if strings.HasPrefix(sess.AuthMethod, "https") {
		scheme = "https"
	}
	view.PlainHTTP = scheme == "http"
	view.Location = scheme + "://" + host + "/"
	if strings.HasPrefix(first.Path, "/") {
		view.Location = scheme + "://" + host + first.Path
	}
	return view
}

func responseTime(start, end time.Time) string {
	d := end.Sub(start)
	switch {
	case start.IsZero() || end.IsZero() || d < 0:
		return ""
	case d < time.Millisecond:
		return "<1ms"
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	default:
		return d.Round(10 * time.Millisecond).String()
	}
}

const (
	// maxTranscriptEvents bounds abridged transcripts outside the web shell.
	// Bots that loop for hours leave hundreds of thousands; .txt has them all.
	maxTranscriptEvents = 1000
	// maxSessionRows bounds each forensic table on a session page.
	maxSessionRows = 500
)

// abridgedTranscript renders the start and end of a session, noting how much
// of a very long one it skipped.
func abridgedTranscript(sess *store.Session) []transcriptBlock {
	events, labels := transcriptOrder(sess)
	omitted := len(events) - maxTranscriptEvents
	if omitted <= 0 {
		return transcriptBlocksForEvents(sess, events, labels)
	}
	head, tail := maxTranscriptEvents/2, len(events)-maxTranscriptEvents/2
	// Avoid splitting a request from its commands or leaving an orphaned
	// response at the start of the tail. Keep both ends for giant requests.
	switch store.SessionProto(sess.AuthMethod) {
	case "http", "https", "docker":
		head = requestBoundary(events, head, -1)
		tail = requestBoundary(events, tail, 1)
	}
	blocks := append(transcriptBlocksForEvents(sess, events[:head], labels[:head]), transcriptBlock{Omitted: tail - head})
	return append(blocks, transcriptBlocksForEvents(sess, events[tail:], labels[tail:])...)
}

// transcriptOrder groups overlapping requests for display. The export retains
// chronological order. Events without a matching request stay in place.
func transcriptOrder(sess *store.Session) ([]ingest.Event, []string) {
	events := sess.Events
	labels := transcriptConnectionLabels(sess)
	switch store.SessionProto(sess.AuthMethod) {
	case "http", "https", "docker":
	default:
		return events, labels
	}

	requests := make(map[string]int)
	children := make(map[int][]int)
	attached := make([]bool, len(events))
	for i := range events {
		ev := &events[i]
		if ev.LoginSID == "" {
			continue
		}
		switch ev.Kind {
		case "http":
			if _, ok := summarizeHTTPEndpoint(sess, ev); ok {
				requests[ev.LoginSID] = i
			} else {
				delete(requests, ev.LoginSID)
			}
		case "cmd", "xfer", "http-response", "http-submission", "http-upload":
			if request, ok := requests[ev.LoginSID]; ok {
				children[request] = append(children[request], i)
				attached[i] = true
			}
		}
	}

	ordered := make([]ingest.Event, 0, len(events))
	orderedLabels := make([]string, 0, len(labels))
	for i, ev := range events {
		if attached[i] {
			continue
		}
		ordered = append(ordered, ev)
		orderedLabels = append(orderedLabels, labels[i])
		for _, child := range children[i] {
			ordered = append(ordered, events[child])
			orderedLabels = append(orderedLabels, labels[child])
		}
	}
	return ordered, orderedLabels
}

func requestBoundary(events []ingest.Event, cut, step int) int {
	for i := cut; i > 0 && i < len(events); i += step {
		if events[i].Kind == "http" || events[i].LoginSID != events[i-1].LoginSID {
			return i
		}
	}
	return cut
}

// summarizeHTTPEndpoint identifies request evidence without rebuilding a
// replayable request. Keep the escaped path, never the query, host or body.
func summarizeHTTPEndpoint(sess *store.Session, ev *ingest.Event) (httpEndpoint, bool) {
	if ev.Kind != "http" || strings.Contains(ev.Output, " that ran nothing, ") {
		return httpEndpoint{}, false
	}
	req, ok := parseHTTPRequestEvent(nil, ev)
	if !ok {
		return httpEndpoint{}, false
	}
	target, _, _ := strings.Cut(req.target, "?")
	target, _, _ = strings.Cut(target, "#")
	if !strings.HasPrefix(target, "/") && target != "*" {
		u, err := url.Parse(target)
		if err != nil || !u.IsAbs() || u.Host == "" {
			target = "(path unavailable)"
		} else if target = u.EscapedPath(); target == "" {
			target = "/"
		}
	}
	e := httpEndpoint{Method: req.method, Path: sanitizeOneLine(target, 0)}
	_, handler, _ := strings.Cut(sess.AuthMethod, "/")
	switch handler {
	case "nextjs-action", "nextjs-rsc":
		// A Next-Action header alone is also used by ordinary requests.
		if req.method == "POST" && strings.Contains(req.body, "_prefix") &&
			strings.Contains(req.body, "__proto__") && strings.Contains(req.body, "constructor") {
			e.CVE, e.Name = "CVE-2025-55182", "React2Shell"
			e.NextStage = strings.Contains(req.body, "prototype.emit")
		}
	case "geoserver-exploit":
		e.CVE, e.Name = "CVE-2024-36401", "GeoServer expression injection"
	case "movabletype-xmlrpc":
		e.CVE, e.Name = "CVE-2021-20837", "Movable Type XML-RPC injection"
	case "phpunit-eval-stdin":
		e.CVE, e.Name = "CVE-2017-9841", "PHPUnit eval-stdin"
	case "netlink-gpon-rce":
		if strings.EqualFold(path.Base(target), "formSysCmd") {
			e.Name = "Netlink GPON formSysCmd command injection"
		} else {
			e.CVE, e.Name = "CVE-2020-8958", "GPON diagnostics injection"
		}
	case "hikvision-weblanguage":
		e.CVE, e.Name = "CVE-2021-36260", "Hikvision webLanguage command injection"
	case "openwrt-luci-locale":
		e.CVE, e.Name = "CVE-2023-1389", "LuCI locale command injection"
	case "iis-nemesiis":
		e.CVE, e.Name = "CVE-2026-142748", "NemesIIS ASP.NET code injection"
	case "iis-probe":
		e.Name = "IIS probe"
	case "laravel-token-bypass":
		e.CVE, e.Name = "CVE-2026-114509", "Laravel TokenGuard authentication bypass"
	}
	return e, true
}

func transcriptBlocks(sess *store.Session) []transcriptBlock {
	events, labels := transcriptOrder(sess)
	return transcriptBlocksForEvents(sess, events, labels)
}

func transcriptBlocksForEvents(sess *store.Session, events []ingest.Event, labels []string) []transcriptBlock {
	var blocks []transcriptBlock
	// Each abridged segment starts fresh. Never count omitted requests as idle time.
	var previousRequest time.Time
	for start := 0; start < len(events); {
		ev := &events[start]
		endpoint, isRequest := summarizeHTTPEndpoint(sess, ev)
		end := start + 1
		for end < len(events) {
			next := &events[end]
			if _, isNextRequest := summarizeHTTPEndpoint(sess, next); isNextRequest ||
				(isRequest && next.LoginSID != "" && ev.LoginSID != next.LoginSID) {
				break
			}
			end++
		}
		if isRequest {
			block := requestBlock(sess, endpoint, ev.TS, events[start+1:end])
			block.Request.Gap = requestGap(previousRequest, ev.TS)
			previousRequest = ev.TS
			blocks = append(blocks, block)
		} else {
			term := transcriptTerm(sess, events[start:end], labels[start:end])
			// The preceding HTTP card already separates its request from this terminal.
			if len(blocks) > 0 && blocks[len(blocks)-1].Request != nil && len(term.Lines) > 0 && term.Lines[0].Kind == "sep" {
				term.Lines = term.Lines[1:]
			}
			blocks = append(blocks, transcriptBlock{Term: term})
		}
		start = end
	}
	if len(blocks) == 0 {
		blocks = append(blocks, transcriptBlock{Term: transcriptTerm(sess, nil, nil)})
	}
	return blocks
}

func requestBlock(sess *store.Session, endpoint httpEndpoint, ts time.Time, events []ingest.Event) transcriptBlock {
	card := &httpRequestCard{httpEndpoint: endpoint, Time: ts}
	_, handler, _ := strings.Cut(sess.AuthMethod, "/")
	var shell []ingest.Event
	var xfers []ingest.Event
	hasCmd := false
	for _, ev := range events {
		if ev.Kind == "cmd" {
			hasCmd = true
			break
		}
	}
	for _, ev := range events {
		switch ev.Kind {
		case "cmd":
			shell = append(shell, ev)
		case "xfer":
			if hasCmd {
				shell = append(shell, ev)
			} else {
				xfers = append(xfers, ev)
			}
		case "http-response":
			card.Latency = responseTime(ts, ev.TS)
			if status := httpResponseStatus(ev.Output); status != 0 {
				card.Status = status
				if !hasCmd {
					card.Reply = summarizeHTTPReply(status, ev.Output)
				}
			}
		case "http-upload":
			upload := summarizeHTTPUpload(ev.Output)
			// The recorder assigns this name to the script extracted from the action.
			if handler == "nextjs-action" && upload.Code == "nextjs-action.js" {
				upload.Label = "Embedded JavaScript"
			}
			card.Actions = append(card.Actions, upload)
		case "http-submission":
			switch {
			case handler == "nextjs-action" && strings.HasPrefix(ev.Output, "HTTP handler installation attempt observed."):
				card.NextStage = true
			case handler == "nextjs-action" || handler == "nextjs-backdoor":
				if hasCmd {
					card.Actions = append(card.Actions, httpAction{Label: "Command expression", Detail: "The recorder could not extract this command from the JavaScript."})
				} else if strings.HasPrefix(strings.TrimSpace(ev.Output), "spawnSync(") {
					card.UnresolvedCall = "spawnSync"
				} else {
					card.UnresolvedCall = "JavaScript"
				}
			case handler == "docker-create" || handler == "docker-exec-create":
				card.Actions = append(card.Actions, httpAction{Label: "Staged command", Detail: "Not executed.", Code: sanitizeTerminal(ev.Output)})
			case handler == "kestra-flow":
				card.Actions = append(card.Actions, httpAction{Label: "Workflow", Detail: "Submitted; not executed."})
			case handler == "laravel-token-bypass":
				card.Actions = append(card.Actions, httpAction{Label: "Auth bypass", Detail: "Non-string api_token probe; decoy admin user returned."})
			default:
				card.Actions = append(card.Actions, httpAction{Label: "Input", Detail: "Not executed."})
			}
		}
	}
	for _, ev := range xfers {
		card.Actions = append(card.Actions, summarizeXferAction(ev.Output))
	}
	if card.NextStage {
		card.Actions = append(card.Actions, httpAction{Label: "Next stage", Detail: "Attempted to register HTTP handler."})
	}
	block := transcriptBlock{Request: card}
	if len(shell) > 0 {
		block.Term = transcriptTerm(sess, shell, nil)
	}
	return block
}

// httpReply is the visible answer for requests without shell output. Keep it
// comparable so only matching answers share a row. Timings stay per request.
type httpReply struct {
	Reason, Redirect, MediaType, Size, Preview string
}

// Read the recorder's responseAudit format. Headers can contain cookies and
// redirect URLs can contain credentials, so only show selected fields.
func summarizeHTTPReply(status int, output string) httpReply {
	reply := httpReply{Reason: http.StatusText(status)}
	meta, rest, _ := strings.Cut(output, "\n")
	var size int64
	for field := range strings.FieldsSeq(meta) {
		if raw, ok := strings.CutPrefix(field, "body_bytes="); ok {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 {
				size = n
				reply.Size = fmt.Sprintf("%d B", n)
			}
		}
	}
	var body string
	for line := range strings.SplitSeq(rest, "\n") {
		if quoted, ok := strings.CutPrefix(line, "body="); ok {
			body, _ = strconv.Unquote(strings.TrimSpace(quoted))
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(key) {
		case "content-type":
			media, _, _ := strings.Cut(value, ";")
			reply.MediaType = strings.ToLower(sanitizeOneLine(media, 64))
		case "location", "x-action-redirect":
			if strings.EqualFold(key, "x-action-redirect") {
				value = strings.TrimSuffix(strings.TrimSuffix(value, ";push"), ";replace")
			}
			if u, err := url.Parse(value); err == nil {
				reply.Redirect = sanitizeOneLine(u.EscapedPath(), 120)
			}
		}
	}
	if strings.Contains(meta, "streamed=true") {
		reply.Size = "streamed"
	}
	// A React flight envelope repeats the redirect and includes a build ID.
	// Keep ordinary text and JSON readable without rendering returned markup.
	if reply.Redirect == "" && (status < 300 || status >= 400) && reply.MediaType != "text/x-component" &&
		(reply.MediaType == "" || strings.HasPrefix(reply.MediaType, "text/") ||
			reply.MediaType == "application/json" || strings.HasSuffix(reply.MediaType, "+json")) {
		reply.Preview = store.CompactLiveResponse(body, 160, size)
	}
	return reply
}

func httpResponseStatus(output string) int {
	meta, _, _ := strings.Cut(output, "\n")
	field, _, _ := strings.Cut(strings.TrimSpace(meta), " ")
	value, ok := strings.CutPrefix(field, "status=")
	if !ok {
		return 0
	}
	status, err := strconv.Atoi(value)
	if err != nil || status < 100 || status > 599 {
		return 0
	}
	return status
}

func summarizeHTTPUpload(raw string) httpAction {
	a := httpAction{Label: "File upload", Detail: "Captured."}
	rest, ok := strings.CutPrefix(raw, "filename=")
	if !ok {
		return a
	}
	quoted, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return a
	}
	name, err := strconv.Unquote(quoted)
	if err != nil {
		return a
	}
	bytesField, ok := strings.CutPrefix(rest[len(quoted):], " captured_bytes=")
	if !ok {
		return a
	}
	bytesText, fields, _ := strings.Cut(bytesField, " ")
	n, err := strconv.ParseUint(bytesText, 10, 64)
	if err != nil {
		return a
	}
	a.Code = sanitizeOneLine(name, 0)
	a.Detail = fmt.Sprintf("%d bytes captured", n)
	for field := range strings.FieldsSeq(fields) {
		if field == "partial=true" {
			a.Detail += " (partial upload)"
			break
		}
	}
	return a
}
