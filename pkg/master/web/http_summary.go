package web

import (
	"fmt"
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

	Time    time.Time
	Status  int
	Actions []httpAction
}

type httpAction struct {
	Label, Detail, Code string
}

type transcriptBlock struct {
	Request *httpRequestCard
	Term    *termView
	Omitted int // events left out at this point
}

const (
	// maxTranscriptEvents bounds the events rendered on a session page. Bots
	// that loop for hours leave hundreds of thousands; .txt has them all.
	maxTranscriptEvents = 1000
	// maxSessionRows bounds each forensic table on a session page.
	maxSessionRows = 500
)

// abridgedTranscript renders the start and end of a session, noting how much
// of a very long one it skipped.
func abridgedTranscript(sess *store.Session) []transcriptBlock {
	omitted := len(sess.Events) - maxTranscriptEvents
	if omitted <= 0 {
		return transcriptBlocks(sess)
	}
	head, tail := *sess, *sess
	head.Events = sess.Events[:maxTranscriptEvents/2]
	tail.Events = sess.Events[len(sess.Events)-maxTranscriptEvents/2:]
	blocks := append(transcriptBlocks(&head), transcriptBlock{Omitted: omitted})
	return append(blocks, transcriptBlocks(&tail)...)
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
	case "laravel-token-bypass":
		e.CVE, e.Name = "CVE-2026-114509", "Laravel TokenGuard authentication bypass"
	}
	return e, true
}

func transcriptBlocks(sess *store.Session) []transcriptBlock {
	var blocks []transcriptBlock
	for start := 0; start < len(sess.Events); {
		ev := &sess.Events[start]
		endpoint, isRequest := summarizeHTTPEndpoint(sess, ev)
		end := start + 1
		for end < len(sess.Events) {
			next := &sess.Events[end]
			if _, isNextRequest := summarizeHTTPEndpoint(sess, next); isNextRequest ||
				(isRequest && next.LoginSID != "" && ev.LoginSID != next.LoginSID) {
				break
			}
			end++
		}
		if isRequest {
			blocks = append(blocks, requestBlock(sess, endpoint, ev.TS, sess.Events[start+1:end]))
		} else {
			blocks = append(blocks, transcriptBlock{Term: eventTerminal(sess, sess.Events[start:end])})
		}
		start = end
	}
	if len(blocks) == 0 {
		blocks = append(blocks, transcriptBlock{Term: eventTerminal(sess, nil)})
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
			field, _, _ := strings.Cut(ev.Output, " ")
			if value, ok := strings.CutPrefix(field, "status="); ok {
				if status, err := strconv.Atoi(value); err == nil && status >= 100 && status <= 599 {
					card.Status = status
				}
			}
		case "http-upload":
			card.Actions = append(card.Actions, summarizeHTTPUpload(ev.Output))
		case "http-submission":
			switch {
			case handler == "nextjs-action" && strings.HasPrefix(ev.Output, "HTTP handler installation attempt observed."):
				card.NextStage = true
			case handler == "nextjs-action" || handler == "nextjs-backdoor":
				card.Actions = append(card.Actions, httpAction{Label: "Command expression", Detail: "Dynamic expression; not resolved."})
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
		block.Term = eventTerminal(sess, shell)
	}
	return block
}

func eventTerminal(sess *store.Session, events []ingest.Event) *termView {
	// The renderer only needs display fields and the events in this block.
	view := &store.Session{
		Env: sess.Env, OS: sess.OS, User: sess.User, Hostname: sess.Hostname,
		AuthMethod: sess.AuthMethod, Events: events,
	}
	term := transcriptTerm(view)
	return &term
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
