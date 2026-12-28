package web

import (
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

const redisPrompt = "redis › "

func formatRedisTermLines(ev *ingest.Event, full bool) ([]termLine, bool) {
	var lines []termLine
	title := ""
	if full {
		title = ev.TS.UTC().Format("15:04:05 UTC")
	}
	switch ev.Kind {
	case "redis-payload":
		note := "Redis payload captured"
		if name := sanitizeOneLine(ev.Input, 120); name != "" {
			note += " · " + name
		}
		return []termLine{{Kind: "note", Text: "[" + note + "]", Title: title}}, true
	case "redis":
	default:
		return nil, false
	}
	for _, e := range ingest.RedisExchanges(ev.Output) {
		if e.IsCommand {
			lines = append(lines, termLine{Kind: "cmd", Prompt: redisPrompt, Text: sanitizeTerminal(e.Input), Title: title})
		}
		var note string
		switch e.Outcome {
		case ingest.RedisIncompleteInput:
			reason := strings.TrimSuffix(strings.TrimPrefix(e.Lines[0], "(no reply: "), ")")
			note = "No reply · " + reason
		case ingest.RedisConnectionClosed:
			note = "Redis closed the connection after detecting HTTP-like input"
		case ingest.RedisDiscardedReply:
			note = "Queued reply discarded before write · " + strings.TrimPrefix(e.Lines[0], "(reply discarded before write) ")
		case ingest.RedisUnconfirmedReply:
			note = "Reply delivery unconfirmed"
		}
		if note != "" {
			lines = append(lines, termLine{Kind: "note", Text: "[" + sanitizeOneLine(note, 0) + "]", Title: title})
			continue
		}
		kind := "out"
		if e.ErrorReply() {
			kind = "err"
		}
		out := expandRedisReplyLines(e.Lines)
		if !full {
			out = out[:min(len(out), thumbOutputLines)]
		}
		for _, line := range out {
			lines = append(lines, termLine{Kind: kind, Text: sanitizeTerminal(line), Title: title})
		}
	}
	return lines, true
}

// expandRedisReplyLines unquotes multiline Redis bulk-string replies (such as
// INFO, which is recorded via strconv.Quote with embedded \r\n) into separate
// display lines while leaving single-line replies intact.
func expandRedisReplyLines(in []string) []string {
	var out []string
	for _, line := range in {
		if expanded, ok := expandQuotedMultiline(line); ok {
			out = append(out, expanded...)
			continue
		}
		out = append(out, line)
	}
	return out
}

func expandQuotedMultiline(line string) ([]string, bool) {
	if !strings.HasPrefix(line, `"`) {
		return nil, false
	}
	if unquoted, err := strconv.Unquote(line); err == nil {
		if !strings.Contains(unquoted, "\n") && !strings.Contains(unquoted, "\r") {
			return nil, false
		}
		norm := strings.ReplaceAll(unquoted, "\r\n", "\n")
		norm = strings.ReplaceAll(norm, "\r", "\n")
		norm = strings.TrimSuffix(norm, "\n")
		return strings.Split(norm, "\n"), true
	}
	// Handle truncated bulk strings that lost their closing quote.
	if strings.Contains(line, `\r\n`) {
		body := strings.TrimPrefix(line, `"`)
		body = strings.ReplaceAll(body, `\r\n`, "\n")
		body = strings.TrimSuffix(body, "\n")
		return strings.Split(body, "\n"), true
	}
	return nil, false
}
