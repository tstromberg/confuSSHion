package web

import (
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
		out := e.Lines
		if !full {
			out = out[:min(len(out), thumbOutputLines)]
		}
		for _, line := range out {
			lines = append(lines, termLine{Kind: kind, Text: sanitizeTerminal(line), Title: title})
		}
	}
	return lines, true
}
