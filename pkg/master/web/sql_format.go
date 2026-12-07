package web

import (
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type sqlEntry struct {
	outcomeLines []string
	stmtLines    []string
	isErr        bool
}

func psqlPrompt(full bool) (primary, cont string) {
	if !full {
		return "=# ", "-# "
	}
	return "postgres=# ", "postgres-# "
}

// formatSQLTermLines renders a kind=="sql" event as a psql transcript, stripping
// the synthetic "-- " outcome comments and avoiding duplication of ev.Input.
func formatSQLTermLines(_ *store.Session, ev *ingest.Event, full bool) ([]termLine, bool) {
	if ev == nil || ev.Kind != "sql" {
		return nil, false
	}
	entries := parseSQLTranscript(ev)
	if len(entries) == 0 {
		return nil, false
	}
	primary, cont := psqlPrompt(full)
	ts := ""
	if full && !ev.TS.IsZero() {
		ts = ev.TS.UTC().Format("15:04:05 UTC")
	}
	var lines []termLine
	for _, e := range entries {
		for idx, l := range e.stmtLines {
			p := primary
			title := ts
			if idx > 0 {
				p = cont
				title = ""
			}
			lines = append(lines, termLine{Kind: "cmd", Prompt: p, Text: l, Title: title})
		}
		for _, out := range e.outcomeLines {
			kind := "out"
			if e.isErr {
				kind = "err"
			}
			lines = append(lines, termLine{Kind: kind, Text: out})
		}
	}
	return lines, true
}

func parseSQLTranscript(ev *ingest.Event) []sqlEntry {
	raw := strings.TrimRight(sanitizeTerminal(ev.Output), "\n")
	if raw == "" {
		in := strings.TrimSpace(sanitizeTerminal(ev.Input))
		if in == "" {
			return nil
		}
		return []sqlEntry{{stmtLines: strings.Split(in, "\n")}}
	}

	var entries []sqlEntry
	var cur []string
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.HasPrefix(line, "-- ") {
			if len(cur) > 0 && strings.HasSuffix(strings.TrimRight(cur[len(cur)-1], " \t"), ";") {
				outcome := strings.TrimPrefix(line, "-- ")
				isErr := strings.HasPrefix(outcome, "ERROR:") || strings.HasPrefix(outcome, "FATAL:")
				entries = append(entries, sqlEntry{stmtLines: cur, outcomeLines: []string{outcome}, isErr: isErr})
				cur = nil
				continue
			}
			if len(cur) == 0 && len(entries) > 0 && len(entries[len(entries)-1].outcomeLines) > 0 {
				outcome := strings.TrimPrefix(line, "-- ")
				last := &entries[len(entries)-1]
				last.outcomeLines = append(last.outcomeLines, outcome)
				if strings.HasPrefix(outcome, "ERROR:") || strings.HasPrefix(outcome, "FATAL:") {
					last.isErr = true
				}
				continue
			}
		}
		if len(cur) == 0 && strings.TrimSpace(line) == "" {
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		entries = append(entries, sqlEntry{stmtLines: cur})
	}
	return entries
}
