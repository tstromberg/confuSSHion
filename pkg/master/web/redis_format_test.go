package web

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestFormatRedisTermLinesExpandsCRLF(t *testing.T) {
	ev := &ingest.Event{
		TS:     time.Date(2026, 12, 28, 18, 40, 55, 0, time.UTC),
		Kind:   "redis",
		Input:  "INFO",
		Output: "PING\n-- PONG\nINFO\n-- \"# Server\\r\\nredis_version:6.0.20\\r\\n\\r\\n# Clients\\r\\nconnected_clients:1\\r\\n\"\nGET k\n-- \"single\"\n",
	}

	lines, ok := formatRedisTermLines(ev, true)
	if !ok {
		t.Fatal("formatRedisTermLines returned ok=false")
	}
	want := []struct {
		kind string
		text string
	}{
		{"cmd", "PING"},
		{"out", "PONG"},
		{"cmd", "INFO"},
		{"out", "# Server"},
		{"out", "redis_version:6.0.20"},
		{"out", ""},
		{"out", "# Clients"},
		{"out", "connected_clients:1"},
		{"cmd", "GET k"},
		{"out", `"single"`},
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines, want %d: %+v", len(lines), len(want), lines)
	}
	for i, w := range want {
		if lines[i].Kind != w.kind || lines[i].Text != w.text {
			t.Errorf("line[%d] = {%q, %q}, want {%q, %q}", i, lines[i].Kind, lines[i].Text, w.kind, w.text)
		}
	}

	// Thumbnail mode caps expanded output lines to thumbOutputLines.
	thumb, ok := formatRedisTermLines(&ingest.Event{
		Kind:   "redis",
		Output: "INFO\n-- \"# Server\\r\\na:1\\r\\nb:2\\r\\nc:3\\r\\nd:4\\r\\ne:5\\r\\n\"\n",
	}, false)
	if !ok {
		t.Fatal("thumb formatRedisTermLines returned ok=false")
	}
	if len(thumb) != 1+thumbOutputLines {
		t.Errorf("thumb len = %d, want %d", len(thumb), 1+thumbOutputLines)
	}
}
