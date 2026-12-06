package web

import (
	"fmt"
	"slices"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestThumbnailShowsLatestCommands(t *testing.T) {
	for _, output := range []string{"", "line one\nline two\nline three\n"} {
		t.Run(fmt.Sprintf("output=%q", output), func(t *testing.T) {
			var events []ingest.Event
			for i := range 12 {
				events = append(events, ingest.Event{Kind: "cmd", Input: fmt.Sprintf("command-%02d", i), Output: output})
			}
			tv := thumbTerm(&store.Session{Env: "macos"}, events)
			var commands []string
			for _, line := range tv.Lines {
				if line.Kind == "cmd" {
					commands = append(commands, line.Text)
				}
			}
			want := []string{"command-06", "command-07", "command-08", "command-09", "command-10", "command-11"}
			if output != "" {
				want = []string{"command-10", "command-11"}
			}
			if !slices.Equal(commands, want) {
				t.Errorf("commands = %v, want %v", commands, want)
			}
			if len(tv.Lines) > thumbLines || tv.Lines[0].Kind != "cmd" {
				t.Errorf("thumbnail should fit complete command groups: %+v", tv.Lines)
			}
		})
	}
}

func TestThumbnailKeepsLatestRepeatSummary(t *testing.T) {
	events := []ingest.Event{
		{Kind: "cmd", Input: "uname -a", Output: "old output\n"},
		{Kind: "cmd", Input: "id", Output: "uid=0(root)\n"},
		{Kind: "cmd", Input: "id"},
		{Kind: "cmd", Input: "id"},
	}
	tv := thumbTerm(&store.Session{}, events)
	last := tv.Lines[len(tv.Lines)-1]
	if last.Kind != "note" || last.Text != "… and 2 more times" {
		t.Errorf("latest repeat summary missing: %+v", tv.Lines)
	}
	if idle := thumbTerm(&store.Session{}, nil); !idle.Cursor || len(idle.Lines) != 0 {
		t.Errorf("idle thumbnail lost its cursor: %+v", idle)
	}
}
