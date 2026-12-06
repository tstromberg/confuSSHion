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

func TestNewPersonaTerminalThemes(t *testing.T) {
	cases := []struct {
		env, osName, user, host, wantSkin, wantFamily string
	}{
		{"unixware", "SCO UnixWare 7.1.4 (SVR5 i386)", "ops", "uw7-srv01", "unixware", "cde"},
		{"raspios", "Raspberry Pi OS 12 (Bookworm) aarch64", "pi", "raspberrypi", "raspios", "gnome"},
		{"dragonflybsd", "DragonFly BSD 6.4.0-RELEASE x86_64", "ops", "dfly-01", "dragonflybsd", "xterm"},
		{"hurd", "Debian GNU/Hurd 0.9 (GNU Mach 1.8 i686-AT386)", "gnu", "wildebeest", "hurd", "xterm"},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			tv := newTerm(tc.env, tc.osName, tc.user, tc.host, true)
			if tv.Skin != tc.wantSkin {
				t.Errorf("skin = %q, want %q", tv.Skin, tc.wantSkin)
			}
			if tv.Family != tc.wantFamily {
				t.Errorf("family = %q, want %q", tv.Family, tc.wantFamily)
			}
			if tv.Title == "" || tv.Label == "" || tv.Prompt == "" {
				t.Errorf("incomplete terminal metadata: %+v", tv)
			}
			if got := osTermTheme("", tc.osName); got != tc.wantSkin {
				t.Errorf("osTermTheme(%q) = %q, want %q", tc.osName, got, tc.wantSkin)
			}
		})
	}
}
