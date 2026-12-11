package haiku

import (
	"regexp"
	"strings"
	"testing"
)

// TestHaikuTop checks top against src/bin/top.cpp: only -d, -i, and -n,
// termcap set-up from TERM, a "Starting:" line with -n, and a totals line
// with no newline.
func TestHaikuTop(t *testing.T) {
	e := newTestEnv(t)
	stdout, stderr, code := runShell(t, e, "top -b -n 1")
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "usage: top [-d] [-i interval] [-n ntimes]\n -d,          do not clear") {
		t.Errorf("top -b -n 1 => %d %q %q, want usage and exit 1", code, stdout, stderr)
	}
	stdout, _, code = runShell(t, e, "TERM= top -n 1")
	if code != 0 {
		t.Fatalf("top -n 1 exit %d", code)
	}
	for _, re := range []string{
		`^Starting: 1 interval of 5 seconds each\n  THID   TOTAL    USER  KERNEL %CPU        TEAM NAME THREAD NAME      \n`,
		`(?m)^ +\d+ +\d+\.\d\d +\d+\.00 +\d+\.00 +0\.\d +top -n 1 top $`,
		`(?m)^   118 +\d+\.\d\d +\d+\.00 +\d+\.00 +0\.\d +app_server picasso $`,
		`\n------ +\d+\.00 +\d+\.00 +\d+\.00 +\d+\.\d% TOTAL \(\d+\.\d% idle time, +\d+\.\d% unknown\)$`,
	} {
		if !regexp.MustCompile(re).MatchString(stdout) {
			t.Errorf("top -n 1 does not match %s:\n%s", re, stdout)
		}
	}
	if stdout, _, _ = runShell(t, e, "top -n 0"); stdout != "\x1b7\x1b[?1049h\x1b[22;0;0t\x1b[H\x1b[2JStarting: 0 intervals of 5 seconds each\n\x1b[?1049l\x1b[23;0;0t\x1b8" {
		t.Errorf("top -n 0 with xterm = %q", stdout)
	}
}
