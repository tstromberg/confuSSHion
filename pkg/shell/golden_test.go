package shell

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestRecordedShells replays what real shells were recorded saying: each line
// of a file is a script given to -c, what it printed to stdout and stderr
// together, and the exit status. The shells are bash 5.3.20, dash 0.5.12,
// ksh 93u+, which Solaris 11 has too, and the /bin/sh of FreeBSD 15.1.
func TestRecordedShells(t *testing.T) {
	for _, tc := range []struct {
		file, name string
		run        Command
		info       BashInfo
	}{
		{"bash", "bash", Bash, BashInfo{Version: "5.3.20(1)-release", MachType: "x86_64-pc-linux-gnu"}},
		{"dash", "dash", DashSh, BashInfo{MachType: "x86_64-pc-linux-gnu"}},
		{"ksh93", "ksh", Sh, BashInfo{}},
		{"freebsd-sh", "ash", AshSh, BashInfo{MachType: "amd64-portbld-freebsd15.1"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + tc.file + ".jsonl")
			if err != nil {
				t.Fatal(err)
			}
			for line := range bytes.Lines(data) {
				var script, want string
				var status int
				if err := json.Unmarshal(line, &[]any{&script, &want, &status}); err != nil {
					t.Fatal(err)
				}
				sh, _, _ := newTestShell(t)
				sh.Dir, sh.Bash = "/", tc.info
				var out bytes.Buffer
				got := tc.run(t.Context(), &Proc{
					Sh: sh, Args: []string{tc.name, "-c", script}, PID: 77,
					Env:   map[string]string{"PATH": "/usr/bin:/bin", "HOME": "/root"},
					Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out,
				})
				if out.String() != want || got != status {
					t.Errorf("%s:\n got %q, %d\nwant %q, %d", script, out.String(), got, want, status)
				}
			}
		})
	}
}
