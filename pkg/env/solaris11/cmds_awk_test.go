package solaris11

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestCmdAwkAuditPatterns(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 100, "/", nil)

	tests := []struct {
		name      string
		args      []string
		stdin     string
		wantOut   string
		wantDeleg bool
	}{
		{
			name:    "printf single field no newline",
			args:    []string{"awk", "{printf $1}"},
			stdin:   "x86_64\n",
			wantOut: "x86_64",
		},
		{
			name:    "printf format string",
			args:    []string{"awk", `{printf "%s=%d\n", $1, $2}`},
			stdin:   "cores 16\n",
			wantOut: "cores=16\n",
		},
		{
			name:    "string concatenation in print",
			args:    []string{"awk", `{ print $2" "$3 }`},
			stdin:   "up 27 days 14:41 1 user\n",
			wantOut: "27 days\n",
		},
		{
			name:    "chained field clear and sub",
			args:    []string{"awk", `{$1=$2=$3=""; sub(/^ */, ""); print}`},
			stdin:   "model name\t: AMD EPYC 7313P 16-Core Processor\n",
			wantOut: "AMD EPYC 7313P 16-Core Processor\n",
		},
		{
			name: "compound numeric and negated regex predicate",
			args: []string{"awk", `$3 > 40.0 && $11 !~ /sshd/ {print $2}`},
			stdin: "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\n" +
				"root 812 55.2 1.0 100 200 ? Ss Nov07 0:02 /usr/sbin/sshd\n" +
				"root 1900 88.5 2.0 100 200 ? R Nov07 12:00 /tmp/xmrig\n" +
				"root 1901 1.2 0.1 100 200 ? S Nov07 0:00 /usr/bin/sleep\n",
			wantOut: "1900\n",
		},
		{
			name:    "FNR predicate",
			args:    []string{"awk", "FNR == 2 {print $2;}"},
			stdin:   "Filesystem Size Used\n/dev/sda1 938G 42G\n",
			wantOut: "938G\n",
		},
		{
			name:    "gsub on field",
			args:    []string{"awk", `{gsub(/,/, "", $2); print $1, $2}`},
			stdin:   "up 27, 14:41\n",
			wantOut: "up 27\n",
		},
		{
			name:    "BEGIN block executes natively",
			args:    []string{"awk", `BEGIN {print "hi"}`},
			stdin:   "",
			wantOut: "hi\n",
		},
		{
			name: "proc net dev interface counter with END",
			args: []string{"awk", `NR>2 {c++} END {print c+0}`},
			stdin: "Inter-|   Receive |  Transmit\n" +
				" face |bytes packets|bytes packets\n" +
				"    lo: 482910 4120 482910 4120\n" +
				"enp3s0: 0 0 0 0\n" +
				"enp8s0: 54732057379494 60013220810 411746898766 490174879\n",
			wantOut: "3\n",
		},
		{
			name:    "empty input counter prints 0 via c+0",
			args:    []string{"awk", `NR>2 {c++} END {print c+0}`},
			stdin:   "",
			wantOut: "0\n",
		},
		{
			name:    "sum accumulator with += and END",
			args:    []string{"awk", `{s+=$1} END {print s+0}`},
			stdin:   "10\n20\n12\n",
			wantOut: "42\n",
		},
		{
			name:    "BEGIN sets FS",
			args:    []string{"awk", `BEGIN {FS=":"} {print $1}`},
			stdin:   "root:x:0:0\nops:x:1000:1000\n",
			wantOut: "root\nops\n",
		},
		{
			name:    "bare length is length of $0",
			args:    []string{"awk", `{print length}`},
			stdin:   "ab\nwxyz\n",
			wantOut: "2\n4\n",
		},
		{
			name:    "length of a field and length()",
			args:    []string{"awk", `{print length($2), length()}`},
			stdin:   "ab cde\n",
			wantOut: "3 6\n",
		},
		{
			name:    "length as a pattern",
			args:    []string{"awk", `length > 2`},
			stdin:   "a\nbbb\n",
			wantOut: "bbb\n",
		},
		{
			name:      "unsupported for-loop still delegates",
			args:      []string{"awk", `{for (i=1; i<=NF; i++) print $i}`},
			stdin:     "a b\n",
			wantDeleg: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errs bytes.Buffer
			delegated := false
			sh.Unknown = func(_ context.Context, _ *shell.Proc) int {
				delegated = true
				return 0
			}
			proc := &shell.Proc{
				Sh:     sh,
				Path:   "/usr/bin/awk",
				Args:   tc.args,
				Stdin:  strings.NewReader(tc.stdin),
				Stdout: &out,
				Stderr: &errs,
			}
			code := cmdAwk(t.Context(), proc)
			if code != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, errs.String())
			}
			if delegated != tc.wantDeleg {
				t.Fatalf("delegated = %v, want %v", delegated, tc.wantDeleg)
			}
			if !tc.wantDeleg && out.String() != tc.wantOut {
				t.Errorf("stdout = %q, want %q", out.String(), tc.wantOut)
			}
		})
	}
}
