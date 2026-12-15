package main

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
)

// TestOpenSUSEHardwareProbe replays the "CPU: nproc lscpu GPU" inventory
// script bots pipe from wget into bash, and the GNU tools around it.
func TestOpenSUSEHardwareProbe(t *testing.T) {
	p, err := opensuse.New(nil, opensuse.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestShell(t, p, "root")
	run := func(cmd string) (string, string, int) {
		ts.stdout.Reset()
		ts.stderr.Reset()
		rc := ts.sh.RunCommand(t.Context(), cmd)
		return ts.stdout.String(), ts.stderr.String(), rc
	}
	tests := []struct {
		name, cmd, wantOut, wantErr string
		wantRC                      int
	}{
		{
			"inventory", `echo "CPU: $(nproc) $(lscpu | awk -F: '/Model name/ {print $2}' | xargs) GPU $(nvidia-smi --query-gpu=gpu_name --format=csv,noheader 2>/dev/null | sort | uniq -c | awk '{print $1"x", $2, $3, $4}')"`,
			"CPU: 16 Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz GPU \n", "", 0,
		},
		{"cat -A", "printf 'a\\tb\\n\\nc\\001\\377' | cat -A", "a^Ib$\n$\nc^AM-^?", "", 0},
		{"cat -s -n", "printf 'a\\n\\n\\n\\nb\\n' | cat -sn", "     1\ta\n     2\t\n     3\tb\n", "", 0},
		{"cat -b", "printf 'a\\n\\nb\\n' | cat -b", "     1\ta\n\n     2\tb\n", "", 0},
		{"cat bad option", "cat -Z", "", "cat: invalid option -- 'Z'\nTry 'cat --help' for more information.\n", 1},
		{"cat long", "echo x | cat --show-ends", "x$\n", "", 0},
		{"cat version", "cat --version | head -1", "cat (GNU coreutils) 8.32\n", "", 0},
		{"getconf online", "getconf _NPROCESSORS_ONLN", "16\n", "", 0},
		{"getconf bits", "getconf LONG_BIT", "64\n", "", 0},
		{"getconf libc", "getconf GNU_LIBC_VERSION", "glibc 2.38\n", "", 0},
		{"getconf unknown", "getconf NOPE", "", "getconf: Unrecognized variable `NOPE'\n", 1},
		{"wget version", "wget --version | head -1", "GNU Wget 1.20.3 built on linux-gnu.\n", "", 0},
		{"wget no url", "wget", "", "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n", 1},
		{"html into bash", "printf '<!DOCTYPE html>\\n<html>\\n' | bash", "", "bash: line 1: syntax error near unexpected token `newline'\nbash: line 1: `<!DOCTYPE html>'\n", 2},
		{"lscpu flags match cpuinfo", "lscpu | grep -c 'Flags:.*avx512vl'; grep -c avx512vl /proc/cpuinfo", "1\n16\n", "", 0},
		{"lscpu caches", "lscpu | grep -E '^L[123]'", "L1d cache:", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, rc := run(tt.cmd)
			if rc != tt.wantRC {
				t.Errorf("rc = %d, want %d (stdout=%q stderr=%q)", rc, tt.wantRC, out, errOut)
			}
			if tt.wantOut != "" && !strings.Contains(out, tt.wantOut) {
				t.Errorf("stdout = %q, want %q", out, tt.wantOut)
			}
			if errOut != tt.wantErr {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErr)
			}
		})
	}
}
