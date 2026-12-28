package holodeck

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unicos"
)

func TestResidentWorkloadAcrossExecSessions(t *testing.T) {
	ctx := context.Background()
	persona, err := debianamd64.New(nil, debianamd64.Config{Hostname: "batch"})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Env: persona})
	const remote = "192.0.2.10"
	run := func(host, cmd string) ExecResult {
		t.Helper()
		result := h.Exec(ctx, &ExecRequest{RemoteAddr: host + ":31000", User: "root", AuthMethod: "ssh/password", Cmd: cmd})
		if result.ExitCode != 0 {
			t.Fatalf("%q: exit %d, stderr %s", cmd, result.ExitCode, result.Stderr)
		}
		return result
	}
	fs := h.OverlayFS(ctx, remote, "root")
	ps, _, _ := fs.Workload().Snapshot()
	if len(ps) != 2 || ps[1].PPID != ps[0].PID || ps[1].Cmd != "xmrig" {
		t.Fatalf("Debian workload = %+v", ps)
	}
	pid := ps[1].PID
	begin := time.Now()
	result := run(remote, "ps -ef")
	if time.Since(begin) < 80*time.Millisecond {
		t.Fatal("resident job did not add a scheduler delay")
	}
	if !strings.Contains(result.Stdout, "xmrig") {
		t.Fatalf("ps did not show workload: %q", result.Stdout)
	}
	result = run(remote, fmt.Sprintf("cat /proc/%d/status", pid))
	if !strings.Contains(result.Stdout, "Name:\txmrig") || !strings.Contains(result.Stdout, fmt.Sprintf("PPid:\t%d", ps[0].PID)) {
		t.Fatalf("procfs disagreed with ps: %q", result.Stdout)
	}
	run(remote, fmt.Sprintf("kill -TERM %d", pid))
	if got := run(remote, "ps -ef"); strings.Contains(got.Stdout, "xmrig") {
		t.Fatalf("terminated job appeared in next exec: %q", got.Stdout)
	}
	if got := run("192.0.2.11", "ps -ef"); !strings.Contains(got.Stdout, "xmrig") {
		t.Fatal("terminating a job mutated a different peer's simulated machine")
	}
}

func TestWorkstationBatchProcesses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binary  string
		ps      string
		persona func() (env.Persona, error)
	}{
		{"ultrix", "ftproc", "ps axl", func() (env.Persona, error) { return ultrix.New(nil, ultrix.Config{}) }},
		{"irix", "Render", "ps -ef", func() (env.Persona, error) { return irix.New(nil, irix.Config{}) }},
		{"unicos", "relap5", "ps -ef", func() (env.Persona, error) { return unicos.New(nil, unicos.Config{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persona, err := tc.persona()
			if err != nil {
				t.Fatal(err)
			}
			h := New(Config{Env: persona})
			ctx := context.Background()
			const remote = "192.0.2.11:32001"
			run := func(cmd string) ExecResult {
				return h.Exec(ctx, &ExecRequest{RemoteAddr: remote, User: "root", AuthMethod: "ssh/password", Cmd: cmd})
			}
			procs, _, _ := h.OverlayFS(ctx, remote, "root").Workload().Snapshot()
			if len(procs) < 2 || procs[1].PPID != procs[0].PID || procs[1].Cmd != tc.binary {
				t.Fatalf("batch tree = %+v", procs)
			}
			if got := run(tc.ps); got.ExitCode != 0 || !strings.Contains(got.Stdout, tc.binary) {
				t.Fatalf("%s did not list %s: %+v", tc.ps, tc.binary, got)
			}
			var kill strings.Builder
			kill.WriteString("kill -9")
			for _, p := range procs {
				if p.Cmd == tc.binary {
					fmt.Fprintf(&kill, " %d", p.PID)
				}
			}
			if got := run(kill.String()); got.ExitCode != 0 {
				t.Fatalf("kill returned %+v", got)
			}
			if got := run(tc.ps); got.ExitCode != 0 || strings.Contains(got.Stdout, tc.binary) {
				t.Fatalf("terminated workload, %s still shows %+v", tc.binary, got)
			}
		})
	}
}
