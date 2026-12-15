package workstation_test

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func profile(t *testing.T, name string) *workstation.Env {
	t.Helper()
	for _, e := range profiles(t) {
		if e.Profile.Name == name {
			return e
		}
	}
	t.Fatalf("no %s profile", name)
	return nil
}

// TestIRIXPS checks IRIX's System V ps against an IRIX ps -ef capture:
// right-aligned UID, M:SS times, kernel daemons by bare name, and the
// blank IRIX leaves after other processes' arguments.
func TestIRIXPS(t *testing.T) {
	e := profile(t, "irix")
	out, code := run(t, e, "root", "ps -ef")
	if code != 0 {
		t.Fatalf("ps -ef exit %d:\n%s", code, out)
	}
	for _, re := range []string{
		`^    UID   PID  PPID  C    STIME TTY     TIME CMD\n`,
		`(?m)^   root     0     0  0 [ A-Za-z0-9:]{8} \?       \d:\d\d sched$`,
		`(?m)^   root     1     0  0 [ A-Za-z0-9:]{8} \?       \d:\d\d /etc/init $`,
		`(?m)^   root  1201  1200  0 \d\d:\d\d:\d\d ttyq0   0:00 ps -ef $`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("ps -ef does not match %s:\n%s", re, out)
		}
	}
	if out, _ = run(t, e, "root", "ps"); !strings.HasPrefix(out, "   PID TTY     TIME CMD\n") || !strings.Contains(out, " ttyq0   0:00 ps\n") {
		t.Errorf("ps:\n%s", out)
	}
}

// TestMacTop checks Monterey's top-135 logging mode and option errors.
func TestMacTop(t *testing.T) {
	e := profile(t, "macos")
	out, code := run(t, e, "root", "top -l 1")
	if code != 0 {
		t.Fatalf("top -l 1 exit %d:\n%s", code, out)
	}
	for _, re := range []string{
		`^Processes: \d+ total, 2 running, \d+ sleeping, \d+ threads \n\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\nLoad Avg: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d \n`,
		`\nCPU usage: 1\.21% user, 1\.4% sys, 97\.75% idle \nSharedLibs: `,
		`\nPhysMem: \d+M used \(\d+M wired\), \d+M unused\.\n`,
		`\nDisks: \d+/\d+G read, \d+/\d+G written\.\n\nPID +COMMAND +%CPU TIME +#TH +#WQ +#PORTS MEM +PURG CMPRS PGRP +PPID +STATE +BOOSTS +%CPU_ME %CPU_OTHRS UID +FAULTS`,
		`(?m)^1201  top +0\.0  00:00\.03 1/1 +0 +16 +3504K 0B +0B +1200 1200 running +\*0\[1\] +0\.00000 0\.00000 `,
		`(?m)^0     kernel_task +0\.0  \d\d:\d\d:\d\d 166/8 `,
		`N/A +N/A +N/A +N/A +N/A +N/A +\n$`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("top -l 1 does not match %s:\n%s", re, out)
		}
	}
	// The second sample measures CPU and marks counters that grew.
	out, _ = run(t, e, "root", "top -l 2 -n 1 -o cpu -stats pid,command,cpu,faults")
	if want := "\n1201  top     2.9  1353+ \n"; !strings.HasSuffix(out, want) {
		t.Errorf("second sample does not end with %q:\n%s", want, out)
	}
	if out, _ = run(t, e, "root", "top -l 1 -n 0"); !strings.HasSuffix(out, "written.\n\n\n") {
		t.Errorf("top -n 0 should print a blank header and no rows:\n%s", out)
	}
	for _, tt := range []struct {
		cmd, want string
		code      int
	}{
		{"top -b -n 1", "invalid option or syntax: -b\ntop usage: top\n\t\t[-a | -d | -e | -c <mode>]\n", 1},
		{"top -l 1 -stats pid,bogus", "invalid stat: bogus\ninvalid argument for -stats: pid,bogus\ntop usage: top\n", 1},
		{"top -l x", "invalid number of samples (not an integer): x\n", 1},
		{"top -U nosuch", "invalid user: nosuch\n", 1},
		{"top -h", "top usage: top\n", 0},
	} {
		if out, code = run(t, e, "root", tt.cmd); code != tt.code || !strings.HasPrefix(out, tt.want) {
			t.Errorf("%s => %d %q, want %d and prefix %q", tt.cmd, code, out, tt.code, tt.want)
		}
	}
}

// TestMacTopScreen checks the curses screen: the time at the top right,
// Load Avg and CPU usage sharing a row, and columns cut to fit 80.
func TestMacTopScreen(t *testing.T) {
	e := profile(t, "macos")
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: e.Profile.RootGroup}
	sh := shell.New(fsys, 1200, e.Profile.RootHome, e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var out bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
	sh.TTY = nopTTY{}
	sh.Run(t.Context(), "top")
	lines := strings.Split(out.String(), "\n")
	if len(lines) < 12 || len(lines[0]) != 80 || !regexp.MustCompile(` \d\d:\d\d:\d\d$`).MatchString(lines[0]) ||
		!regexp.MustCompile(`^Load Avg: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d CPU usage: `).MatchString(lines[1]) ||
		lines[9] != "PID   COMMAND      %CPU TIME     #TH   #WQ  #POR MEM   PURG CMPRS PGRP PPID" {
		t.Errorf("top screen:\n%s", out.String())
	}
}
