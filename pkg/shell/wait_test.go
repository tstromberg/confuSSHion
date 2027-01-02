package shell

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
)

// sleepShell returns a shell whose sleep takes a number of seconds.
func sleepShell(t *testing.T) (sh *Shell, stdout *strings.Builder) {
	t.Helper()
	sh, stdout, _ = newTestShell(t)
	sh.Cmds = map[string]Command{"/usr/bin/cat": func(ctx context.Context, p *Proc) int {
		d, err := time.ParseDuration(p.Args[1] + "s")
		if err != nil {
			t.Error(err)
		}
		return p.Sleep(ctx, d)
	}}
	return sh, stdout
}

func TestSleepingJobs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, cmd, want string
		took            time.Duration
	}{
		{"foreground", "sleep 90; echo on", "on\n", 90 * time.Second},
		{"in a pipeline", "sleep 2 | sleep 1 | sleep 3; echo on", "on\n", 3 * time.Second},
		{"down a pipeline", "(sleep 2; echo x) | while read l; do sleep 1; echo $l; done", "x\n", 3 * time.Second},
		{"pipeline in background", "sleep 2 | sleep 3 & echo on", "on\n", 3 * time.Second},
		{"output closed", "sleep 90 >/dev/null 2>&1 & echo on", "on\n", 0},
		{"output open", "sleep 90 & echo on", "on\n", 90 * time.Second},
		{"late output", "(sleep 5; echo job) & echo on", "on\njob\n", 5 * time.Second},
		{"in order", "(sleep 5; echo b) & (sleep 2; echo a) & sleep 3; echo c; wait; echo d", "a\nc\nb\nd\n", 5 * time.Second},
		{"wait for all", "sleep 5 & sleep 3 & wait; echo $?", "0\n", 5 * time.Second},
		{"wait for one", "sleep 5 >/dev/null 2>&1 & (sleep 3; exit 4) >/dev/null 2>&1 & wait $!; echo $?", "4\n", 3 * time.Second},
		{"wait for the next", "sleep 5 >/dev/null 2>&1 & sleep 3 >/dev/null 2>&1 & wait -n; echo $?", "0\n", 3 * time.Second},
		{"killed", "sleep 50 & kill $!; wait $!; echo $?", "143\n", 0},
		{"substituted", "echo $(sleep 2; echo x)", "x\n", 2 * time.Second},
		{"watchdog in background", "while true; do echo tick; sleep 30; done >/dev/null 2>&1 & echo on", "on\n", 0},
		{"payload that stays", "(sleep 2; vi) >/dev/null 2>&1 & wait; jobs | wc -l >/dev/null; jobs", "[1]+  Running                    ( sleep 2; vi ) > /dev/null 2>&1 &\n", 0},
		{"long loop", "i=0; while [ $i -lt 3000 ]; do sleep 1; i=$((i+1)); done; echo $i", "3000\n", 3000 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sh, out := sleepShell(t)
				start := time.Now()
				sh.RunCommand(t.Context(), `sleep() { cat "$1"; }; `+tt.cmd)
				if took := time.Since(start); took.Round(time.Millisecond) != tt.took || out.String() != tt.want {
					t.Errorf("printed %q after %v, want %q after %v", out, took, tt.want, tt.took)
				}
			})
		})
	}
}

// TestWatchdogLoop has a client watch a loop that never ends, and leave.
func TestWatchdogLoop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sh, out := sleepShell(t)
		conn, hangUp := context.WithCancel(t.Context())
		ctx, cancel := clock.Attached(conn)
		defer cancel()
		time.AfterFunc(100*time.Second, hangUp)
		start := time.Now()
		sh.RunCommand(ctx, `sleep() { cat "$1"; }; while true; do echo tick; sleep 30; done; echo after`)
		if want := strings.Repeat("tick\n", 4); out.String() != want || time.Since(start) != 100*time.Second {
			t.Errorf("printed %q in %v, want %q", out, time.Since(start), want)
		}
	})
}

// A keyboard is a terminal whose user types what is sent to it.
type keyboard struct {
	io.Reader
	io.Writer
}

// TestInterruptBetweenSleeps types Ctrl-C while one sleep follows another, so
// that it hardly ever meets the same one.
func TestInterruptBetweenSleeps(t *testing.T) {
	t.Parallel()
	for i := range 40 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			sh, _ := sleepShell(t)
			in, keys := io.Pipe()
			var out strings.Builder
			done := make(chan struct{})
			go func() {
				defer close(done)
				sh.RunInteractive(t.Context(), keyboard{in, &out}, func(*Shell) string { return "$ " })
			}()
			loop := "while true; do cat 0.001; done; echo no\r"
			for _, typed := range []string{loop, "ab", "\x03", "echo st=$?\r", "exit\r"} {
				if _, err := io.WriteString(keys, typed); err != nil {
					t.Fatal(err)
				}
				time.Sleep(50*time.Millisecond + time.Duration(i)*50*time.Microsecond)
			}
			<-done
			if got := out.String(); !strings.Contains(got, "ab^C\r\n") || !strings.Contains(got, "st=130") {
				t.Errorf("printed %q", got)
			}
		})
	}
}

func TestInterruptSleep(t *testing.T) {
	t.Parallel()
	sh, _ := sleepShell(t)
	in, keys := io.Pipe()
	var out strings.Builder
	var ran []string
	sh.OnCommand = func(cmd, _ string, code int) { ran = append(ran, cmd+"="+string(rune('0'+code/100))) }
	done := make(chan struct{})
	go func() {
		defer close(done)
		sh.RunInteractive(t.Context(), keyboard{in, &out}, func(*Shell) string { return "$ " })
	}()
	start := time.Now()
	for _, typed := range []string{"cat 0.1; cat 60; echo no\r", "ec", "\x03", "echo st=$?\r", "cat 0.5\r", "echo ahead\r", "exit\r"} {
		time.Sleep(100 * time.Millisecond)
		if _, err := io.WriteString(keys, typed); err != nil {
			t.Fatal(err)
		}
	}
	<-done
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	for _, want := range []string{"ec^C\r\n", "st=130", "ahead"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %q", want, out.String())
		}
	}
	if got := strings.Join(ran, ","); got != "cat 0.1; cat 60; echo no=1,echo st=$?=0,cat 0.5=0,echo ahead=0,exit=0" {
		t.Errorf("recorded %s", got)
	}
}

// TestJobStates compares jobs with bash 5.3 on Fedora 44, FreeBSD 15.1's sh,
// dash 0.5 and the source of BusyBox 1.36.1.
func TestJobStates(t *testing.T) {
	t.Parallel()
	const cmd = `sleep() { cat "$1"; }; sleep 1 & (sleep 2; echo late) & { sleep 3; exit 3; } & sleep 2.5; jobs; echo; jobs; wait; jobs`
	for _, tt := range []struct {
		name    string
		dialect Dialect
		want    string
	}{
		{
			"bash", DialectBash, "late\n" +
				"[1]   Done                       sleep 1\n[2]-  Done                       ( sleep 2; echo late )\n[3]+  Running                    { sleep 3; exit 3; } &\n\n" +
				"[3]+  Running                    { sleep 3; exit 3; } &\n[3]+  Exit 3                     { sleep 3; exit 3; }\n",
		},
		{
			"freebsd", DialectAsh, "late\n" +
				"[1]   Done                    sleep 1\n[2] - Done                    (sleep 2; echo late)\n[3] + Running                 sleep 3; exit 3\n\n" +
				"[3] + Running                 sleep 3; exit 3\n[3] + Done(3)                 sleep 3; exit 3\n",
		},
		{
			"dash", DialectDash, "late\n" +
				"[3] + Running                    sleep 3; exit 3\n[2] - Done                       (sleep 2; echo late)\n[1]   Done                       sleep 1\n\n" +
				"[3] + Running                    sleep 3; exit 3\n[3] + Done(3)                    sleep 3; exit 3\n",
		},
		{
			"busybox", DialectBusyBox, "late\n" +
				"[3]+  Running                    sleep 3; exit 3\n[2]-  Done                       (sleep 2; echo late)\n[1]   Done                       sleep 1\n\n" +
				"[3]+  Running                    sleep 3; exit 3\n[3]+  Done(3)                    sleep 3; exit 3\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sh, out := sleepShell(t)
				sh.Dialect = tt.dialect
				if tt.dialect == DialectBash {
					sh.Bash = BashInfo{Version: "5.3.0(1)-release"}
				}
				sh.RunCommand(t.Context(), cmd)
				if out.String() != tt.want {
					t.Errorf("printed\n%s\nwant\n%s", out, tt.want)
				}
			})
		})
	}
}
