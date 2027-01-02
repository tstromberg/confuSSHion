package posixcmd

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// printedTimes matches what differs from one run to the next.
var printedTimes = regexp.MustCompile(`(time=|= |/)(\d+\.\d+|\d+\b)|, time \d+ms`)

// maskTimes replaces round trip times with T.
func maskTimes(s string) string {
	return printedTimes.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, ", time") {
			return m
		}
		return strings.TrimRight(m, "0123456789.") + "T"
	})
}

func pingShell(t *testing.T, user string, program PingProgram) (sh *shell.Shell, out, errs *bytes.Buffer) {
	t.Helper()
	sh, fsys, _ := newPortableTestShell(t)
	if err := fsys.WriteFile("/etc/hosts", []byte("127.0.0.1 localhost\n"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	fsys.User = user
	sh.Cmds["/usr/bin/ping"] = NewPingCommand("10.0.0.5", "10.0.0.1", program)
	if program == PingBusyBox {
		sh.Cmds["/usr/bin/ping"] = NewBusyBoxPingCommand("10.0.0.5", "10.0.0.1", "1.36.1", "2024-09-23 12:34:46 UTC")
	}
	out, errs = &bytes.Buffer{}, &bytes.Buffer{}
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), out, errs
	return sh, out, errs
}

// TestPingOutput has what each program prints, and how long it takes. Those of
// FreeBSD, macOS, and the newest iputils are as recorded on such systems, the
// others follow their source or manual.
func TestPingOutput(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		program   PingProgram
		cmd       string
		want      string
		took      time.Duration
		wantError string
		status    int
	}{
		{program: PingIputils20250605, cmd: "ping -c 3 127.0.0.1", took: 2 * time.Second, want: `PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=T ms
64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=T ms
64 bytes from 127.0.0.1: icmp_seq=3 ttl=64 time=T ms

--- 127.0.0.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time N
rtt min/avg/max/mdev = T/T/T/T ms
`},
		{program: PingIputils20250605, cmd: "ping -c 2 192.0.2.1", took: 11 * time.Second, status: 1, want: `PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.

--- 192.0.2.1 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time N

`},
		{program: PingIputils20250605, cmd: "ping -c 1 -W 2 192.0.2.1 >/tmp/out", took: 2 * time.Second, status: 1},
		{program: PingIputils20250605, cmd: "ping -w 3 192.0.2.1 >/tmp/out", took: 3 * time.Second, status: 1},
		{
			program: PingIputils20250605, cmd: "ping", status: 2,
			wantError: "ping: usage error: Destination address required\n",
		},
		{
			program: PingIputils20250605, cmd: "ping -c x localhost", status: 1,
			wantError: "ping: invalid argument: 'x'\n",
		},
		{
			program: PingIputils20210202, cmd: "ping -c 2 -s 70000 127.0.0.1", status: 1, took: 11 * time.Second,
			want: `PING 127.0.0.1 (127.0.0.1) 70000(70028) bytes of data.

--- 127.0.0.1 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time N

`,
			wantError: strings.Repeat("ping: sendmsg: Message too long\n", 2),
		},
		{
			program: PingIputils20071127, cmd: "ping -i 0.1 127.0.0.1", status: 2,
			want:      "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n",
			wantError: "ping: cannot flood; minimal interval, allowed for user, is 200ms\n",
		},
		{program: PingFreeBSD, cmd: "ping -c 2 127.0.0.1", took: time.Second, want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=T ms
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=T ms

--- 127.0.0.1 ping statistics ---
2 packets transmitted, 2 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = T/T/T/T ms
`},
		{program: PingFreeBSD, cmd: "ping -t 3 192.0.2.1 | tail -n 2", took: 3 * time.Second, want: `--- 192.0.2.1 ping statistics ---
3 packets transmitted, 0 packets received, 100.0% packet loss
`},
		{program: PingFreeBSD, cmd: "ping", status: 1, wantError: freeBSDPingUsage + "\n"},
		{
			program: PingFreeBSD, cmd: "ping -c 0 127.0.0.1", status: 64,
			wantError: "ping: invalid count of packets to transmit: `0'\n",
		},
		{
			program: PingFreeBSD, cmd: "ping -i 0.5 127.0.0.1", status: 77,
			wantError: "ping: -i interval too short: Operation not permitted\n",
		},
		{
			program: PingFreeBSD, cmd: "ping nowhere.invalid", status: 68,
			wantError: "ping: cannot resolve nowhere.invalid: Name does not resolve\n",
		},
		{program: PingMacOS, cmd: "ping -c 2 -W 1000 192.0.2.1", took: 3 * time.Second, status: 2, want: `PING 192.0.2.1 (192.0.2.1): 56 data bytes
Request timeout for icmp_seq 0

--- 192.0.2.1 ping statistics ---
2 packets transmitted, 0 packets received, 100.0% packet loss
`},
		{program: PingOpenBSD, cmd: "ping -c 1 127.0.0.1", want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=255 time=T ms

--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 packets received, 0.0% packet loss
round-trip min/avg/max/std-dev = T/T/T/T ms
`},
		{program: PingNetBSD, cmd: "ping -c 1 127.0.0.1", want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from localhost (127.0.0.1): icmp_seq=0 ttl=255 time=T ms

----127.0.0.1 PING Statistics----
1 packets transmitted, 1 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = T/T/T/T ms
`},
		{program: PingInetutils, cmd: "ping -c 1 127.0.0.1", want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=255 time=T ms
--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max/stddev = T/T/T/T ms
`},
		{program: PingReno, cmd: "ping -c 1 127.0.0.1", want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=255 time=T ms

--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = T/T/T ms
`},
		{program: PingAIX, cmd: "ping 127.0.0.1 56 1", want: `PING 127.0.0.1: (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=255 time=T ms

--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = T/T/T ms
`},
		{program: PingSolaris, cmd: "ping 127.0.0.1", want: "127.0.0.1 is alive\n"},
		{program: PingSolaris, cmd: "ping 192.0.2.1", status: 1, took: 20 * time.Second, want: "no answer from 192.0.2.1\n"},
		{program: PingSolaris, cmd: "ping 192.0.2.1 3", status: 1, took: 3 * time.Second, want: "no answer from 192.0.2.1\n"},
		{program: PingSolaris, cmd: "ping -s localhost 56 2", took: time.Second, want: `PING localhost: 56 data bytes
64 bytes from localhost (127.0.0.1): icmp_seq=0. time=T ms
64 bytes from localhost (127.0.0.1): icmp_seq=1. time=T ms

----localhost PING Statistics----
2 packets transmitted, 2 packets received, 0% packet loss
round-trip (ms)  min/avg/max/stddev = T/T/T/T
`},
		{program: PingNeXTSTEP, cmd: "ping 127.0.0.1 56 1", want: `PING 127.0.0.1: 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0. time=T. ms

----127.0.0.1 PING Statistics----
1 packets transmitted, 1 packets received, 0% packet loss
round-trip (ms)  min/avg/max = T/T/T
`},
		{program: PingBusyBox, cmd: "ping -c 2 127.0.0.1", took: time.Second, want: `PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: seq=0 ttl=64 time=T ms
64 bytes from 127.0.0.1: seq=1 ttl=64 time=T ms

--- 127.0.0.1 ping statistics ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = T/T/T ms
`},
		{program: PingBusyBox, cmd: "ping nowhere.invalid", status: 1, wantError: "ping: bad address 'nowhere.invalid'\n"},

		// The shell and ping.
		{program: PingIputils20250605, cmd: "timeout 2 ping 127.0.0.1 | tail -n 1", took: 2 * time.Second, want: "64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=T ms\n"},
		{program: PingIputils20250605, cmd: "ping 10.0.0.1 | head -2", took: time.Second, want: `PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.
64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=T ms
`},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sh, out, errs := pingShell(t, "user", tt.program)
				start := time.Now()
				status := sh.RunCommand(t.Context(), tt.cmd)
				if took := time.Since(start); took.Round(200*time.Millisecond) != tt.took {
					t.Errorf("took %v, want %v", took, tt.took)
				}
				got := regexp.MustCompile(`time \d+ms`).ReplaceAllString(maskTimes(out.String()), "time N")
				if status != tt.status || got != tt.want || errs.String() != tt.wantError {
					t.Errorf("status %d, printed\n%s\nand %q, want %d\n%s\nand %q", status, got, errs, tt.status, tt.want, tt.wantError)
				}
			})
		})
	}
}

// A screen is written to by ping and, for what is typed, by the shell.
type screen struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// TestPingInterrupted presses Ctrl-C, upon which ping prints its statistics
// and the rest of the line runs.
func TestPingInterrupted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sh, _, _ := pingShell(t, "user", PingIputils20250605)
		typed, keys := io.Pipe()
		var tty screen
		sh.Stdout = &tty
		sh.AttachTerminal(struct {
			io.Reader
			io.Writer
		}{typed, &tty})
		time.AfterFunc(2500*time.Millisecond, func() {
			if _, err := keys.Write([]byte{0x03}); err != nil {
				t.Error(err)
			}
		})
		start := time.Now()
		status := sh.RunCommand(t.Context(), "ping 127.0.0.1; echo after $?")
		if took := time.Since(start); took != 2500*time.Millisecond || status != 0 {
			t.Errorf("status %d after %v", status, took)
		}
		if got := tty.buf.String(); !strings.Contains(got, "^C\n--- 127.0.0.1 ping statistics ---\n3 packets transmitted, 3 received,") ||
			!strings.HasSuffix(got, "\nafter 0\n") {
			t.Errorf("printed\n%s", got)
		}
		if err := keys.Close(); err != nil {
			t.Error(err)
		}
	})
}

// TestPingUnseen has nobody wait for a ping that never ends.
func TestPingUnseen(t *testing.T) {
	t.Parallel()
	for _, program := range []PingProgram{PingIputils20250605, PingFreeBSD, PingBusyBox, PingNeXTSTEP} {
		sh, out, _ := pingShell(t, "root", program)
		ctx, c := clock.Detached(t.Context())
		start := time.Now()
		sh.RunCommand(ctx, "ping 127.0.0.1")
		if took := time.Since(start); took > 10*time.Second || c.Skipped() != clock.Forever || out.Len() > 1<<20 {
			t.Errorf("program %d took %v, slept %v, and printed %d bytes", program, took, c.Skipped(), out.Len())
		}
	}
	// One that ends is counted in full.
	sh, out, _ := pingShell(t, "root", PingIputils20250605)
	ctx, c := clock.Detached(t.Context())
	sh.RunCommand(ctx, "ping -c 100000 127.0.0.1")
	if !strings.Contains(out.String(), "\n100000 packets transmitted, 100000 received, 0% packet loss") || c.Skipped().Round(time.Hour) != 28*time.Hour {
		t.Errorf("slept %v and printed %s", c.Skipped(), out.String()[max(0, out.Len()-200):])
	}
}
