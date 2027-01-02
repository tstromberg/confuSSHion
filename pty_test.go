package main

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// A lockedBuffer collects what the SSH client copies to it from a session's
// stdout and stderr at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// dialPersona serves dist and logs in to it.
func dialPersona(t *testing.T, dist, user string) (*gossh.Client, *store.Store) {
	t.Helper()
	persona := loadTestPersona(t, dist, nil)
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeQuietly(st) })
	deck := holodeck.New(holodeck.Config{
		Store: st, Env: persona, AuthBehavior: holodeck.AuthFirst, NodeConfig: personality.NodeConfig{OS: dist},
	})
	srv, err := buildSSHServer(deck, persona)
	if err != nil {
		t.Fatal(err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })
	client, err := ln.dialSSH(&gossh.ClientConfig{
		User: user, Auth: []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeQuietly(client) })
	return client, st
}

// shellWithoutPTY types input at a login shell started without a terminal,
// as ssh -T does, and returns what it printed and the session's transcript.
func shellWithoutPTY(t *testing.T, dist, user, input string) (out string, events []store.Event) {
	t.Helper()
	client, st := dialPersona(t, dist, user)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var buf lockedBuffer
	sess.Stdin, sess.Stdout, sess.Stderr = strings.NewReader(input), &buf, &buf
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	_ = sess.Wait() //nolint:errcheck // the status is the last command's
	sessions, err := st.ListSessions(t.Context(), 1)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %v, %v", sessions, err)
	}
	events, err = st.ListEvents(t.Context(), sessions[0].SID)
	if err != nil {
		t.Fatal(err)
	}
	return buf.String(), events
}

// TestOutputRecordedAfterClientLeaves has a client close its session before
// the command prints, as bots that do not care for the output do.
func TestOutputRecordedAfterClientLeaves(t *testing.T) {
	t.Parallel()
	for _, dist := range []string{"fedora", "windows11", "openvms"} {
		t.Run(dist, func(t *testing.T) {
			t.Parallel()
			cmd, want := "sleep 1; uname -s; ls /nonesuch", []string{"Linux\n", "No such file or directory"}
			switch dist {
			case "windows11":
				cmd, want = "ping -n 2 127.0.0.1 >nul & echo still here", []string{"still here"}
			case "openvms":
				cmd, want = "SHOW TIME", []string{"-20"}
			default:
			}
			client, st := dialPersona(t, dist, "root")
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := sess.Start(cmd); err != nil {
				t.Fatal(err)
			}
			if err := sess.Close(); err != nil {
				t.Fatal(err)
			}
			var recorded string
			for deadline := time.Now().Add(20 * time.Second); recorded == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				sessions, err := st.ListSessions(t.Context(), 1)
				if err != nil {
					t.Fatal(err)
				}
				if len(sessions) == 0 {
					continue
				}
				events, err := st.ListEvents(t.Context(), sessions[0].SID)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range events {
					recorded += e.Output
				}
			}
			for _, w := range want {
				if !strings.Contains(recorded, w) {
					t.Errorf("recorded %q, without %q", recorded, w)
				}
			}
		})
	}
}

// TestLoginShellWithoutPTY compares such a shell with real ones given the same
// input: bash 5.3 on Fedora 44 and sh on FreeBSD 15.1. They do not prompt,
// echo, or announce jobs, and share their input with the commands they run.
func TestLoginShellWithoutPTY(t *testing.T) {
	t.Parallel()
	const input = `echo "$- [$PS1] $0"
sleep 0.1 &
nohup echo hi
sh
echo "nested $0 $-"
nosuch1
exit 3
echo "rc=$?"
if true; then
echo multi
fi
nosuch2
read x
hello there
echo "got $x"
)
echo after
`
	bash := "hBs [] -bash\nhi\n%src=3\nmulti\n-bash: line 9: nosuch2: command not found\ngot hello there\n" +
		"-bash: line 12: syntax error near unexpected token `)'\n-bash: line 12: `)'\n"
	for _, tc := range []struct{ dist, want string }{
		{"opensuse-leap", fmt.Sprintf(bash, "nested sh hBs\nsh: line 2: nosuch1: command not found\n")},
		{"openeuler-loongarch", fmt.Sprintf(bash, "nested sh hBs\nsh: line 2: nosuch1: command not found\n")},
		{"fedora", "Web console: https://fedora-srv-01:9090/ or https://10.42.8.20:9090/\n" +
			fmt.Sprintf(bash, "nested sh hBs\nsh: line 2: nosuch1: command not found\n")},
		// This sh reads ahead, leaving nothing to the one it starts.
		{"freebsd-amd64", "s [# ] -sh\nhi\nnested -sh s\n-sh: nosuch1: not found\n"},
	} {
		t.Run(tc.dist, func(t *testing.T) {
			t.Parallel()
			out, events := shellWithoutPTY(t, tc.dist, "root", input)
			if out != tc.want {
				t.Errorf("printed:\n%s\nwant:\n%s", out, tc.want)
			}
			recorded := ""
			for _, e := range events {
				recorded += e.Output
			}
			if recorded != tc.want {
				t.Errorf("recorded:\n%s\nwant:\n%s", recorded, tc.want)
			}
		})
	}
}

// TestSleepIsExact has commands sleep for real, over SSH.
func TestSleepIsExact(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		dist, cmd, want string
		took            time.Duration
	}{
		{"fedora", "sleep 2; echo on", "on\n", 2 * time.Second},
		{"fedora", "sleep 300 >/dev/null 2>&1 & jobs -p | wc -l; pgrep -x sleep | wc -l", "1\n1\n", 0},
		{"fedora", "sleep 1 >/dev/null 2>&1 & wait; pgrep -x sleep; echo on", "on\n", time.Second},
		{"fedora", "timeout 1 sleep 60; echo $?", "124\n", time.Second},
		{"freebsd-amd64", "sleep 1.5s; echo on", "on\n", 1500 * time.Millisecond},
		{"windows11", "powershell -c \"Start-Sleep -Milliseconds 1500\"", "", 1500 * time.Millisecond},
		{"windows11", "ping -n 3 127.0.0.1 >nul & echo back", "back\r\n", 2 * time.Second},
		{"fedora", "ping -c 3 127.0.0.1 >/dev/null; echo $?", "0\n", 2 * time.Second},
		{"openbsd-arm64", "ping -c 1 -w 1 192.0.2.1 >/dev/null; echo $?", "1\n", 2 * time.Second},
		{"openvms", "WAIT 00:00:01.5", "", 1500 * time.Millisecond},
	} {
		t.Run(tt.dist+" "+tt.cmd, func(t *testing.T) {
			t.Parallel()
			client, _ := dialPersona(t, tt.dist, "root")
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			out, err := sess.Output(tt.cmd)
			if err != nil {
				t.Error(err)
			}
			// Logging in and starting programs take a while of their own.
			if took := time.Since(start); string(out) != tt.want || took < tt.took || took > tt.took+6*time.Second {
				t.Errorf("printed %q after %v, want %q after %v", out, took, tt.want, tt.took)
			}
		})
	}
}

// TestPingUntilInterrupted presses Ctrl-C on a ping that has no end.
func TestPingUntilInterrupted(t *testing.T) {
	t.Parallel()
	for dist, cmd := range map[string]string{
		"fedora": "ping 127.0.0.1", "freebsd-amd64": "ping 127.0.0.1", "macos": "ping 127.0.0.1", "irix": "ping 127.0.0.1",
		"nextstep": "/usr/etc/ping 127.0.0.1", "netlink-gpon": "ping 127.0.0.1", "hurd": "ping 127.0.0.1",
		"unixware": "ping -s 127.0.0.1", "arcaos": "ping 127.0.0.1", "windows11": "ping -t 127.0.0.1",
	} {
		t.Run(dist, func(t *testing.T) {
			t.Parallel()
			client, _ := dialPersona(t, dist, "root")
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := sess.RequestPty("xterm", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
			keys, err := sess.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(4*time.Second, func() {
				_, _ = keys.Write([]byte{0x03}) //nolint:errcheck // then the session does not end
			})
			out, err := sess.CombinedOutput(cmd)
			if !strings.Contains(strings.ToLower(string(out)), "ping statistics") {
				t.Errorf("printed %q (%v)", out, err)
			}
		})
	}
}

// TestWindowsTimeoutNeedsTerminal runs timeout.exe over SSH with a terminal and
// without, where it refuses to wait.
func TestWindowsTimeoutNeedsTerminal(t *testing.T) {
	t.Parallel()
	for _, pty := range []bool{false, true} {
		client, _ := dialPersona(t, "windows11", "root")
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		want := "ERROR: Input redirection is not supported, exiting the process immediately.\r\n"
		if pty {
			if err := sess.RequestPty("xterm", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
			want = "\r\nWaiting for 2 seconds, press a key to continue ...\x1b[38D1\x1b[37C\x1b[38D0\x1b[37C\r\n"
		}
		start := time.Now()
		out, err := sess.CombinedOutput("timeout /t 2")
		took := time.Since(start)
		if string(out) != want || (err == nil) != pty || (took > time.Second) != pty {
			t.Errorf("with a terminal: %v: printed %q (%v) after %v, want %q", pty, out, err, took, want)
		}
	}
}

// TestPayloadAfterSleepIsRecorded has a client leave during a sleep.
func TestPayloadAfterSleepIsRecorded(t *testing.T) {
	t.Parallel()
	client, st := dialPersona(t, "fedora", "root")
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("sleep 1h; echo cGF5bG9hZA== | base64 -d"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	closeQuietly(client)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		sessions, err := st.ListSessions(t.Context(), 1)
		if err != nil || len(sessions) == 0 {
			continue
		}
		events, err := st.ListEvents(t.Context(), sessions[0].SID)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Output == "payload" {
				return
			}
		}
	}
	t.Error("the payload is not recorded")
}
