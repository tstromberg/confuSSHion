package windows11

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// flavorEnv returns the persona called name and a file system to use it with.
func flavorEnv(t *testing.T, name string) (*Env, *vfs.FS) {
	t.Helper()
	e, err := map[string]func(map[string]*vfs.Node, Config) (*Env, error){
		"windows11": New, "windows-server-2022": NewServer2022, "windows-xp": NewXP,
		"windows-nt-40": NewNT40, "windows-nt-351": NewNT351, "windows-95": NewWin95,
	}[name](nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	return e, &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
}

// startup is more than it takes to start the few programs of a test.
const startup = 200 * time.Millisecond

const unresolved = "Ping request could not find host nosuch. Please check the name and try again.\r\n"

func pinged(target, addr, reply string, n int) string {
	count := string(rune('0' + n))
	return "\r\nPinging " + target + " with 32 bytes of data:\r\n" + strings.Repeat(reply+"\r\n", n) +
		"\r\nPing statistics for " + addr + ":\r\n    Packets: Sent = " + count + ", Received = " + count + ", Lost = 0 (0% loss),\r\n" +
		"Approximate round trip times in milli-seconds:\r\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\r\n"
}

// TestPing checks what ping prints, and that it takes as long as the real one.
func TestPing(t *testing.T) {
	t.Parallel()
	const reply = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"
	for _, tt := range []struct {
		flavor, cmd, want string
		code              int
		took              time.Duration
	}{
		{"windows11", "ping -n 3 127.0.0.1", pinged("127.0.0.1", "127.0.0.1", reply, 3), 0, 2 * time.Second},
		{"windows11", "ping 127.0.0.1 -n 1", pinged("127.0.0.1", "127.0.0.1", reply, 1), 0, 0},
		{"windows11", "ping 127.0.0.1", pinged("127.0.0.1", "127.0.0.1", reply, 4), 0, 3 * time.Second},
		{"windows11", "ping /n 2 localhost", pinged("WORKSTATION-01 [::1]", "::1", "Reply from ::1: time<1ms ", 2), 0, time.Second},
		{"windows11", "ping -4 -n 2 localhost", pinged("WORKSTATION-01 [127.0.0.1]", "127.0.0.1", reply, 2), 0, time.Second},
		{"windows11", "ping -n 31 127.0.0.1 >nul & echo back", "back\r\n", 0, 30 * time.Second},
		{
			"windows11", "ping -n 2 -w 1500 192.0.2.1", "\r\nPinging 192.0.2.1 with 32 bytes of data:\r\nRequest timed out.\r\nRequest timed out.\r\n" +
				"\r\nPing statistics for 192.0.2.1:\r\n    Packets: Sent = 2, Received = 0, Lost = 2 (100% loss),\r\n", 1, 3 * time.Second,
		},
		{"windows11", "ping 192.0.2.1 -n 2 -w 200 >nul", "", 1, 1200 * time.Millisecond},
		{"windows11", "ping 192.0.2.1 >nul || echo lost", "lost\r\n", 0, 16 * time.Second},
		{"windows11", "ping nosuch", unresolved, 1, 0},
		{"windows11", "ping -n 2", "IP address must be specified.\r\n", 1, 0},
		{"windows11", "ping 127.0.0.1 -n", "Value must be supplied for option -n.\r\n", 1, 0},
		{"windows11", "ping -n 0 127.0.0.1", "Bad value for option -n, valid range is from 1 to 4294967295.\r\n", 1, 0},
		{"windows11", "ping -l 65501 127.0.0.1", "Bad value for option -l, valid range is from 0 to 65500.\r\n", 1, 0},
		{"windows11", "ping 127.0.0.1 127.0.0.2", "Bad parameter 127.0.0.2.\r\n", 1, 0},
		{"windows-xp", "ping nosuch", unresolved, 1, 0},
		{
			"windows-nt-40", "ping -n 2 127.0.0.1",
			"\r\nPinging 127.0.0.1 with 32 bytes of data:\r\n\r\n" + strings.Repeat("Reply from 127.0.0.1: bytes=32 time<10ms TTL=128\r\n", 2), 0, time.Second,
		},
		{
			"windows-95", "ping -n 1 127.0.0.1",
			"\r\nPinging 127.0.0.1 with 32 bytes of data:\r\n\r\nReply from 127.0.0.1: bytes=32 time<10ms TTL=32\r\n", 0, 0,
		},
		{"windows-nt-351", "ping nosuch", "Bad IP address nosuch.\r\n", 1, 0},
	} {
		t.Run(tt.flavor+" "+tt.cmd, func(t *testing.T) {
			t.Parallel()
			e, fsys := flavorEnv(t, tt.flavor)
			synctest.Test(t, func(t *testing.T) {
				var out bytes.Buffer
				start := time.Now()
				code := e.newCmdSession(fsys, "", nil).execLine(t.Context(), tt.cmd, strings.NewReader(""), &out, &out)
				if took := time.Since(start); code != tt.code || out.String() != tt.want || took < tt.took || took > tt.took+startup {
					t.Errorf("printed %q, exit %d after %v, want %q, %d after %v", out.String(), code, took, tt.want, tt.code, tt.took)
				}
			})
		})
	}
}

func TestPingUnseen(t *testing.T) {
	t.Parallel()
	e, fsys := flavorEnv(t, "windows11")
	for cmd, want := range map[string]time.Duration{
		"ping -n 86401 127.0.0.1": 24 * time.Hour,
		"ping -n 3600 192.0.2.1":  4 * time.Hour,
		"timeout /t 5 <nul":       0,
	} {
		var out bytes.Buffer
		ctx, passed := clock.Detached(t.Context())
		e.newCmdSession(fsys, "", nil).execLine(ctx, cmd, strings.NewReader(""), &out, &out)
		if passed.Skipped() != want || out.Len() > 100_000 {
			t.Errorf("%s took %v and printed %d bytes, want %v", cmd, passed.Skipped(), out.Len(), want)
		}
	}
	ctx, passed := clock.Detached(t.Context())
	e.newCmdSession(fsys, "", nil).execLine(ctx, "ping -t localhost", strings.NewReader(""), io.Discard, io.Discard)
	if day := 24 * time.Hour; passed.Skipped() < 365*day {
		t.Errorf("ping -t ended after %v", passed.Skipped())
	}
}

func TestTimeout(t *testing.T) {
	t.Parallel()
	const (
		usage  = "\r\nType \"TIMEOUT /?\" for usage.\r\n"
		noFile = "ERROR: Input redirection is not supported, exiting the process immediately.\r\n"
		bad    = "ERROR: Invalid value for timeout (/T) specified. Valid range is -1 to 99999.\r\n"
	)
	// The numbers after the first are as in a log of a program that had
	// redirected the output: github.com/SteamRE/DepotDownloader/issues/548.
	for _, tt := range []struct {
		flavor, cmd, want string
		code              int
		terminal          bool
		took              time.Duration // from half a second past a full one
	}{
		{"windows11", "timeout /t 3", noFile, 1, false, 0},
		{"windows11", "timeout /t 3 <nul", noFile, 1, true, 0},
		{"windows11", "echo y| timeout 3", noFile, 1, true, 0},
		{"windows11", "timeout /t 3", "\r\nWaiting for 3 seconds, press a key to continue ...\b2\b1\b0\r\n", 0, true, 2500 * time.Millisecond},
		{"windows11", "TIMEOUT 10 /NOBREAK >nul", "", 0, true, 9500 * time.Millisecond},
		{
			"windows-server-2022", "timeout 10 /nobreak", "\r\nWaiting for 10 seconds, press CTRL+C to quit ..." +
				"\b\b 9\b\b 8\b\b 7\b\b 6\b\b 5\b\b 4\b\b 3\b\b 2\b\b 1\b\b 0\r\n", 0, true, 9500 * time.Millisecond,
		},
		{"windows11", "timeout /t 0", "\r\nWaiting for 0 seconds, press a key to continue ...\r\n", 0, true, 0},
		{"windows11", "powershell -c \"timeout /t 1\"", "\r\nWaiting for 1 seconds, press a key to continue ...\b0\r\n", 0, true, 500 * time.Millisecond},
		{"windows11", "timeout -help", bad, 1, true, 0},
		{"windows11", "timeout /t 100000", bad, 1, true, 0},
		{"windows11", "timeout 123 ls", "ERROR: Invalid syntax. Default option is not allowed more than '1' time(s)." + usage, 1, true, 0},
		{"windows11", "timeout /t", "ERROR: Invalid syntax. Value expected for '/t'." + usage, 1, true, 0},
		{"windows-xp", "timeout 1", "'timeout' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", 1, true, 0},
	} {
		t.Run(tt.flavor+" "+tt.cmd, func(t *testing.T) {
			t.Parallel()
			e, fsys := flavorEnv(t, tt.flavor)
			synctest.Test(t, func(t *testing.T) {
				s := e.newCmdSession(fsys, "", nil)
				if tt.terminal {
					s.stdin = &shell.TerminalReader{Reader: s.stdin}
				}
				time.Sleep(500 * time.Millisecond)
				var out bytes.Buffer
				start := time.Now()
				code := s.execLine(t.Context(), tt.cmd, s.stdin, &out, &out)
				if took := time.Since(start); code != tt.code || out.String() != tt.want || took < tt.took || took > tt.took+startup {
					t.Errorf("printed %q, exit %d after %v, want %q, %d after %v", out.String(), code, took, tt.want, tt.code, tt.took)
				}
			})
		})
	}
}

// TestKeysDuringWaits types while commands wait.
func TestKeysDuringWaits(t *testing.T) {
	t.Parallel()
	e, fsys := flavorEnv(t, "windows11")
	in, keys := io.Pipe()
	var out bytes.Buffer
	var ran []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.RunInteractive(t.Context(), fsys, "", struct {
			io.Reader
			io.Writer
		}{in, &out}, nil, func(cmd, _ string, _ int) { ran = append(ran, cmd) }, nil)
	}()
	start := time.Now()
	for _, typed := range []string{
		"timeout /t 600 & echo key\r", "x",
		"timeout 600 /nobreak & echo no\r", "y", "\x03",
		"ping -n 1 127.0.0.1 >nul & ping -t 127.0.0.1 & echo no\r", "ec", "\x03",
		"powershell -c \"Start-Sleep 600; echo no\"\r", "\x03",
		"timeout /t -1\r", "\r",
		"choice /c ab & echo chose\r", "x", "b",
		"choice & echo no\r", "\x03",
		"pause & echo resumed\r", " ",
		"pause & echo no\r", "\x03",
		"ping -n 2 127.0.0.1\r", "echo ahead\r", "exit\r",
	} {
		time.Sleep(150 * time.Millisecond)
		if _, err := io.WriteString(keys, typed); err != nil {
			t.Fatal(err)
		}
	}
	<-done
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
	for _, want := range []string{
		`continue \.\.\.\r\nkey\r\n`, `quit \.\.\.(\x1b\S+\s*\d+\x1b\S+)?\r\n\^C\r\n`,
		`Average = 0ms\r\nControl-C\r\n\^C\r\n`, `Press any key to continue \.\.\.\r\n`, `\r\nahead\r\n`,
		`\[A,B\]\?\x07B\r\nchose\r\n`, `\[Y,N\]\?\^C\r\n`, `continue \. \. \. \r\nresumed\r\n`, `continue \. \. \. \^C\r\n`,
	} {
		if !regexp.MustCompile(want).MatchString(out.String()) {
			t.Errorf("no %q in %q", want, out.String())
		}
	}
	if regexp.MustCompile(`\nno\r`).MatchString(out.String()) {
		t.Errorf("went on after Ctrl-C: %q", out.String())
	}
	if len(ran) != 12 {
		t.Errorf("ran %q", ran)
	}
}

// TestChoice has choice and pause wait for a key that does not come, or that
// comes from a pipe.
func TestChoice(t *testing.T) {
	t.Parallel()
	const (
		noKey = "\r\nERROR: The file is either empty or does not contain the valid choices.\r\n"
		usage = "\r\nType \"CHOICE /?\" for usage.\r\n"
	)
	for _, tt := range []struct {
		flavor, cmd, want string
		code              int
		terminal          bool
		took              time.Duration
	}{
		// As malware does before it deletes itself.
		{"windows11", "choice /C Y /N /D Y /T 3 & echo gone", "Y\r\ngone\r\n", 0, true, 3 * time.Second},
		{"windows11", "choice /C Y /N /D Y /T 3 >nul", "", 1, true, 3 * time.Second},
		{"windows11", "choice /t 5 /d n", "[Y,N]?N\r\n", 2, true, 5 * time.Second},
		{"windows11", "choice /t 0 /d y", "[Y,N]?Y\r\n", 1, false, 0},
		{"windows11", "choice /c:ync /m \"Go on\" /t 1 /d c", "Go on [Y,N,C]?C\r\n", 3, true, time.Second},
		{"windows11", "echo n| choice", "[Y,N]?N\r\n", 2, true, 0},
		{"windows11", "echo 6| choice /c 123456 /n", "6\r\n", 6, false, 0},
		{"windows11", "echo x| choice", "[Y,N]?" + noKey, 255, true, 0},
		{"windows-server-2022", "choice /t 5 /d y <nul", "[Y,N]?" + noKey, 255, true, 0},
		{"windows11", "choice /cs /c aA /t 1 /d A", "[a,A]?A\r\n", 2, true, time.Second},
		{"windows11", "choice -help", "ERROR: Invalid argument/option - '-help'." + usage, 255, true, 0},
		{"windows11", "choice /c", "ERROR: Invalid syntax. Value expected for '/c'." + usage, 255, true, 0},
		{"windows11", "choice /c yy", "ERROR: Duplicate choices are not allowed. For case-sensitive choice options\r\nspecify /CS.\r\n", 255, true, 0},
		{"windows-xp", "choice", "'choice' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", 1, true, 0},
		{"windows-95", "choice /c:yn /t:n,2 Format", "Format[Y,N]?N\r\n", 2, true, 2 * time.Second},
		{"windows11", "pause <nul & echo went on", "Press any key to continue . . . \r\nwent on\r\n", 0, true, 0},
		{"windows11", "echo.| pause >nul", "", 0, true, 0},
	} {
		t.Run(tt.flavor+" "+tt.cmd, func(t *testing.T) {
			t.Parallel()
			e, fsys := flavorEnv(t, tt.flavor)
			synctest.Test(t, func(t *testing.T) {
				s := e.newCmdSession(fsys, "", nil)
				if tt.terminal {
					s.stdin = &shell.TerminalReader{Reader: s.stdin}
				}
				var out bytes.Buffer
				start := time.Now()
				code := s.execLine(t.Context(), tt.cmd, s.stdin, &out, &out)
				if took := time.Since(start); code != tt.code || out.String() != tt.want || took < tt.took || took > tt.took+startup {
					t.Errorf("printed %q, exit %d after %v, want %q, %d after %v", out.String(), code, took, tt.want, tt.code, tt.took)
				}
			})
		})
	}
}

// TestChoiceOpenPipe has a client keep its end of a pipe open, sending nothing
// at first.
func TestChoiceOpenPipe(t *testing.T) {
	t.Parallel()
	e, fsys := flavorEnv(t, "windows11")
	synctest.Test(t, func(t *testing.T) {
		in, client := io.Pipe()
		var out bytes.Buffer
		s := e.newCmdSession(fsys, "", nil)
		start := time.Now()
		code := s.execLine(t.Context(), "choice /t 3 /d n", in, &out, &out)
		if took := time.Since(start); code != 2 || took < 3*time.Second || took > 3*time.Second+startup {
			t.Errorf("exit %d after %v: %q", code, took, out.String())
		}
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
}

// TestPipedSession has a client without a terminal run timeout at the prompt.
func TestPipedSession(t *testing.T) {
	t.Parallel()
	e, fsys := flavorEnv(t, "windows11")
	var out bytes.Buffer
	e.RunInteractive(t.Context(), fsys, "", env.Piped{ReadWriter: struct {
		io.Reader
		io.Writer
	}{strings.NewReader("timeout /t 60\rexit\r"), &out}}, nil, nil, nil)
	if !strings.Contains(out.String(), "ERROR: Input redirection is not supported") {
		t.Errorf("printed %q", out.String())
	}
}

func TestInputRedirectionAndEscapes(t *testing.T) {
	t.Parallel()
	e, fsys := flavorEnv(t, "windows11")
	for _, tt := range []struct{ cmd, want string }{
		{`echo ^<?php system($_GET[c]); ?^>>C:\x.php & type C:\x.php`, "<?php system($_GET[c]); ?>\r\n"},
		{`findstr php < C:\x.php`, "<?php system($_GET[c]); ?>\r\n"},
		{`echo a ^& b ^| c`, "a & b | c\r\n"},
		{`echo.& echo:a b& echo,& ECHO.c`, "\r\na b\r\n\r\nc\r\n"},
		{`echo "a^b"`, "\"a^b\"\r\n"},
		{`findstr a < C:\none`, "The system cannot find the file specified.\r\n"},
		{`cat << EOF`, "<< was unexpected at this time.\r\n"},
	} {
		var out bytes.Buffer
		e.newCmdSession(fsys, "", nil).execLine(t.Context(), tt.cmd, strings.NewReader(""), &out, &out)
		if out.String() != tt.want {
			t.Errorf("%s printed %q, want %q", tt.cmd, out.String(), tt.want)
		}
	}
}
