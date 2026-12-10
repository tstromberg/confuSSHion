package zos

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

func TestSuperuserByUID(t *testing.T) {
	e := newEnv(t)
	// OMVSKERN is UID 0 without being called root, so it may write /etc.
	k := newSession(t, e, "omvskern")
	if _, errOut, code := k.run("echo x > /etc/uid0-test && cat /etc/uid0-test"); code != 0 {
		t.Errorf("UID 0 user cannot write /etc: %d %q", code, errOut)
	}
	u := newSession(t, e, "rpatel")
	if _, errOut, code := u.run("echo x > /etc/uid0-test"); code == 0 || !strings.Contains(errOut, "Permission denied") {
		t.Errorf("RPATEL wrote /etc: %d %q", code, errOut)
	}
	if out, _, _ := k.run("id"); !strings.HasPrefix(out, "uid=0(OMVSKERN)") {
		t.Errorf("id as OMVSKERN = %q", out)
	}
}

func TestSu(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	if _, errOut, code := s.run("touch /etc/kmtest"); code == 0 {
		t.Fatalf("KMORGAN wrote /etc before su: %q", errOut)
	}
	// KMORGAN holds BPX.SUPERUSER: su needs no password and keeps the MVS
	// identity, so the login name and data set prefix stay KMORGAN.
	if _, errOut, code := s.run("su"); code != 0 {
		t.Fatalf("su as a BPX.SUPERUSER holder: %d %q", code, errOut)
	}
	for _, tc := range []struct{ cmd, want string }{
		{"id -un", "BPXROOT\n"},
		{"id -u", "0\n"},
		{"logname", "KMORGAN\n"},
		{"echo $LOGNAME $HOME", "KMORGAN /u/kmorgan\n"},
	} {
		if out, errOut, _ := s.run(tc.cmd); out != tc.want {
			t.Errorf("after su, %q = %q (stderr %q), want %q", tc.cmd, out, errOut, tc.want)
		}
	}
	if _, errOut, code := s.run("touch /etc/kmtest"); code != 0 {
		t.Errorf("superuser cannot write /etc: %q", errOut)
	}
	if out, _, code := s.run(`cat "//JCL(IPLCHK)"`); code != 0 || !strings.Contains(out, "D IPLINFO") {
		t.Errorf("data set prefix changed by su: %d %q", code, out)
	}
	if out, _, _ := s.run(`tso "LU"`); !strings.Contains(out, "USER=KMORGAN") {
		t.Errorf("TSO identity changed by su: %q", out)
	}
	// A superuser switches to a named user without a password.
	if out, errOut, code := s.run("su RPATEL -c id -un"); code != 0 || out != "RPATEL\n" {
		t.Errorf("su RPATEL -c as superuser: %d %q %q", code, out, errOut)
	}
	if _, errOut, code := s.run("su - NOSUCH"); code != 2 || !strings.Contains(errOut, "EDC5143I") {
		t.Errorf("su to an undefined user: %d %q", code, errOut)
	}

	d := newSession(t, e, "dchen")
	for _, tc := range []struct {
		cmd  string
		code int
		want string
	}{
		{"su", 1, "FSUM5011 su: User not authorized to obtain superuser authority"},
		{"su -s KMORGAN", 1, "BPX.SRV.KMORGAN CL(SURROGAT)"},
		{"su KMORGAN", 1, "su: The password is not correct."},
		{"su OMVSKERN", 1, "su: The password is not correct."},
		{"su -x", 3, "Usage: su [-] [-s] [userid [arg ...]]"},
	} {
		if _, errOut, code := d.run(tc.cmd); code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%q as DCHEN: exit %d %q, want %d %q", tc.cmd, code, errOut, tc.code, tc.want)
		}
	}
	if out, _, _ := d.run("id -un"); out != "DCHEN\n" {
		t.Errorf("failed su changed the user: %q", out)
	}
}

func TestTelnet(t *testing.T) {
	e := newEnv(t)
	tc := e.Info().Telnet
	if tc == nil {
		t.Fatal("Telnet not offered")
	}
	if tc.LoginPrompt != "EZYTE27I login: " || tc.PasswordPrompt != "EZYTE28I %s Password: " ||
		tc.FailMessage != "EZYTE32W You entered an invalid login name or password.\r\n" || tc.MaxAttempts != 3 {
		t.Errorf("Telnet prompts = %+v", tc)
	}
	if !strings.Contains(tc.Banner, "z/OS UNIX TELNET SERVER") || strings.Contains(strings.ReplaceAll(tc.Banner, "\r\n", ""), "\n") {
		t.Errorf("Telnet banner lines are not CRLF: %q", tc.Banner)
	}

	s := newSession(t, e, "jbrooks")
	s.fsys.SetMeta(env.MetaService, "telnet")
	s.fsys.SetMeta(env.MetaPeer, "198.51.100.7:40122")
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"cat /etc/inetd.conf", []string{"\notelnet stream tcp nowait OMVSKERN /usr/sbin/otelnetd otelnetd -D login -c 900\n"}},
		{"grep otelnet /etc/services", []string{"otelnet   23/tcp"}},
		{"cat /etc/otelnetd.banner", []string{"AUTHORIZED USE ONLY"}},
		{"netstat", []string{"INETD1   ", "0.0.0.0..23 ", "TN3270   ", "0.0.0.0..992 ", "10.20.4.11..23         198.51.100.7..40122    Establsh"}},
		// The shell's parent is the otelnetd that inetd started.
		{"ps -o pid,ppid,args", []string{"1006633024  335544343 -sh"}},
		{`cat "//'TCPIP.TCPPARMS(PROFILE)'"`, []string{"   23 TCP INETD1", "  992 TCP TN3270"}},
		{"env", []string{"SHELL=/bin/sh"}},
	} {
		out, errOut, _ := s.run(c.cmd)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%q over Telnet lacks %q:\n%s%s", c.cmd, w, out, errOut)
			}
		}
	}
	if out, _, _ := s.run("env"); strings.Contains(out, "SSH_") {
		t.Errorf("Telnet session has SSH variables:\n%s", out)
	}
	if out, _, _ := s.run("ps -ef"); strings.Contains(out, "sshd: JBROOKS") {
		t.Errorf("Telnet session shows an sshd parent:\n%s", out)
	}
	// A superuser sees the daemons behind a Telnet session.
	k := newSession(t, e, "omvskern")
	k.fsys.SetMeta(env.MetaService, "telnet")
	out, _, _ := k.run("ps -ef")
	for _, w := range []string{"OMVSKERN 33554435        1", "otelnetd -D login -c 900"} {
		if !strings.Contains(out, w) {
			t.Errorf("ps -ef over Telnet as a superuser lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "sshd: OMVSKERN") {
		t.Errorf("Telnet session shows an sshd parent:\n%s", out)
	}
}
