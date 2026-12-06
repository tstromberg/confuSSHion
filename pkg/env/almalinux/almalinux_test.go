package almalinux

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAlmaLinuxCommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -m", "x86_64"},
		{"uname -a", "el9_9.x86_64"},
		{"nproc", "16"},
		{"free -h", "62Gi"},
		{"lscpu", "Gold 6326"},
		{"cat /etc/almalinux-release", "AlmaLinux release 9.9 (Chartreuse Bobcat)"},
		{"cat /etc/os-release", `PRETTY_NAME="AlmaLinux 9.9 (Chartreuse Bobcat)"`},
		{"getenforce", "Enforcing"},
		{"sestatus", "targeted"},
		{"firewall-cmd --state", "running"},
		{"dnf repolist", "mirror.mirohost.net"},
		{"rpm -qa", "almalinux-release-9.9"},
		{"upsc apc-rack-ua07@localhost", "Smart-UPS SRT 5000"},
		{"timedatectl", "Europe/Kyiv (EET, +0200)"},
		{"systemctl status nut-monitor", "active (running)"},
		{"pvs", "almalinux"},
		{"lvs", "440.00g"},
		{"id", "unconfined_t"},
		{"dmesg", "Dell Inc. PowerEdge R650"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
}

func TestAlmaLinuxBannerAndPrompt(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.56.18.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	banner := e.LoginBanner(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(banner, "ДЦ Київ (Парковий)") || !strings.Contains(banner, "AlmaLinux 9.9") {
		t.Errorf("unexpected banner:\n%s", banner)
	}
	if got := e.Prompt("root", "/root"); got != "[root@kyiv-alma-01 ~]# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}

func TestAlmaLinuxSharedCommands(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.56.18.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	for _, tc := range []struct{ cmd, want string }{
		{"uname -a", "x86_64 x86_64 x86_64 GNU/Linux\n"},
		{"uptime -V", "uptime from procps-ng 3.3.17\n"},
		{"vmstat", " cs us sy id wa st\n"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q, want %q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	outBuf.Reset()
	if code := sh.RunCommand(t.Context(), "who"); code != 0 || outBuf.String() != "" {
		t.Errorf("non-interactive who => code=%d stdout=%q, want empty", code, outBuf.String())
	}
	outBuf.Reset()
	if code := sh.RunCommand(t.Context(), "w"); code != 0 || strings.Contains(outBuf.String(), "pts/0") {
		t.Errorf("non-interactive w => code=%d stdout=%q, want no sessions", code, outBuf.String())
	}
	sh.TTY = nopTTY{}
	for _, cmd := range []string{"w", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.Run(t.Context(), cmd)
		if stdout := outBuf.String(); sh.Status != 0 || errBuf.String() != "" || !strings.Contains(stdout, "root     pts/0") ||
			!strings.Contains(stdout, "10.56.18.2") {
			t.Errorf("interactive %s => code=%d stderr=%q stdout=%q", cmd, sh.Status, errBuf.String(), stdout)
		}
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}
