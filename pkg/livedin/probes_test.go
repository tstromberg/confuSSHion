package livedin

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPID1EnvironmentProbeAcrossPersonas(t *testing.T) {
	const probe = `cat /proc/1/environ 2>/dev/null | tr '\0' '\n'`
	linux := []string{
		"almalinux-ua", "astra-linux", "debian-amd64", "debian-riscv", "endeavouros", "fedora",
		"hisilicon-dvr", "netlink-gpon", "nixos", "openeuler-loongarch", "opensuse-leap", "openwrt",
		"raspios", "redstar", "ubuntu-amd64", "wolfi",
	}
	unix := []string{"freebsd-amd64", "freebsd-arm64", "macos", "openbsd-arm64", "solaris11"}
	refNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for _, p := range allRealPersonas(t) {
		name := p.Info().Name
		if !slices.Contains(linux, name) && !slices.Contains(unix, name) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			want := ""
			if slices.Contains(linux, name) {
				want = "TERM=linux\n"
			}
			switch name {
			case "fedora":
				want = "TERM=vt220\n"
			case "wolfi":
				want = "HOME=/root\n"
			}
			out, code := runPersonaCmd(t, p, refNow, "root", "root", probe)
			if code != 0 || strings.ContainsRune(out, 0) || (want == "" && out != "") || !strings.Contains(out, want) {
				t.Errorf("root probe = %q (exit %d), want environment containing %q", out, code, want)
			}
			out, code = runPersonaCmd(t, p, refNow, "nobody", "nogroup", probe)
			if code != 0 || out != "" {
				t.Errorf("unprivileged probe = %q (exit %d), want empty output and exit 0", out, code)
			}
		})
	}
}

func TestProcessEnvironmentAndLoginFiles(t *testing.T) {
	loginFiles := map[string]string{
		"almalinux-ua": "/etc/bashrc", "astra-linux": "/etc/bash.bashrc", "debian-amd64": "/etc/bash.bashrc",
		"debian-riscv": "/etc/bash.bashrc", "endeavouros": "/etc/bash.bashrc", "fedora": "/etc/bashrc", "hurd": "/etc/bash.bashrc",
		"nixos": "/etc/set-environment", "openeuler-loongarch": "/etc/bashrc", "opensuse-leap": "/etc/bash.bashrc",
		"openwrt": "/etc/shinit", "raspios": "/etc/bash.bashrc", "redstar": "/etc/bashrc", "ubuntu-amd64": "/etc/bash.bashrc",
	}
	refNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for _, p := range allRealPersonas(t) {
		info := p.Info()
		fsys := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/proc/1/environ"); err != nil {
			continue
		}
		t.Run(info.Name, func(t *testing.T) {
			if file := loginFiles[info.Name]; file != "" {
				out, code := runPersonaCmd(t, p, refNow, "nobody", "nogroup", "cat /etc/profile "+file)
				if code != 0 || out == "" {
					t.Fatalf("reading profile and %s: exit %d, output length %d", file, code, len(out))
				}
			}
			for _, user := range []string{"root", "nobody"} {
				group := "nogroup"
				if user == "root" {
					group = "root"
				}
				const probe = `PROCFS_UNEXPORTED=internal; export PROCFS_EXPORTED=visible; PROCFS_OVERRIDE='value with spaces' cat /proc/self/environ`
				out, code := runPersonaCmd(t, p, refNow, user, group, probe)
				entries := strings.Split(out, "\x00")
				if code != 0 || !strings.HasSuffix(out, "\x00") || !slices.Contains(entries, "PROCFS_EXPORTED=visible") || !slices.Contains(entries, "PROCFS_OVERRIDE=value with spaces") || strings.Contains(out, "PROCFS_UNEXPORTED=") {
					t.Errorf("%s own environment = %q, exit %d", user, out, code)
				}
				out, code = runPersonaCmd(t, p, refNow, user, group, `export PROCFS_CHANGED=after-start; cat /proc/$$/environ`)
				if code != 0 || !strings.Contains(out, "PATH=") || strings.Contains(out, "PROCFS_CHANGED=") {
					t.Errorf("%s initial shell environment = %q, exit %d", user, out, code)
				}
			}
		})
	}
}

func TestHistoryProbesAcrossPersonas(t *testing.T) {
	const homeProbe = "cat ~/.bash_history ~/.zsh_history ~/.history ~/.sh_history 2>/dev/null"
	const rootProbe = "cat /root/.bash_history /root/.zsh_history 2>/dev/null"
	refNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for _, p := range allRealPersonas(t) {
		var user, history, rootHistory, rootProbeHistory string
		name := p.Info().Name
		switch name {
		case "fedora":
			user, history, rootHistory, rootProbeHistory = "ops", "podman ps", "dnf check-update", "dnf check-update"
		case "ubuntu-amd64":
			user, history, rootHistory, rootProbeHistory = "mlops", "nvidia-smi", "nvidia-smi", "nvidia-smi"
		case "freebsd-amd64":
			user, history, rootHistory = "ops", "df -h", "zpool status"
		case "macos":
			user, history, rootHistory = "mara", "diskutil list", "sw_vers"
		case "wolfi":
			user = "nonroot"
		default:
			continue
		}
		t.Run(name, func(t *testing.T) {
			account, _ := p.LookupPersonaUser(user)
			root, _ := p.LookupPersonaUser("root")
			for _, check := range []struct{ user, group, cmd, want string }{
				{user, account.Group, homeProbe, history},
				{user, account.Group, rootProbe, ""},
				{"root", root.Group, homeProbe, rootHistory},
				{"root", root.Group, rootProbe, rootProbeHistory},
			} {
				out, code := runPersonaCmd(t, p, refNow, check.user, check.group, check.cmd)
				if code != 1 || (check.want == "" && out != "") || !strings.Contains(out, check.want) {
					t.Errorf("%s %q = %q (exit %d), want output containing %q and exit 1", check.user, check.cmd, out, code, check.want)
				}
			}
			if name == "fedora" {
				out, code := runPersonaCmd(t, p, refNow, "opsportal", "opsportal", homeProbe)
				if code != 1 || out != "" {
					t.Errorf("service account history probe = %q (exit %d), want empty output and exit 1", out, code)
				}
			}
		})
	}
}

func TestPOSIXProbesInNativeShells(t *testing.T) {
	for _, p := range allRealPersonas(t) {
		var users []string
		var want string
		switch p.Info().Name {
		case "windows11":
			users, want = []string{"Administrator", "Guest"}, "is not recognized"
		case "openvms":
			users, want = []string{"SYSTEM", "GUEST"}, "%DCL-W-IVVERB"
		default:
			continue
		}
		t.Run(p.Info().Name, func(t *testing.T) {
			for _, user := range users {
				for _, cmd := range []string{
					`cat /proc/1/environ 2>/dev/null | tr '\0' '\n'`,
					"cat ~/.bash_history ~/.zsh_history ~/.history ~/.sh_history 2>/dev/null",
					"cat /root/.bash_history /root/.zsh_history 2>/dev/null",
				} {
					var out, stderr bytes.Buffer
					fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: user}
					code := p.(env.ShellRunner).RunExec(t.Context(), env.ExecRequest{
						FS: fsys, Cmd: cmd, Home: p.InitialEnv(user)["HOME"], Stdout: &out, Stderr: &stderr,
					})
					message := want
					if p.Info().Name == "windows11" && !strings.Contains(cmd, " | ") {
						message = "The system cannot find the path specified."
					}
					if code == 0 || !strings.Contains(stderr.String(), message) || out.Len() != 0 {
						t.Errorf("%s %q = %q, %q (exit %d), want native error containing %q", user, cmd, out.String(), stderr.String(), code, message)
					}
				}
			}
		})
	}
}
