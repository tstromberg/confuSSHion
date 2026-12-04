package solaris11

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func syntheticNodes() map[string]*vfs.Node {
	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512} }
	file := func(body string, mode fs.FileMode) *vfs.Node {
		b := []byte(body)
		return &vfs.Node{Mode: mode, Owner: "root", Group: "sys", Data: b, Size: int64(len(b))}
	}
	return map[string]*vfs.Node{
		"/":                dir(),
		"/reconfigure":     file("", 0o644),
		"/etc":             dir(),
		"/etc/inet":        dir(),
		"/etc/ftpd":        dir(),
		"/etc/ssh":         dir(),
		"/etc/user_attr.d": dir(),
		"/etc/user_attr.d/system%2Finstall%2Fauto-install": file("aiuser::::type=role\n", 0o444),
		"/etc/passwd": file(
			"root:x:0:0:Super-User:/root:/usr/bin/bash\n"+
				"jack:x:65432:10:Default User:/jack:/usr/bin/bash\n"+
				"aiuser:x:61:61:AI User:/:\n",
			0o644,
		),
		"/etc/shadow": file(
			"root:$5$orig$hash:6445::::::\n"+
				"jack:9Nd/cwBcNWFZg:16245::::::\n"+
				"aiuser:*LK*:16245::::::\n",
			0o400,
		),
		"/etc/group": file(
			"root::0:\nstaff::10:\naiuser::61:\n",
			0o644,
		),
		"/etc/ftpd/ftpusers":   file("root\naiuser\n", 0o644),
		"/etc/ssh/sshd_config": file("Port 22\nPermitRootLogin no\n", 0o644),
		"/dev":                 dir(),
		"/dev/null":            {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "../devices/pseudo/mm@0:null"},
		"/dev/kstat":           {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "../devices/pseudo/kstat@0:kstat"},
		"/devices":             dir(),
		"/devices/pseudo":      dir(),
	}
}

func TestNewSynthetic(t *testing.T) {
	boot := time.Date(2026, 10, 18, 5, 12, 0, 0, time.UTC)
	env, err := New(syntheticNodes(), Config{
		Hostname: "fw-sparc01.example.internal",
		IPv4:     "10.10.2.9",
		BootTime: boot,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if env.Config.Hostname != "fw-sparc01" || env.Config.Domain != "example.internal" {
		t.Errorf("host/domain = %q / %q", env.Config.Hostname, env.Config.Domain)
	}
	if env.SSHBanner != "SSH-2.0-Sun_SSH_2.2" {
		t.Errorf("SSHBanner = %q", env.SSHBanner)
	}

	fsys := &vfs.FS{Base: env.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	// Installer leftovers removed.
	for _, p := range []string{"/reconfigure", "/etc/user_attr.d/system%2Finstall%2Fauto-install"} {
		if _, err := fsys.Lstat(p); !errors.Is(err, vfs.ErrNotExist) {
			t.Errorf("Lstat(%s) = %v, want ErrNotExist", p, err)
		}
	}

	// Accounts patched.
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/ftpd/ftpusers"} {
		data, err := fsys.ReadFile(p)
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", p, err)
		}
		text := string(data)
		if strings.Contains(text, "jack") || strings.Contains(text, "aiuser") {
			t.Errorf("%s still contains installer account:\n%s", p, text)
		}
	}
	if _, ok := env.LookupUser("jwalsh"); !ok {
		t.Errorf("LookupUser(jwalsh) = false, want true")
	}

	// Device nodes materialized and usable.
	for _, p := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/tty", "/dev/kstat", "/dev/pts/0", "/dev/fd/0"} {
		n, err := fsys.Stat(p)
		if err != nil {
			t.Errorf("Stat(%s) error = %v", p, err)
			continue
		}
		if n.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("%s mode = %v, want char device", p, n.Mode)
		}
	}
	if err := fsys.WriteFile("/dev/null", []byte("discard me"), 0o666, false); err != nil {
		t.Errorf("WriteFile(/dev/null) error = %v", err)
	}

	// Host identity and signs of use.
	hosts, err := fsys.ReadFile("/etc/hosts")
	if err != nil || !strings.Contains(string(hosts), "10.10.2.9\tfw-sparc01.example.internal fw-sparc01 loghost") {
		t.Errorf("/etc/hosts = %q, %v", hosts, err)
	}
	sshd, err := fsys.ReadFile("/etc/ssh/sshd_config")
	if err != nil || !strings.Contains(string(sshd), "PermitRootLogin yes") {
		t.Errorf("/etc/ssh/sshd_config = %q, %v", sshd, err)
	}
	for _, p := range []string{
		"/etc/nodename",
		"/etc/resolv.conf",
		"/etc/mnttab",
		"/etc/zones/index",
		"/root/.bash_history",
		"/export/home/jwalsh/firewall-notes.txt",
		"/var/adm/messages",
		"/var/log/authlog",
		"/var/spool/cron/crontabs/root",
		"/proc/1",
		"/proc/519",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("Stat(%s) error = %v", p, err)
		}
	}

	// Prompt and InitialEnv.
	if got := env.Prompt("root", "/root"); got != "root@fw-sparc01:~# " {
		t.Errorf("Prompt(root, /root) = %q", got)
	}
	if got := env.Prompt("jwalsh", "/export/home/jwalsh/scripts"); got != "jwalsh@fw-sparc01:~/scripts$ " {
		t.Errorf("Prompt(jwalsh) = %q", got)
	}
	initEnv := env.InitialEnv("root")
	if initEnv["SHELL"] != "/usr/bin/bash" || initEnv["HOME"] != "/root" {
		t.Errorf("InitialEnv(root) = %+v", initEnv)
	}
}

func TestSolaris11BaseImage(t *testing.T) {
	table := os.Getenv("CONFUSSHION_BASE")
	if table == "" {
		t.Skip("CONFUSSHION_BASE is not set")
	}
	tree, err := mount.Load(table)
	if err != nil {
		t.Fatalf("mount.Load() error = %v", err)
	}
	defer tree.Close() //nolint:errcheck // read only

	env, err := New(tree.Nodes, Config{Hostname: "sun-t4-01"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	fsys := &vfs.FS{Base: env.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	// Every /dev symlink pointing into /devices must now resolve cleanly.
	var broken []string
	for p, n := range tree.Nodes {
		if strings.HasPrefix(p, "/dev/") && n.Mode&fs.ModeSymlink != 0 && strings.Contains(n.Target, "devices/") {
			if _, err := fsys.Stat(p); err != nil {
				broken = append(broken, p+" -> "+n.Target+": "+err.Error())
			}
		}
	}
	if len(broken) > 0 {
		t.Errorf("%d broken /dev symlinks, first: %s", len(broken), broken[0])
	}

	// Verify installer accounts are gone from all real files.
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/ftpd/ftpusers"} {
		data, err := fsys.ReadFile(p)
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", p, err)
		}
		if strings.Contains(string(data), "jack") || strings.Contains(string(data), "aiuser") {
			t.Errorf("%s still contains jack or aiuser", p)
		}
	}

	// Verify /dev/null works for non-root users too.
	userFS := &vfs.FS{Base: env.Base, Over: vfs.NewOverlay(nil), User: "jwalsh", Group: "staff"}
	if err := userFS.WriteFile("/dev/null", []byte("hi"), 0o666, false); err != nil {
		t.Errorf("jwalsh WriteFile(/dev/null) error = %v", err)
	}

	// End-to-end check: run Solaris 11.2's real /root/.profile and /root/.bashrc in bash.
	sh := shell.New(fsys, 1200, "/root", env.InitialEnv("root"))
	var out, errs strings.Builder
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
	sh.Cmds = map[string]shell.Command{
		"/usr/bin/bash":          shell.Bash,
		"/usr/bin/sparcv7/ksh93": shell.Sh,
	}
	sh.Unknown = func(context.Context, *shell.Proc) int { return 0 }
	status := sh.RunCommand(t.Context(), `. /root/.profile; . /root/.bashrc; [[ -c /dev/null && -f /etc/release ]] && echo "$PATH|$PS1"`)
	if status != 0 || errs.Len() > 0 {
		t.Errorf("startup status=%d stderr=%q", status, errs.String())
	}
	if !strings.Contains(out.String(), `/usr/bin:/usr/sbin|\u@\h:\w\$ `) {
		t.Errorf("startup stdout = %q", out.String())
	}
}

func TestExecDelayRangesAndCancel(t *testing.T) {
	if d := execDelayDuration("/usr/bin/curl"); d != 0 {
		t.Errorf("curl delay = %v, want 0", d)
	}
	for range 20 {
		if d := execDelayDuration("/usr/bin/ls"); d < 12*time.Millisecond || d > 55*time.Millisecond {
			t.Errorf("ls delay = %v, want [12ms, 55ms]", d)
		}
		if d := execDelayDuration("/usr/bin/prstat"); d < 45*time.Millisecond || d > 165*time.Millisecond {
			t.Errorf("prstat delay = %v, want [45ms, 165ms]", d)
		}
		if d := loginDelayDuration(true); d < 180*time.Millisecond || d > 480*time.Millisecond {
			t.Errorf("interactive login delay = %v, want [180ms, 480ms]", d)
		}
		if d := loginDelayDuration(false); d < 60*time.Millisecond || d > 180*time.Millisecond {
			t.Errorf("exec login delay = %v, want [60ms, 180ms]", d)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := time.Now()
	ExecDelay(ctx, "/usr/bin/prstat")
	LoginDelay(ctx, true)
	if time.Since(start) > 25*time.Millisecond {
		t.Errorf("cancelled delay did not return promptly")
	}
}
