package solaris11

import (
	"context"
	"errors"
	"io"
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
		"/usr":             dir(),
		"/usr/bin":         dir(),
		"/usr/bin/bash":    {Mode: 0o555, Owner: "root", Group: "bin", Size: 1_234_568},
		"/usr/bin/ksh93":   {Mode: 0o555, Owner: "root", Group: "bin", Size: 1_662_208},
		"/usr/bin/sh":      {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
		"/bin":             {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "./usr/bin"},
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

func runSolarisCmd(t *testing.T, env *Env, user, group, cmdPath string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmds := env.Commands()
	fn := cmds[cmdPath]
	if fn == nil {
		t.Fatalf("command %q not registered", cmdPath)
	}
	ufs := &vfs.FS{Base: env.Base, Over: vfs.NewOverlay(nil), User: user, Group: group}
	var out, errBuf strings.Builder
	sh := shell.New(ufs, 1400, "/root", env.InitialEnv(user))
	sh.Cmds = cmds
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errBuf
	proc := &shell.Proc{
		Sh:     sh,
		Path:   cmdPath,
		Args:   append([]string{cmdPath}, args...),
		Env:    sh.Vars,
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
	}
	rc := fn(t.Context(), proc)
	return out.String(), errBuf.String(), rc
}

func TestSolaris11DiskVFSAndMounts(t *testing.T) {
	boot := time.Date(2026, 10, 18, 5, 12, 0, 0, time.UTC)
	env, err := New(syntheticNodes(), Config{
		Hostname: "fw-sparc01.example.internal",
		IPv4:     "10.10.2.9",
		BootTime: boot,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	fsys := &vfs.FS{Base: env.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	for _, p := range []string{"/dev/zvol/dsk/rpool/swap", "/dev/zvol/dsk/rpool/dump"} {
		st, err := fsys.Stat(p)
		if err != nil || st.Mode&fs.ModeDevice == 0 || st.Mode&fs.ModeCharDevice != 0 {
			t.Errorf("Stat(%s) = %v, %v; want block device", p, st.Mode, err)
		}
	}
	for _, p := range []string{"/dev/zvol/rdsk/rpool/swap", "/dev/zvol/rdsk/rpool/dump"} {
		st, err := fsys.Stat(p)
		if err != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("Stat(%s) = %v, %v; want char device", p, st.Mode, err)
		}
	}
	if st, err := fsys.Stat("/var/share"); err != nil || !st.Mode.IsDir() {
		t.Errorf("Stat(/var/share) = %v, %v; want dir", st.Mode, err)
	}
	vfstab, err := fsys.ReadFile("/etc/vfstab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/vfstab): %v", err)
	}
	for _, want := range []string{"/dev/zvol/dsk/rpool/swap", "/tmp", "tmpfs"} {
		if !strings.Contains(string(vfstab), want) {
			t.Errorf("/etc/vfstab missing %q:\n%s", want, string(vfstab))
		}
	}
	msgs, err := fsys.ReadFile("/var/adm/messages")
	if err != nil {
		t.Fatalf("ReadFile(/var/adm/messages): %v", err)
	}
	if strings.Contains(string(msgs), "x86_feature") {
		t.Errorf("SPARC /var/adm/messages still contains x86_feature:\n%s", string(msgs))
	}

	// Verify /etc/mnttab, mount, df, and zfs list agree 100%.
	mntOut, _, rc := runSolarisCmd(t, env, "root", "root", "/usr/sbin/mount")
	if rc != 0 {
		t.Fatalf("mount rc=%d", rc)
	}
	dfOut, _, rc := runSolarisCmd(t, env, "root", "root", "/usr/sbin/df", "-k")
	if rc != 0 {
		t.Fatalf("df -k rc=%d", rc)
	}
	zfsOut, _, rc := runSolarisCmd(t, env, "root", "root", "/usr/sbin/zfs", "list", "-H", "-o", "name,type,mountpoint")
	if rc != 0 {
		t.Fatalf("zfs list rc=%d", rc)
	}
	for line := range strings.Lines(zfsOut) {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) != 3 || fields[1] != "filesystem" || fields[2] == "legacy" || fields[2] == "-" {
			continue
		}
		name, mp := fields[0], fields[2]
		if !strings.Contains(mntOut, mp+" on "+name+" ") {
			t.Errorf("mount output missing ZFS dataset %s (%s):\n%s", name, mp, mntOut)
		}
		if !strings.Contains(dfOut, name) || !strings.Contains(dfOut, mp) {
			t.Errorf("df output missing ZFS dataset %s (%s):\n%s", name, mp, dfOut)
		}
	}

	// Verify df tmpfs swap size aligns with swap -s (28419200k ≈ 27.1G).
	swapOut, _, _ := runSolarisCmd(t, env, "root", "root", "/usr/sbin/swap", "-s")
	dfHOut, _, _ := runSolarisCmd(t, env, "root", "root", "/usr/sbin/df", "-h")
	if !strings.Contains(swapOut, "28419200k available") || !strings.Contains(dfOut, "28419200") || !strings.Contains(dfHOut, "27.1G") {
		t.Errorf("swap/df mismatch:\nswap=%q\ndf -k=%q\ndf -h=%q", swapOut, dfOut, dfHOut)
	}

	// Verify prtconf PCI tree path matches /devices and dmesg.
	prtOut, _, _ := runSolarisCmd(t, env, "root", "root", "/usr/sbin/prtconf")
	for _, want := range []string{"pci@400", "pci@2", "pci@0", "pci@4", "scsi@0, instance #0 (mpt_sas0)", "iport@f", "disk@w5000cca0163b2d14,0"} {
		if !strings.Contains(prtOut, want) {
			t.Errorf("prtconf missing %q:\n%s", want, prtOut)
		}
	}
}

func TestSolaris11DiskAndZpoolCommands(t *testing.T) {
	boot := time.Date(2026, 10, 18, 5, 12, 0, 0, time.UTC)
	env, err := New(syntheticNodes(), Config{
		Hostname: "fw-sparc01.example.internal",
		IPv4:     "10.10.2.9",
		BootTime: boot,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	cases := []struct {
		name     string
		user     string
		group    string
		cmd      string
		args     []string
		wantOut  string
		wantErr  string
		wantExit int
	}{
		{"zpool status -x", "root", "root", "/usr/sbin/zpool", []string{"status", "-x"}, "all pools are healthy", "", 0},
		{"zpool iostat", "root", "root", "/usr/sbin/zpool", []string{"iostat", "rpool", "2", "3"}, "rpool", "", 0},
		{"zpool iostat -v", "root", "root", "/usr/sbin/zpool", []string{"iostat", "-v"}, "c0t5000CCA0163B2D14d0s0", "", 0},
		{"zpool history", "root", "root", "/usr/sbin/zpool", []string{"history"}, "zpool create -f -B rpool c0t5000CCA0163B2D14d0s0", "", 0},
		{"zpool get", "root", "root", "/usr/sbin/zpool", []string{"get", "bootfs,health", "rpool"}, "rpool/ROOT/solaris", "", 0},
		{"zpool scrub root", "root", "root", "/usr/sbin/zpool", []string{"scrub", "rpool"}, "", "", 0},
		{"zpool scrub non-root", "jwalsh", "staff", "/usr/sbin/zpool", []string{"scrub", "rpool"}, "", "permission denied", 1},
		{"format root", "root", "root", "/usr/sbin/format", nil, "HITACHI-H109030SESUN300G-A35A cyl 46873 alt 2 hd 20 sec 625", "", 0},
		{"format non-root", "jwalsh", "staff", "/usr/sbin/format", nil, "", "permission denied", 1},
		{"iostat -En", "root", "root", "/usr/bin/iostat", []string{"-En"}, "c0t5000CCA0163B2D14d0", "", 0},
		{"iostat -en", "root", "root", "/usr/bin/iostat", []string{"-en"}, "s/w h/w trn tot device", "", 0},
		{"iostat -xnz", "root", "root", "/usr/bin/iostat", []string{"-xnz"}, "extended device statistics", "", 0},
		{"iostat default", "root", "root", "/usr/bin/iostat", nil, "sd0", "", 0},
		{"prtvtoc s2 root", "root", "root", "/usr/sbin/prtvtoc", []string{"/dev/rdsk/c0t5000CCA0163B2D14d0s2"}, "585912500", "", 0},
		{"prtvtoc s0 root", "root", "root", "/usr/sbin/prtvtoc", []string{"/dev/rdsk/c0t5000CCA0163B2D14d0s0"}, "46873 accessible cylinders", "", 0},
		{"prtvtoc non-root", "jwalsh", "staff", "/usr/sbin/prtvtoc", []string{"/dev/rdsk/c0t5000CCA0163B2D14d0s2"}, "", "Permission denied", 1},
		{"cfgadm -al", "root", "root", "/usr/sbin/cfgadm", []string{"-al"}, "c0::w5000cca0163b2d14,0", "", 0},
		{"dumpadm", "root", "root", "/usr/sbin/dumpadm", nil, "/dev/zvol/dsk/rpool/dump", "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, got := runSolarisCmd(t, env, tc.user, tc.group, tc.cmd, tc.args...)
			if got != tc.wantExit {
				t.Errorf("exit=%d want=%d stdout=%q stderr=%q", got, tc.wantExit, out, errOut)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Errorf("stdout=%q want substring %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Errorf("stderr=%q want substring %q", errOut, tc.wantErr)
			}
		})
	}

	fmtOut, _, _ := runSolarisCmd(t, env, "root", "root", "/usr/sbin/format")
	if !strings.Contains(fmtOut, "/pci@400/pci@2/pci@0/pci@4/scsi@0/iport@f/disk@w5000cca0163b2d14,0") {
		t.Errorf("format missing /pci path:\n%s", fmtOut)
	}
}

func TestSolaris11LoginBannerAndDynamicIdentity(t *testing.T) {
	nodes := syntheticNodes()
	nodes["/usr"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512}
	nodes["/usr/bin"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512}
	nodes["/usr/bin/whoami"] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "bin", Size: 64}
	e, err := New(nodes, Config{
		Hostname: "sparky-t4",
		IPv4:     "10.55.8.14",
		BootTime: time.Date(2026, 10, 18, 5, 12, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	const stockMOTD = "Oracle Corporation\tSunOS 5.11\t11.2\tJune 2014\n"
	if e.MOTD != stockMOTD {
		t.Errorf("MOTD = %q, want %q", e.MOTD, stockMOTD)
	}
	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	gotMOTD, err := rootFS.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != stockMOTD {
		t.Errorf("/etc/motd = %q, %v", string(gotMOTD), err)
	}

	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	wantBanner := "Last login: Sat Dec  5 10:30:00 2026 from 10.55.8.2\n" + stockMOTD
	if got := e.LoginBanner(now); got != wantBanner {
		t.Errorf("LoginBanner = %q, want %q", got, wantBanner)
	}

	// Provision a dynamic user into live overlay /etc/passwd and /etc/group.
	origPasswd, err := rootFS.ReadFile("/etc/passwd")
	if err != nil {
		t.Fatalf("ReadFile(/etc/passwd): %v", err)
	}
	if err := rootFS.WriteFile("/etc/passwd", append(origPasswd, []byte("claude:x:1051:1051:Claude:/export/home/claude:/usr/bin/bash\n")...), 0o644, false); err != nil {
		t.Fatalf("WriteFile(/etc/passwd): %v", err)
	}
	origGroup, err := rootFS.ReadFile("/etc/group")
	if err != nil {
		t.Fatalf("ReadFile(/etc/group): %v", err)
	}
	if err := rootFS.WriteFile("/etc/group", append(origGroup, []byte("claude::1051:\n")...), 0o644, false); err != nil {
		t.Fatalf("WriteFile(/etc/group): %v", err)
	}
	claudeFS := &vfs.FS{Base: e.Base, Over: over, User: "claude", Group: "claude"}
	if err := rootFS.Mkdir("/export/home/claude", 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := rootFS.Chown("/export/home/claude", "claude", "claude"); err != nil {
		t.Fatalf("Chown home: %v", err)
	}
	if err := claudeFS.WriteFile("/export/home/claude/note.txt", []byte("hello\n"), 0o644, false); err != nil {
		t.Fatalf("WriteFile note: %v", err)
	}

	var tty shell.TTY
	runCmd := func(fsys *vfs.FS, cmdPath string, args ...string) (string, string, int) {
		t.Helper()
		sh := shell.New(fsys, 1400, "/", e.InitialEnv(fsys.User))
		sh.TTY = tty
		sh.Cmds = e.Commands()
		fn := sh.Cmds[cmdPath]
		if fn == nil {
			t.Fatalf("missing command %s", cmdPath)
		}
		var outBuf, errBuf strings.Builder
		p := &shell.Proc{
			Sh:     sh,
			Args:   append([]string{cmdPath}, args...),
			Path:   cmdPath,
			Stdin:  strings.NewReader(""),
			Stdout: &outBuf,
			Stderr: &errBuf,
			Env:    sh.Vars,
			PID:    1401,
		}
		rc := fn(t.Context(), p)
		return outBuf.String(), errBuf.String(), rc
	}

	// 1. prstat -a aggregates actual process counts including dynamic user.
	out, errOut, rc := runCmd(claudeFS, "/usr/bin/prstat", "-a", "1", "1")
	if rc != 0 || errOut != "" {
		t.Fatalf("prstat -a rc=%d err=%q", rc, errOut)
	}
	if !strings.Contains(out, "     2 claude") {
		t.Errorf("prstat -a missing dynamic user aggregation (expected 2 claude):\n%s", out)
	}
	if !strings.Contains(out, "dladm") || !strings.Contains(out, "netadm") {
		t.Errorf("prstat -a missing system users:\n%s", out)
	}

	// 2. su to dynamic user resolves live /etc/passwd.
	out, errOut, rc = runCmd(rootFS, "/usr/bin/su", "-", "claude", "-c", "whoami; pwd")
	if rc != 0 || errOut != "" || out != "claude\n/export/home/claude\n" {
		t.Errorf("su - claude => rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 3. stat resolves numeric UID/GID from live /etc/passwd and /etc/group.
	out, errOut, rc = runCmd(rootFS, "/usr/bin/stat", "-c", "%u:%g:%U:%G", "/export/home/claude/note.txt")
	if rc != 0 || errOut != "" || out != "1051:1051:claude:claude\n" {
		t.Errorf("stat -c => rc=%d out=%q err=%q", rc, out, errOut)
	}
	out, errOut, rc = runCmd(rootFS, "/usr/bin/stat", "/export/home/claude/note.txt")
	if rc != 0 || errOut != "" || !strings.Contains(out, "Uid: ( 1051/  claude)") || !strings.Contains(out, "Gid: ( 1051/  claude)") {
		t.Errorf("stat default => rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 4. ls -n resolves numeric UID/GID from live /etc/passwd and /etc/group.
	out, errOut, rc = runCmd(rootFS, "/usr/bin/ls", "-n", "/export/home/claude/note.txt")
	if rc != 0 || errOut != "" || !strings.Contains(out, "1051     1051") {
		t.Errorf("ls -n => rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 5. who and last use SubnetJumpIP derived from Config.IPv4. utmp
	// records only pty sessions, so who sees an interactive login but not a
	// non-interactive exec.
	if out, _, rc = runCmd(claudeFS, "/usr/bin/who"); rc != 0 || out != "" {
		t.Errorf("non-interactive who => rc=%d out=%q, want empty", rc, out)
	}
	for _, tc := range []struct {
		tty  shell.TTY
		path string
	}{
		{nopTTY{}, "/usr/bin/who"},
		{nil, "/usr/bin/last"},
	} {
		tty = tc.tty
		out, errOut, rc = runCmd(claudeFS, tc.path)
		if rc != 0 || errOut != "" || !strings.Contains(out, "10.55.8.2") || !strings.Contains(out, "claude") {
			t.Errorf("%s => rc=%d out=%q err=%q, want claude and 10.55.8.2", tc.path, rc, out, errOut)
		}
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}
