package linuxcmd

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestShell(t *testing.T, extra map[string]*vfs.Node, cmds map[string]shell.Command, user string) (*shell.Shell, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":                       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/bin":                    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":                    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/sbin":               {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/etc":                    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/proc":                   {Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root"},
		"/proc/sys":               {Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root"},
		"/proc/sys/kernel":        {Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root"},
		"/proc/sys/kernel/ostype": {Mode: 0o444, Owner: "root", Group: "root", Data: []byte("Linux\n"), Size: 6},
		"/proc/modules":           {Mode: 0o444, Owner: "root", Group: "root", Data: []byte("ext4 1024000 1 - Live 0x0\n"), Size: 26},
		"/proc/swaps":             {Mode: 0o444, Owner: "root", Group: "root", Data: []byte("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile                               file\t\t2097148\t\t0\t\t-2\n"), Size: 112},
		"/tmp":                    {Mode: fs.ModeDir | 0o777, Owner: "root", Group: "root"},
		"/tmp/hello.txt":          {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("hello world\n"), Size: 12},
	}
	for p, n := range extra {
		nodes[p] = n
	}
	for p := range cmds {
		nodes[p] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 64}
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("vfs.NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user, Group: user}
	sh := shell.New(fsys, 1000, "/tmp", map[string]string{"PATH": "/usr/sbin:/usr/bin:/bin"})
	var out, errOut bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr, sh.Cmds = strings.NewReader(""), &out, &errOut, cmds
	return sh, &out, &errOut
}

func TestStorageCommands(t *testing.T) {
	mounts := []MountInfo{
		{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4", Options: "rw,relatime", SizeKB: 20_000_000, UsedKB: 5_000_000, AvailKB: 14_000_000},
		{Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs", Options: "rw,nosuid", SizeKB: 1_000_000, UsedKB: 100, AvailKB: 999_900},
	}
	devs := []DiskDevice{
		{Name: "sda", DevPath: "/dev/sda", Type: "disk", IsDisk: true, SizeBytes: 20 << 30, SizeHuman: "20G", FdiskSize: "20 GiB", Sectors: 41943040, SectorSize: 512, Major: 8, Minor: 0},
		{Name: "sda1", DevPath: "/dev/sda1", Parent: "sda", Type: "part", FSType: "ext4", Mountpoint: "/", UUID: "1111-2222", SizeBytes: 20 << 30, SizeHuman: "20G", StartSector: 2048, EndSector: 41943039, Sectors: 41940992, Major: 8, Minor: 1},
	}
	procMounts := FormatProcMounts(mounts)
	cmds := map[string]shell.Command{
		"/usr/bin/df":      func(_ context.Context, p *shell.Proc) int { return RunDf(p, mounts) },
		"/usr/bin/mount":   func(_ context.Context, p *shell.Proc) int { return RunMount(p, mounts) },
		"/usr/bin/umount":  func(_ context.Context, p *shell.Proc) int { return RunUmount(p, nil) },
		"/usr/bin/lsblk":   func(_ context.Context, p *shell.Proc) int { return RunLsblk(p, devs) },
		"/usr/sbin/fdisk":  func(_ context.Context, p *shell.Proc) int { return RunFdisk(p, devs) },
		"/usr/sbin/blkid":  func(_ context.Context, p *shell.Proc) int { return RunBlkid(p, devs) },
		"/usr/bin/findmnt": func(_ context.Context, p *shell.Proc) int { return RunFindmnt(p, mounts) },
		"/usr/sbin/swapon": func(_ context.Context, p *shell.Proc) int { return RunSwapon(p) },
		"/usr/bin/lsusb": func(_ context.Context, p *shell.Proc) int {
			return RunLsusb(p, []string{"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub"})
		},
	}
	extra := map[string]*vfs.Node{
		"/proc/mounts": {Mode: 0o444, Owner: "root", Group: "root", Data: []byte(procMounts), Size: int64(len(procMounts))},
	}
	sh, out, errOut := newTestShell(t, extra, cmds, "root")
	for _, tc := range []struct {
		cmd    string
		wantRC int
		want   string
	}{
		{"df -h", 0, "/dev/sda1"},
		{"mount", 0, "/dev/sda1 on / type ext4"},
		{"umount /", 32, ""},
		{"umount /nonexistent", 32, ""},
		{"lsblk", 0, "sda1"},
		{"fdisk -l", 0, "/dev/sda"},
		{"blkid", 0, "1111-2222"},
		{"findmnt", 0, "/dev/sda1"},
		{"swapon --show", 0, "/swapfile"},
		{"lsusb", 0, "Linux Foundation"},
	} {
		out.Reset()
		errOut.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC || (tc.want != "" && !strings.Contains(out.String(), tc.want)) {
			t.Errorf("%q => rc=%d (want %d) out=%q err=%q", tc.cmd, rc, tc.wantRC, out.String(), errOut.String())
		}
	}
}

func TestSystemdFirewallKernelAndMisc(t *testing.T) {
	units := []Unit{
		{Name: "sshd.service", Load: "loaded", Active: "active", Sub: "running", Description: "OpenSSH server", MainPID: 400, Since: time.Now().Add(-time.Hour)},
	}
	cmds := map[string]shell.Command{
		"/usr/bin/systemctl":           func(ctx context.Context, p *shell.Proc) int { return RunSystemctl(ctx, p, "testbox", units) },
		"/usr/bin/hostnamectl":         NewHostnamectlCmd(HostIdentity{Hostname: "testbox", OSPrettyName: "Test Linux", Kernel: "6.12.0", Arch: "x86_64"}),
		"/usr/bin/timedatectl":         NewTimedatectlCmd(time.UTC),
		"/usr/bin/loginctl":            CmdLoginctl,
		"/usr/bin/python3":             NewPython3Cmd("3.13.2"),
		"/usr/bin/perl":                NewPerlCmd("5.40.1"),
		"/usr/sbin/iptables":           CmdIptables,
		"/usr/sbin/iptables-save":      CmdIptablesSave,
		"/usr/sbin/nft":                CmdNft,
		"/usr/sbin/ufw":                CmdUfw,
		"/usr/sbin/sysctl":             CmdSysctl,
		"/usr/sbin/lsmod":              CmdLsmod,
		"/usr/sbin/modprobe":           CmdModprobe,
		"/usr/bin/ls":                  CmdLs,
		"/usr/bin/stat":                Stat("9.4"),
		"/usr/bin/which":               CmdWhich,
		"/usr/bin/systemd-detect-virt": CmdSystemdDetectVirt,
		"/usr/bin/lsattr":              CmdLsattr,
	}
	sh, out, errOut := newTestShell(t, nil, cmds, "root")
	for _, tc := range []struct {
		cmd    string
		wantRC int
		want   string
	}{
		{"systemctl is-active sshd", 0, "active"},
		{"systemctl status sshd", 0, "OpenSSH server"},
		{"hostnamectl", 0, "testbox"},
		{"timedatectl", 0, "UTC"},
		{"python3 --version", 0, "Python 3.13.2"},
		{"perl -v", 0, "5.40.1"},
		{"iptables -L", 0, "Chain INPUT"},
		{"iptables-save", 0, "*filter"},
		{"nft list ruleset", 0, ""},
		{"ufw status", 0, "Status:"},
		{"sysctl kernel.ostype", 0, "kernel.ostype = Linux"},
		{"lsmod", 0, "ext4"},
		{"modprobe ext4", 0, ""},
		{"ls -la /tmp/hello.txt", 0, "hello.txt"},
		{"stat /tmp/hello.txt", 0, "Size: 12"},
		{"which ls", 0, "/usr/bin/ls"},
		{"systemd-detect-virt", 1, "none"},
		{"lsattr /tmp/hello.txt", 0, "hello.txt"},
	} {
		out.Reset()
		errOut.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC || (tc.want != "" && !strings.Contains(out.String(), tc.want)) {
			t.Errorf("%q => rc=%d (want %d) out=%q err=%q", tc.cmd, rc, tc.wantRC, out.String(), errOut.String())
		}
	}
}
