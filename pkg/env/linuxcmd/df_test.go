package linuxcmd

import (
	"context"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// TestDfMatchesCoreutils compares df with what coreutils 9 printed for the
// same file systems on two machines, Fedora 44 and CachyOS.
func TestDfMatchesCoreutils(t *testing.T) {
	fedora := []MountInfo{
		{Device: "/dev/mapper/fedora-root", Mountpoint: "/", FSType: "xfs", SizeKB: 539615240, UsedKB: 420163488, AvailKB: 119451752},
		{Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs", SizeKB: 4096, AvailKB: 4096},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts"},
		{Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs", SizeKB: 52458676, UsedKB: 2680, AvailKB: 52455996},
		{Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs", SizeKB: 131146688, UsedKB: 9158720, AvailKB: 121987968},
		{Device: "none", Mountpoint: "/run/credentials/scan-tunnel.service", FSType: "tmpfs", SizeKB: 1024, UsedKB: 4, AvailKB: 1020},
	}
	cachy := []MountInfo{
		{Device: "/dev/nvme2n1p2", Mountpoint: "/", FSType: "btrfs", SizeKB: 996008244, UsedKB: 512346812, AvailKB: 320557668},
		{Device: "efivarfs", Mountpoint: "/sys/firmware/efi/efivars", FSType: "efivarfs", SizeKB: 128, UsedKB: 66, AvailKB: 58},
		{Device: "fast", Mountpoint: "/data", FSType: "zfs", SizeKB: 3283567104, UsedKB: 7551360, AvailKB: 3276015744},
	}
	redhat6 := []MountInfo{
		{Device: "/dev/mapper/vg_livecd-lv_root", Mountpoint: "/", FSType: "ext4", SizeKB: 16070076, UsedKB: 1713384, AvailKB: 13540352},
		{Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs", SizeKB: 1961428, AvailKB: 1961428},
	}
	var mounts []MountInfo
	old := false
	sh, out, errs := newTestShell(t, nil, map[string]shell.Command{"/usr/bin/df": func(_ context.Context, p *shell.Proc) int {
		if old {
			return RunDf84(p, mounts)
		}
		return RunDf(p, mounts)
	}}, "root")
	for _, tc := range []struct {
		cmd    string
		mounts []MountInfo
		want   string
		old    bool
	}{
		{cmd: "df -h", mounts: fedora, want: "Filesystem               Size  Used Avail Use% Mounted on\n" +
			"/dev/mapper/fedora-root  515G  401G  114G  78% /\n" +
			"devtmpfs                 4.0M     0  4.0M   0% /dev\n" +
			"tmpfs                     51G  2.7M   51G   1% /run\n" +
			"tmpfs                    126G  8.8G  117G   7% /tmp\n" +
			"none                     1.0M  4.0K 1020K   1% /run/credentials/scan-tunnel.service\n"},
		{cmd: "df", mounts: fedora[:2], want: "Filesystem              1K-blocks      Used Available Use% Mounted on\n" +
			"/dev/mapper/fedora-root 539615240 420163488 119451752  78% /\n" +
			"devtmpfs                     4096         0      4096   0% /dev\n"},
		{cmd: "df -P /", mounts: fedora, want: "Filesystem              1024-blocks      Used Available Capacity Mounted on\n" +
			"/dev/mapper/fedora-root   539615240 420163488 119451752      78% /\n"},
		{cmd: "df -T / /tmp", mounts: fedora, want: "Filesystem              Type  1K-blocks      Used Available Use% Mounted on\n" +
			"/dev/mapper/fedora-root xfs   539615240 420163488 119451752  78% /\n" +
			"tmpfs                   tmpfs 131146688   9158720 121987968   7% /tmp\n"},
		{cmd: "df -m /", mounts: fedora, want: "Filesystem              1M-blocks   Used Available Use% Mounted on\n" +
			"/dev/mapper/fedora-root    526969 410316    116653  78% /\n"},
		{cmd: "df --total -h / /tmp", mounts: fedora, want: "Filesystem               Size  Used Avail Use% Mounted on\n" +
			"/dev/mapper/fedora-root  515G  401G  114G  78% /\n" +
			"tmpfs                    126G  8.8G  117G   7% /tmp\n" +
			"total                    640G  410G  231G  65% -\n"},
		{cmd: "df --output=source,pcent /", mounts: fedora, want: "Filesystem              Use%\n/dev/mapper/fedora-root  78%\n"},
		{cmd: "df -a -t devpts", mounts: fedora, want: "Filesystem     1K-blocks  Used Available Use% Mounted on\ndevpts                 0     0         0    - /dev/pts\n"},
		{cmd: "df -BG /", mounts: fedora, want: "Filesystem              1G-blocks  Used Available Use% Mounted on\n" +
			"/dev/mapper/fedora-root      515G  401G      114G  78% /\n"},
		{cmd: "df -H /", mounts: fedora, want: "Filesystem               Size  Used Avail Use% Mounted on\n" +
			"/dev/mapper/fedora-root  553G  431G  123G  78% /\n"},
		{cmd: "df -hT", mounts: cachy, want: "Filesystem     Type      Size  Used Avail Use% Mounted on\n" +
			"/dev/nvme2n1p2 btrfs     950G  489G  306G  62% /\n" +
			"efivarfs       efivarfs  128K   66K   58K  54% /sys/firmware/efi/efivars\n" +
			"fast           zfs       3.1T  7.3G  3.1T   1% /data\n"},
		{cmd: "df -i /", mounts: cachy, want: "Filesystem     Inodes IUsed IFree IUse% Mounted on\n/dev/nvme2n1p2      0     0     0     - /\n"},
		{cmd: "df -B1 /", mounts: cachy, want: "Filesystem         1B-blocks         Used    Available Use% Mounted on\n" +
			"/dev/nvme2n1p2 1019912441856 524643135488 328251052032  62% /\n"},
		{cmd: "df -q", mounts: fedora, want: "df: invalid option -- 'q'\nTry 'df --help' for more information.\n"},
		{cmd: "df --foo", mounts: fedora, want: "df: unrecognized option '--foo'\nTry 'df --help' for more information.\n"},
		{cmd: "df /nope", mounts: fedora, want: "df: /nope: No such file or directory\n"},
		{cmd: "df -h", mounts: redhat6, old: true, want: "Filesystem            Size  Used Avail Use% Mounted on\n" +
			"/dev/mapper/vg_livecd-lv_root\n" +
			"                       16G  1.7G   13G  12% /\n" +
			"tmpfs                 1.9G     0  1.9G   0% /dev/shm\n"},
		{cmd: "df", mounts: redhat6[1:], old: true, want: "Filesystem           1K-blocks      Used Available Use% Mounted on\n" +
			"tmpfs                  1961428         0   1961428   0% /dev/shm\n"},
		{cmd: "df -P -t tmpfs", mounts: redhat6, old: true, want: "Filesystem         1024-blocks      Used Available Capacity Mounted on\n" +
			"tmpfs                  1961428         0   1961428       0% /dev/shm\n"},
	} {
		mounts, old = tc.mounts, tc.old
		out.Reset()
		errs.Reset()
		sh.RunCommand(t.Context(), tc.cmd)
		if got := out.String() + errs.String(); got != tc.want {
			t.Errorf("%s:\n got:\n%s\nwant:\n%s", tc.cmd, got, tc.want)
		}
	}
}
