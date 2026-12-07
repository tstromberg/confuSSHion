package debianamd64_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runAs(t *testing.T, e *debianamd64.Env, user, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	over := vfs.NewOverlay(nil)
	usr, _ := e.LookupPersonaUser(user)
	if usr.Name == "" {
		usr.Name, usr.Group, usr.Home = user, user, "/home/"+user
	}
	fsys := &vfs.FS{Base: e.Base, Over: over, User: usr.Name, Group: usr.Group}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, usr.Home, e.InitialEnv(usr.Name))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Bash = e.Bash()
	code = sh.RunCommand(t.Context(), cmd)
	return outBuf.String(), errBuf.String(), code
}

func TestGandalfAuditCommands(t *testing.T) {
	e, err := debianamd64.New(nil, debianamd64.Config{})
	if err != nil {
		t.Fatalf("debianamd64.New: %v", err)
	}
	if e.Info().Hostname != "gandalf" || e.Info().Name != "debian-amd64" {
		t.Fatalf("unexpected Info: %+v", e.Info())
	}
	if got := e.Prompt("ops", "/home/ops"); got != "ops@gandalf:~$ " {
		t.Errorf("Prompt = %q, want %q", got, "ops@gandalf:~$ ")
	}
	if got := e.Prompt("root", "/root"); got != "root@gandalf:~# " {
		t.Errorf("root Prompt = %q, want %q", got, "root@gandalf:~# ")
	}
	if got := e.Info().SSHBanner; got != "SSH-2.0-OpenSSH_10.6p2 Debian-1" {
		t.Errorf("SSHBanner = %q", got)
	}

	cases := []struct {
		name     string
		user     string
		cmd      string
		wantCode int
		wantOut  []string
		wantErr  []string
	}{
		{
			name: "uname -a", user: "ops", cmd: "uname -a",
			wantOut: []string{"Linux gandalf 7.2.12+deb14-amd64 #1 SMP PREEMPT_DYNAMIC Debian 7.2.12-1 (2026-10-22) x86_64 GNU/Linux"},
		},
		{
			name: "uname -p and -i", user: "ops", cmd: "uname -p; uname -i",
			wantOut: []string{"unknown\nunknown\n"},
		},
		{
			name: "os-release and debian_version", user: "ops", cmd: "cat /etc/os-release /etc/debian_version",
			wantOut: []string{`PRETTY_NAME="Debian GNU/Linux forky/sid"`, "VERSION_CODENAME=forky", "ID=debian", "forky/sid"},
		},
		{
			name: "hostnamectl", user: "ops", cmd: "hostnamectl",
			wantOut: []string{
				"Static hostname: gandalf",
				"Operating System: Debian GNU/Linux forky/sid",
				"Kernel: Linux 7.2.12+deb14-amd64",
				"Hardware Vendor: ASUSTeK COMPUTER INC.",
				"Hardware Model: ROG ZENITH EXTREME",
				"Hardware SKU: SKU",
				"Hardware Version: System Version",
				"Firmware Version: 1901",
				"Firmware Date: Fri 2019-05-10",
				"Firmware Age: 7y 6month 4w 1d",
			},
		},
		{
			name: "uptime versions and pretty", user: "ops", cmd: "uptime -V && uptime -p",
			wantOut: []string{"uptime from procps-ng 4.0.7", "up 1 week, 2 days, 20 hours"},
		},
		{
			name: "free -V and free -m", user: "ops", cmd: "free -V && free -m",
			wantOut: []string{"free from procps-ng 4.0.7", "128685", "65960", "39200", "3212", "20700", "62724", "976", "54", "922"},
		},
		{
			name: "free -h", user: "ops", cmd: "free -h",
			wantOut: []string{"125Gi", "64Gi", "38Gi", "20Gi", "61Gi", "976Mi"},
		},
		{
			name: "nproc and cpuinfo count", user: "ops", cmd: "nproc && grep -c ^processor /proc/cpuinfo",
			wantOut: []string{"32\n32\n"},
		},
		{
			name: "lscpu", user: "ops", cmd: "lscpu",
			wantOut: []string{
				"AMD Ryzen Threadripper 1950X 16-Core Processor",
				"CPU(s):", "32",
				"Virtualization:", "AMD-V",
				"L1d cache:", "512 KiB (16 instances)",
				"L3 cache:", "32 MiB (4 instances)",
			},
		},
		{
			name: "lspci VGA and NVMe", user: "ops", cmd: "lspci -nn",
			wantOut: []string{
				"41:00.0 VGA compatible controller [0300]: NVIDIA Corporation GM204 [GeForce GTX 970] [10de:13c2]",
				"07:00.0 Non-Volatile memory controller [0108]: Sandisk Corp WD Black SN850X NVMe SSD [15b7:5030]",
				"08:00.0 Ethernet controller [0200]: Intel Corporation Ethernet Controller 10-Gigabit X540-AT2 [8086:1528]",
			},
		},
		{
			name: "lspci slot filter", user: "ops", cmd: "lspci -s 41:00.0 -k",
			wantOut: []string{"GeForce GTX 970", "Kernel driver in use: nouveau"},
		},
		{
			name: "nvidia-smi absent on nouveau host", user: "ops", cmd: "nvidia-smi",
			wantCode: 127,
			wantErr:  []string{"nvidia-smi"},
		},
		{
			name: "lsusb", user: "ops", cmd: "lsusb",
			wantOut: []string{"0b05:1867 ASUSTek Computer, Inc. AURA Custom Human interface"},
		},
		{
			name: "dmidecode denied for non-root", user: "ops", cmd: "/usr/sbin/dmidecode -t system",
			wantCode: 1,
			wantErr:  []string{"Permission denied"},
		},
		{
			name: "doas dmidecode multi-type", user: "ops", cmd: "doas -n /usr/sbin/dmidecode -t bios -t system -t baseboard",
			wantOut: []string{
				"# dmidecode 3.7",
				"SMBIOS 3.0.0 present.",
				"Platform Firmware Information",
				"Vendor: American Megatrends Inc.",
				"Version: 1901",
				"System Information",
				"Product Name: System Product Name",
				"Base Board Information",
				"Manufacturer: ASUSTeK COMPUTER INC.",
				"Product Name: ROG ZENITH EXTREME",
			},
		},
		{
			name: "doas dmidecode string", user: "ops", cmd: "doas -n /usr/sbin/dmidecode -s system-uuid",
			wantOut: []string{"317348c0-79fe-11e7-82cc-107b4491394e"},
		},
		{
			name: "doas invalid option", user: "ops", cmd: "doas -v",
			wantCode: 1,
			wantErr:  []string{"doas: invalid option -- 'v'", "usage: doas [-Lns] [-C config] [-u user] command [args]"},
		},
		{
			name: "doas denied for deploy", user: "deploy", cmd: "doas -n id",
			wantCode: 1,
			wantErr:  []string{"doas: Authorization required"},
		},
		{
			name: "sudo -V", user: "ops", cmd: "sudo -V",
			wantOut: []string{"Sudo version 1.9.17p2"},
		},
		{
			name: "lsblk and df", user: "ops", cmd: "lsblk && df -h",
			wantOut: []string{"nvme0n1p2", "93.1G", "3.5T", "/srv", "/backup/rsync/galadriel", "25.5T", "zfs_member"},
		},
		{
			name: "doas blkid fdisk swapon", user: "ops", cmd: "doas -n /usr/sbin/blkid && doas -n /usr/sbin/swapon --show && doas -n /usr/sbin/fdisk -l /dev/nvme0n1",
			wantOut: []string{`LABEL="backup"`, `TYPE="zfs_member"`, "/dev/nvme0n1p4 partition 977M", "WD_BLACK SN850X 4000GB"},
		},
		{
			name: "zpool and zfs", user: "ops", cmd: "zpool status && zpool list && zfs list && zfs --version",
			wantOut: []string{"ata-ST28000NM001C-4CA103_K1S0V7SA", "25.5T  11.3T  14.2T", "backup/rsync/galadriel", "zfs-2.4.4-1"},
		},
		{
			name: "ip and ss", user: "ops", cmd: "ip -br a && ip r && doas -n ss -tulnp",
			wantOut: []string{"enp3s0           DOWN", "enp8s0           UP             10.9.8.3/24", "default via 10.9.8.1 dev enp8s0", `users:(("zrepl",pid=8350`, `users:(("alloy",pid=18494`, `users:(("smartctl_export",pid=17967`},
		},
		{
			name: "nftables as root", user: "root", cmd: "nft --version && nft list ruleset",
			wantOut: []string{"nftables v1.1.7 (Debian)"},
		},
		{
			name: "systemctl version units timers status", user: "ops", cmd: "systemctl --version && systemctl list-units && systemctl list-timers && systemctl status zrepl && systemctl is-enabled ssh",
			wantOut: []string{"systemd 262 (262.2-1)", "host-alloy.service", "zrepl.service", "apt-daily.timer", "rsync-pull@galadriel.timer", "Main PID: 8350", "enabled"},
		},
		{
			name: "systemd-detect-virt bare metal", user: "ops", cmd: "systemd-detect-virt",
			wantCode: 1,
			wantOut:  []string{"none"},
		},
		{
			name: "loginctl and timedatectl", user: "ops", cmd: "loginctl list-sessions && timedatectl",
			wantOut: []string{"ops", "NTP service: active"},
		},
		{
			name: "loginctl enable-linger denied non-root", user: "ops", cmd: "loginctl enable-linger ops",
			wantCode: 1,
			wantErr:  []string{"Interactive authentication required"},
		},
		{
			name: "dpkg and dpkg-query", user: "ops", cmd: "dpkg --version && dpkg --print-architecture && dpkg -l && dpkg-query -W bash zfsutils-linux",
			wantOut: []string{"version 1.23.12 (amd64)", "amd64", "hi  alloy", "zfsutils-linux\t2.4.4-1\tamd64"},
		},
		{
			name: "apt and apt-cache", user: "ops", cmd: "apt --version && apt-cache --version && apt-cache policy bash zfsutils-linux && apt-get -s upgrade",
			wantOut: []string{"apt 3.3.7 (amd64)", "Installed: 5.3-4+b1", "Installed: 2.4.4-1", "NOTE: This is only a simulation!"},
		},
		{
			name: "apt update root vs non-root", user: "ops", cmd: "apt update",
			wantCode: 100,
			wantErr:  []string{"Permission denied"},
		},
		{
			name: "apt update root", user: "root", cmd: "apt update",
			wantOut: []string{"forky InRelease", "All packages are up to date."},
		},
		{
			name: "toolchain versions", user: "ops", cmd: "gcc --version && clang --version && go version && python3 --version && git --version && ssh -V",
			wantOut: []string{"gcc (Debian 16.2.0-5) 16.2.0", "Debian clang version 21.1.8", "go version go1.27.4 linux/amd64", "Python 3.14.10", "git version 2.53.0"},
			wantErr: []string{"OpenSSH_10.6p2 Debian-1"},
		},
		{
			name: "linuxfs proc and sys", user: "ops", cmd: "cat /sys/class/dmi/id/board_name /proc/1/comm /proc/self/comm /sys/fs/cgroup/cgroup.controllers && /usr/sbin/lsmod && /usr/sbin/sysctl kernel.hostname",
			wantOut: []string{"ROG ZENITH EXTREME", "systemd", "bash", "cpuset cpu io memory hugetlb pids rdma misc", "nouveau", "zfs", "kernel.hostname = gandalf"},
		},
		{
			name: "ps and top", user: "ops", cmd: "ps -ef | grep zrepl && top -b -n 1",
			wantOut: []string{"/usr/sbin/zrepl daemon", "Tasks:"},
		},
		{
			name: "lived-in files", user: "ops", cmd: "cat ~/notes/backup-layout.md && ls -lh $(which ls)",
			wantOut: []string{"ST28000NM001C", "/usr/bin/ls"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runAs(t, e, tc.user, tc.cmd)
			if code != tc.wantCode {
				t.Errorf("exit=%d want %d\nstdout=%q\nstderr=%q", code, tc.wantCode, out, errOut)
			}
			for _, sub := range tc.wantOut {
				if !strings.Contains(out, sub) {
					t.Errorf("stdout missing %q:\n%s", sub, out)
				}
			}
			for _, sub := range tc.wantErr {
				if !strings.Contains(errOut, sub) {
					t.Errorf("stderr missing %q:\n%s", sub, errOut)
				}
			}
		})
	}
}
