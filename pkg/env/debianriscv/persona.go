package debianriscv

import (
	"debug/elf"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// packaged is what packages of Debian 13 own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, "root", "root", now)
	for _, dir := range []string{
		"/bin", "/boot", "/dev", "/dev/disk", "/dev/disk/by-uuid", "/dev/pts", "/dev/shm",
		"/etc", "/etc/apt", "/etc/apt/sources.list.d", "/etc/cron.d", "/etc/ssh", "/etc/systemd", "/etc/systemd/system", "/etc/update-motd.d",
		"/home", "/home/debian", "/home/ops", "/home/ops/.ssh", "/home/sbrooks", "/home/rgarcia",
		"/lib", "/mnt", "/opt", "/proc", "/proc/1", "/proc/self", "/proc/net", "/proc/device-tree",
		"/proc/sys", "/proc/sys/kernel", "/proc/sys/vm", "/proc/sys/fs",
		"/proc/sys/net", "/proc/sys/net/core", "/proc/sys/net/ipv4",
		"/proc/sys/net/ipv6", "/proc/sys/net/ipv6/conf", "/proc/sys/net/ipv6/conf/all",
		"/root", "/root/.ssh", "/run", "/run/sshd", "/sbin", "/srv", "/srv/build",
		"/sys", "/sys/block", "/sys/block/mmcblk0", "/sys/block/mmcblk0/device",
		"/sys/block/nvme0n1", "/sys/block/nvme0n1/device",
		"/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices",
		"/sys/bus/pci/devices/0000:00:00.0", "/sys/bus/pci/devices/0000:01:00.0",
		"/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu",
		"/sys/class", "/sys/class/net", "/sys/class/net/end0",
		"/sys/firmware", "/sys/firmware/devicetree", "/sys/firmware/devicetree/base",
		"/tmp", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/sbin",
		"/var", "/var/cache", "/var/lib", "/var/lib/dpkg", "/var/log", "/var/mail",
		"/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/tmp",
	} {
		// Preserve usrmerge symlinks (/bin -> usr/bin, /sbin -> usr/sbin, /lib -> usr/lib)
		// when present in the real Debian 13 rootfs.
		if existing := nodes[dir]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			continue
		}
		mode := fs.FileMode(0o755)
		owner, group := "root", "root"
		switch dir {
		case "/tmp", "/var/tmp", "/dev/shm":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh":
			mode = 0o700
		case "/home/debian":
			owner, group = "debian", "debian"
		case "/home/ops":
			owner, group = "ops", "ops"
		case "/home/ops/.ssh":
			mode = 0o700
			owner, group = "ops", "ops"
		case "/home/sbrooks":
			owner, group = "sbrooks", "sbrooks"
		case "/home/rgarcia":
			owner, group = "rgarcia", "rgarcia"
		case "/srv/build":
			owner, group = "buildbot", "buildbot"
		default:
		}
		ensureDir(nodes, dir, mode, owner, group, now)
	}

	e.populateDev(nodes, now)
	e.populateProc(nodes, now)
	e.populateSys(nodes, now)
	e.populateEtc(nodes, now)
	e.populateUsersAndLogs(nodes, now)
	e.populateCommandStubs(nodes, now)

	rv64ELF := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_RISCV)
	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginDebian,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		CPUCores:      e.Hardware.Cores,
		ELFHeader:     rv64ELF,
		InitComm:      "systemd",
		InitCmdline:   "/sbin/init\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		SelfPID:       1200,
		SelfPPID:      446,
		SelfCgroup:    "0::/user.slice/user-0.slice/session-14.scope",
		LibcPath:      "/usr/lib/riscv64-linux-gnu/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "1",
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "end0", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: "255.255.255.0",
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 1000,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Addr: "127.0.0.53", Port: 53, UID: 102},
		},
		CgroupV2:     true,
		DTModel:      e.Hardware.Model,
		DTCompatible: "starfive,visionfive-2-v1.3b\x00starfive,jh7110",
	})
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2025, 6, 4, 0, 0, 0, 0, time.UTC),
		Installed: now.AddDate(0, 0, -309),
		Commands:  linuxfs.Command(linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_RISCV)),
	}).Date(nodes, now, e.BootTime)
}

func (*Env) populateDev(nodes map[string]*vfs.Node, mtime time.Time) {
	charDevs := []struct {
		path  string
		mode  fs.FileMode
		major int
		minor int
	}{
		{"/dev/null", 0o666, 1, 3},
		{"/dev/zero", 0o666, 1, 5},
		{"/dev/full", 0o666, 1, 7},
		{"/dev/random", 0o666, 1, 8},
		{"/dev/urandom", 0o666, 1, 9},
		{"/dev/tty", 0o666, 5, 0},
		{"/dev/console", 0o600, 5, 1},
		{"/dev/ttyS0", 0o620, 4, 64},
		{"/dev/nvme0", 0o600, 242, 0},
	}
	for _, dev := range charDevs {
		nodes[dev.path] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | dev.mode,
			Owner: "root",
			Group: "root",
			MTime: mtime,
			Major: dev.major,
			Minor: dev.minor,
		}
	}
	blockDevs := []struct {
		path  string
		major int
		minor int
	}{
		{"/dev/mmcblk0", 179, 0},
		{"/dev/mmcblk0p1", 179, 1},
		{"/dev/mmcblk0p2", 179, 2},
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
	}
	for _, dev := range blockDevs {
		nodes[dev.path] = &vfs.Node{
			Mode:  fs.ModeDevice | 0o660,
			Owner: "root",
			Group: "disk",
			MTime: mtime,
			Major: dev.major,
			Minor: dev.minor,
		}
	}
	for _, link := range [][2]string{
		{"/dev/disk/by-uuid/41e9a812-30f1-4c2b-9d1a-61e04b8c12a0", "../../mmcblk0p1"},
		{"/dev/disk/by-uuid/8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204", "../../mmcblk0p2"},
		{"/dev/disk/by-uuid/c21b09e2-4a91-428d-8e5c-9410a28f0b17", "../../nvme0n1p1"},
	} {
		nodes[link[0]] = &vfs.Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  "root",
			Group:  "root",
			MTime:  mtime,
			Target: link[1],
			Size:   int64(len(link[1])),
		}
	}
	nodes["/swapfile"] = &vfs.Node{
		Mode:  0o600,
		Owner: "root",
		Group: "root",
		MTime: mtime,
		Size:  2 << 30,
	}
}

func (e *Env) populateProc(nodes map[string]*vfs.Node, mtime time.Time) {
	var cpuinfo strings.Builder
	for i := range e.Hardware.Cores {
		fmt.Fprintf(&cpuinfo,
			"processor\t: %d\nhart\t\t: %d\nisa\t\t: %s\nmmu\t\t: %s\n"+
				"uarch\t\t: sifive,u74-mc\nmvendorid\t: 0x489\nmarchid\t\t: 0x8000000000000007\nmimpid\t\t: 0x4210427\n\n",
			i, i+1, e.Hardware.ISA, e.Hardware.MMU,
		)
	}
	setFile(nodes, "/proc/cpuinfo", cpuinfo.String(), 0o444, "root", "root", mtime)

	meminfo := fmt.Sprintf(
		"MemTotal:        %d kB\n"+
			"MemFree:         4921340 kB\n"+
			"MemAvailable:    6814200 kB\n"+
			"Buffers:          184220 kB\n"+
			"Cached:          1892412 kB\n"+
			"SwapCached:            0 kB\n"+
			"Active:          1421880 kB\n"+
			"Inactive:        1289412 kB\n"+
			"SwapTotal:       2097148 kB\n"+
			"SwapFree:        2097148 kB\n"+
			"HugePages_Total:       0\n"+
			"HugePages_Free:        0\n"+
			"HugePages_Rsvd:        0\n"+
			"HugePages_Surp:        0\n"+
			"Hugepagesize:       2048 kB\n",
		e.Hardware.MemoryKB,
	)
	setFile(nodes, "/proc/meminfo", meminfo, 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/version", kernelBuildLine+"\n", 0o444, "root", "root", mtime)

	upSecs := max(time.Since(e.BootTime).Seconds(), 60.0)
	setFile(nodes, "/proc/uptime", fmt.Sprintf("%.2f %.2f\n", upSecs, upSecs*3.82), 0o444, "root", "root", mtime)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 3.82)
	setFile(nodes, "/proc/loadavg", "0.08 0.12 0.09 1/138 1421\n", 0o444, "root", "root", mtime)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.08, 0.12, 0.09}, e.BootTime, 1, 138, 1421)
	setFile(nodes, "/proc/cmdline",
		"root=UUID=8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 ro console=ttyS0,115200 earlycon=sbi quiet\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\n\text4\n\tvfat\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/swaps",
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"+
			"/swapfile                               file\t\t2097148\t\t0\t\t-2\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/modules",
		"nvme 61440 2 - Live 0xffffffff01420000\n"+
			"nvme_core 176128 3 nvme, Live 0xffffffff013e0000\n"+
			"stmmac_platform 24576 1 - Live 0xffffffff01240000\n"+
			"dwmac_starfive 16384 0 - Live 0xffffffff01230000\n"+
			"stmmac 245760 2 stmmac_platform,dwmac_starfive, Live 0xffffffff011b0000\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/stat",
		"cpu  48210 120 19410 49218400 8412 0 3412 0 0 0\n"+
			"cpu0 12410 32 4910 12304100 2110 0 880 0 0 0\n"+
			"cpu1 11920 28 4820 12305200 2090 0 840 0 0 0\n"+
			"cpu2 12100 30 4890 12304500 2102 0 852 0 0 0\n"+
			"cpu3 11780 30 4790 12304600 2110 0 840 0 0 0\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/device-tree/model", e.Hardware.Model+"\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/device-tree/compatible", "starfive,visionfive-2-v1.3b\x00starfive,jh7110\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/cmdline", "/sbin/init\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/comm", "systemd\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/cgroup", "0::/init.scope\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/cmdline", "bash\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/status", "Name:\tbash\nState:\tR (running)\nPid:\t1200\nPPid:\t446\nUid:\t0\t0\t0\t0\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/cgroup", "0::/user.slice/user-0.slice/session-14.scope\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/ostype", "Linux\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/version", kernelVersion+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/pid_max", "4194304\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/randomize_va_space", "2\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/kptr_restrict", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/dmesg_restrict", "1\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/unprivileged_bpf_disabled", "2\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/unprivileged_userns_clone", "1\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/nr_hugepages", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/swappiness", "60\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/overcommit_memory", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/max_map_count", "65530\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/ipv4/ip_forward", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/ipv6/conf/all/forwarding", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/core/somaxconn", "4096\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/fs/file-max", "9223372036854775807\n", 0o644, "root", "root", mtime)

	setFile(nodes, "/proc/partitions", linuxcmd.FormatProcPartitions(defaultDisks()), 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/mounts", linuxcmd.FormatProcMounts(e.Mounts), 0o444, "root", "root", mtime)

	setFile(nodes, "/proc/net/dev",
		"Inter-|   Receive                                                |  Transmit\n"+
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
			"    lo:  482910    4120    0    0    0     0          0         0   482910    4120    0    0    0     0       0          0\n"+
			"  end0: 4829140212 3841920    0    0    0     0          0     14210 1924812044 2184910    0    0    0     0       0          0\n",
		0o444, "root", "root", mtime,
	)
	setFile(nodes, "/proc/net/tcp",
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18421 1 0000000000000000 100 0 0 10 0\n"+
			"   1: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   102        0 14219 1 0000000000000000 100 0 0 10 0\n",
		0o444, "root", "root", mtime,
	)
	setFile(nodes, "/proc/net/route",
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
			"end0\t00000000\t0106180A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
			"end0\t0006180A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
		0o444, "root", "root", mtime,
	)
}

func (e *Env) populateSys(nodes map[string]*vfs.Node, mtime time.Time) {
	setFile(nodes, "/sys/devices/system/cpu/online", fmt.Sprintf("0-%d\n", e.Hardware.Cores-1), 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/devices/system/cpu/present", fmt.Sprintf("0-%d\n", e.Hardware.Cores-1), 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/net/end0/address", defaultMAC+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/net/end0/operstate", "up\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/net/end0/speed", "1000\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/firmware/devicetree/base/model", e.Hardware.Model+"\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/vendor", "0x1556\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/device", "0x1111\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/class", "0x060400\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/vendor", "0x144d\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/device", "0xa808\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/class", "0x010802\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/mmcblk0/size", "122142720\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/mmcblk0/rotational", "0\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/mmcblk0/device/model", "DA4064\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/size", "500118192\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/rotational", "0\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/device/model", "SAMSUNG MZVLB256HAHQ-00000\n", 0o444, "root", "root", mtime)
}

func (e *Env) populateEtc(nodes map[string]*vfs.Node, mtime time.Time) {
	// Keep the real /etc/os-release and /etc/debian_version from the official
	// Debian 13 riscv64 tarball; synthesize only when running unit tests with a
	// minimal map.
	if nodes["/etc/os-release"] == nil {
		setFile(nodes, "/etc/os-release",
			"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"+
				"NAME=\"Debian GNU/Linux\"\n"+
				"VERSION_ID=\"13\"\n"+
				"VERSION=\"13 (trixie)\"\n"+
				"VERSION_CODENAME=trixie\n"+
				"DEBIAN_VERSION_FULL=13.8\n"+
				"ID=debian\n"+
				"HOME_URL=\"https://www.debian.org/\"\n"+
				"SUPPORT_URL=\"https://www.debian.org/support\"\n"+
				"BUG_REPORT_URL=\"https://bugs.debian.org/\"\n",
			0o644, "root", "root", mtime,
		)
	}
	if nodes["/etc/debian_version"] == nil {
		setFile(nodes, "/etc/debian_version", "13.8\n", 0o644, "root", "root", mtime)
	}

	setFile(nodes, "/etc/hostname", e.Config.Hostname+"\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/hosts", fmt.Sprintf(
		"127.0.0.1\tlocalhost\n"+
			"127.0.1.1\t%s %s\n"+
			"%s\t%s %s\n\n"+
			"# The following lines are desirable for IPv6 capable hosts\n"+
			"::1     localhost ip6-localhost ip6-loopback\n"+
			"ff02::1 ip6-allnodes\n"+
			"ff02::2 ip6-allrouters\n",
		e.FQDN(), e.Config.Hostname, e.Config.IPv4, e.FQDN(), e.Config.Hostname,
	), 0o644, "root", "root", mtime)

	setFile(nodes, "/etc/resolv.conf",
		fmt.Sprintf("search %s\nnameserver 127.0.0.53\noptions edns0 trust-ad\n", e.Config.Domain),
		0o644, "root", "root", mtime,
	)
	setFile(nodes, "/etc/fstab",
		"# /etc/fstab: static file system information.\n"+
			"UUID=8f3c91a4-7b2e-4d1c-9e42-3a6b5f81d204 /          ext4 errors=remount-ro 0 1\n"+
			"UUID=41e9a812-30f1-4c2b-9d1a-61e04b8c12a0 /boot      ext4 defaults          0 2\n"+
			"UUID=c21b09e2-4a91-428d-8e5c-9410a28f0b17 /srv/build ext4 noatime           0 2\n"+
			"/swapfile                                 none       swap sw                0 0\n",
		0o644, "root", "root", mtime,
	)
	setFile(nodes, "/etc/issue", "Debian GNU/Linux 13 \\n \\l\n\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/issue.net", "Debian GNU/Linux 13\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/motd", stockDebianMOTD, 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/update-motd.d/10-uname", "#!/bin/sh\nuname -snrvm\n", 0o755, "root", "root", mtime)
	setFile(nodes, "/etc/ssh/sshd_config",
		"Include /etc/ssh/sshd_config.d/*.conf\n"+
			"Port 22\n"+
			"PermitRootLogin yes\n"+
			"PubkeyAuthentication yes\n"+
			"PasswordAuthentication yes\n"+
			"KbdInteractiveAuthentication no\n"+
			"UsePAM yes\n"+
			"X11Forwarding yes\n"+
			"PrintMotd no\n"+
			"AcceptEnv LANG LC_*\n"+
			"Subsystem\tsftp\t/usr/lib/openssh/sftp-server\n",
		0o644, "root", "root", mtime,
	)
	setFile(nodes, "/etc/sudoers",
		"Defaults\tenv_reset\n"+
			"Defaults\tmail_badpass\n"+
			"Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n\n"+
			"root\tALL=(ALL:ALL) ALL\n"+
			"%sudo\tALL=(ALL:ALL) ALL\n",
		0o440, "root", "root", mtime,
	)
	setFile(nodes, "/etc/crontab",
		"SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"+
			"17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"+
			"25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n",
		0o644, "root", "root", mtime,
	)
	setFile(nodes, "/etc/sysctl.conf",
		"# /etc/sysctl.conf - Configuration file for setting system variables\n"+
			"kernel.dmesg_restrict = 1\n"+
			"net.core.somaxconn = 4096\n",
		0o644, "root", "root", mtime,
	)

	e.ensureAccounts(nodes, mtime)
}

func (*Env) ensureAccounts(nodes map[string]*vfs.Node, mtime time.Time) {
	const defaultPasswd = "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"bin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
		"sys:x:3:3:sys:/dev:/usr/sbin/nologin\n" +
		"sync:x:4:65534:sync:/bin:/bin/sync\n" +
		"games:x:5:60:games:/usr/games:/usr/sbin/nologin\n" +
		"man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n" +
		"lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n" +
		"mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n" +
		"news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n" +
		"uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n" +
		"proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n" +
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
		"backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n" +
		"list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n" +
		"irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n" +
		"_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n" +
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"systemd-network:x:101:102:systemd Network Management:/:/usr/sbin/nologin",
		"systemd-resolve:x:102:103:systemd Resolver:/:/usr/sbin/nologin",
		"messagebus:x:103:104::/nonexistent:/usr/sbin/nologin",
		"sshd:x:104:65534::/run/sshd:/usr/sbin/nologin",
		"mysql:x:110:115:MySQL Server,,,:/nonexistent:/bin/false",
		"debian:x:1000:1000:Debian User,,,:/home/debian:/bin/bash",
		"ops:x:1001:1001:Operations,,,:/home/ops:/bin/bash",
		"buildbot:x:1002:1002:RISC-V Build Worker,,,:/srv/build:/usr/sbin/nologin",
		"sbrooks:x:1003:1003:Sam Brooks,,,:/home/sbrooks:/bin/bash",
		"rgarcia:x:1004:1004:Rosa Garcia (former),,,:/home/rgarcia:/usr/sbin/nologin",
		"deploy:x:1005:1005:Deployment User,,,:/home/deploy:/bin/bash",
	})
	setFile(nodes, "/etc/passwd", passwd, 0o644, "root", "root", mtime)

	const defaultGroup = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\n" +
		"mail:x:8:\nsudo:x:27:\nwww-data:x:33:\nbackup:x:34:\nshadow:x:42:\nstaff:x:50:\nusers:x:100:\nnogroup:x:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "adm", GID: 4, Members: []string{"debian", "ops", "sbrooks"}},
		{Name: "sudo", GID: 27, Members: []string{"debian", "ops", "sbrooks"}},
		{Name: "shadow", GID: 42},
		{Name: "systemd-network", GID: 102},
		{Name: "systemd-resolve", GID: 103},
		{Name: "messagebus", GID: 104},
		{Name: "mysql", GID: 115},
		{Name: "debian", GID: 1000},
		{Name: "ops", GID: 1001},
		{Name: "buildbot", GID: 1002, Members: []string{"ops", "sbrooks", "deploy"}},
		{Name: "sbrooks", GID: 1003},
		{Name: "rgarcia", GID: 1004},
		{Name: "deploy", GID: 1005},
	})
	setFile(nodes, "/etc/group", group, 0o644, "root", "root", mtime)

	shadow := env.EnsureShadowSync(env.ReadNodeText(nodes["/etc/shadow"]), passwd, map[string]string{
		"root":    "$y$j9T$Q4a9xR7vN2mK8pL1sW5yB0$9xK3mP7qR2vT8wZ1aB4cD6eF8gH0jK2lM4nP6qR8sT0",
		"debian":  "$y$j9T$V7b2mN9kP4qR6tY8uW1zX3$2aC4eG6iK8mO0qS2uW4yA6cE8gI0kM2oQ4sU6wY8aC0",
		"ops":     "$y$j9T$K8n4pQ2rS6tV9wX1yZ3aB5$5dF7hJ9lN1pR3tV5xZ7bD9fH1jL3nP5rT7vX9zB1dF3",
		"sbrooks": "$y$j9T$R2t6vX0zB4dF8hJ1lN5pR9$7pR1tV5xZ9bD3fH7jL1nP5rT9vX3zB7dF1hJ5lN9pR3",
		"rgarcia": "!$y$j9T$T4v8xZ2bD6fH0jL3nP7rT1$1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5kM9oQ3sU7",
		"deploy":  "$y$j9T$U5w9yA3cE7gI1kM5oQ9sU3$4nP8rT2vX6zB0dF4hJ8lN2pR6tV0xZ4bD8fH2jL6nP0",
	}, "*")
	setFile(nodes, "/etc/shadow", shadow, 0o640, "root", "shadow", mtime)
	ensureDir(nodes, "/home/deploy", 0o750, "deploy", "deploy", mtime)
}

func (e *Env) populateUsersAndLogs(nodes map[string]*vfs.Node, mtime time.Time) {
	bashrc := "# ~/.bashrc: executed by bash(1) for non-login shells.\n" +
		"export PS1='\\u@\\h:\\w\\$ '\n" +
		"alias ll='ls -alF'\nalias la='ls -A'\n"
	profile := "if [ -n \"$BASH_VERSION\" ] && [ -f \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n"
	setFile(nodes, "/root/.bashrc", bashrc, 0o644, "root", "root", mtime)
	setFile(nodes, "/root/.profile", profile, 0o644, "root", "root", mtime)
	setFile(nodes, "/root/.bash_history",
		"uname -a\nlscpu\ndf -h\nsystemctl status rv-worker\napt update\ndpkg --print-architecture\n",
		0o600, "root", "root", mtime,
	)
	setFile(nodes, "/home/ops/.bashrc", bashrc, 0o644, "ops", "ops", mtime)
	setFile(nodes, "/home/ops/.profile", profile, 0o644, "ops", "ops", mtime)
	setFile(nodes, "/home/ops/.bash_history",
		"uptime\nfree -h\nls -la /srv/build\njournalctl -u rv-worker -n 20\n",
		0o600, "ops", "ops", mtime,
	)
	setFile(nodes, "/home/ops/.ssh/authorized_keys",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyOpsBuildRunnerRv64VisionFive2ops@bastion ops@bastion\n",
		0o600, "ops", "ops", mtime,
	)
	setFile(nodes, "/srv/build/README.md",
		"# RISC-V 64-bit Build Node ("+e.Config.Hostname+")\n\nHardware: "+e.Hardware.Model+"\nOS: Debian GNU/Linux 13 (trixie) riscv64\n",
		0o644, "buildbot", "buildbot", mtime,
	)

	// Daemons log from boot; only the operator's login is recent.
	const rfc3339Micro = "2006-01-02T15:04:05.000000-07:00"
	at := func(d time.Duration) string { return e.BootTime.Add(d).Format(rfc3339Micro) }
	login := time.Now().UTC().Add(-2 * time.Hour).Format(rfc3339Micro)
	setFile(nodes, "/var/log/auth.log",
		fmt.Sprintf("%s %s sshd[446]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[446]: Server listening on :: port 22.\n"+
			"%s %s sshd[1108]: Accepted publickey for ops from 10.24.6.2 port 51942 ssh2: "+
			"ED25519 SHA256:k8vQ2xM1nP4rS6tU9wX0yZ2aB4cD6eF8gH0jK2lM4nP\n",
			at(19*time.Second+412*time.Millisecond), e.Config.Hostname, at(19*time.Second+413*time.Millisecond), e.Config.Hostname,
			login, e.Config.Hostname),
		0o640, "root", "adm", mtime,
	)
	setFile(nodes, "/var/log/syslog",
		fmt.Sprintf("%s %s systemd[1]: Started ssh.service - OpenBSD Secure Shell server.\n"+
			"%s %s systemd[1]: Started rv-worker.service - RISC-V Package Build Worker.\n"+
			"%s %s rv-worker[518]: worker online arch=riscv64 cores=4 mem=8058MB\n",
			at(19*time.Second+425*time.Millisecond), e.Config.Hostname, at(22*time.Second+108*time.Millisecond), e.Config.Hostname,
			at(24*time.Second+761*time.Millisecond), e.Config.Hostname),
		0o640, "root", "adm", mtime,
	)
}

func (*Env) populateCommandStubs(nodes map[string]*vfs.Node, mtime time.Time) {
	// Real riscv64 ELF header stub for admin tools not bundled in the minimal
	// Debian base tarball so `which`, `command -v`, and `file` behave like a
	// full Debian 13 RISC-V server.
	rv64Stub := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_RISCV)

	usrBinTools := []string{
		"bash", "sh", "dash", "true", "false", "echo", "test", "[",
		"sleep", "nohup", "setsid", "nice", "ionice", "timeout", "printf", "stdbuf", "screen", "tmux",
		"pwd", "env", "which", "basename", "dirname",
		"readlink", "seq", "xargs", "renice", "strip", "cat", "more", "less",
		"rm", "mkdir", "rmdir", "cp", "mv", "touch", "chmod", "chown", "ln",
		"find", "file", "strings", "dd", "tar", "gzip", "gunzip", "unzip",
		"sha256sum", "sha512sum", "sha1sum", "md5sum", "base64", "openssl",
		"head", "tail", "grep", "egrep", "fgrep", "wc", "sort", "uniq",
		"cut", "tr", "tty", "sed", "awk", "date", "whoami", "logname", "groups", "getent", "crontab",
		"man", "apropos", "whatis",
		"uname", "arch", "hostname", "hostid", "nproc", "lscpu", "lsblk", "lspci", "lsusb", "lsmod",
		"free", "vmstat", "uptime", "dmesg", "ps", "top", "pgrep", "pkill", "killall", "pidof", "vi", "vim", "view",
		"who", "w", "last", "id", "stat", "ls", "df", "mount", "findmnt", "chattr", "lsattr",
		"ss", "netstat", "ping", "ping6", "traceroute", "traceroute6", "lsof", "fuser",
		"systemctl", "journalctl", "hostnamectl", "timedatectl", "loginctl", "systemd-detect-virt",
		"dpkg", "apt", "apt-get", "apt-cache",
		"passwd", "gpasswd", "su", "sudo",
		"python3", "perl", "wget", "curl", "scp", "ssh", "telnet", "nc",
	}
	for _, name := range usrBinTools {
		p := "/usr/bin/" + name
		if nodes[p] == nil {
			nodes[p] = linuxfs.Command(rv64Stub).Node(p, mtime)
		}
	}
	usrSbinTools := []string{
		"sshd", "ip", "ifconfig", "sysctl", "lsmod", "modprobe", "dmidecode", "chpasswd", "chroot",
		"fdisk", "blkid", "swapon",
		"useradd", "adduser", "usermod", "userdel", "deluser", "groupadd", "addgroup", "groupdel", "delgroup",
		"iptables", "ip6tables", "iptables-save", "ip6tables-save",
		"iptables-restore", "ip6tables-restore", "nft", "ufw",
		"shutdown", "reboot", "halt", "poweroff", "cron", "init",
	}
	for _, name := range usrSbinTools {
		p := "/usr/sbin/" + name
		if nodes[p] == nil {
			nodes[p] = linuxfs.Command(rv64Stub).Node(p, mtime)
		}
	}
	// If running without the full usrmerge tarball (e.g. unit tests), symlink /bin -> usr/bin
	// and /sbin -> usr/sbin when empty so /bin/bash and /sbin/init resolve naturally.
	for _, link := range [][2]string{{"/bin", "usr/bin"}, {"/sbin", "usr/sbin"}} {
		if n := nodes[link[0]]; n != nil && n.Mode.IsDir() && !hasChildUnder(nodes, link[0]) {
			nodes[link[0]] = &vfs.Node{
				Mode:   fs.ModeSymlink | fs.ModePerm,
				Owner:  "root",
				Group:  "root",
				MTime:  mtime,
				Target: link[1],
				Size:   int64(len(link[1])),
			}
		}
	}
}

func hasChildUnder(nodes map[string]*vfs.Node, dir string) bool {
	prefix := dir + "/"
	for p := range nodes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func ensureDir(nodes map[string]*vfs.Node, dir string, mode fs.FileMode, owner, group string, mtime time.Time) {
	if n := nodes[dir]; n != nil && n.Mode.IsDir() {
		return
	}
	nodes[dir] = &vfs.Node{
		Mode:  fs.ModeDir | mode,
		Owner: owner,
		Group: group,
		MTime: mtime,
		Size:  4096,
	}
}

func setFile(nodes map[string]*vfs.Node, filePath, content string, mode fs.FileMode, owner, group string, mtime time.Time) {
	data := []byte(content)
	nodes[filePath] = &vfs.Node{
		Mode:  mode,
		Owner: owner,
		Group: group,
		MTime: mtime,
		Data:  data,
		Size:  int64(len(data)),
	}
}

func readNodeText(n *vfs.Node) string {
	if n == nil {
		return ""
	}
	if len(n.Data) > 0 {
		return string(n.Data)
	}
	if n.Source != nil && n.Size > 0 {
		raw, err := io.ReadAll(io.NewSectionReader(n.Source, 0, n.Size))
		if err == nil {
			return string(raw)
		}
	}
	return ""
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	groupNames := make(map[int]string)
	for line := range strings.Lines(readNodeText(nodes["/etc/group"])) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) < 3 {
			continue
		}
		if gid, err := strconv.Atoi(fields[2]); err == nil {
			groupNames[gid] = fields[0]
		}
	}
	var users []env.User
	for line := range strings.Lines(readNodeText(nodes["/etc/passwd"])) {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := groupNames[gid]
		if grp == "" {
			grp = strconv.Itoa(gid)
		}
		users = append(users, env.User{
			Name:  fields[0],
			UID:   uid,
			GID:   gid,
			Group: grp,
			GECOS: fields[4],
			Home:  fields[5],
			Shell: fields[6],
		})
	}
	return users
}
