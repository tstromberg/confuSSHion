package openwrt

import (
	"debug/elf"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	putDir := func(p string, mode fs.FileMode) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: now, Size: 4096}
		}
	}
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	putSymlink := func(p, target string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{
				Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
				MTime: now, Target: target, Size: int64(len(target)),
			}
		}
	}
	mipselELF := linuxfs.ELFHeader(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_MIPS)
	putExecSized := func(p string, sz int64) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{
				Mode: 0o755, Owner: "root", Group: "root", MTime: now,
				Source: &linuxfs.PaddedReader{Header: mipselELF, Size: sz}, Size: sz,
			}
		}
	}
	image := linuxfs.Command(mipselELF)
	image.Loader = "/lib/ld-musl-mipsel-sf.so.1"
	putExec := func(p string) {
		if nodes[p] == nil {
			nodes[p] = image.Node(p, now)
		}
	}

	for _, d := range []string{
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/etc", "/etc/config",
		"/etc/dropbear", "/etc/init.d", "/etc/uci-defaults", "/root", "/root/.ssh",
		"/tmp", "/tmp/run", "/tmp/log", "/overlay", "/overlay/upper", "/overlay/work", "/rom",
		"/proc", "/proc/1", "/proc/sys", "/proc/sys/kernel", "/proc/sys/net", "/proc/sys/net/ipv4",
		"/proc/net", "/sys", "/sys/block",
		"/sys/block/mtdblock0", "/sys/block/mtdblock1", "/sys/block/mtdblock2",
		"/sys/block/mtdblock3", "/sys/block/mtdblock4",
		"/dev", "/dev/pts", "/mnt",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" {
			mode = 0o1777
		}
		if d == "/root" || d == "/root/.ssh" || d == "/etc/dropbear" {
			mode = 0o700
		}
		putDir(d, mode)
	}
	// Real OpenWrt rootfs symlinks /var -> tmp (so /var/run and /var/log live in /tmp).
	putSymlink("/var", "tmp")
	populateDev(nodes, now)

	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644)
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname), 0o644)
	putFile("/etc/resolv.conf", "search "+e.Config.Domain+"\nnameserver 127.0.0.1\nnameserver ::1\n", 0o644)
	putFile("/etc/openwrt_version", openwrtRevision+"\n", 0o644)
	putFile("/etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n"+
		"DISTRIB_RELEASE='"+openwrtVersion+"'\n"+
		"DISTRIB_REVISION='"+openwrtRevision+"'\n"+
		"DISTRIB_TARGET='ramips/mt7621'\n"+
		"DISTRIB_ARCH='mipsel_24kc'\n"+
		"DISTRIB_DESCRIPTION='OpenWrt "+openwrtVersion+" "+openwrtRevision+"'\n"+
		"DISTRIB_TAINTS=''\n", 0o644)
	putFile("/etc/os-release", "NAME=\"OpenWrt\"\n"+
		"VERSION=\""+openwrtVersion+"\"\n"+
		"ID=\"openwrt\"\n"+
		"ID_LIKE=\"lede openwrt\"\n"+
		"PRETTY_NAME=\"OpenWrt "+openwrtVersion+"\"\n"+
		"VERSION_ID=\""+openwrtVersion+"\"\n"+
		"HOME_URL=\"https://openwrt.org/\"\n"+
		"BUG_URL=\"https://bugs.openwrt.org/\"\n"+
		"SUPPORT_URL=\"https://forum.openwrt.org/\"\n"+
		"BUILD_ID=\""+openwrtRevision+"\"\n"+
		"OPENWRT_BOARD=\"ramips/mt7621\"\n"+
		"OPENWRT_ARCH=\"mipsel_24kc\"\n", 0o644)
	putFile("/etc/banner", openwrtBanner, 0o644)
	populateAccounts(nodes, now)

	// Authentic UCI configuration files under /etc/config.
	putFile("/etc/config/system", fmt.Sprintf(
		"config system\n\toption hostname '%s'\n\toption timezone 'UTC'\n\toption ttylogin '0'\n"+
			"\toption log_size '64'\n\toption urandom_seed '0'\n\n"+
			"config timeserver 'ntp'\n\toption enabled '1'\n"+
			"\tlist server '0.openwrt.pool.ntp.org'\n\tlist server '1.openwrt.pool.ntp.org'\n",
		e.Config.Hostname), 0o644)
	putFile("/etc/config/network", fmt.Sprintf(
		"config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n"+
			"\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\n\n"+
			"config device\n\toption name 'br-lan'\n\toption type 'bridge'\n"+
			"\tlist ports 'lan1'\n\tlist ports 'lan2'\n\tlist ports 'lan3'\n\tlist ports 'lan4'\n\n"+
			"config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n"+
			"\toption ipaddr '%s'\n\toption netmask '%s'\n\n"+
			"config interface 'wan'\n\toption device 'wan'\n\toption proto 'dhcp'\n",
		e.Config.IPv4, defaultNetmask), 0o644)
	putFile("/etc/config/dropbear",
		"config dropbear\n\toption PasswordAuth 'on'\n\toption RootPasswordAuth 'on'\n\toption Port '22'\n", 0o644)
	putFile("/etc/config/wireless",
		"config wifi-device 'radio0'\n\toption type 'mac80211'\n"+
			"\toption path '1e140000.pcie/pci0000:00/0000:00:00.0/0000:01:00.0'\n"+
			"\toption band '2g'\n\toption channel '6'\n\toption htmode 'HT20'\n\n"+
			"config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n"+
			"\toption mode 'ap'\n\toption ssid 'OpenWrt-Office'\n\toption encryption 'psk2'\n"+
			"\toption key 'LabRouter2025!'\n", 0o600)
	putFile("/etc/config/firewall",
		"config defaults\n\toption syn_flood '1'\n\toption input 'ACCEPT'\n"+
			"\toption output 'ACCEPT'\n\toption forward 'REJECT'\n\n"+
			"config zone\n\toption name 'lan'\n\tlist network 'lan'\n"+
			"\toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\n\n"+
			"config zone\n\toption name 'wan'\n\tlist network 'wan'\n"+
			"\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n"+
			"\toption masq '1'\n\toption mtu_fix '1'\n", 0o644)
	putFile("/etc/config/dhcp",
		"config dnsmasq\n\toption domainneeded '1'\n\toption localise_queries '1'\n"+
			"\toption local '/"+e.Config.Domain+"/'\n\toption domain '"+e.Config.Domain+"'\n"+
			"\toption expandhosts '1'\n\toption authoritative '1'\n\n"+
			"config dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n"+
			"\toption limit '150'\n\toption leasetime '12h'\n", 0o644)
	putFile("/etc/config/fstab",
		"config global\n\toption anon_swap '0'\n\toption anon_mount '0'\n"+
			"\toption auto_swap '1'\n\toption auto_mount '1'\n"+
			"\toption delay_root '5'\n\toption check_fs '0'\n", 0o644)

	// BusyBox binary and applet symlinks so synthetic tests and real rootfs both work seamlessly.
	putExecSized("/bin/busybox", 516096)
	for _, sbin := range []string{
		"procd", "ubusd", "logd", "netifd",
		"ip", "ifconfig", "route", "sysctl", "reboot", "poweroff", "halt",
		"uci", "logread", "ubus", "dropbear", "block", "blkid", "lsmod", "fdisk",
	} {
		putExec("/sbin/" + sbin)
	}
	for _, usrbin := range []string{"opkg", "iwinfo", "curl", "ssh", "dbclient", "scp", "crontab"} {
		putExec("/usr/bin/" + usrbin)
	}
	for _, usrsbin := range []string{
		"iptables", "ip6tables", "nft", "dropbear", "dnsmasq", "uhttpd",
		"useradd", "adduser", "usermod", "userdel", "deluser", "groupadd", "addgroup", "groupdel",
	} {
		putExec("/usr/sbin/" + usrsbin)
	}
	for _, bin := range append([]string{
		"ash", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "hostname", "ps", "top", "kill",
		"killall", "pgrep", "pkill", "pidof", "df", "du", "free", "mount", "umount", "dmesg",
		"uptime", "date", "sleep", "true", "false", "grep", "egrep", "fgrep", "sed",
		"awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "tee", "find", "xargs",
		"tar", "gzip", "gunzip", "zcat", "md5sum", "sha256sum", "base64", "which", "id",
		"whoami", "logname", "groups", "env", "printenv", "netstat", "ping", "wget", "tftp", "nc", "telnet",
		"vi", "passwd", "chpasswd", "stat",
	}, openwrtApplets...) {
		if nodes["/sbin/"+bin] != nil || nodes["/usr/bin/"+bin] != nil || nodes["/usr/sbin/"+bin] != nil {
			continue
		}
		putSymlink("/bin/"+bin, "busybox")
	}

	e.populateProcAndSys(nodes, now, mipselELF)
	(&env.Installation{
		Built:     time.Date(2025, 4, 13, 16, 38, 32, 0, time.UTC),
		Installed: now.AddDate(0, 0, -183),
	}).Date(nodes, now)
}

func populateDev(nodes map[string]*vfs.Node, now time.Time) {
	for _, dev := range []struct {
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
		{"/dev/mtd0", 0o600, 90, 0},
		{"/dev/mtd1", 0o600, 90, 2},
		{"/dev/mtd2", 0o600, 90, 4},
		{"/dev/mtd3", 0o600, 90, 6},
		{"/dev/mtd4", 0o600, 90, 8},
		{"/dev/ubi0", 0o600, 251, 0},
		{"/dev/ubi0_0", 0o600, 251, 1},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | dev.mode, Owner: "root", Group: "root",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, dev := range []struct {
		path  string
		major int
		minor int
	}{
		{"/dev/mtdblock0", 31, 0},
		{"/dev/mtdblock1", 31, 1},
		{"/dev/mtdblock2", 31, 2},
		{"/dev/mtdblock3", 31, 3},
		{"/dev/mtdblock4", 31, 4},
		{"/dev/root", 254, 0},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | 0o600, Owner: "root", Group: "root",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
}

func (e *Env) populateProcAndSys(nodes map[string]*vfs.Node, now time.Time, mipselELF []byte) {
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	var cpuinfo strings.Builder
	for i := range cpuCores {
		fmt.Fprintf(&cpuinfo,
			"system type\t\t: MediaTek MT7621 ver:1 eco:3\n"+
				"machine\t\t\t: Ubiquiti EdgeRouter X\n"+
				"processor\t\t: %d\n"+
				"cpu model\t\t: %s  FPU V0.0\n"+
				"BogoMIPS\t\t: 586.13\n"+
				"wait instruction\t: yes\n"+
				"microsecond timers\t: yes\n"+
				"tlb_entries\t\t: 32\n"+
				"extra interrupt vector\t: yes\n"+
				"hardware watchpoint\t: yes, count: 4, address/irw mask: [0x0ffc, 0x0ffc, 0x0ffb, 0x0ffb]\n"+
				"isa\t\t\t: mips1 mips2 mips32r1 mips32r2\n"+
				"ASEs implemented\t: mips16 dsp mt\n\n",
			i, cpuModelName)
	}
	putFile("/proc/cpuinfo", cpuinfo.String(), 0o444)
	putFile("/proc/1/cgroup", "0::/\n", 0o444)
	putFile("/proc/1/cmdline", "/sbin/procd\x00", 0o444)
	putFile("/proc/1/comm", "procd\n", 0o444)
	putFile("/proc/meminfo", fmt.Sprintf(
		"MemTotal:       %8d kB\nMemFree:        %8d kB\nMemAvailable:   %8d kB\n"+
			"Buffers:           12480 kB\nCached:            41220 kB\n"+
			"SwapTotal:             0 kB\nSwapFree:              0 kB\n",
		memTotalKB, 148204, 186412), 0o444)
	putFile("/proc/version", kernelBuildLine+"\n", 0o444)
	putFile("/proc/uptime", fmt.Sprintf("%.2f %.2f\n", time.Since(e.BootTime).Seconds(), time.Since(e.BootTime).Seconds()*3.8), 0o444)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 3.8)
	putFile("/proc/loadavg", "0.06 0.04 0.01 1/68 1124\n", 0o444)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.06, 0.04, 0.01}, e.BootTime, 1, 68, 1124)
	putFile("/proc/mounts", "/dev/root /rom squashfs ro,relatime 0 0\n"+
		"proc /proc proc rw,nosuid,nodev,noexec,noatime 0 0\n"+
		"sysfs /sys sysfs rw,nosuid,nodev,noexec,noatime 0 0\n"+
		"tmpfs /tmp tmpfs rw,nosuid,nodev,noatime 0 0\n"+
		"tmpfs /dev tmpfs rw,nosuid,noexec,noatime,size=512k,mode=755 0 0\n"+
		"devpts /dev/pts devpts rw,nosuid,noexec,noatime,mode=600,ptmxmode=000 0 0\n"+
		"ubi0:rootfs_data /overlay ubifs rw,noatime 0 0\n"+
		"overlayfs:/overlay / overlay rw,noatime,lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work 0 0\n", 0o444)
	putFile("/proc/mtd", "dev:    size   erasesize  name\n"+
		"mtd0: 00080000 00020000 \"u-boot\"\n"+
		"mtd1: 00060000 00020000 \"u-boot-env\"\n"+
		"mtd2: 00060000 00020000 \"factory\"\n"+
		"mtd3: 00300000 00020000 \"kernel\"\n"+
		"mtd4: 0fb00000 00020000 \"ubi\"\n", 0o444)
	putFile("/proc/partitions", "major minor  #blocks  name\n\n"+
		"  31        0        512 mtdblock0\n"+
		"  31        1        384 mtdblock1\n"+
		"  31        2        384 mtdblock2\n"+
		"  31        3       3072 mtdblock3\n"+
		"  31        4     257024 mtdblock4\n", 0o444)
	putFile("/proc/filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\n"+
		"nodev\tdevpts\nnodev\toverlay\nnodev\tubifs\n\tsquashfs\n", 0o444)
	putFile("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", 0o444)
	putFile("/sys/block/mtdblock0/size", "1024\n", 0o444)
	putFile("/sys/block/mtdblock1/size", "768\n", 0o444)
	putFile("/sys/block/mtdblock2/size", "768\n", 0o444)
	putFile("/sys/block/mtdblock3/size", "6144\n", 0o444)
	putFile("/sys/block/mtdblock4/size", "514048\n", 0o444)
	putFile("/proc/modules", "mt7603e 77824 0 - Live 0x8f240000\n"+
		"mac80211 614400 1 mt7603e, Live 0x8f180000\n"+
		"cfg80211 294912 2 mt7603e,mac80211, Live 0x8f120000\n"+
		"nf_tables 225280 42 - Live 0x8f0c0000\n"+
		"ppp_generic 36864 0 - Live 0x8f040000\n", 0o444)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o644)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444)
	putFile("/proc/sys/net/ipv4/ip_forward", "1\n", 0o644)

	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginOpenWrt,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline:       "console=ttyS0,57600 rootfstype=squashfs,jffs2",
		CPUCores:      cpuCores,
		ELFHeader:     mipselELF,
		InitComm:      "procd",
		InitCmdline:   "/sbin/procd\x00",
		InitExe:       "/sbin/procd",
		InitCgroup:    "0::/",
		SelfComm:      "ash",
		SelfCmdline:   "-ash\x00",
		SelfExe:       "/bin/busybox",
		SelfPID:       1200,
		SelfPPID:      912,
		SelfCgroup:    "0::/",
		LibcPath:      "/lib/ld-musl-mipsel-sf.so.1",
		Bits:          32,
		DmesgRestrict: "0",
		IPForward:     "1",
		IPv6Forward:   "1",
		PIDMax:        "32768",
		Somaxconn:     "128",
		FileMax:       "25478",
		Interfaces: []linuxfs.NetInterface{
			{Name: "br-lan", MAC: defaultLANMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask, OperState: "up", MTU: 1500},
			{
				Name: "wan", MAC: defaultWANMAC, IPv4: e.Config.WANIPv4, Netmask: defaultNetmask,
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 1000,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Port: 53, UID: 453},
			{Port: 80, UID: 0},
			{Port: 2375, UID: 0},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "mtdblock0", Size: 1024, Rotational: 0},
			{Name: "mtdblock1", Size: 768, Rotational: 0},
			{Name: "mtdblock2", Size: 768, Rotational: 0},
			{Name: "mtdblock3", Size: 6144, Rotational: 0},
			{Name: "mtdblock4", Size: 514048, Rotational: 0},
		},
		Procs: []linuxfs.ProcEntry{
			{PID: 412, PPID: 1, UID: 81, GID: 81, Comm: "ubusd", Cmdline: "/sbin/ubusd\x00", Exe: "/sbin/ubusd", Cgroup: "0::/", VMSize: 1320, VMRSS: 480},
			{PID: 618, PPID: 1, Comm: "logd", Cmdline: "/sbin/logd\x00-S\x0064\x00", Exe: "/sbin/logd", Cgroup: "0::/", VMSize: 1524, VMRSS: 520},
			{PID: 804, PPID: 1, Comm: "netifd", Cmdline: "/sbin/netifd\x00", Exe: "/sbin/netifd", Cgroup: "0::/", VMSize: 2140, VMRSS: 780},
			{
				PID: 912, PPID: 1, Comm: "dropbear",
				Cmdline: "/usr/sbin/dropbear\x00-F\x00-P\x00/var/run/dropbear.1.pid\x00-p\x0022\x00-K\x00300\x00-T\x003\x00",
				Exe:     "/usr/sbin/dropbear", Cgroup: "0::/", VMSize: 1620, VMRSS: 640,
			},
			{
				PID: 1024, PPID: 1, UID: 453, GID: 453, Comm: "dnsmasq",
				Cmdline: "/usr/sbin/dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.cfg01411c\x00-k\x00-x\x00/var/run/dnsmasq/dnsmasq.cfg01411c.pid\x00",
				Exe:     "/usr/sbin/dnsmasq", Cgroup: "0::/", VMSize: 2480, VMRSS: 920,
			},
			{
				PID: 1108, PPID: 1, Comm: "uhttpd",
				Cmdline: "/usr/sbin/uhttpd\x00-f\x00-h\x00/www\x00-r\x00" + e.Config.Hostname + "\x00-x\x00/cgi-bin\x00-u\x00/ubus\x00-t\x0060\x00-T\x0030\x00-k\x0020\x00-A\x001\x00-n\x003\x00-N\x00100\x00-R\x00-p\x000.0.0.0:80\x00",
				Exe:     "/usr/sbin/uhttpd", Cgroup: "0::/", VMSize: 1984, VMRSS: 760,
			},
			{
				PID: containerdPID, PPID: 1, Comm: "containerd",
				Cmdline: "/usr/bin/containerd\x00", Exe: "/usr/bin/containerd", Cgroup: "0::/", VMSize: 42180, VMRSS: 14200,
			},
			{
				PID: dockerdPID, PPID: 1, Comm: "dockerd",
				Cmdline: "/usr/bin/dockerd\x00--config-file=/tmp/dockerd/daemon.json\x00-H\x00unix:///var/run/docker.sock\x00-H\x00tcp://0.0.0.0:2375\x00",
				Exe:     "/usr/bin/dockerd", Cgroup: "0::/", VMSize: 68420, VMRSS: 22400,
			},
			{
				PID: dockerShimPID, PPID: 1, Comm: "containerd-shim",
				Cmdline: "/usr/bin/containerd-shim-runc-v2\x00-namespace\x00moby\x00-address\x00/tmp/run/containerd/containerd.sock\x00",
				Exe:     "/usr/bin/containerd-shim-runc-v2", Cgroup: "0::/", VMSize: 13120, VMRSS: 4100,
			},
			{
				PID: dockerAppPID, PPID: dockerShimPID, Comm: "sh",
				Cmdline: "/bin/sh\x00-c\x00while true; do sleep 300; done\x00",
				Exe:     "/bin/busybox", Cgroup: "0::/", VMSize: 1420, VMRSS: 420,
			},
		},
		CgroupV2:     true,
		Embedded:     true,
		DTModel:      "Ubiquiti EdgeRouter X",
		DTCompatible: "ubnt,edgerouter-x\x00mediatek,mt7621-soc",
	})
}

func populateAccounts(nodes map[string]*vfs.Node, now time.Time) {
	put := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	const defaultPasswd = "root:x:0:0:root:/root:/bin/ash\n" +
		"daemon:*:1:1:daemon:/var:/bin/false\n" +
		"ftp:*:55:55:ftp:/home/ftp:/bin/false\n" +
		"network:*:101:101:network:/var:/bin/false\n" +
		"nobody:*:65534:65534:nobody:/var:/bin/false\n" +
		"dnsmasq:x:453:453:dnsmasq:/var/run/dnsmasq:/bin/false\n" +
		"ubus:x:81:81:ubus:/var/run/ubus:/bin/false\n" +
		"logd:x:514:514:logd:/var/run/logd:/bin/false\n" +
		"ntp:x:123:123:ntp:/var/run/ntp:/bin/false\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"admin:x:1000:1000:Router Admin:/home/admin:/bin/ash",
	})
	put("/etc/passwd", passwd, 0o644)

	const defaultGroup = "root:x:0:\ndaemon:x:1:\nftp:x:55:\nubus:x:81:\nnetwork:x:101:\n" +
		"ntp:x:123:\ndnsmasq:x:453:\nlogd:x:514:\nnobody:x:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "admin", GID: 1000},
	})
	put("/etc/group", group, 0o644)

	shadow := env.EnsureShadowSync(env.ReadNodeText(nodes["/etc/shadow"]), passwd, map[string]string{
		"root":  "$5$9a3b1f2c$kP7vM2xR8wQ4nL9tY1bE6dH3jF5cA0gS2uW8zN4pK1/",
		"admin": "$5$4e7c2d8a$mN3pQ7rS1tV5wX9yZ3aB7cD1eF5gH9jK3lM7nP1qR5.",
	}, "*")
	put("/etc/shadow", shadow, 0o600)
	if nodes["/home"] == nil {
		nodes["/home"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 4096}
	}
	if nodes["/home/admin"] == nil {
		nodes["/home/admin"] = &vfs.Node{Mode: fs.ModeDir | 0o750, Owner: "admin", Group: "admin", MTime: now, Size: 4096}
	}
}
