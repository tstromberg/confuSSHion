package ubuntuamd64

import (
	"debug/elf"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// packaged is what packages of Ubuntu 24.04 own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, "root", "root", now)
	for _, dir := range []string{
		"/bin", "/boot", "/boot/efi", "/dev", "/dev/disk", "/dev/disk/by-uuid", "/dev/pts", "/dev/shm",
		"/etc", "/etc/apt", "/etc/ssh", "/etc/systemd", "/etc/systemd/system",
		"/home", "/home/ubuntu", "/home/mlops", "/home/mlops/.ssh", "/home/mchen", "/home/dpatel",
		"/lib", "/mnt", "/opt", "/proc", "/proc/1", "/proc/self", "/proc/net",
		"/proc/sys", "/proc/sys/kernel", "/proc/sys/vm", "/proc/sys/fs",
		"/proc/sys/net", "/proc/sys/net/core", "/proc/sys/net/ipv4",
		"/proc/sys/net/ipv6", "/proc/sys/net/ipv6/conf", "/proc/sys/net/ipv6/conf/all",
		"/root", "/root/.ssh", "/run", "/run/sshd", "/sbin", "/srv", "/srv/models",
		"/sys", "/sys/block", "/sys/block/nvme0n1", "/sys/block/nvme0n1/device",
		"/sys/block/nvme1n1", "/sys/block/nvme1n1/device",
		"/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices",
		"/sys/bus/pci/devices/0000:00:00.0", "/sys/bus/pci/devices/0000:01:00.0",
		"/sys/bus/pci/devices/0000:02:00.0", "/sys/bus/pci/devices/0000:03:00.0",
		"/sys/bus/pci/devices/0000:04:00.0",
		"/sys/class", "/sys/class/dmi", "/sys/class/dmi/id",
		"/sys/class/net", "/sys/class/net/eno1",
		"/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu",
		"/tmp", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin",
		"/usr/local/cuda", "/usr/local/cuda/bin", "/usr/sbin",
		"/var", "/var/cache", "/var/lib", "/var/lib/dpkg", "/var/log",
		"/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/tmp",
	} {
		if existing := nodes[dir]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			continue
		}
		mode := fs.FileMode(0o755)
		owner, group := "root", "root"
		switch dir {
		case "/tmp", "/var/tmp", "/dev/shm":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh", "/boot/efi":
			mode = 0o700
		case "/home/ubuntu":
			owner, group = "ubuntu", "ubuntu"
		case "/home/mlops", "/srv/models":
			owner, group = "mlops", "mlops"
		case "/home/mlops/.ssh":
			mode = 0o700
			owner, group = "mlops", "mlops"
		case "/home/mchen":
			owner, group = "mchen", "mchen"
		case "/home/dpatel":
			owner, group = "dpatel", "dpatel"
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
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC),
		Installed: now.AddDate(0, 0, -211),
		Commands:  linuxfs.Command(linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)),
	}).Date(nodes, now, e.BootTime)
}

// applyLinuxFS fills in the rest of /proc and /sys once every service is
// installed, so that /proc lists the processes ps does.
func (e *Env) applyLinuxFS(nodes map[string]*vfs.Node) {
	amd64ELF := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)
	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginDebian,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		CPUCores:      cpuCores,
		ELFHeader:     amd64ELF,
		InitComm:      "systemd",
		InitCmdline:   "/sbin/init\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		Procs:         e.procEntries(),
		SelfPID:       1200,
		SelfPPID:      812,
		SelfCgroup:    "0::/user.slice/user-0.slice/session-14.scope",
		LibcPath:      "/usr/lib/x86_64-linux-gnu/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "1",
		MaxMapCount:   "262144",
		Interfaces:    e.netInterfaces(time.Now()),
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Addr: "127.0.0.53", Port: 53, UID: 101},
		},
		CgroupV2: true,
		DMI: map[string]string{
			"bios_version":   "3.4",
			"board_name":     "X12DPG-QT6",
			"chassis_vendor": "Supermicro",
		},
	})
	nodes["/proc/net/dev"].Gen = func() []byte { return []byte(linuxfs.ProcNetDev(e.netInterfaces(time.Now()))) }
}

// netInterfaces returns the host's interfaces with their traffic by now.
// What the container sends crosses its veth and then the bridge.
func (e *Env) netInterfaces(now time.Time) []linuxfs.NetInterface {
	secs := uint64(max(now.Sub(e.BootTime), 0).Seconds())
	inContainer := uint64(max(now.Sub(e.BootTime)-containerUp, 0).Seconds())
	ifaces := []linuxfs.NetInterface{
		{
			Name: "eno1", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask,
			Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 2500,
		},
		{Name: "docker0", MAC: dockerMAC, IPv4: "172.17.0.1", Netmask: "255.255.0.0", OperState: "up", MTU: 1500},
		{Name: vethName, MAC: vethMAC, OperState: "up", MTU: 1500, Speed: 10000},
	}
	for i := range ifaces {
		n := &ifaces[i]
		switch n.Name {
		case "eno1":
			n.RxBytes, n.TxBytes = 8_214_600_318+secs*9_412, 301_442_907+secs*2_187
		case "docker0":
			n.RxBytes, n.TxBytes = 1_204_118+inContainer*211, 3_982_004+inContainer*164
		default:
			n.RxBytes, n.TxBytes = 1_286_300+inContainer*225, 4_020_912+inContainer*172
		}
	}
	return ifaces
}

func (*Env) populateDev(nodes map[string]*vfs.Node, mtime time.Time) {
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
		{"/dev/nvidia0", 0o666, 195, 0},
		{"/dev/nvidiactl", 0o666, 195, 255},
		{"/dev/nvidia-uvm", 0o666, 510, 0},
		{"/dev/nvme0", 0o600, 242, 0},
		{"/dev/nvme1", 0o600, 242, 1},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | dev.mode, Owner: "root", Group: "root",
			MTime: mtime, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, dev := range []struct {
		path  string
		major int
		minor int
	}{
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
		{"/dev/nvme0n1p2", 259, 2},
		{"/dev/nvme1n1", 259, 3},
		{"/dev/nvme1n1p1", 259, 4},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | 0o660, Owner: "root", Group: "disk",
			MTime: mtime, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, link := range [][2]string{
		{"/dev/disk/by-uuid/A1B2-C3D4", "../../nvme0n1p1"},
		{"/dev/disk/by-uuid/a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "../../nvme0n1p2"},
		{"/dev/disk/by-uuid/88d1e420-1c7a-4b92-9f11-4c22e81b9a03", "../../nvme1n1p1"},
	} {
		nodes[link[0]] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
			MTime: mtime, Target: link[1], Size: int64(len(link[1])),
		}
	}
	nodes["/swap.img"] = &vfs.Node{
		Mode: 0o600, Owner: "root", Group: "root", MTime: mtime.AddDate(0, 0, -211), Size: 8 << 30,
	}
}

func (e *Env) populateProc(nodes map[string]*vfs.Node, mtime time.Time) {
	setFile(nodes, "/proc/cpuinfo", cpu.CPUInfo(), 0o444, "root", "root", mtime)

	setFile(nodes, "/proc/meminfo", mem.Meminfo(), 0o444, "root", "root", mtime)
	nodes["/proc/meminfo"].Gen = func() []byte { return []byte(mem.At(time.Now()).Meminfo()) }
	setFile(nodes, "/proc/version", kernelBuildLine+"\n", 0o444, "root", "root", mtime)
	if nodes["/proc/self/environ"] == nil {
		setFile(nodes, "/proc/self/environ", "", 0o400, "root", "root", mtime)
	}
	upSecs := max(time.Since(e.BootTime).Seconds(), 60.0)
	setFile(nodes, "/proc/uptime", fmt.Sprintf("%.2f %.2f\n", upSecs, upSecs*15.4), 0o444, "root", "root", mtime)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 15.4)
	setFile(nodes, "/proc/loadavg", "0.24 0.21 0.18 1/1042 2014\n", 0o444, "root", "root", mtime)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg(baseLoad, e.BootTime, 1, 1042, e.pidAt(time.Now()))
	setFile(nodes, "/proc/cmdline",
		"BOOT_IMAGE=/boot/vmlinuz-"+kernelRelease+
			" root=UUID=a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d ro quiet\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/mounts", ubuntuProcMounts(), 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/partitions", ubuntuProcPartitions(), 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/swaps",
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"+
			"/swap.img                               file\t\t8388604\t\t0\t\t-2\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/filesystems",
		"nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\n"+
			"nodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tdevpts\nnodev\toverlay\n\text4\n\tvfat\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/modules",
		"nvidia_uvm 1843200 0 - Live 0xffffffffc1420000 (POE)\n"+
			"nvidia_drm 122880 1 - Live 0xffffffffc13a0000 (POE)\n"+
			"nvidia_modeset 1605632 2 nvidia_drm, Live 0xffffffffc11f0000 (POE)\n"+
			"nvidia 60514304 38 nvidia_uvm,nvidia_modeset, Live 0xffffffffc0200000 (POE)\n"+
			"nvme 61440 3 - Live 0xffffffffc0140000\n"+
			"igc 180224 0 - Live 0xffffffffc0100000\n"+
			"overlay 212992 2 - Live 0xffffffffc00a0000\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/cmdline", "/sbin/init\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/comm", "systemd\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/1/cgroup", "0::/init.scope\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/cmdline", "bash\x00", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/status",
		"Name:\tbash\nState:\tR (running)\nPid:\t1200\nPPid:\t812\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\n",
		0o444, "root", "root", mtime)
	setFile(nodes, "/proc/self/cgroup", "0::/user.slice/user-0.slice/session-14.scope\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/ostype", "Linux\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/version", kernelVersion+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/pid_max", "4194304\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/randomize_va_space", "2\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/kernel/dmesg_restrict", "1\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/nr_hugepages", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/swappiness", "60\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/overcommit_memory", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/vm/max_map_count", "262144\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/ipv4/ip_forward", "1\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/ipv6/conf/all/forwarding", "0\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/net/core/somaxconn", "4096\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/proc/sys/fs/file-max", "9223372036854775807\n", 0o644, "root", "root", mtime)
}

func (*Env) populateSys(nodes map[string]*vfs.Node, mtime time.Time) {
	setFile(nodes, "/sys/devices/system/cpu/online", "0-15\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/devices/system/cpu/present", "0-15\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/net/eno1/address", defaultMAC+"\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/net/eno1/operstate", "up\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/dmi/id/sys_vendor", "Supermicro\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/dmi/id/product_name", "SYS-740GP-TNRT\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/dmi/id/bios_vendor", "American Megatrends Inc.\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/class/dmi/id/board_vendor", "Supermicro\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/vendor", "0x8086\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/device", "0x09a2\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:00:00.0/class", "0x060000\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/device", "0x2684\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:01:00.0/class", "0x030000\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:02:00.0/vendor", "0x144d\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:02:00.0/device", "0xa80a\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:02:00.0/class", "0x010802\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:03:00.0/vendor", "0x8086\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:03:00.0/device", "0x15f3\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:03:00.0/class", "0x020000\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:04:00.0/vendor", "0x144d\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:04:00.0/device", "0xa80a\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/bus/pci/devices/0000:04:00.0/class", "0x010802\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/size", "2000409264\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/rotational", "0\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme0n1/device/model", "SAMSUNG MZVL21T0HCLR-00B00\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme1n1/size", "3907029168\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme1n1/rotational", "0\n", 0o444, "root", "root", mtime)
	setFile(nodes, "/sys/block/nvme1n1/device/model", "SAMSUNG MZVL22T0HBLB-00B00\n", 0o444, "root", "root", mtime)
}

func (e *Env) populateEtc(nodes map[string]*vfs.Node, mtime time.Time) {
	if nodes["/etc/os-release"] == nil {
		setFile(nodes, "/etc/os-release",
			"PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\n"+
				"NAME=\"Ubuntu\"\n"+
				"VERSION_ID=\"24.04\"\n"+
				"VERSION=\"24.04.5 LTS (Noble Numbat)\"\n"+
				"VERSION_CODENAME=noble\n"+
				"ID=ubuntu\n"+
				"ID_LIKE=debian\n"+
				"HOME_URL=\"https://www.ubuntu.com/\"\n",
			0o644, "root", "root", mtime)
	}
	if nodes["/etc/debian_version"] == nil {
		setFile(nodes, "/etc/debian_version", "trixie/sid\n", 0o644, "root", "root", mtime)
	}
	setFile(nodes, "/etc/lsb-release",
		"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\nDISTRIB_CODENAME=noble\nDISTRIB_DESCRIPTION=\"Ubuntu 24.04.5 LTS\"\n",
		0o644, "root", "root", mtime)
	setFile(nodes, "/etc/hostname", e.Config.Hostname+"\n", 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/hosts", fmt.Sprintf("127.0.0.1\tlocalhost\n127.0.1.1\t%s %s\n%s\t%s %s\n",
		e.FQDN(), e.Config.Hostname, e.Config.IPv4, e.FQDN(), e.Config.Hostname), 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/resolv.conf", fmt.Sprintf("search %s\nnameserver 127.0.0.53\n", e.Config.Domain), 0o644, "root", "root", mtime)
	setFile(nodes, "/etc/issue", "Ubuntu 24.04.5 LTS \\n \\l\n\n", 0o644, "root", "root", mtime)
	delete(nodes, "/etc/motd")
	setFile(nodes, "/etc/sysctl.conf", "net.ipv4.ip_forward = 1\nvm.max_map_count = 262144\n", 0o644, "root", "root", mtime)
	if _, ok := nodes["/etc/fstab"]; !ok {
		setFile(nodes, "/etc/fstab",
			"# /etc/fstab: static file system information.\n"+
				"UUID=a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d\t/\text4\terrors=remount-ro\t0\t1\n"+
				"UUID=A1B2-C3D4\t/boot/efi\tvfat\tumask=0077\t0\t1\n"+
				"UUID=88d1e420-1c7a-4b92-9f11-4c22e81b9a03\t/srv/models\text4\tdefaults,noatime\t0\t2\n"+
				"/swap.img\tnone\tswap\tsw\t0\t0\n",
			0o644, "root", "root", mtime)
	}
	if _, ok := nodes["/etc/crontab"]; !ok {
		setFile(nodes, "/etc/crontab",
			"# /etc/crontab: system-wide crontab\n"+
				"SHELL=/bin/sh\n"+
				"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"+
				"17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"+
				"25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"+
				"47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n"+
				"52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n",
			0o644, "root", "root", mtime)
	}
	setFile(nodes, "/etc/ssh/sshd_config",
		"Port 22\nPermitRootLogin yes\nPubkeyAuthentication yes\nPasswordAuthentication yes\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n",
		0o644, "root", "root", mtime)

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
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n" +
		"systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin\n" +
		"systemd-timesync:x:997:997:systemd Time Synchronization:/:/usr/sbin/nologin\n" +
		"systemd-resolve:x:991:991:systemd Resolver:/:/usr/sbin/nologin\n" +
		"messagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n" +
		"syslog:x:101:102::/nonexistent:/usr/sbin/nologin\n" +
		"polkitd:x:990:990:User for polkitd:/:/usr/sbin/nologin\n" +
		"tcpdump:x:102:105::/nonexistent:/usr/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"sshd:x:104:65534::/run/sshd:/usr/sbin/nologin",
		"nvidia-persistenced:x:112:118:NVIDIA Persistence Daemon,,,:/nonexistent:/usr/sbin/nologin",
		"mysql:x:113:119:MySQL Server,,,:/nonexistent:/bin/false",
		"node_exporter:x:996:996:Prometheus Node Exporter:/nonexistent:/usr/sbin/nologin",
		"ubuntu:x:1000:1000:Ubuntu,,,:/home/ubuntu:/bin/bash",
		"mlops:x:1001:1001:ML Operations,,,:/home/mlops:/bin/bash",
		"mchen:x:1002:1002:Maya Chen,,,:/home/mchen:/bin/bash",
		"dpatel:x:1003:1003:Dev Patel (offboarded),,,:/home/dpatel:/usr/sbin/nologin",
		"deploy:x:1004:1004:Deployment User,,,:/home/deploy:/bin/bash",
	})
	setFile(nodes, "/etc/passwd", passwd, 0o644, "root", "root", mtime)

	const defaultGroup = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog\ntty:x:5:\ndisk:x:6:\nlp:x:7:\n" +
		"mail:x:8:\nnews:x:9:\nuucp:x:10:\nman:x:12:\nproxy:x:13:\nkmem:x:15:\ndialout:x:20:\n" +
		"sudo:x:27:\nwww-data:x:33:\nbackup:x:34:\noperator:x:37:\nshadow:x:42:\nvideo:x:44:\n" +
		"plugdev:x:46:\nstaff:x:50:\nusers:x:100:\nnogroup:x:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "adm", GID: 4, Members: []string{"syslog", "ubuntu", "mlops"}},
		{Name: "sudo", GID: 27, Members: []string{"ubuntu", "mlops"}},
		{Name: "shadow", GID: 42},
		{Name: "video", GID: 44, Members: []string{"mlops", "mchen"}},
		{Name: "nvidia-persistenced", GID: 118},
		{Name: "mysql", GID: 119},
		{Name: "render", GID: 992, Members: []string{"mlops", "mchen"}},
		{Name: "node_exporter", GID: 996},
		{Name: "docker", GID: 998, Members: []string{"ubuntu", "mlops", "mchen", "deploy"}},
		{Name: "ubuntu", GID: 1000},
		{Name: "mlops", GID: 1001},
		{Name: "mchen", GID: 1002},
		{Name: "dpatel", GID: 1003},
		{Name: "deploy", GID: 1004},
	})
	setFile(nodes, "/etc/group", group, 0o644, "root", "root", mtime)

	shadow := env.EnsureShadowSync(env.ReadNodeText(nodes["/etc/shadow"]), passwd, map[string]string{
		"root":   "$y$j9T$Q4a9xR7vN2mK8pL1sW5yB0$9xK3mP7qR2vT8wZ1aB4cD6eF8gH0jK2lM4nP6qR8sT0",
		"ubuntu": "$y$j9T$V7b2mN9kP4qR6tY8uW1zX3$2aC4eG6iK8mO0qS2uW4yA6cE8gI0kM2oQ4sU6wY8aC0",
		"mlops":  "$y$j9T$K8n4pQ2rS6tV9wX1yZ3aB5$5dF7hJ9lN1pR3tV5xZ7bD9fH1jL3nP5rT7vX9zB1dF3",
		"mchen":  "$y$j9T$M3p7rT1vX5zB9dF2hJ6lN0$8gI2kM6oQ0sU4wY8aC1eG5iK9mO3qS7uW1yA5cE9gI2",
		"dpatel": "!$y$j9T$P6r0tV4xZ8bD2fH5jL9nP3$4cE8gI2kM6oQ0sU3wY7aC1eG5iK9mO2qS6uW0yA4cE8gI1",
		"deploy": "$y$j9T$R1s5tW9xY3zA7bC1dE5fG9$3kM7oQ1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5kM9",
	}, "*")
	setFile(nodes, "/etc/shadow", shadow, 0o640, "root", "shadow", mtime)
	ensureDir(nodes, "/home/deploy", 0o750, "deploy", "deploy", mtime)
	ensureDir(nodes, "/etc/sudoers.d", 0o750, "root", "root", mtime)
	setFile(nodes, "/etc/sudoers.d/90-mlops",
		"mlops ALL=(ALL) NOPASSWD: /usr/bin/nvidia-smi, /usr/bin/docker\n"+
			"# dpatel ALL=(ALL) NOPASSWD: /usr/bin/nvidia-smi  # offboarded 2026-08\n",
		0o440, "root", "root", mtime)
}

func (e *Env) populateUsersAndLogs(nodes map[string]*vfs.Node, mtime time.Time) {
	setFile(nodes, "/root/.bash_history", "nvidia-smi\ndocker ps\nlscpu\ndf -h\nfree -h\n", 0o600, "root", "root", mtime)
	setFile(nodes, "/srv/models/README.md",
		"# GPU Compute Node ("+e.Config.Hostname+")\nGPU: NVIDIA GeForce RTX 4090 (24 GiB)\nCUDA: 12.4\n",
		0o644, "mlops", "mlops", mtime)
	setFile(nodes, "/var/log/syslog",
		fmt.Sprintf("%s %s systemd[1]: Started nvidia-persistenced.service.\n",
			mtime.Format(time.RFC3339), e.Config.Hostname),
		0o640, "root", "root", mtime)
}

func (*Env) populateCommandStubs(nodes map[string]*vfs.Node, mtime time.Time) {
	amd64Stub := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)

	install := func(dir string, names []string) {
		for _, name := range names {
			p := dir + "/" + name
			if nodes[p] == nil {
				nodes[p] = linuxfs.Command(amd64Stub).Node(p, mtime)
			}
		}
	}
	install("/usr/bin", []string{
		"bash", "sh", "dash", "true", "false", "echo", "test", "[",
		"sleep", "nohup", "setsid", "nice", "ionice", "timeout", "printf", "stdbuf", "screen", "tmux",
		"pwd", "env", "which", "basename", "dirname", "readlink", "seq", "xargs", "renice", "strip", "expr",
		"cat", "more", "less", "rm", "mkdir", "mkfifo", "rmdir", "cp", "mv", "touch", "chmod", "chown", "ln",
		"find", "file", "strings", "dd", "tar", "gzip", "gunzip", "unzip",
		"sha256sum", "sha512sum", "sha1sum", "md5sum", "cksum", "base64", "openssl",
		"head", "tail", "grep", "egrep", "fgrep", "wc", "sort", "uniq", "cut", "tr", "tty", "sed", "awk",
		"date", "whoami", "logname", "groups", "getent", "crontab", "man", "apropos", "whatis",
		"uname", "arch", "hostname", "hostid", "nproc", "lscpu", "lsblk", "lspci", "lsusb", "lsmod",
		"free", "vmstat", "uptime", "dmesg", "ps", "top", "pgrep", "pkill", "killall", "pidof", "vi", "vim", "view",
		"who", "w", "last", "lastlog", "id", "stat", "ls", "df", "mount", "umount", "findmnt", "chattr", "lsattr",
		"ss", "netstat", "ping", "ping6", "traceroute", "traceroute6", "lsof", "fuser", "systemctl", "journalctl", "systemd-detect-virt",
		"dpkg", "apt", "apt-get", "apt-cache", "passwd", "su", "sudo",
		"nvidia-smi", "docker", "python3", "perl", "wget", "curl", "scp", "ssh", "telnet", "nc",
	})
	install("/usr/local/cuda/bin", []string{"nvcc"})
	install("/usr/sbin", []string{
		"sshd", "ip", "ifconfig", "sysctl", "lsmod", "modprobe", "dmidecode", "chpasswd", "chroot",
		"fdisk", "blkid", "swapon",
		"useradd", "adduser", "usermod", "userdel", "deluser", "groupadd", "addgroup", "groupdel", "delgroup",
		"iptables", "ip6tables", "iptables-save", "ip6tables-save", "iptables-restore", "ip6tables-restore",
		"nft", "ufw", "shutdown", "reboot", "halt", "poweroff", "cron", "init", "nologin",
	})
	install("/usr/lib/openssh", []string{"sftp-server"})
	install("/usr/bin", []string{"gpasswd"})
	for i := range services {
		exe, _, _ := strings.Cut(services[i].args, " ")
		if path.IsAbs(exe) {
			if strings.HasPrefix(exe, "/sbin/") { // a link to usr/sbin
				exe = "/usr" + exe
			}
			install(path.Dir(exe), []string{path.Base(exe)})
		}
	}
	install("/usr/bin", []string{"dbus-daemon", "docker-proxy"})
	for _, link := range [][2]string{{"/bin", "usr/bin"}, {"/sbin", "usr/sbin"}} {
		if n := nodes[link[0]]; n != nil && n.Mode.IsDir() && !hasChildUnder(nodes, link[0]) {
			nodes[link[0]] = &vfs.Node{
				Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
				MTime: mtime, Target: link[1], Size: int64(len(link[1])),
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
	if n := nodes[dir]; n != nil && n.Mode.IsDir() { // settleDirs gives it a size
		return
	}
	nodes[dir] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: mtime, Size: 4096}
}

func setFile(nodes map[string]*vfs.Node, filePath, content string, mode fs.FileMode, owner, group string, mtime time.Time) {
	data := []byte(content)
	nodes[filePath] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: mtime, Data: data, Size: int64(len(data))}
}

func readNodeText(n *vfs.Node) string {
	if n == nil {
		return ""
	}
	if len(n.Data) > 0 {
		return string(n.Data)
	}
	if n.Source != nil && n.Size > 0 {
		if raw, err := io.ReadAll(io.NewSectionReader(n.Source, 0, n.Size)); err == nil {
			return string(raw)
		}
	}
	return ""
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	groupNames := make(map[int]string)
	for line := range strings.Lines(readNodeText(nodes["/etc/group"])) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 3 {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				groupNames[gid] = f[0]
			}
		}
	}
	var users []env.User
	for line := range strings.Lines(readNodeText(nodes["/etc/passwd"])) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := groupNames[gid]
		if grp == "" {
			grp = strconv.Itoa(gid)
		}
		users = append(users, env.User{Name: f[0], UID: uid, GID: gid, Group: grp, GECOS: f[4], Home: f[5], Shell: f[6]})
	}
	return users
}
