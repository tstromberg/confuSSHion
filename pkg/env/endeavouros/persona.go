package endeavouros

import (
	"debug/elf"
	_ "embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// packaged is what packages of Arch Linux, as on an EndeavourOS host own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good amd_lbr_v2 nopl xtopology nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpuid_fault cpb cat_l3 cdp_l3 hw_pstate ssbd mba perfmon_v2 ibrs ibpb stibp ibrs_enhanced vmmcall fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local user_shstk avx_vnni avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd amd_ppin cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif x2avic v_spec_ctrl vnmi avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq la57 rdpid bus_lock_detect movdiri movdir64b overflow_recov succor smca fsrm avx512_vp2intersect flush_l1d debug_swap amd_lbr_pmc_freeze"

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	putDir := func(p string, mode fs.FileMode, owner, group string) {
		if existing := nodes[p]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			return
		}
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: now, Size: 4096}
		}
	}
	putFile := func(p, body string, mode fs.FileMode, owner, group string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: now, Data: data, Size: int64(len(data))}
	}
	elfHdr := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = linuxfs.Command(elfHdr).Node(p, now)
		}
	}

	for _, d := range []string{
		"/", "/usr", "/usr/bin", "/usr/lib", "/usr/lib/systemd", "/usr/local", "/usr/local/bin", "/usr/local/sbin",
		"/usr/share", "/usr/share/zoneinfo", "/usr/share/zoneinfo/America",
		"/opt", "/opt/cuda", "/opt/cuda/bin",
		"/efi", "/boot", "/mnt", "/mnt/tank", "/data", "/data/vllm", "/data/vllm/models", "/data/vllm/logs", "/srv",
		"/etc", "/etc/cron.d", "/etc/pacman.d", "/etc/pacman.d/gnupg", "/etc/ssh", "/etc/systemd", "/etc/systemd/system",
		"/etc/NetworkManager", "/etc/NetworkManager/system-connections",
		"/home", "/home/alex", "/home/alex/.ssh", "/home/alex/notes", "/home/alex/scripts", "/home/alex/projects", "/home/alex/projects/inference-bench",
		"/home/deploy", "/home/deploy/.ssh",
		"/root", "/root/.ssh",
		"/tmp", "/var", "/var/cache", "/var/cache/pacman", "/var/cache/pacman/pkg",
		"/var/lib", "/var/lib/pacman", "/var/lib/pacman/local", "/var/lib/postgres", "/var/lib/postgres/data",
		"/var/log", "/var/log/journal", "/var/spool", "/var/spool/cron", "/var/tmp",
		"/run", "/run/postgresql", "/run/sshd", "/run/systemd", "/run/user", "/run/user/1000",
		"/proc", "/proc/1", "/proc/self", "/proc/net",
		"/proc/sys", "/proc/sys/kernel", "/proc/sys/vm", "/proc/sys/fs",
		"/proc/sys/net", "/proc/sys/net/core", "/proc/sys/net/ipv4",
		"/proc/sys/net/ipv6", "/proc/sys/net/ipv6/conf", "/proc/sys/net/ipv6/conf/all",
		"/sys", "/sys/block",
		"/sys/block/nvme0n1", "/sys/block/nvme0n1/device",
		"/sys/block/nvme1n1", "/sys/block/nvme1n1/device",
		"/sys/block/nvme2n1", "/sys/block/nvme2n1/device",
		"/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices",
		"/sys/bus/pci/devices/0000:00:00.0", "/sys/bus/pci/devices/0000:01:00.0",
		"/sys/bus/pci/devices/0000:61:00.0", "/sys/bus/pci/devices/0000:64:00.0",
		"/sys/bus/pci/devices/0000:78:00.0", "/sys/bus/pci/devices/0000:c1:00.0",
		"/sys/class", "/sys/class/dmi", "/sys/class/dmi/id",
		"/sys/class/net", "/sys/class/net/eno1", "/sys/class/net/enp103s0", "/sys/class/net/wlan0",
		"/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu", "/sys/devices/system/cpu/smt",
		"/sys/firmware", "/sys/firmware/efi", "/sys/firmware/efi/efivars",
		"/sys/fs", "/sys/fs/cgroup",
		"/dev", "/dev/disk", "/dev/disk/by-uuid", "/dev/pts", "/dev/shm",
	} {
		mode := fs.FileMode(0o755)
		owner, group := "root", "root"
		switch d {
		case "/tmp", "/var/tmp", "/dev/shm":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh", "/efi":
			mode = 0o700
		case "/home/alex", "/home/alex/notes", "/home/alex/scripts", "/home/alex/projects", "/home/alex/projects/inference-bench", "/run/user/1000":
			owner, group = "alex", "alex"
		case "/home/alex/.ssh":
			mode = 0o700
			owner, group = "alex", "alex"
		case "/home/deploy":
			owner, group = "deploy", "deploy"
		case "/home/deploy/.ssh":
			mode = 0o700
			owner, group = "deploy", "deploy"
		case "/data/vllm", "/data/vllm/models", "/data/vllm/logs":
			owner, group = "vllm", "vllm"
		default:
		}
		putDir(d, mode, owner, group)
	}

	// Arch/EndeavourOS merged /usr layout.
	for _, link := range [][2]string{
		{"/bin", "usr/bin"},
		{"/sbin", "usr/bin"},
		{"/usr/sbin", "bin"},
		{"/lib", "usr/lib"},
		{"/lib64", "usr/lib"},
	} {
		if _, ok := nodes[link[0]]; !ok {
			nodes[link[0]] = &vfs.Node{
				Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
				MTime: now, Target: link[1], Size: int64(len(link[1])),
			}
		}
	}

	e.populateDev(nodes, now)
	e.populateProc(nodes, now)
	e.populateSys(nodes, now)
	e.populateEtc(nodes, now, putFile)
	e.populateLivedIn(nodes, now, putFile)

	for _, name := range []string{
		"bash", "sh", "fish", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "arch", "hostname", "nproc", "lscpu",
		"lsblk", "lspci", "lsusb", "free", "vmstat", "uptime", "dmesg", "ps", "top", "htop", "vi", "vim", "view",
		"pgrep", "pkill", "killall", "pidof", "w", "who", "last", "lastlog", "id", "whoami",
		"logname", "groups", "getent", "df", "du", "mount", "findmnt", "stat", "readlink", "realpath", "dd", "tar",
		"gzip", "gunzip", "grep", "egrep", "fgrep", "sed", "awk", "gawk", "head", "tail", "wc",
		"sort", "uniq", "cut", "tr", "tty", "tee", "find", "xargs", "which", "env", "printenv", "date",
		"sleep", "true", "false", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum",
		"crontab", "nohup", "setsid", "nice", "ionice", "timeout", "test", "[", "stdbuf", "screen", "tmux", "unzip",
		"chattr", "lsattr", "chroot", "systemctl", "journalctl", "hostnamectl", "timedatectl",
		"loginctl", "systemd-detect-virt", "pacman", "yay", "doas", "sudo", "su", "passwd",
		"chpasswd", "useradd", "usermod", "userdel", "groupadd", "groupdel", "gpasswd",
		"nvidia-smi", "sensors", "zpool", "zfs", "psql", "python3", "python", "perl",
		"gcc", "clang", "go", "rustc", "git", "curl", "wget", "scp", "ssh", "sshd", "nc", "telnet",
		"ip", "ss", "netstat", "ifconfig", "ping", "ping6", "traceroute", "traceroute6", "lsof", "fuser",
		"iptables", "ip6tables", "iptables-save", "iptables-restore", "nft",
		"sysctl", "lsmod", "modprobe", "dmidecode", "fdisk", "blkid", "swapon",
		"shutdown", "reboot", "halt", "poweroff", "init", "crond",
	} {
		putExec("/usr/bin/" + name)
	}
	putExec("/opt/cuda/bin/nvcc")
	putExec("/usr/lib/systemd/systemd")

	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginArch,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline:       "initrd=\\d4684d304a154317a8cf2ee713d263b1\\" + kernelRelease + "\\initrd nvme_load=YES nowatchdog rw root=UUID=45ae3972-aa2f-46fc-b86a-69c5aa908a9c systemd.machine_id=d4684d304a154317a8cf2ee713d263b1",
		CPUCores:      cpuThreads,
		ELFHeader:     elfHdr,
		InitComm:      "systemd",
		InitCmdline:   "/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00--deserialize=62\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		SelfPID:       1200,
		SelfPPID:      912,
		SelfCgroup:    "0::/user.slice/user-1000.slice/session-1.scope",
		LibcPath:      "/usr/lib/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "0",
		PIDMax:        "4194304",
		Swappiness:    "60",
		CgroupV2:      true,
		CgroupCtrls:   "cpuset cpu io memory hugetlb pids rdma misc",
		Interfaces: []linuxfs.NetInterface{
			{
				Name:      "eno1",
				MAC:       defaultMAC,
				IPv4:      e.Config.IPv4,
				Netmask:   defaultNetmask,
				Gateway:   e.Config.Gateway,
				OperState: "up",
				MTU:       1500,
				Speed:     10000,
				RxBytes:   184210948210,
				TxBytes:   42910482190,
			},
			{Name: "enp103s0", MAC: "74:56:3c:8a:41:0a", OperState: "down", MTU: 1500},
			{Name: "wlan0", MAC: "28:c5:d2:91:4b:12", OperState: "down", MTU: 1500},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Addr: "0.0.0.0", Port: 22, UID: 0},
			{Addr: "0.0.0.0", Port: 2375, UID: 0},
			{Addr: "127.0.0.1", Port: 5432, UID: 970},
			{Addr: "0.0.0.0", Port: 8000, UID: 971},
			{Addr: "0.0.0.0", Port: 8888, UID: 971},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "nvme2n1", Model: "WD_BLACK SN8100 4000GB", Size: 7814037168, Rotational: 0},
			{Name: "nvme1n1", Model: "WD_BLACK SN8100 HS 8000GB", Size: 15628053168, Rotational: 0},
			{Name: "nvme0n1", Model: "Samsung SSD 970 EVO Plus 1TB", Size: 1953525168, Rotational: 0},
		},
		Partitions: `major minor  #blocks  name

 259        0 3907018584 nvme2n1
 259        2    2097152 nvme2n1p1
 259        3 3904919552 nvme2n1p2
 259        1 7814026584 nvme1n1
 259        4 7814016344 nvme1n1p1
 259        5       8192 nvme1n1p9
 259        6  976762584 nvme0n1
 259        7  976752344 nvme0n1p1
 259        8       8192 nvme0n1p9
`,
		DMI: map[string]string{
			"sys_vendor":      "Gigabyte Technology Co., Ltd.",
			"product_name":    "TRX50 AI TOP",
			"product_version": "Default string-CF",
			"board_vendor":    "Gigabyte Technology Co., Ltd.",
			"board_name":      "TRX50 AI TOP",
			"bios_vendor":     "American Megatrends International, LLC.",
			"bios_version":    "F12g",
			"bios_date":       "03/31/2026",
			"chassis_type":    "3",
		},
	})
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		Installed: now.AddDate(0, 0, -412),
		Commands:  linuxfs.Command(elfHdr),
	}).Date(nodes, now, e.BootTime)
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
		{"/dev/zfs", 0o666, 10, 249},
		{"/dev/nvme0", 0o600, 242, 0},
		{"/dev/nvme1", 0o600, 242, 1},
		{"/dev/nvme2", 0o600, 242, 2},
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
		{"/dev/nvme0n1", 259, 6},
		{"/dev/nvme0n1p1", 259, 7},
		{"/dev/nvme0n1p2", 259, 8},
		{"/dev/nvme0n1p9", 259, 9},
		{"/dev/nvme1n1", 259, 1},
		{"/dev/nvme1n1p1", 259, 4},
		{"/dev/nvme1n1p9", 259, 5},
		{"/dev/nvme2n1", 259, 0},
		{"/dev/nvme2n1p1", 259, 2},
		{"/dev/nvme2n1p2", 259, 3},
		{"/dev/sr0", 11, 0},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | 0o660, Owner: "root", Group: "disk",
			MTime: mtime, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, link := range [][2]string{
		{"/dev/disk/by-uuid/8592-4B92", "../../nvme2n1p1"},
		{"/dev/disk/by-uuid/45ae3972-aa2f-46fc-b86a-69c5aa908a9c", "../../nvme2n1p2"},
	} {
		nodes[link[0]] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
			MTime: mtime, Target: link[1], Size: int64(len(link[1])),
		}
	}
}

func (e *Env) populateProc(nodes map[string]*vfs.Node, mtime time.Time) {
	put := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o444, Owner: "root", Group: "root", MTime: mtime, Data: data, Size: int64(len(data))}
	}
	var cpuinfo strings.Builder
	for i := range cpuThreads {
		coreID := i % cpuCores
		apicID := coreID*2 + i/cpuCores
		mhz := 3650.291 + float64(i%7)*85.120
		fmt.Fprintf(&cpuinfo,
			"processor\t: %d\nvendor_id\t: AuthenticAMD\ncpu family\t: 26\nmodel\t\t: 8\n"+
				"model name\t: %s\nstepping\t: 1\nmicrocode\t: 0xb008121\ncpu MHz\t\t: %.3f\n"+
				"cache size\t: 1024 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
				"apicid\t\t: %d\ninitial apicid\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 16\nwp\t\t: yes\n"+
				"flags\t\t: %s\n"+
				"bugs\t\t: sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass srso spectre_v2_user tsa vmscape tlbi\n"+
				"bogomips\t: 6392.15\nTLB size\t: 192 4K pages\nclflush size\t: 64\ncache_alignment\t: 64\n"+
				"address sizes\t: 52 bits physical, 57 bits virtual\n"+
				"power management: ts ttp tm hwpstate cpb eff_freq_ro [13] [14]\n\n",
			i, cpuModelName, mhz, cpuThreads, coreID, cpuCores, apicID, apicID, cpuFlags,
		)
	}
	put("/proc/cpuinfo", cpuinfo.String())

	put("/proc/meminfo", fmt.Sprintf(`MemTotal:       %d kB
MemFree:        107907228 kB
MemAvailable:   165641232 kB
Buffers:         5263108 kB
Cached:         80660336 kB
SwapCached:            0 kB
Active:         31702512 kB
Inactive:       62796084 kB
Active(anon):   23841780 kB
Inactive(anon): 22010672 kB
Active(file):    7860732 kB
Inactive(file): 40785412 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Zswap:                 0 kB
Zswapped:              0 kB
Dirty:              3440 kB
Writeback:             0 kB
AnonPages:       8248336 kB
Mapped:         37897564 kB
Shmem:          37176100 kB
KReclaimable:   11274880 kB
Slab:           14657352 kB
SReclaimable:   11274880 kB
SUnreclaim:      3382472 kB
HugePages_Total:       0
HugePages_Free:        0
Hugepagesize:       2048 kB
`, memTotalKB))

	put("/proc/version", kernelBuildLine+"\n")
	put("/proc/cmdline", "initrd=\\d4684d304a154317a8cf2ee713d263b1\\"+kernelRelease+"\\initrd nvme_load=YES nowatchdog rw root=UUID=45ae3972-aa2f-46fc-b86a-69c5aa908a9c systemd.machine_id=d4684d304a154317a8cf2ee713d263b1\n")
	upSec := max(time.Since(e.BootTime).Seconds(), 120.0)
	put("/proc/uptime", fmt.Sprintf("%.2f %.2f\n", upSec, upSec*float64(cpuThreads)*0.72))
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, float64(cpuThreads)*0.72)
	put("/proc/loadavg", "3.20 3.86 3.85 3/3412 2911321\n")
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{3.20, 3.86, 3.85}, e.BootTime, 3, 3412, 2911321)
	put("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	put("/proc/stat", "cpu  2480340572 294378342 378223498 8172587352 233117315 24326894 10512212 0 0 0\n"+
		"cpu0 28410494 2306371 5239397 49960497 2775770 231177 1200104 0 0 0\n"+
		"cpu1 32523647 2424615 6783798 45982863 1781089 200807 568887 0 0 0\n"+
		"processes 2911321\nprocs_running 3\nprocs_blocked 0\n")
	put("/proc/filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tproc\nnodev\tcgroup2\n\text4\n\tvfat\n\tzfs\n")
	put("/proc/mounts", `/dev/nvme2n1p2 / ext4 rw,noatime 0 0
devtmpfs /dev devtmpfs rw,nosuid,size=4096k,nr_inodes=32879068,mode=755,inode64 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64,usrquota 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=600,ptmxmode=000 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev,size=52641216k,mode=755 0 0
tmpfs /tmp tmpfs rw,noatime,size=16777216k,inode64 0 0
/dev/nvme2n1p1 /efi vfat rw,relatime,fmask=0137,dmask=0027 0 0
tank/pgdata /var/lib/postgres/data zfs rw,noatime,xattr,posixacl,casesensitive 0 0
tank/pgdata/wal /var/lib/postgres/data/pg_wal zfs rw,noatime,xattr,posixacl,casesensitive 0 0
evo /data zfs rw,relatime,xattr,noacl,casesensitive 0 0
evo/vllm /data/vllm zfs rw,relatime,xattr,noacl,casesensitive 0 0
`)
	put("/proc/modules", `nvidia_uvm 6819840 2 - Live 0xffffffffc2900000 (OE)
nvidia_drm 151552 4 - Live 0xffffffffc28a0000 (OE)
nvidia_modeset 1687552 3 nvidia_drm, Live 0xffffffffc2700000 (OE)
nvidia 12963840 128 nvidia_uvm,nvidia_modeset, Live 0xffffffffc1a80000 (OE)
zfs 6422528 8 - Live 0xffffffffc1400000 (POE)
spl 176128 1 zfs, Live 0xffffffffc13c0000 (OE)
atlantic 245760 0 - Live 0xffffffffc1340000
ath12k 897024 0 - Live 0xffffffffc1220000
kvm_amd 253952 0 - Live 0xffffffffc11c0000
kvm 1433600 1 kvm_amd, Live 0xffffffffc1050000
amd64_edac 69632 0 - Live 0xffffffffc1020000
k10temp 16384 0 - Live 0xffffffffc0ff0000
nvme 69632 6 - Live 0xffffffffc0fc0000
ext4 1142784 1 - Live 0xffffffffc0e80000
vfat 24576 1 - Live 0xffffffffc0e40000
`)
	put("/proc/1/cgroup", "0::/init.scope\n")
	put("/proc/1/cmdline", "/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00--deserialize=62\x00")
	put("/proc/1/comm", "systemd\n")
	put("/proc/self/cgroup", "0::/user.slice/user-1000.slice/session-1.scope\n")
	put("/proc/sys/kernel/ostype", "Linux\n")
	put("/proc/sys/kernel/osrelease", kernelRelease+"\n")
	put("/proc/sys/kernel/hostname", e.Config.Hostname+"\n")
	put("/proc/sys/kernel/randomize_va_space", "2\n")
	put("/proc/sys/kernel/dmesg_restrict", "1\n")
	put("/proc/sys/kernel/unprivileged_userns_clone", "1\n")
	put("/proc/sys/vm/swappiness", "60\n")
	put("/proc/sys/net/ipv4/ip_forward", "0\n")
	put("/proc/sys/net/core/somaxconn", "4096\n")
}

func (e *Env) populateSys(nodes map[string]*vfs.Node, mtime time.Time) {
	put := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o444, Owner: "root", Group: "root", MTime: mtime, Data: data, Size: int64(len(data))}
	}
	put("/sys/class/dmi/id/sys_vendor", "Gigabyte Technology Co., Ltd.\n")
	put("/sys/class/dmi/id/product_name", "TRX50 AI TOP\n")
	put("/sys/class/dmi/id/product_version", "Default string-CF\n")
	put("/sys/class/dmi/id/board_vendor", "Gigabyte Technology Co., Ltd.\n")
	put("/sys/class/dmi/id/board_name", "TRX50 AI TOP\n")
	put("/sys/class/dmi/id/bios_vendor", "American Megatrends International, LLC.\n")
	put("/sys/class/dmi/id/bios_version", "F12g\n")
	put("/sys/class/dmi/id/bios_date", "03/31/2026\n")
	put("/sys/class/net/eno1/address", defaultMAC+"\n")
	put("/sys/class/net/eno1/operstate", "up\n")
	put("/sys/class/net/eno1/mtu", "1500\n")
	put("/sys/class/net/enp103s0/operstate", "down\n")
	put("/sys/class/net/wlan0/operstate", "down\n")
	put("/sys/devices/system/cpu/online", fmt.Sprintf("0-%d\n", cpuThreads-1))
	put("/sys/devices/system/cpu/present", fmt.Sprintf("0-%d\n", cpuThreads-1))
	put("/sys/devices/system/cpu/smt/active", "1\n")
	put("/sys/block/nvme2n1/device/model", "WD_BLACK SN8100 4000GB\n")
	put("/sys/block/nvme1n1/device/model", "WD_BLACK SN8100 HS 8000GB\n")
	put("/sys/block/nvme0n1/device/model", "Samsung SSD 970 EVO Plus 1TB\n")
	put("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n")
	put("/sys/bus/pci/devices/0000:01:00.0/device", "0x2bb1\n")
	put("/sys/bus/pci/devices/0000:01:00.0/class", "0x030000\n")
	put("/sys/fs/cgroup/memory.max", "max\n")
}

func (e *Env) populateEtc(
	nodes map[string]*vfs.Node,
	mtime time.Time,
	putFile func(p, body string, mode fs.FileMode, owner, group string),
) {
	putFile("/usr/lib/os-release", `NAME="EndeavourOS"
PRETTY_NAME="EndeavourOS"
ID="endeavouros"
ID_LIKE="arch"
BUILD_ID="2026.08.15"
ANSI_COLOR="38;2;23;147;209"
HOME_URL="https://endeavouros.com"
DOCUMENTATION_URL="https://discovery.endeavouros.com"
SUPPORT_URL="https://forum.endeavouros.com"
BUG_REPORT_URL="https://forum.endeavouros.com/c/general-system/endeavouros-installation"
PRIVACY_POLICY_URL="https://endeavouros.com/privacy-policy-2/"
LOGO="endeavouros"
`, 0o644, "root", "root")
	nodes["/etc/os-release"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
		MTime: mtime, Target: "../usr/lib/os-release", Size: int64(len("../usr/lib/os-release")),
	}
	putFile("/etc/lsb-release", `DISTRIB_ID="EndeavourOS"
DISTRIB_RELEASE="rolling"
DISTRIB_DESCRIPTION="EndeavourOS Linux"
DISTRIB_CODENAME="rolling"
`, 0o644, "root", "root")
	putFile("/etc/arch-release", "\n", 0o644, "root", "root")
	putFile("/etc/issue", "\\S{PRETTY_NAME} \\r (\\l)\n", 0o644, "root", "root")
	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644, "root", "root")
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1\tlocalhost\n::1\t\tlocalhost\n%s\t%s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname), 0o644, "root", "root")
	putFile("/etc/resolv.conf", "# Generated by NetworkManager\nsearch "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n", 0o644, "root", "root")
	putFile("/etc/locale.conf", "LANG=en_US.UTF-8\n", 0o644, "root", "root")
	putFile("/etc/vconsole.conf", "KEYMAP=us\nXKBLAYOUT=us\n", 0o644, "root", "root")
	putFile("/etc/timezone", "America/New_York\n", 0o644, "root", "root")
	if _, ok := nodes["/etc/crontab"]; !ok {
		putFile("/etc/crontab",
			"SHELL=/bin/bash\n"+
				"PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"+
				"MAILTO=root\n\n"+
				"# For details see man 4 crontabs\n",
			0o644, "root", "root")
	}
	nodes["/etc/localtime"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
		MTime: mtime, Target: "/usr/share/zoneinfo/America/New_York", Size: int64(len("/usr/share/zoneinfo/America/New_York")),
	}
	putFile("/etc/shells", `# Pathnames of valid login shells.
# See shells(5) for details.

/bin/sh
/bin/bash
/bin/rbash
/usr/bin/sh
/usr/bin/bash
/usr/bin/rbash
/usr/bin/systemd-home-fallback-shell
/usr/bin/git-shell
/usr/bin/fish
/bin/fish
`, 0o644, "root", "root")
	putFile("/etc/bash.bashrc", `#
# /etc/bash.bashrc
#

[[ $- != *i* ]] && return

[[ "$PS1" = '\s-\v\$ ' ]] && PS1='[\u@\h \W]\$ '
`, 0o644, "root", "root")
	putFile("/etc/fstab", `# /etc/fstab: static file system information.
#
# <file system>             <mount point>  <type>  <options>  <dump>  <pass>
UUID=8592-4B92                            /efi           vfat    fmask=0137,dmask=0027 0 2
UUID=45ae3972-aa2f-46fc-b86a-69c5aa908a9c /              ext4    noatime    0 1
tmpfs                                     /tmp           tmpfs   defaults,noatime,mode=1777,size=16G 0 0
`, 0o644, "root", "root")
	putFile("/etc/doas.conf", "permit nopass alex as root\n", 0o600, "root", "root")
	putFile("/etc/pacman.conf", `[options]
HoldPkg     = pacman glibc dracut kernel-install-for-dracut eos-dracut
Architecture = auto
Color
ParallelDownloads = 5
SigLevel    = Required DatabaseOptional
LocalFileSigLevel = Optional

[endeavouros]
SigLevel = PackageRequired
Include = /etc/pacman.d/endeavouros-mirrorlist

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[multilib]
Include = /etc/pacman.d/mirrorlist
`, 0o644, "root", "root")
	putFile("/etc/pacman.d/mirrorlist", "## Arch Linux repository mirrorlist\nServer = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n", 0o644, "root", "root")
	putFile("/etc/pacman.d/endeavouros-mirrorlist", "## EndeavourOS repository mirrorlist\nServer = https://mirror.alpix.eu/endeavouros/repo/$repo/$arch\n", 0o644, "root", "root")
	putFile("/etc/ssh/sshd_config", "# OpenSSH 10.6 daemon configuration (EndeavourOS)\nPort 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nSubsystem sftp /usr/lib/ssh/sftp-server\n", 0o644, "root", "root")
	putFile("/etc/systemd/system/vllm-qwen.service", `[Unit]
Description=vLLM OpenAI API - Qwen3.8 27B FP8
After=network-online.target zfs-mount.service
Wants=network-online.target

[Service]
Type=simple
User=vllm
WorkingDirectory=/data/vllm
Environment=CUDA_VISIBLE_DEVICES=0
ExecStart=/data/vllm/venv/bin/vllm serve Qwen/Qwen3.8-27B-FP8 --host 0.0.0.0 --port 8000 --max-model-len 65536 --gpu-memory-utilization 0.94
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
`, 0o644, "root", "root")

	putFile("/etc/passwd", `root:x:0:0::/root:/bin/bash
bin:x:1:1::/:/usr/bin/nologin
daemon:x:2:2::/:/usr/bin/nologin
http:x:33:33::/srv/http:/usr/bin/nologin
dbus:x:81:81:System Message Bus:/:/usr/bin/nologin
avahi:x:84:84:Avahi mDNS/DNS-SD daemon:/:/usr/bin/nologin
polkitd:x:102:102:User for polkitd:/:/usr/bin/nologin
systemd-journal-remote:x:982:982:systemd Journal Remote:/:/usr/bin/nologin
systemd-network:x:981:981:systemd Network Management:/:/usr/bin/nologin
systemd-resolve:x:980:980:systemd Resolver:/:/usr/bin/nologin
systemd-timesync:x:979:979:systemd Time Synchronization:/:/usr/bin/nologin
clamav:x:64:64:Clam AntiVirus:/var/lib/clamav:/usr/bin/nologin
vllm:x:960:960:vLLM Inference Service:/data/vllm:/usr/bin/nologin
alex:x:1000:1000:Alex Rivera:/home/alex:/bin/bash
deploy:x:1001:1001:Automation Deploy:/home/deploy:/bin/bash
nobody:x:65534:65534:Kernel Overflow User:/:/usr/bin/nologin
`, 0o644, "root", "root")
	putFile("/etc/group", `root:x:0:root
bin:x:1:daemon
daemon:x:2:bin
disk:x:994:alex
wheel:x:998:alex
video:x:986:alex,vllm
render:x:989:alex,vllm
docker:x:966:alex
clamav:x:64:
vllm:x:960:
alex:x:1000:
deploy:x:1001:
nobody:x:65534:
`, 0o644, "root", "root")
	putFile("/etc/shadow", `root:$y$j9T$G8kL2mN9pQ4rS7tU$0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1:20760:0:99999:7:::
alex:$y$j9T$H9mP3nR0qT5uV8wX$1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2:20765:0:99999:7:::
deploy:$y$j9T$J0nQ4oS1rU6vW9xY$2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3:20768:0:99999:7:::
vllm:!:20760::::::
nobody:*:20700::::::
`, 0o600, "root", "root")
}

func (e *Env) populateLivedIn(
	nodes map[string]*vfs.Node,
	mtime time.Time,
	putFile func(p, body string, mode fs.FileMode, owner, group string),
) {
	putFile("/home/alex/.bashrc", `# ~/.bashrc
[[ $- != *i* ]] && return
alias ls='ls --color=auto'
alias ll='ls -lah'
alias gpu='nvidia-smi --query-gpu=name,temperature.gpu,power.draw,memory.used,memory.total,utilization.gpu --format=csv'
export PATH="/opt/cuda/bin:$HOME/.local/bin:$PATH"
PS1='[\u@\h \W]\$ '
`, 0o644, "alex", "alex")
	putFile("/home/alex/.bash_profile", "[[ -f ~/.bashrc ]] && . ~/.bashrc\n", 0o644, "alex", "alex")
	putFile("/home/alex/.bash_history", `nvidia-smi
systemctl status vllm-qwen
zpool status
zfs list
sensors
doas dmidecode -t system
pacman -Qi linux-lts nvidia-open cuda
tail -n 30 /data/vllm/logs/qwen38.log
`, 0o600, "alex", "alex")
	putFile("/home/alex/notes/gpu-bench.md", `# galadriel — RTX PRO 6000 Blackwell Notes

- Board: Gigabyte TRX50 AI TOP (BIOS F12g)
- CPU: AMD Ryzen Threadripper 9980X (64C / 128T)
- RAM: 256 GB DDR5 ECC (no swap)
- GPU: NVIDIA RTX PRO 6000 Blackwell Workstation Edition (96 GB GDDR7, 500W cap)
- Storage:
  - / (ext4) on WD_BLACK SN8100 4TB
  - tank (ZFS) on WD_BLACK SN8100 HS 8TB -> PostgreSQL 18.7 (/var/lib/postgres/data)
  - evo (ZFS) on Samsung 970 EVO Plus 1TB -> /data & /data/vllm

## Throughput (Qwen3.8-27B-FP8, vLLM)
- Prompt eval: ~4,820 tok/s
- Decode (batch=8): ~612 tok/s
- Steady thermal: 84C @ 492W, fan 64%
`, 0o644, "alex", "alex")
	putFile("/home/alex/scripts/vllm-status.sh", `#!/usr/bin/env bash
set -euo pipefail
nvidia-smi --query-gpu=name,temperature.gpu,power.draw,memory.used,memory.total,utilization.gpu --format=csv
systemctl is-active vllm-qwen llm-router postgresql
`, 0o755, "alex", "alex")
	putFile("/home/alex/projects/inference-bench/README.md", "# inference-bench\nLocal FP8 throughput & latency harness for vLLM on RTX PRO 6000 Blackwell.\n", 0o644, "alex", "alex")

	putFile("/home/deploy/.bashrc", "[[ $- != *i* ]] && return\nPS1='[\\u@\\h \\W]\\$ '\n", 0o644, "deploy", "deploy")
	putFile("/root/.bashrc", "[[ $- != *i* ]] && return\nPS1='[\\u@\\h \\W]\\$ '\n", 0o644, "root", "root")

	putFile("/data/vllm/logs/qwen38.log", fmt.Sprintf(`%s INFO [vllm.engine.core] Initializing vLLM engine on NVIDIA RTX PRO 6000 Blackwell Workstation Edition (97887 MiB, CC 12.0)
%s INFO [vllm.model_executor] Loaded Qwen/Qwen3.8-27B-FP8 weights in 11.42s (KV cache: 68.4 GiB)
%s INFO [vllm.entrypoints.openai.api_server] Starting vLLM API server on http://0.0.0.0:8000
`, mtime.Format(time.RFC3339), mtime.Add(12*time.Second).Format(time.RFC3339), mtime.Add(16*time.Second).Format(time.RFC3339)), 0o644, "vllm", "vllm")
	putFile("/data/vllm/models/MANIFEST.txt", "Qwen/Qwen3.8-27B-FP8  36.8G  sha256:9f4c82b01a77\n", 0o644, "vllm", "vllm")

	putFile("/var/log/pacman.log", `[2026-11-29T08:28:40-0500] [PACMAN] Running 'pacman -Syu'
[2026-11-29T08:28:47-0500] [ALPM] upgraded linux-lts (6.18.64-1 -> 6.18.65-1)
[2026-11-29T08:28:48-0500] [ALPM] upgraded nvidia-open (620.73.04-1 -> 620.73.04-2)
[2026-11-29T08:28:49-0500] [ALPM] upgraded cuda (13.4.1-1 -> 13.5.0-1)
[2026-11-29T08:28:51-0500] [ALPM] upgraded postgresql (18.6-1 -> 18.7-1)
[2026-11-29T08:28:53-0500] [ALPM] transaction completed
`, 0o644, "root", "root")
	putFile("/var/log/syslog", fmt.Sprintf(`%s %s systemd[1]: Started OpenSSH Daemon.
%s %s systemd[1]: Started PostgreSQL database server.
%s %s systemd[1]: Started vLLM OpenAI API - Qwen3.8 27B FP8.
%s %s sshd[912]: Server listening on 0.0.0.0 port 22.
%s %s sshd[912]: Server listening on :: port 22.
`,
		mtime.Format(time.Stamp), e.Config.Hostname,
		mtime.Add(15*time.Second).Format(time.Stamp), e.Config.Hostname,
		mtime.Add(22*time.Second).Format(time.Stamp), e.Config.Hostname,
		mtime.Add(2*time.Second).Format(time.Stamp), e.Config.Hostname,
		mtime.Add(2*time.Second).Format(time.Stamp), e.Config.Hostname,
	), 0o640, "root", "root")
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil || len(n.Data) == 0 {
		return nil
	}
	var users []env.User
	for line := range strings.Lines(string(n.Data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(parts[2]) //nolint:errcheck // synthetic passwd
		gid, _ := strconv.Atoi(parts[3]) //nolint:errcheck // synthetic passwd
		users = append(users, env.User{
			Name:  parts[0],
			UID:   uid,
			GID:   gid,
			Group: parts[0],
			Home:  parts[5],
			Shell: parts[6],
		})
	}
	return users
}
