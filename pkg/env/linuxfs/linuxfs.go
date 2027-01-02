// Package linuxfs provides shared, authentic Linux /proc, /sys, and ELF header
// synthesis for all Linux personas in pkg/env. Each persona supplies its own
// hardware, kernel, init, network, and storage parameters so every Linux distro
// exposes a consistent, complete virtual filesystem faithful to that host.
package linuxfs

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// ELFHeader returns the native header used by Linux executables.
func ELFHeader(class elf.Class, endian elf.Data, typ elf.Type, machine elf.Machine) []byte {
	return env.ELFHeader(class, endian, typ, machine)
}

// PaddedReader is a fixed-length sparse file with a materialized prefix.
type PaddedReader = env.PaddedReader

// Command returns the command image for a Linux architecture.
func Command(header []byte) env.CommandImage {
	c := env.CommandImage{Header: header, Group: "root", Mode: 0o755}
	var bo binary.ByteOrder = binary.LittleEndian
	if header[5] == byte(elf.ELFDATA2MSB) {
		bo = binary.BigEndian
	}
	machine := elf.Machine(bo.Uint16(header[18:]))
	c.Loader, c.LinuxVersion = GlibcABI(machine)
	if machine == elf.EM_MIPS {
		c.Loader = "/lib/ld.so.1"
	}
	return c
}

// GlibcABI supplies the same interpreter and kernel version to generated
// command files and to file(1) for older header-only base images.
func GlibcABI(machine elf.Machine) (string, [3]uint32) {
	switch machine {
	case elf.EM_X86_64:
		return "/lib64/ld-linux-x86-64.so.2", [3]uint32{3, 2, 0}
	case elf.EM_AARCH64:
		return "/lib/ld-linux-aarch64.so.1", [3]uint32{3, 7, 0}
	case elf.EM_RISCV:
		return "/lib/ld-linux-riscv64-lp64d.so.1", [3]uint32{4, 15, 0}
	case elf.EM_LOONGARCH:
		return "/lib64/ld-linux-loongarch-lp64d.so.1", [3]uint32{5, 19, 0}
	case elf.EM_ARM:
		return "/lib/ld-linux-armhf.so.3", [3]uint32{3, 2, 0}
	case elf.EM_386:
		return "/lib/ld-linux.so.2", [3]uint32{2, 6, 18}
	default:
		return "", [3]uint32{}
	}
}

// NetInterface describes one network device for /proc/net/dev, /proc/net/route,
// /proc/net/arp, and /sys/class/net/<Name>/.
type NetInterface struct {
	Name      string // e.g. "eno1", "eth0", "br-lan", "wan"
	MAC       string // e.g. "52:54:00:32:04:18"
	IPv4      string // e.g. "10.32.4.18"
	Netmask   string // default "255.255.255.0" when IPv4 is set
	Gateway   string // default gateway reachable via this interface, if any
	OperState string // "up" (default) or "down"
	MTU       int    // default 1500
	Speed     int    // optional Mbps for /sys/class/net/<Name>/speed (0 omits)
	RxBytes   uint64
	TxBytes   uint64
}

// ListenSocket describes a listening TCP socket for /proc/net/tcp.
type ListenSocket struct {
	Addr string // IPv4 listen address; "" or "0.0.0.0" binds INADDR_ANY
	UID  int
	Port uint16
}

// TCPConn describes an established or active IPv4 TCP socket for /proc/net/tcp.
type TCPConn struct {
	LocalAddr  string
	RemoteAddr string
	LocalPort  uint16
	RemotePort uint16
	State      uint8 // default 0x01 (ESTABLISHED)
	UID        int
}

// ProcEntry describes a running process exposed under /proc/<PID>/.
type ProcEntry struct {
	Comm    string // e.g. "sshd", "zrepl", "kthreadd"
	Cmdline string // NUL-separated; empty for kernel threads
	Exe     string // optional symlink target for /proc/<PID>/exe
	Cgroup  string // optional /proc/<PID>/cgroup
	State   string // default "S (sleeping)"
	PID     int
	PPID    int
	UID     int
	GID     int
	VMSize  int // KiB; 0 for kernel threads
	VMRSS   int // KiB; 0 for kernel threads
	// Foreign is set if its program is not among the files here, being in a
	// container.
	Foreign bool
}

// BlockDevice describes a block device for /sys/block/<Name>/.
type BlockDevice struct {
	Name       string // e.g. "nvme0n1", "mmcblk0", "mtdblock0", "sda"
	Model      string // optional /sys/block/<Name>/device/model
	Size       uint64 // 512-byte sectors
	Rotational int    // 0 (SSD/NVMe/flash) or 1 (HDD)
}

// Spec describes a Linux persona's authentic /proc and /sys identity.
type Spec struct {
	BootTime time.Time
	Login    LoginFiles

	ExtraSysctls map[string]string
	DMI          map[string]string

	Hostname      string
	KernelRelease string
	KernelVersion string // uname -v (for /proc/sys/kernel/version)
	Cmdline       string // /proc/cmdline (without trailing newline)

	// PID 1 (init) metadata.
	InitComm    string // e.g. "systemd", "procd", "init", "sshd"
	InitCmdline string // NUL-separated, e.g. "/sbin/procd\x00"
	InitEnviron string // NUL-terminated environment, defaults to Linux kernel init variables
	InitExe     string // symlink target for /proc/1/exe, e.g. "/sbin/procd"
	InitCgroup  string // optional /proc/1/cgroup (empty omits)

	// /proc/self (login shell / busybox process) metadata.
	SelfComm    string // e.g. "bash", "ash", "sh"
	SelfCmdline string // NUL-separated, e.g. "bash\x00"
	SelfExe     string // symlink target for /proc/self/exe, e.g. "/bin/busybox" or "/usr/bin/bash"
	SelfCgroup  string // optional /proc/self/cgroup (empty omits)
	LibcPath    string // optional libc path for /proc/self/maps and /proc/<pid>/maps (e.g. "/lib/ld-musl-mipsel-sf.so.1")

	// Sysctl defaults (all optional; sensible Linux defaults used when empty).
	DmesgRestrict    string // "0" or "1"
	IPForward        string // "0" or "1"
	IPv6Forward      string // "0" or "1"
	PIDMax           string // e.g. "4194304" or "32768"
	RandomizeVASpace string // default "2"
	Swappiness       string // default "60"
	OvercommitMemory string // default "0"
	MaxMapCount      string // default "65530"
	Somaxconn        string // default "4096" (or "128" on older kernels)
	FileMax          string // default "9223372036854775807" (or "32768" on embedded)

	// Storage and platform metadata.
	Filesystems  string // optional /proc/filesystems content
	Partitions   string // optional /proc/partitions content
	Swaps        string // optional /proc/swaps content
	Modules      string // optional /proc/modules content
	CgroupCtrls  string // override cgroup.controllers (default "cpuset cpu io memory pids")
	DTModel      string // optional /sys/firmware/devicetree/base/model
	DTCompatible string // optional /sys/firmware/devicetree/base/compatible (NUL-separated)

	ELFHeader    []byte // fallback ELF header if InitExe or SelfExe does not exist yet
	Interfaces   []NetInterface
	ListenTCP    []ListenSocket
	TCPConns     []TCPConn
	BlockDevices []BlockDevice
	Procs        []ProcEntry

	CPUCores int
	SelfPID  int // default 1200
	SelfPPID int // default 1
	Bits     int // 32 or 64 (default 64)

	BigEndian      bool // true on big-endian MIPS (/proc/net/* hex byte order)
	CgroupV2       bool // populate /sys/fs/cgroup/cgroup.controllers
	ContainerPIDNS bool // omit host kernel threads from /proc (isolated container PID namespace)
	Embedded       bool // omit x86 server kernel threads (ACPI/TPM/ATA/SCSI/EDAC/ext4)
}

type builder struct {
	nodes map[string]*vfs.Node
	now   time.Time
}

func (b *builder) ensureDir(p string, mode fs.FileMode) {
	p = path.Clean(p)
	if p == "/" || p == "." {
		return
	}
	var missing []string
	for cur := p; cur != "/" && b.nodes[cur] == nil; cur = path.Dir(cur) {
		missing = append(missing, cur)
	}
	for _, d := range slices.Backward(missing) {
		m := fs.FileMode(0o755)
		if d == p && mode != 0 {
			m = mode
		}
		b.nodes[d] = &vfs.Node{Mode: fs.ModeDir | m, Owner: "root", Group: "root", MTime: b.now, Size: 4096}
	}
}

func (b *builder) putFile(p, body string, mode fs.FileMode) {
	b.ensureDir(path.Dir(p), 0o755)
	data := []byte(body)
	b.nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: b.now, Data: data, Size: int64(len(data))}
}

func (b *builder) putIfMissing(p, body string, mode fs.FileMode) {
	if b.nodes[p] == nil {
		b.putFile(p, body, mode)
	}
}

func (b *builder) putSymlink(p, target string) {
	b.ensureDir(path.Dir(p), 0o755)
	b.nodes[p] = &vfs.Node{
		Mode:   fs.ModeSymlink | fs.ModePerm,
		Owner:  "root",
		Group:  "root",
		MTime:  b.now,
		Target: target,
		Size:   int64(len(target)),
	}
}

func (b *builder) resolveAncestors(p string) string {
	p = path.Clean(p)
	for range 8 {
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		cur := "/"
		changed := false
		for i, part := range parts {
			if part == "" {
				continue
			}
			next := path.Join(cur, part)
			if n := b.nodes[next]; n != nil && n.Mode&fs.ModeSymlink != 0 && i < len(parts)-1 {
				target := n.Target
				if !path.IsAbs(target) {
					target = path.Join(cur, target)
				}
				p = path.Clean(path.Join(target, path.Join(parts[i+1:]...)))
				changed = true
				break
			}
			cur = next
		}
		if !changed {
			return p
		}
	}
	return p
}

func (b *builder) ensureExec(p string, elfHdr []byte) {
	if p == "" || len(elfHdr) == 0 {
		return
	}
	p = b.resolveAncestors(p)
	if b.nodes[p] != nil {
		return
	}
	b.ensureDir(path.Dir(p), 0o755)
	b.nodes[p] = Command(elfHdr).Node(p, b.now)
}

// Apply populates missing /proc and /sys entries in nodes according to spec,
// ensuring consistent Linux virtual filesystem structure while preserving any
// persona-specific files already seeded in nodes.
func Apply(nodes map[string]*vfs.Node, spec *Spec) {
	now := spec.BootTime
	if now.IsZero() {
		now = time.Now().UTC()
	}
	b := &builder{nodes: nodes, now: now}

	b.ensureDir("/proc", 0o555)
	b.ensureDir("/proc/1", 0o555)
	b.ensureDir("/proc/self", 0o555)
	b.ensureDir("/proc/self/fd", 0o500)
	b.ensureDir("/proc/net", 0o555)
	b.ensureDir("/proc/sys", 0o555)
	b.ensureDir("/sys", 0o555)
	b.ensureDir("/dev/pts", 0o755)
	if nodes["/dev/pts/0"] == nil {
		nodes["/dev/pts/0"] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | 0o620, Owner: "root", Group: "tty",
			MTime: now, Major: 136, Minor: 0,
		}
	}

	b.applyProcPIDs(spec)
	b.applyProcCore(spec)
	b.applyProcSys(spec)
	b.applySys(spec)
	b.applyLoginFiles(spec.Login)
}

func (b *builder) applyProcPIDs(spec *Spec) {
	initComm := defaultStr(spec.InitComm, "init")
	initCmd := defaultStr(spec.InitCmdline, "/sbin/init\x00")
	b.putIfMissing("/proc/1/cmdline", initCmd, 0o444)
	b.putIfMissing("/proc/1/comm", initComm+"\n", 0o444)
	if b.nodes["/proc/1/environ"] == nil {
		// Procfs reports zero size even when the environment has contents.
		b.nodes["/proc/1/environ"] = &vfs.Node{
			Mode: 0o400, Owner: "root", Group: "root", MTime: b.now,
			Data: []byte(defaultStr(spec.InitEnviron, "HOME=/\x00TERM=linux\x00")),
		}
	}
	b.putIfMissing("/proc/1/status", formatProcStatus(initComm, 1, 0, spec.Bits), 0o444)
	if spec.InitCgroup != "" {
		b.putIfMissing("/proc/1/cgroup", ensureNL(spec.InitCgroup), 0o444)
	}
	if spec.InitExe != "" {
		b.ensureExec(spec.InitExe, spec.ELFHeader)
		b.putSymlink("/proc/1/exe", spec.InitExe)
	}
	initExe := spec.InitExe
	if initExe == "" {
		if arg0, _, _ := strings.Cut(initCmd, "\x00"); strings.HasPrefix(arg0, "/") {
			initExe = path.Clean(arg0)
		} else {
			initExe = "/sbin/init"
		}
	}
	b.putIfMissing("/proc/1/maps", formatProcMaps(initExe, spec.LibcPath, spec.Bits), 0o444)

	selfComm := defaultStr(spec.SelfComm, "sh")
	selfCmd := defaultStr(spec.SelfCmdline, selfComm+"\x00")
	selfPID := spec.SelfPID
	if selfPID <= 0 {
		selfPID = 1200
	}
	selfPPID := spec.SelfPPID
	if selfPPID <= 0 {
		selfPPID = 1
	}
	b.putIfMissing("/proc/self/cmdline", selfCmd, 0o444)
	b.putIfMissing("/proc/self/comm", selfComm+"\n", 0o444)
	b.putIfMissing("/proc/self/environ", "", 0o400)
	if n := b.nodes["/proc/self/status"]; n == nil || !strings.Contains(string(n.Data), "TracerPid:") {
		b.putFile("/proc/self/status", formatProcStatus(selfComm, selfPID, selfPPID, spec.Bits), 0o444)
	}
	b.putIfMissing("/proc/self/stat", formatProcStat(selfPID, selfComm, selfPPID), 0o444)
	if spec.SelfCgroup != "" {
		b.putIfMissing("/proc/self/cgroup", ensureNL(spec.SelfCgroup), 0o444)
	}
	if spec.SelfExe != "" {
		b.ensureExec(spec.SelfExe, spec.ELFHeader)
		b.putSymlink("/proc/self/exe", spec.SelfExe)
	}
	b.putIfMissing("/proc/self/maps", formatProcMaps(spec.SelfExe, spec.LibcPath, spec.Bits), 0o444)
	if b.nodes["/proc/mounts"] != nil && b.nodes["/proc/self/mounts"] == nil {
		b.putSymlink("/proc/self/mounts", "/proc/mounts")
	}
	for _, fd := range []string{"0", "1", "2"} {
		if b.nodes["/proc/self/fd/"+fd] == nil {
			b.putSymlink("/proc/self/fd/"+fd, "/dev/pts/0")
		}
	}

	// Populate /proc/<pid> entries for kernel threads, persona daemons, and self
	// so `ls /proc | grep -E '^[0-9]+$' | wc -l` matches a real Linux system.
	usedPIDs := map[int]bool{1: true}
	for i := range spec.Procs {
		p := &spec.Procs[i]
		if p.PID <= 1 {
			continue
		}
		usedPIDs[p.PID] = true
		b.putProcEntry(p, spec)
	}
	if usedPIDs[2] {
		return // Procs is the whole table, kernel threads included
	}
	if !usedPIDs[selfPID] {
		usedPIDs[selfPID] = true
		b.putProcEntry(&ProcEntry{
			PID:     selfPID,
			PPID:    selfPPID,
			Comm:    selfComm,
			Cmdline: selfCmd,
			Exe:     spec.SelfExe,
			Cgroup:  spec.SelfCgroup,
			State:   "R (running)",
		}, spec)
	}
	if selfPPID > 1 && !usedPIDs[selfPPID] {
		usedPIDs[selfPPID] = true
		b.putProcEntry(&ProcEntry{
			PID:     selfPPID,
			PPID:    1,
			Comm:    "sshd",
			Cmdline: "/usr/sbin/sshd\x00-D\x00",
			Exe:     "/usr/sbin/sshd",
			State:   "S (sleeping)",
		}, spec)
	}
	if !spec.ContainerPIDNS {
		b.populateKernelThreads(spec, usedPIDs)
	}
}

func (b *builder) putProcEntry(p *ProcEntry, spec *Spec) {
	dir := fmt.Sprintf("/proc/%d", p.PID)
	b.ensureDir(dir, 0o555)
	comm := p.Comm
	if comm == "" {
		comm = "kworker/0:0"
	}
	state := p.State
	if state == "" {
		state = "S (sleeping)"
	}
	vmSize, vmRSS := p.VMSize, p.VMRSS
	isKernel := p.PID == 2 || p.PPID == 2
	if !isKernel && vmSize == 0 {
		vmSize, vmRSS = 8420, 3120
		if spec.Bits == 32 {
			vmSize, vmRSS = 2140, 740
		}
	}
	b.putIfMissing(dir+"/cmdline", p.Cmdline, 0o444)
	b.putIfMissing(dir+"/comm", comm+"\n", 0o444)
	b.putIfMissing(dir+"/status", formatProcStatusFull(comm, state, p.PID, p.PPID, p.UID, p.GID, vmSize, vmRSS), 0o444)
	b.putIfMissing(dir+"/stat", formatProcStat(p.PID, comm, p.PPID), 0o444)
	if p.Cgroup != "" {
		b.putIfMissing(dir+"/cgroup", ensureNL(p.Cgroup), 0o444)
	}
	exe := p.Exe
	if exe == "" && !isKernel && !p.Foreign && p.Cmdline != "" {
		if arg0, _, _ := strings.Cut(p.Cmdline, "\x00"); strings.HasPrefix(arg0, "/") {
			exe = path.Clean(arg0)
		}
	}
	if exe != "" {
		b.ensureExec(exe, spec.ELFHeader)
		b.putSymlink(dir+"/exe", exe)
	} else if b.nodes[dir+"/exe"] == nil {
		// Kernel threads still expose /proc/<pid>/exe as an unreadable symlink
		// (lstat succeeds, readlink returns ENOENT).
		b.nodes[dir+"/exe"] = &vfs.Node{
			Mode:  fs.ModeSymlink | fs.ModePerm,
			Owner: "root",
			Group: "root",
			MTime: b.now,
		}
	}
	if !isKernel {
		mapsExe := exe
		if mapsExe == "" {
			for _, d := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
				if b.nodes[d+"/"+comm] != nil {
					mapsExe = d + "/" + comm
					break
				}
			}
		}
		if mapsExe == "" {
			mapsExe = "/usr/bin/" + comm
		}
		b.putIfMissing(dir+"/maps", formatProcMaps(mapsExe, spec.LibcPath, spec.Bits), 0o444)
	}
}

// AddProcs adds /proc entries for processes of a 64-bit machine that Apply
// was not told of.
func AddProcs(nodes map[string]*vfs.Node, procs []ProcEntry, boot time.Time) {
	b := &builder{nodes: nodes, now: boot}
	for i := range procs {
		b.putProcEntry(&procs[i], &Spec{Bits: 64})
	}
}

func (b *builder) populateKernelThreads(spec *Spec, usedPIDs map[int]bool) {
	addKT := func(pid, ppid int, comm string) {
		if usedPIDs[pid] {
			return
		}
		usedPIDs[pid] = true
		b.putProcEntry(&ProcEntry{
			PID:   pid,
			PPID:  ppid,
			Comm:  comm,
			State: "I (idle)",
		}, spec)
	}

	addKT(2, 0, "kthreadd")
	baseThreads := []string{
		"pool_workqueue_release", "kworker/R-rcu_gp", "kworker/R-sync_wq",
		"kworker/R-kvfree_rcu_reclaim", "kworker/R-slub_flushwq", "kworker/R-netns",
		"kworker/R-mm_percpu_wq", "rcu_preempt", "rcu_exp_par_gp_kthread_worker/1",
		"rcu_exp_gp_kthread_worker", "kprobe-optimizer", "kdevtmpfs",
		"kworker/R-inet_frag_wq", "kauditd", "khungtaskd", "oom_reaper",
		"kworker/R-writeback", "kcompactd0", "ksmd", "khugepaged",
		"kworker/R-kintegrityd", "kworker/R-kblockd", "kworker/R-blkcg_punt_bio",
		"kworker/R-tpm_dev_wq", "kworker/R-ata_sff", "kworker/R-edac-poller",
		"kworker/R-devfreq_wq", "watchdogd", "kswapd0", "ecryptfs-kthread",
		"kworker/R-kthrotld", "kworker/R-acpi_thermal_pm", "kworker/R-mld",
		"kworker/R-ipv6_addrconf", "kworker/R-kstrp", "kworker/R-charger_manager",
		"scsi_eh_0", "scsi_tmf_0", "kworker/u64:0", "kworker/u64:1",
		"jbd2/root-8", "ext4-rsv-conver",
	}
	if spec.Embedded {
		baseThreads = []string{
			"pool_workqueue_release", "kworker/R-rcu_gp", "kworker/R-sync_wq",
			"kworker/R-slub_flushwq", "kworker/R-netns", "kworker/R-mm_percpu_wq",
			"rcu_tasks_rude_", "rcu_tasks_trace", "kdevtmpfs", "kworker/R-inet_frag_wq",
			"oom_reaper", "kworker/R-writeback", "kcompactd0", "kworker/R-kblockd",
			"watchdogd", "kswapd0", "kworker/R-mld", "kworker/R-ipv6_addrconf",
		}
		if strings.Contains(spec.Filesystems, "ubifs") ||
			(b.nodes["/proc/filesystems"] != nil && strings.Contains(string(b.nodes["/proc/filesystems"].Data), "ubifs")) {
			baseThreads = append(baseThreads, "ubi_bgt0d")
		}
	}
	nextPID := 3
	allocPID := func() int {
		for usedPIDs[nextPID] {
			nextPID++
		}
		p := nextPID
		nextPID++
		return p
	}
	for _, comm := range baseThreads {
		addKT(allocPID(), 2, comm)
	}

	cores := max(spec.CPUCores, 1)
	perCPU := []string{
		"cpuhp/%d",
		"idle_inject/%d",
		"migration/%d",
		"ksoftirqd/%d",
		"kworker/%d:0H-kblockd",
		"kworker/%d:1-events",
		"kworker/%d:0-mm_percpu_wq",
	}
	for cpu := range cores {
		for _, tmpl := range perCPU {
			addKT(allocPID(), 2, fmt.Sprintf(tmpl, cpu))
		}
	}

	// ZFS hosts spawn SPL/ZFS taskq kernel threads (~150+ threads on multi-core hosts).
	if strings.Contains(spec.Modules, "zfs") || strings.Contains(spec.Filesystems, "zfs") {
		zfsGroups := []struct {
			name  string
			count int
		}{
			{"spl_system_task", 1},
			{"spl_delay_taskq", 1},
			{"spl_dynamic_tas", 1},
			{"spl_kmem_cache", 1},
			{"zvol", 1},
			{"arc_evict", 1},
			{"arc_reap", 1},
			{"arc_prune", 1},
			{"dbu_evict", 1},
			{"dbuf_evict", 1},
			{"l2arc_feed", 1},
			{"txg_quiesce", 1},
			{"txg_sync", 1},
			{"z_null_iss", 2},
			{"z_null_int", 2},
			{"z_rd_iss", min(cores, 8)},
			{"z_rd_int", min(cores, 16)},
			{"z_wr_iss", min(cores, 16)},
			{"z_wr_iss_h", min(cores, 8)},
			{"z_wr_int", min(cores, 16)},
			{"z_wr_int_h", min(cores, 8)},
			{"z_fr_iss", min(cores, 8)},
			{"z_fr_int", min(cores, 8)},
			{"z_cl_iss", min(cores, 8)},
			{"z_cl_int", min(cores, 8)},
			{"z_ioctl_iss", min(cores, 8)},
			{"z_ioctl_int", min(cores, 8)},
			{"z_trim_iss", 2},
			{"z_trim_int", 2},
			{"dp_sync_taskq", min(cores, 16)},
			{"dp_zil_clean_ta", min(cores, 8)},
			{"mmp", 1},
		}
		for _, g := range zfsGroups {
			for range g.count {
				addKT(allocPID(), 2, g.name)
			}
		}
	}
}

func (b *builder) applyProcCore(spec *Spec) {
	if spec.Cmdline != "" {
		b.putIfMissing("/proc/cmdline", ensureNL(spec.Cmdline), 0o444)
	}
	cores := max(spec.CPUCores, 1)
	b.putIfMissing("/proc/stat", formatProcStatSystem(cores, b.now), 0o444)
	if spec.Filesystems != "" {
		b.putIfMissing("/proc/filesystems", ensureNL(spec.Filesystems), 0o444)
	}
	if spec.Partitions != "" {
		b.putIfMissing("/proc/partitions", ensureNL(spec.Partitions), 0o444)
	}
	if spec.Swaps != "" {
		b.putIfMissing("/proc/swaps", ensureNL(spec.Swaps), 0o444)
	} else {
		b.putIfMissing("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", 0o444)
	}
	if spec.Modules != "" {
		b.putIfMissing("/proc/modules", ensureNL(spec.Modules), 0o444)
	}
	if len(spec.Interfaces) > 0 {
		b.putIfMissing("/proc/net/dev", ProcNetDev(spec.Interfaces), 0o444)
		b.putIfMissing("/proc/net/route", formatProcNetRoute(spec.Interfaces, spec.BigEndian), 0o444)
		b.putIfMissing("/proc/net/arp", formatProcNetARP(spec.Interfaces), 0o444)
	}
	if len(spec.ListenTCP) > 0 || len(spec.TCPConns) > 0 {
		if b.nodes["/proc/net/tcp"] == nil {
			baseTCP := formatProcNetTCP(spec.ListenTCP, spec.TCPConns, spec.BigEndian)
			b.putFile("/proc/net/tcp", baseTCP, 0o444)
			b.nodes["/proc/net/tcp"].GenMeta = procNetTCPGen(
				primaryIPv4(spec.Interfaces), spec.ListenTCP, spec.TCPConns, spec.BigEndian, baseTCP,
			)
		}
		if b.nodes["/proc/net/tcp6"] == nil {
			baseTCP6 := formatProcNetTCP6(spec.ListenTCP, nil)
			b.putFile("/proc/net/tcp6", baseTCP6, 0o444)
			b.nodes["/proc/net/tcp6"].GenMeta = procNetTCP6Gen(spec.ListenTCP, baseTCP6)
		}
	}

	// Populate standard Linux /proc pseudo-directories and core read-only files
	// so `ls /proc` matches a real kernel (~58 non-PID entries).
	for _, d := range []string{
		"/proc/acpi", "/proc/bus", "/proc/driver", "/proc/fs",
		"/proc/irq", "/proc/pressure", "/proc/scsi", "/proc/sysvipc", "/proc/tty",
	} {
		b.ensureDir(d, 0o555)
	}
	if b.nodes["/proc/thread-self"] == nil {
		b.putSymlink("/proc/thread-self", "self")
	}
	for _, f := range []struct {
		path string
		body string
		mode fs.FileMode
	}{
		{"/proc/buddyinfo", "Node 0, zone   Normal   1420   1108    842    412    218    114     52     24     12      6      4\n", 0o444},
		{"/proc/cgroups", "#subsys_name\thierarchy\tnum_cgroups\tenabled\n" +
			"cpuset\t0\t128\t1\ncpu\t0\t128\t1\nio\t0\t128\t1\nmemory\t0\t128\t1\npids\t0\t128\t1\n", 0o444},
		{"/proc/consoles", "tty0                 -WU (EC p  )    4:1\n", 0o444},
		{"/proc/crypto", "name         : sha256\ndriver       : sha256-generic\nmodule       : kernel\npriority     : 100\n", 0o444},
		{"/proc/devices", "Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  5 /dev/tty\n" +
			"  5 /dev/console\n 10 misc\n136 pts\n\nBlock devices:\n  8 sd\n259 blkext\n", 0o444},
		{"/proc/diskstats", " 259       0 nvme0n1 184210 1420 12840120 42180 942100 112400 84210440 284120 0 184210 326300\n", 0o444},
		{"/proc/dma", " 4: cascade\n", 0o444},
		{"/proc/execdomains", "0-0\tLinux           \t[kernel]\n", 0o444},
		{"/proc/fb", "0 nouveaudrmfb\n", 0o444},
		{"/proc/interrupts", "           CPU0\n  0:         42   IO-APIC   2-edge      timer\n" +
			"  1:          9   IO-APIC   1-edge      i8042\n" +
			"NMI:          0   Non-maskable interrupts\nLOC:   18421094   Local timer interrupts\n", 0o444},
		{"/proc/iomem", "00000000-00000fff : Reserved\n", 0o444},
		{"/proc/ioports", "0000-0cf7 : PCI Bus 0000:00\n", 0o444},
		{"/proc/kallsyms", "0000000000000000 T _stext\n", 0o444},
		{"/proc/kcore", "", 0o400},
		{"/proc/keys", "", 0o444},
		{"/proc/key-users", "    0:     4 3/3 2/20000 16/2000000\n", 0o444},
		{"/proc/kmsg", "", 0o400},
		{"/proc/kpagecgroup", "", 0o400},
		{"/proc/kpagecount", "", 0o400},
		{"/proc/kpageflags", "", 0o400},
		{"/proc/locks", "1: POSIX  ADVISORY  WRITE 1276 00:1a:1420 0 EOF\n", 0o444},
		{"/proc/mdstat", "Personalities : \nunused devices: <none>\n", 0o444},
		{"/proc/misc", "232 kvm\n229 fuse\n235 autofs\n", 0o444},
		{"/proc/mtrr", "reg00: base=0x000000000 (    0MB), size= 2048MB, count=1: write-back\n", 0o444},
		{"/proc/pagetypeinfo", "Page block order: 9\nPages per block:  512\n", 0o444},
		{"/proc/schedstat", "version 15\ntimestamp 4294912345\n", 0o444},
		{"/proc/slabinfo", "slabinfo - version: 2.1\n", 0o400},
		{"/proc/softirqs", "                    CPU0\n      TIMER:   14210482\n     NET_RX:    8421042\n        RCU:    6210482\n", 0o444},
		{"/proc/sysrq-trigger", "", 0o200},
		{"/proc/timer_list", "Timer List Version: v0.9\n", 0o400},
		{"/proc/vmallocinfo", "", 0o400},
		{"/proc/vmstat", "nr_free_pages 9421042\nnr_zone_inactive_anon 128420\nnr_zone_active_anon 842100\npgfault 482104820\n", 0o444},
		{"/proc/zoneinfo", "Node 0, zone   Normal\n  pages free     9421042\n", 0o444},
	} {
		b.putIfMissing(f.path, f.body, f.mode)
	}
}

func (b *builder) applyProcSys(spec *Spec) {
	if spec.Hostname != "" {
		b.putFile("/proc/sys/kernel/hostname", spec.Hostname+"\n", 0o644)
	}
	if spec.KernelRelease != "" {
		b.putIfMissing("/proc/sys/kernel/osrelease", spec.KernelRelease+"\n", 0o444)
	}
	b.putIfMissing("/proc/sys/kernel/ostype", "Linux\n", 0o444)
	if spec.KernelVersion != "" {
		b.putIfMissing("/proc/sys/kernel/version", spec.KernelVersion+"\n", 0o444)
	}
	b.putIfMissing("/proc/sys/kernel/pid_max", defaultStr(spec.PIDMax, "4194304")+"\n", 0o644)
	b.putIfMissing("/proc/sys/kernel/randomize_va_space", defaultStr(spec.RandomizeVASpace, "2")+"\n", 0o644)
	if spec.DmesgRestrict != "" {
		b.putIfMissing("/proc/sys/kernel/dmesg_restrict", spec.DmesgRestrict+"\n", 0o644)
	}
	b.putIfMissing("/proc/sys/vm/nr_hugepages", "0\n", 0o644)
	b.putIfMissing("/proc/sys/vm/swappiness", defaultStr(spec.Swappiness, "60")+"\n", 0o644)
	b.putIfMissing("/proc/sys/vm/overcommit_memory", defaultStr(spec.OvercommitMemory, "0")+"\n", 0o644)
	b.putIfMissing("/proc/sys/vm/max_map_count", defaultStr(spec.MaxMapCount, "65530")+"\n", 0o644)
	b.putIfMissing("/proc/sys/fs/file-max", defaultStr(spec.FileMax, "9223372036854775807")+"\n", 0o644)
	b.putIfMissing("/proc/sys/net/core/somaxconn", defaultStr(spec.Somaxconn, "4096")+"\n", 0o644)
	b.putIfMissing("/proc/sys/net/ipv4/ip_forward", defaultStr(spec.IPForward, "0")+"\n", 0o644)
	b.putIfMissing("/proc/sys/net/ipv6/conf/all/forwarding", defaultStr(spec.IPv6Forward, "0")+"\n", 0o644)
	for rel, val := range spec.ExtraSysctls {
		b.putIfMissing("/proc/sys/"+strings.TrimPrefix(rel, "/"), ensureNL(val), 0o644)
	}
}

func (b *builder) applySys(spec *Spec) {
	cores := max(spec.CPUCores, 1)
	cpuRange := "0\n"
	if cores > 1 {
		cpuRange = fmt.Sprintf("0-%d\n", cores-1)
	}
	b.putIfMissing("/sys/devices/system/cpu/online", cpuRange, 0o444)
	b.putIfMissing("/sys/devices/system/cpu/present", cpuRange, 0o444)
	b.putIfMissing("/sys/devices/system/cpu/possible", cpuRange, 0o444)

	b.putIfMissing("/sys/class/net/lo/address", "00:00:00:00:00:00\n", 0o444)
	b.putIfMissing("/sys/class/net/lo/operstate", "unknown\n", 0o444)
	b.putIfMissing("/sys/class/net/lo/mtu", "65536\n", 0o444)
	b.putIfMissing("/sys/class/net/lo/type", "772\n", 0o444)
	for i := range spec.Interfaces {
		iface := &spec.Interfaces[i]
		if iface.Name == "" || iface.Name == "lo" {
			continue
		}
		base := "/sys/class/net/" + iface.Name
		if iface.MAC != "" {
			b.putIfMissing(base+"/address", strings.ToLower(iface.MAC)+"\n", 0o444)
		}
		b.putIfMissing(base+"/operstate", defaultStr(iface.OperState, "up")+"\n", 0o444)
		mtu := iface.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		b.putIfMissing(base+"/mtu", fmt.Sprintf("%d\n", mtu), 0o444)
		b.putIfMissing(base+"/type", "1\n", 0o444)
		if iface.Speed > 0 {
			b.putIfMissing(base+"/speed", fmt.Sprintf("%d\n", iface.Speed), 0o444)
		}
	}

	for i := range spec.BlockDevices {
		dev := &spec.BlockDevices[i]
		if dev.Name == "" {
			continue
		}
		base := "/sys/block/" + dev.Name
		if dev.Size > 0 {
			b.putIfMissing(base+"/size", fmt.Sprintf("%d\n", dev.Size), 0o444)
		}
		b.putIfMissing(base+"/rotational", fmt.Sprintf("%d\n", dev.Rotational), 0o444)
		if dev.Model != "" {
			b.putIfMissing(base+"/device/model", ensureNL(dev.Model), 0o444)
		}
	}

	if spec.DTModel != "" {
		b.putIfMissing("/sys/firmware/devicetree/base/model", strings.TrimRight(spec.DTModel, "\x00")+"\x00", 0o444)
		if spec.DTCompatible != "" {
			b.putIfMissing("/sys/firmware/devicetree/base/compatible", strings.TrimRight(spec.DTCompatible, "\x00")+"\x00", 0o444)
		}
		if b.nodes["/proc/device-tree"] == nil {
			b.putSymlink("/proc/device-tree", "/sys/firmware/devicetree/base")
		}
	}

	for k, v := range spec.DMI {
		b.putIfMissing("/sys/class/dmi/id/"+k, ensureNL(v), 0o444)
	}

	if spec.CgroupV2 {
		ctrls := defaultStr(spec.CgroupCtrls, "cpuset cpu io memory pids")
		b.putIfMissing("/sys/fs/cgroup/cgroup.controllers", ensureNL(ctrls), 0o444)
	}
}

func defaultStr(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func ensureNL(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func formatProcStatus(name string, pid, ppid, bits int) string {
	vmSize, vmRSS := 8420, 3120
	if bits == 32 {
		vmSize, vmRSS = 2140, 740
	}
	return formatProcStatusFull(name, "R (running)", pid, ppid, 0, 0, vmSize, vmRSS)
}

func formatProcStatusFull(name, state string, pid, ppid, uid, gid, vmSize, vmRSS int) string {
	var b strings.Builder
	fmt.Fprintf(&b,
		"Name:\t%s\n"+
			"Umask:\t0022\n"+
			"State:\t%s\n"+
			"Tgid:\t%d\n"+
			"Pid:\t%d\n"+
			"PPid:\t%d\n"+
			"TracerPid:\t0\n"+
			"Uid:\t%d\t%d\t%d\t%d\n"+
			"Gid:\t%d\t%d\t%d\t%d\n",
		name, state, pid, pid, ppid, uid, uid, uid, uid, gid, gid, gid, gid,
	)
	if vmSize > 0 {
		fmt.Fprintf(&b, "VmSize:\t%8d kB\nVmRSS:\t%8d kB\n", vmSize, vmRSS)
	}
	b.WriteString("Threads:\t1\n")
	return b.String()
}

func formatProcStat(pid int, comm string, ppid int) string {
	return fmt.Sprintf(
		"%d (%s) R %d %d %d 34816 %d 4194304 412 0 0 0 2 1 0 0 20 0 1 0 "+
			"184210 8622080 780 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
		pid, comm, ppid, pid, pid, pid,
	)
}

func formatProcMaps(exe, libc string, bits int) string {
	if exe == "" {
		exe = "/bin/sh"
	}
	var b strings.Builder
	if bits == 32 {
		fmt.Fprintf(&b, "00400000-00482000 r-xp 00000000 00:0d 1024       %s\n", exe)
		fmt.Fprintf(&b, "00492000-00495000 rw-p 00082000 00:0d 1024       %s\n", exe)
		if libc != "" {
			fmt.Fprintf(&b, "77e80000-77f20000 r-xp 00000000 00:0d 1102       %s\n", libc)
		}
		b.WriteString("7fe00000-7fe21000 rw-p 00000000 00:00 0          [stack]\n")
		return b.String()
	}
	fmt.Fprintf(&b, "55a4b8200000-55a4b8312000 r-xp 00000000 08:01 131074                     %s\n", exe)
	fmt.Fprintf(&b, "55a4b8512000-55a4b8518000 rw-p 00112000 08:01 131074                     %s\n", exe)
	if libc != "" {
		fmt.Fprintf(&b, "7f8c2a400000-7f8c2a5b8000 r-xp 00000000 08:01 262148                     %s\n", libc)
	}
	b.WriteString("7ffd4c200000-7ffd4c221000 rw-p 00000000 00:00 0                          [stack]\n")
	b.WriteString("7ffd4c2fa000-7ffd4c2fe000 r--p 00000000 00:00 0                          [vvar]\n")
	b.WriteString("7ffd4c2fe000-7ffd4c300000 r-xp 00000000 00:00 0                          [vdso]\n")
	return b.String()
}

func formatProcStatSystem(cores int, boot time.Time) string {
	var b strings.Builder
	const (
		userPerCore = int64(12040)
		nicePerCore = int64(30)
		sysPerCore  = int64(4820)
		idlePerCore = int64(12304500)
		ioPerCore   = int64(2100)
		sirqPerCore = int64(840)
	)

	c := int64(max(cores, 1))
	fmt.Fprintf(&b, "cpu  %d %d %d %d %d 0 %d 0 0 0\n",
		userPerCore*c, nicePerCore*c, sysPerCore*c, idlePerCore*c, ioPerCore*c, sirqPerCore*c)
	for i := range cores {
		delta := int64(i * 137)
		fmt.Fprintf(&b, "cpu%d %d %d %d %d %d 0 %d 0 0 0\n",
			i, userPerCore+delta, nicePerCore, sysPerCore+delta/2, idlePerCore-delta, ioPerCore, sirqPerCore)
	}
	fmt.Fprintf(&b, "intr %d 0 0 0 0 0 0 0 0 0\n", 1842100*c)
	fmt.Fprintf(&b, "ctxt %d\n", 4921840*c)
	fmt.Fprintf(&b, "btime %d\n", boot.Unix())
	fmt.Fprintf(&b, "processes %d\n", 4120+cores*310)
	b.WriteString("procs_running 1\n")
	b.WriteString("procs_blocked 0\n")
	return b.String()
}

// ProcNetDev returns /proc/net/dev for lo and ifaces.
func ProcNetDev(ifaces []NetInterface) string {
	var b strings.Builder
	b.WriteString("Inter-|   Receive                                                |  Transmit\n")
	b.WriteString(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
	b.WriteString("    lo:  482910    4120    0    0    0     0          0         0   482910    4120    0    0    0     0       0          0\n")
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Name == "" || iface.Name == "lo" {
			continue
		}
		rx := iface.RxBytes
		tx := iface.TxBytes
		if iface.OperState == "down" {
			rx, tx = 0, 0
		} else {
			if rx == 0 {
				rx = 184291402
			}
			if tx == 0 {
				tx = 74218904
			}
		}
		rxPkts := rx / 912
		txPkts := tx / 840
		fmt.Fprintf(&b, "%6s: %7d %7d    0    0    0     0          0         0 %7d %7d    0    0    0     0       0          0\n",
			iface.Name, rx, rxPkts, tx, txPkts)
	}
	return b.String()
}

func ipv4Hex(ipStr string, bigEndian bool) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.Is4() {
		return "00000000", false
	}
	a := addr.As4()
	if bigEndian {
		return fmt.Sprintf("%02X%02X%02X%02X", a[0], a[1], a[2], a[3]), true
	}
	return fmt.Sprintf("%02X%02X%02X%02X", a[3], a[2], a[1], a[0]), true
}

func ipv4NetworkHex(ipStr, maskStr string, bigEndian bool) (netHex, maskHex string, ok bool) {
	ip, err1 := netip.ParseAddr(strings.TrimSpace(ipStr))
	if maskStr == "" {
		maskStr = "255.255.255.0"
	}
	mask, err2 := netip.ParseAddr(strings.TrimSpace(maskStr))
	if err1 != nil || err2 != nil || !ip.Is4() || !mask.Is4() {
		return "00000000", "00000000", false
	}
	a, m := ip.As4(), mask.As4()
	n := [4]byte{a[0] & m[0], a[1] & m[1], a[2] & m[2], a[3] & m[3]}
	if bigEndian {
		return fmt.Sprintf("%02X%02X%02X%02X", n[0], n[1], n[2], n[3]),
			fmt.Sprintf("%02X%02X%02X%02X", m[0], m[1], m[2], m[3]), true
	}
	return fmt.Sprintf("%02X%02X%02X%02X", n[3], n[2], n[1], n[0]),
		fmt.Sprintf("%02X%02X%02X%02X", m[3], m[2], m[1], m[0]), true
}

func formatProcNetRoute(ifaces []NetInterface, bigEndian bool) string {
	var b strings.Builder
	b.WriteString("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Name == "" || iface.Name == "lo" || iface.OperState == "down" {
			continue
		}
		if iface.Gateway != "" {
			if gwHex, ok := ipv4Hex(iface.Gateway, bigEndian); ok {
				fmt.Fprintf(&b, "%s\t00000000\t%s\t0003\t0\t0\t100\t00000000\t0\t0\t0\n", iface.Name, gwHex)
			}
		}
	}
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Name == "" || iface.Name == "lo" || iface.OperState == "down" || iface.IPv4 == "" {
			continue
		}
		if netHex, maskHex, ok := ipv4NetworkHex(iface.IPv4, iface.Netmask, bigEndian); ok {
			fmt.Fprintf(&b, "%s\t%s\t00000000\t0001\t0\t0\t100\t%s\t0\t0\t0\n", iface.Name, netHex, maskHex)
		}
	}
	return b.String()
}

func formatProcNetARP(ifaces []NetInterface) string {
	var b strings.Builder
	b.WriteString("IP address       HW type     Flags       HW address            Mask     Device\n")
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Name == "" || iface.Name == "lo" || iface.OperState == "down" || iface.Gateway == "" {
			continue
		}
		fmt.Fprintf(&b, "%-16s 0x1         0x2         00:1b:21:4a:9f:01     *        %s\n", iface.Gateway, iface.Name)
	}
	return b.String()
}

func formatProcNetTCP(socks []ListenSocket, conns []TCPConn, bigEndian bool) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	slot := 0
	for _, s := range socks {
		addrHex := "00000000"
		if s.Addr != "" && s.Addr != "0.0.0.0" {
			if h, ok := ipv4Hex(s.Addr, bigEndian); ok {
				addrHex = h
			}
		}
		fmt.Fprintf(&b, "%4d: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n",
			slot, addrHex, s.Port, s.UID, 14200+slot*121)
		slot++
	}
	for _, c := range conns {
		localHex := "00000000"
		if c.LocalAddr != "" {
			if h, ok := ipv4Hex(c.LocalAddr, bigEndian); ok {
				localHex = h
			}
		}
		remHex := "00000000"
		if c.RemoteAddr != "" {
			if h, ok := ipv4Hex(c.RemoteAddr, bigEndian); ok {
				remHex = h
			}
		}
		state := c.State
		if state == 0 {
			state = 0x01 // TCP_ESTABLISHED
		}
		fmt.Fprintf(&b, "%4d: %s:%04X %s:%04X %02X 00000000:00000000 02:000A1B2C 00000000 %5d        0 %d 2 0000000000000000 20 4 30 10 -1\n",
			slot, localHex, c.LocalPort, remHex, c.RemotePort, state, c.UID, 14200+slot*121)
		slot++
	}
	return b.String()
}

func primaryIPv4(ifaces []NetInterface) string {
	for i := range ifaces {
		if ifaces[i].Name != "" && ifaces[i].Name != "lo" && ifaces[i].OperState != "down" && ifaces[i].IPv4 != "" {
			return ifaces[i].IPv4
		}
	}
	return "127.0.0.1"
}

func sessionListenPort(socks []ListenSocket, service string) uint16 {
	want := uint16(22)
	if service == "telnet" {
		want = 23
	}
	for _, s := range socks {
		if s.Port == want {
			return want
		}
	}
	return 0
}

func parsePeerAddr(peer string) (netip.Addr, uint16, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(peer))
	if err != nil {
		host = strings.TrimSpace(peer)
		portStr = ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	addr = addr.Unmap()
	port := uint16(54321)
	if portStr != "" {
		if p, pErr := strconv.ParseUint(portStr, 10, 16); pErr == nil && p > 0 {
			port = uint16(p)
		}
	}
	return addr, port, true
}

func procNetTCPGen(localIP string, listen []ListenSocket, baseConns []TCPConn, bigEndian bool, baseTCP string) func(func(string) (string, bool)) []byte {
	socks := slices.Clone(listen)
	conns := slices.Clone(baseConns)
	return func(meta func(string) (string, bool)) []byte {
		peer, ok := meta(env.MetaPeer)
		if !ok || peer == "" {
			return []byte(baseTCP)
		}
		svc, _ := meta(env.MetaService)
		port := sessionListenPort(socks, svc)
		if port == 0 {
			return []byte(baseTCP)
		}
		addr, peerPort, ok := parsePeerAddr(peer)
		if !ok || !addr.Is4() {
			return []byte(baseTCP)
		}
		live := make([]TCPConn, len(conns), len(conns)+1)
		copy(live, conns)
		live = append(live, TCPConn{
			LocalAddr:  localIP,
			LocalPort:  port,
			RemoteAddr: addr.String(),
			RemotePort: peerPort,
			State:      0x01,
			UID:        0,
		})
		return []byte(formatProcNetTCP(socks, live, bigEndian))
	}
}

func ipv6Hex(addr netip.Addr) string {
	a := addr.As16()
	return fmt.Sprintf(
		"%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X",
		a[3], a[2], a[1], a[0],
		a[7], a[6], a[5], a[4],
		a[11], a[10], a[9], a[8],
		a[15], a[14], a[13], a[12],
	)
}

type tcp6Conn struct {
	localAddr  netip.Addr
	remoteAddr netip.Addr
	localPort  uint16
	remotePort uint16
	uid        int
}

func formatProcNetTCP6(socks []ListenSocket, conns []tcp6Conn) string {
	var b strings.Builder
	b.WriteString("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	slot := 0
	for _, s := range socks {
		if s.Addr != "" && s.Addr != "0.0.0.0" {
			continue
		}
		fmt.Fprintf(&b, "%4d: 00000000000000000000000000000000:%04X 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n",
			slot, s.Port, s.UID, 15200+slot*121)
		slot++
	}
	for _, c := range conns {
		fmt.Fprintf(&b, "%4d: %s:%04X %s:%04X 01 00000000:00000000 02:000A1B2C 00000000 %5d        0 %d 2 0000000000000000 20 4 30 10 -1\n",
			slot, ipv6Hex(c.localAddr), c.localPort, ipv6Hex(c.remoteAddr), c.remotePort, c.uid, 15200+slot*121)
		slot++
	}
	return b.String()
}

func procNetTCP6Gen(listen []ListenSocket, baseTCP6 string) func(func(string) (string, bool)) []byte {
	socks := slices.Clone(listen)
	localLoop := netip.MustParseAddr("::1")
	return func(meta func(string) (string, bool)) []byte {
		peer, ok := meta(env.MetaPeer)
		if !ok || peer == "" {
			return []byte(baseTCP6)
		}
		svc, _ := meta(env.MetaService)
		port := sessionListenPort(socks, svc)
		if port == 0 {
			return []byte(baseTCP6)
		}
		addr, peerPort, ok := parsePeerAddr(peer)
		if !ok || !addr.Is6() {
			return []byte(baseTCP6)
		}
		return []byte(formatProcNetTCP6(socks, []tcp6Conn{{
			localAddr:  localLoop,
			localPort:  port,
			remoteAddr: addr,
			remotePort: peerPort,
			uid:        0,
		}}))
	}
}
