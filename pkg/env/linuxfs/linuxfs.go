// Package linuxfs provides shared, authentic Linux /proc, /sys, and ELF header
// synthesis for all Linux personas in pkg/env. Each persona supplies its own
// hardware, kernel, init, network, and storage parameters so every Linux distro
// exposes a consistent, complete virtual filesystem faithful to that host.
package linuxfs

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// ELFHeader builds a 64-byte synthetic ELF header matching class, endian,
// object type (ET_EXEC or ET_DYN), and machine architecture, with valid
// e_version, architecture e_flags, and header/section entry sizes so probes
// such as `cat /proc/self/exe` or `dd bs=52 count=1 if=/bin/echo` parse it as
// an authentic binary.
func ELFHeader(class elf.Class, endian elf.Data, typ elf.Type, machine elf.Machine) []byte {
	hdr := make([]byte, 64)
	copy(hdr, "\x7fELF")
	hdr[4] = byte(class)
	hdr[5] = byte(endian)
	hdr[6] = byte(elf.EV_CURRENT)

	var bo binary.ByteOrder = binary.LittleEndian
	if endian == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	bo.PutUint16(hdr[16:18], uint16(typ))
	bo.PutUint16(hdr[18:20], uint16(machine))
	bo.PutUint32(hdr[20:24], uint32(elf.EV_CURRENT))

	var flags uint32
	switch machine {
	case elf.EM_ARM:
		flags = 0x05000000 // EF_ARM_EABI_VER5
	case elf.EM_MIPS:
		flags = 0x70001001 // EF_MIPS_ARCH_32R2 | EF_MIPS_CPIC | EF_MIPS_NOREORDER
	case elf.EM_RISCV:
		flags = 0x00000005 // EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE
	case elf.EM_LOONGARCH:
		flags = 0x00000043 // EF_LOONGARCH_ABI_DOUBLE_FLOAT | EF_LOONGARCH_OBJABI_V1
	default:
	}
	if class == elf.ELFCLASS64 {
		bo.PutUint32(hdr[48:52], flags)
		bo.PutUint16(hdr[52:54], 64) // e_ehsize
		bo.PutUint16(hdr[54:56], 56) // e_phentsize
		bo.PutUint16(hdr[58:60], 64) // e_shentsize
	} else {
		bo.PutUint32(hdr[36:40], flags)
		bo.PutUint16(hdr[40:42], 52) // e_ehsize
		bo.PutUint16(hdr[42:44], 32) // e_phentsize
		bo.PutUint16(hdr[46:48], 40) // e_shentsize
	}
	return hdr
}

// PaddedReader implements io.ReaderAt with an ELF header prefix followed by
// zero bytes up to Size, avoiding RAM allocation for synthetic binaries.
type PaddedReader struct {
	Header []byte
	Size   int64
}

// ReadAt implements io.ReaderAt.
func (r *PaddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.Size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.Size-off))
	for i := range n {
		pos := off + int64(i)
		if pos < int64(len(r.Header)) {
			p[i] = r.Header[pos]
		} else {
			p[i] = 0
		}
	}
	if off+int64(n) >= r.Size {
		return n, io.EOF
	}
	return n, nil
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

	ExtraSysctls map[string]string
	DMI          map[string]string

	Hostname      string
	KernelRelease string
	KernelVersion string // uname -v (for /proc/sys/kernel/version)
	Cmdline       string // /proc/cmdline (without trailing newline)

	// PID 1 (init) metadata.
	InitComm    string // e.g. "systemd", "procd", "init", "sshd"
	InitCmdline string // NUL-separated, e.g. "/sbin/procd\x00"
	InitExe     string // symlink target for /proc/1/exe, e.g. "/sbin/procd"
	InitCgroup  string // optional /proc/1/cgroup (empty omits)

	// /proc/self (login shell / busybox process) metadata.
	SelfComm    string // e.g. "bash", "ash", "sh"
	SelfCmdline string // NUL-separated, e.g. "bash\x00"
	SelfExe     string // symlink target for /proc/self/exe, e.g. "/bin/busybox" or "/usr/bin/bash"
	SelfCgroup  string // optional /proc/self/cgroup (empty omits)
	LibcPath    string // optional libc path for /proc/self/maps (e.g. "/lib/ld-musl-mipsel-sf.so.1")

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
	BlockDevices []BlockDevice

	CPUCores int
	SelfPID  int // default 1200
	SelfPPID int // default 1
	Bits     int // 32 or 64 (default 64)

	BigEndian bool // true on big-endian MIPS (/proc/net/* hex byte order)
	CgroupV2  bool // populate /sys/fs/cgroup/cgroup.controllers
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
	const stubSize int64 = 65536
	b.nodes[p] = &vfs.Node{
		Mode:   0o755,
		Owner:  "root",
		Group:  "root",
		MTime:  b.now,
		Source: &PaddedReader{Header: elfHdr, Size: stubSize},
		Size:   stubSize,
	}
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
}

func (b *builder) applyProcPIDs(spec *Spec) {
	initComm := defaultStr(spec.InitComm, "init")
	initCmd := defaultStr(spec.InitCmdline, "/sbin/init\x00")
	b.putIfMissing("/proc/1/cmdline", initCmd, 0o444)
	b.putIfMissing("/proc/1/comm", initComm+"\n", 0o444)
	b.putIfMissing("/proc/1/status", formatProcStatus(initComm, 1, 0, spec.Bits), 0o444)
	if spec.InitCgroup != "" {
		b.putIfMissing("/proc/1/cgroup", ensureNL(spec.InitCgroup), 0o444)
	}
	if spec.InitExe != "" {
		b.ensureExec(spec.InitExe, spec.ELFHeader)
		b.putSymlink("/proc/1/exe", spec.InitExe)
	}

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
		b.putIfMissing("/proc/net/dev", formatProcNetDev(spec.Interfaces), 0o444)
		b.putIfMissing("/proc/net/route", formatProcNetRoute(spec.Interfaces, spec.BigEndian), 0o444)
		b.putIfMissing("/proc/net/arp", formatProcNetARP(spec.Interfaces), 0o444)
	}
	if len(spec.ListenTCP) > 0 {
		b.putIfMissing("/proc/net/tcp", formatProcNetTCP(spec.ListenTCP, spec.BigEndian), 0o444)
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
	return fmt.Sprintf(
		"Name:\t%s\n"+
			"Umask:\t0022\n"+
			"State:\tR (running)\n"+
			"Tgid:\t%d\n"+
			"Pid:\t%d\n"+
			"PPid:\t%d\n"+
			"TracerPid:\t0\n"+
			"Uid:\t0\t0\t0\t0\n"+
			"Gid:\t0\t0\t0\t0\n"+
			"VmSize:\t%8d kB\n"+
			"VmRSS:\t%8d kB\n"+
			"Threads:\t1\n",
		name, pid, pid, ppid, vmSize, vmRSS,
	)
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

func formatProcNetDev(ifaces []NetInterface) string {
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

func formatProcNetTCP(socks []ListenSocket, bigEndian bool) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i, s := range socks {
		addrHex := "00000000"
		if s.Addr != "" && s.Addr != "0.0.0.0" {
			if h, ok := ipv4Hex(s.Addr, bigEndian); ok {
				addrHex = h
			}
		}
		fmt.Fprintf(&b, "%4d: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n",
			i, addrHex, s.Port, s.UID, 14200+i*121)
	}
	return b.String()
}
