package container

import (
	"context"
	"fmt"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// gateway returns the bridge's address on ip's network.
func gateway(ip string) string {
	i := strings.LastIndexByte(ip, '.')
	return ip[:max(i, 0)] + ".1"
}

// gateway is where the container's default route leads.
func (v *view) gateway() string {
	if v.vpc() {
		return "169.254.1.1" // the plugin's choice, which it answers ARP for
	}
	return gateway(v.cfg.IP)
}

// vpc reports whether Amazon's network plugin made the container's interface.
func (v *view) vpc() bool { return v.VPC && v.cfg.Pod }

func (v *view) mtu() int {
	if v.vpc() {
		return 9001
	}
	if v.cfg.Pod {
		return 1450 // flannel's VXLAN takes 50
	}
	return 1500
}

// mountTable decides what is mounted, for /proc/mounts, mount and df.
func (v *view) mountTable() {
	disk, memKB := v.Disk, uint64(max(v.mem.TotalKB, 0))
	add := func(dev, dir, kind, opts string, size, used uint64) {
		v.mounts = append(v.mounts, linuxcmd.MountInfo{
			Device: dev, Mountpoint: dir, FSType: kind, Options: opts, SizeKB: size, UsedKB: used, AvailKB: size - used,
		})
	}
	onDisk := func(dir, opts string) {
		m := disk
		m.Mountpoint, m.Options = dir, opts
		v.mounts = append(v.mounts, m)
	}
	diskOpts := disk.Options
	if diskOpts == "" {
		diskOpts = "rw,relatime"
	}
	store, n := "/var/lib/docker/overlay2/", v.mac
	layers := fmt.Sprintf("rw,relatime,lowerdir=%sl/%s:%sl/%s,upperdir=%s%s/diff,workdir=%s%s/work,nouserxattr",
		store, layerLink(n+"a"), store, layerLink(n+"b"), store, layerID(n), store, layerID(n))
	if v.cfg.Pod {
		store = "/var/lib/rancher/k3s/agent/containerd/"
		if v.VPC {
			store = "/var/lib/containerd/"
		}
		store += "io.containerd.snapshotter.v1.overlayfs/snapshots/"
		layers = fmt.Sprintf("rw,relatime,lowerdir=%s%d/fs,upperdir=%s%d/fs,workdir=%s%d/work",
			store, 30+v.veth/2, store, 150+v.veth, store, 150+v.veth)
	}
	m := disk
	m.Device, m.Mountpoint, m.FSType, m.Options = "overlay", "/", "overlay", layers
	v.mounts = append(v.mounts, m)
	add("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime", 0, 0)
	add("tmpfs", "/dev", "tmpfs", "rw,nosuid,size=65536k,mode=755,inode64", 65536, 0)
	add("devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666", 0, 0)
	if v.cfg.Pod {
		add("mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime", 0, 0)
	}
	add("sysfs", "/sys", "sysfs", "ro,nosuid,nodev,noexec,relatime", 0, 0)
	if v.cfg.Pod {
		add("cgroup", "/sys/fs/cgroup", "cgroup2", "ro,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot", 0, 0)
		onDisk("/etc/hosts", diskOpts)
		onDisk("/dev/termination-log", diskOpts)
		onDisk("/etc/hostname", diskOpts)
		onDisk("/etc/resolv.conf", diskOpts)
		add("shm", "/dev/shm", "tmpfs", "rw,relatime,size=65536k,inode64", 65536, 0)
		if v.nodes[v.resolve(secrets)] != nil {
			add("tmpfs", v.resolve(secrets), "tmpfs", fmt.Sprintf("ro,relatime,size=%dk,inode64,noswap", memKB), memKB, 12)
		}
	} else {
		add("cgroup", "/sys/fs/cgroup", "cgroup2", "ro,nosuid,nodev,noexec,relatime,nsdelegate", 0, 0)
		add("mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime", 0, 0)
		add("shm", "/dev/shm", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=65536k,inode64", 65536, 0)
		onDisk("/etc/resolv.conf", diskOpts)
		onDisk("/etc/hostname", diskOpts)
		onDisk("/etc/hosts", diskOpts)
	}
	for _, b := range v.binds {
		opts := strings.TrimPrefix(diskOpts, "rw,")
		if b.readOnly {
			opts = "ro," + opts
		} else {
			opts = "rw," + opts
		}
		onDisk(b.target, opts)
	}
	for _, d := range []string{"bus", "fs", "irq", "sys", "sysrq-trigger"} {
		add("proc", "/proc/"+d, "proc", "ro,nosuid,nodev,noexec,relatime", 0, 0)
	}
	add("tmpfs", "/proc/acpi", "tmpfs", "ro,relatime,inode64", memKB/2, 0)
	for _, d := range []string{"interrupts", "kcore", "keys", "latency_stats", "timer_list"} {
		add("tmpfs", "/proc/"+d, "tmpfs", "rw,nosuid,size=65536k,mode=755,inode64", 65536, 0)
	}
	add("tmpfs", "/proc/scsi", "tmpfs", "ro,relatime,inode64", memKB/2, 0)
	add("tmpfs", "/sys/firmware", "tmpfs", "ro,relatime,inode64", memKB/2, 0)

	var table, info strings.Builder
	for i, m := range v.mounts {
		dir := mountEscape.Replace(m.Mountpoint)
		fmt.Fprintf(&table, "%s %s %s %s 0 0\n", m.Device, dir, m.FSType, m.Options)
		mode, rest, _ := strings.Cut(m.Options, ",")
		root := "/"
		if j := slices.IndexFunc(v.binds, func(b bind) bool { return b.target == m.Mountpoint }); j >= 0 {
			root = mountEscape.Replace(v.binds[j].source)
		}
		parent := 1288
		if i == 0 {
			parent = 977
		}
		fmt.Fprintf(&info, "%d %d 0:%d %s %s %s,relatime - %s %s %s,%s\n", 1288+i, parent, 60+i, root, dir, mode, m.FSType, m.Device, mode, rest)
	}
	v.nodes["/proc/mounts"] = link(v.now, "self/mounts", "")
	for _, pid := range []string{"self", "1"} {
		if pid == "1" && v.cfg.HostPID {
			continue
		}
		v.nodes["/proc/"+pid+"/mounts"] = file(v.now, table.String(), 0o444)
		v.nodes["/proc/"+pid+"/mountinfo"] = file(v.now, info.String(), 0o444)
	}
}

var mountEscape = strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)

// layerID returns the name Docker would give a layer, the same for a label.
func layerID(label string) string {
	return fmt.Sprintf("%x", sha(label))
}

// layerLink returns the short name Docker links a layer by.
func layerLink(label string) string {
	out := make([]byte, 26)
	sum := sha(label)
	for i, b := range sum[:26] {
		out[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[b%32]
	}
	return string(out)
}

// hidden reports whether df leaves m out: GNU's shows a device once, and no
// file mounts besides.
func hidden(m linuxcmd.MountInfo, seen map[string]bool) bool {
	if m.SizeKB == 0 {
		return true
	}
	if !strings.HasPrefix(m.Device, "/") {
		return m.Options == "rw,nosuid,size=65536k,mode=755,inode64" && m.Mountpoint != "/dev"
	}
	was := seen[m.Device]
	seen[m.Device] = true
	return was
}

func (v *view) df(ctx context.Context, p *shell.Proc) int {
	if v.gnu() {
		seen := map[string]bool{}
		shown := slices.DeleteFunc(slices.Clone(v.mounts), func(m linuxcmd.MountInfo) bool { return hidden(m, seen) })
		return linuxcmd.RunDf(p, shown)
	}
	human, kilo, types := false, "1K-blocks", false
	var paths []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			paths = append(paths, a)
			continue
		}
		for _, c := range strings.TrimLeft(a, "-") {
			switch c {
			case 'h':
				human = true
			case 'T':
				types = true
			case 'k', 'P', 'a':
			case 'm':
				kilo = "1M-blocks"
			default:
				return p.Delegate(ctx)
			}
		}
	}
	rows := slices.DeleteFunc(slices.Clone(v.mounts), func(m linuxcmd.MountInfo) bool { return m.SizeKB == 0 })
	status := 0
	if len(paths) > 0 {
		all := rows
		rows = nil
		for _, arg := range paths {
			real, err := p.Sh.FS.Real(p.Abs(arg))
			if err != nil {
				p.Errorf("df: %s: can't find mount point", arg)
				status = 1
				continue
			}
			best := 0
			for i, m := range all {
				if (m.Mountpoint == "/" || real == m.Mountpoint || strings.HasPrefix(real, m.Mountpoint+"/")) &&
					len(m.Mountpoint) >= len(all[best].Mountpoint) {
					best = i
				}
			}
			rows = append(rows, all[best])
		}
	}
	size := func(kb uint64) string {
		switch {
		case human:
			return busyBoxSize(kb)
		case kilo == "1M-blocks":
			return strconv.FormatUint((kb+512)/1024, 10)
		default:
			return strconv.FormatUint(kb, 10)
		}
	}
	kind := func(s string) string {
		if !types {
			return ""
		}
		return fmt.Sprintf(" %-10s", s)
	}
	if human {
		kilo = "     Size"
	}
	p.Printf("Filesystem          %s %9s      Used Available Use%% Mounted on\n", kind("Type"), kilo)
	for _, m := range rows {
		total := m.UsedKB + m.AvailKB
		pct := uint64(0)
		if total > 0 {
			pct = (m.UsedKB*100 + total/2) / total
		}
		if len(m.Device) > 20 {
			p.Printf("%s\n%20s", m.Device, "")
		} else {
			p.Printf("%-20s", m.Device)
		}
		p.Printf("%s %9s %9s %9s %3d%% %s\n", kind(m.FSType), size(m.SizeKB), size(m.UsedKB), size(m.AvailKB), pct, m.Mountpoint)
	}
	return status
}

// busyBoxSize writes kb as BusyBox's make_human_readable_str does.
func busyBoxSize(kb uint64) string {
	if kb == 0 {
		return "0"
	}
	val, unit := float64(kb), 0
	for val >= 1024 && unit < 3 {
		val /= 1024
		unit++
	}
	return strconv.FormatFloat(val, 'f', 1, 64) + "KMGT"[unit:unit+1]
}

func (v *view) mount(ctx context.Context, p *shell.Proc) int {
	if v.gnu() {
		status := linuxcmd.RunMount(p, v.mounts)
		if status == 32 {
			p.Errorf("       dmesg(1) may have more information after failed mount system call.")
		}
		return status
	}
	if len(p.Args) == 1 {
		for _, m := range v.mounts {
			p.Printf("%s on %s type %s (%s)\n", m.Device, m.Mountpoint, m.FSType, m.Options)
		}
		return 0
	}
	var pos []string
	for i := 1; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "-t" || a == "-o" || a == "-O":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		return p.Delegate(ctx)
	}
	if _, err := p.Sh.FS.Stat(p.Abs(pos[0])); err != nil && strings.HasPrefix(pos[0], "/") {
		p.Errorf("mount: mounting %s on %s failed: No such file or directory", pos[0], pos[1])
		return 255
	}
	p.Errorf("mount: permission denied (are you root?)") // it has no CAP_SYS_ADMIN
	return 1
}

// link6 returns the address IPv6 derives from the interface's own.
func (v *view) link6() string {
	hw, err := net.ParseMAC(v.mac)
	if err != nil {
		return "fe80::1"
	}
	ip := net.IP{0xfe, 0x80, 0, 0, 0, 0, 0, 0, hw[0] ^ 2, hw[1], hw[2], 0xff, 0xfe, hw[3], hw[4], hw[5]}
	return ip.String()
}

// routes are the container's, as destination, gateway, mask and flags.
func (v *view) routes() [][4]string {
	gw := gateway(v.cfg.IP)
	own := strings.TrimSuffix(gw, "1") + "0"
	if v.vpc() {
		gw = v.gateway()
		return [][4]string{{"0.0.0.0", gw, "0.0.0.0", "UG"}, {gw, "0.0.0.0", "255.255.255.255", "UH"}}
	}
	if !v.cfg.Pod {
		return [][4]string{{"0.0.0.0", gw, "0.0.0.0", "UG"}, {"172.17.0.0", "0.0.0.0", "255.255.0.0", "U"}}
	}
	return [][4]string{{"0.0.0.0", gw, "0.0.0.0", "UG"}, {own, "0.0.0.0", "255.255.255.0", "U"}, {"10.42.0.0", gw, "255.255.0.0", "UG"}}
}

func (v *view) bits() int {
	if v.vpc() {
		return 32
	}
	if v.cfg.Pod {
		return 24
	}
	return 16
}

func (v *view) broadcast() string {
	if v.vpc() {
		return "0.0.0.0" // it has none
	}
	if v.cfg.Pod {
		return strings.TrimSuffix(gateway(v.cfg.IP), "1") + "255"
	}
	return "172.17.255.255"
}

// ip is ip(8), iproute2's or BusyBox's.
func (v *view) ip(ctx context.Context, p *shell.Proc) int {
	iproute2 := path.Base(p.Path) != "busybox" && !v.applets()[path.Base(p.Path)] || v.gnu()
	if n, err := p.Sh.FS.Lstat("/sbin/ip"); err == nil && n.Mode.IsRegular() {
		iproute2 = true
	}
	only4, args := false, p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		only4 = only4 || args[0] == "-4"
		if args[0] == "-V" {
			p.Printf("ip utility, iproute2-6.9.0, libbpf 1.4.3\n")
			return 0
		}
		args = args[1:]
	}
	object := "help"
	if base := path.Base(p.Args[0]); base != "ip" && strings.HasPrefix(base, "ip") {
		object = strings.TrimPrefix(base, "ip") // ipaddr, iproute
	} else if len(args) > 0 {
		object, args = args[0], args[1:]
	}
	if len(args) > 0 && !slices.ContainsFunc([]string{"show", "list", "ls"}, func(s string) bool { return strings.HasPrefix(s, args[0]) }) {
		if slices.Contains([]string{"add", "del", "set", "flush", "change", "replace"}, args[0]) {
			prefix := "ip: "
			if iproute2 {
				prefix = ""
			}
			p.Errorf("%sRTNETLINK answers: Operation not permitted", prefix)
			return 2
		}
		return p.Delegate(ctx)
	}
	if object == "help" {
		if iproute2 {
			p.Errorf("%s", iproute2Usage)
			return 255
		}
		p.Errorf("%s%s", v.applet(), ipUsage)
		return 1
	}
	group := ""
	if iproute2 {
		group = "group default "
	}
	wide := object == "a" || strings.HasPrefix("address", object) && object != ""
	switch {
	case wide, strings.HasPrefix("link", object):
		lladdr := func(mac, brd string) {
			if only4 && wide {
				return
			}
			p.Printf("    link/%s brd %s", mac, brd)
			if iproute2 && !strings.HasPrefix(mac, "loopback") {
				p.Printf(" link-netnsid 0")
			}
			p.Printf("\n")
		}
		addr := func(family, addr, scope string) {
			if wide && (!only4 || family == "inet") {
				p.Printf("    %s %s scope %s\n       valid_lft forever preferred_lft forever\n", family, addr, scope)
			}
		}
		dev := ""
		if len(args) > 0 {
			dev = args[len(args)-1]
		}
		if dev == "" || dev == "lo" || !strings.Contains("lo eth0", dev) {
			p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN %sqlen 1000\n", group)
			lladdr("loopback 00:00:00:00:00:00", "00:00:00:00:00:00")
			addr("inet", "127.0.0.1/8", "host lo")
			if v.cfg.Pod {
				addr("inet6", "::1/128", "host ")
			}
		}
		if dev == "lo" {
			return 0
		}
		down, queue := ",M-DOWN", "qlen 1000"
		if iproute2 {
			down = ""
		}
		if !v.cfg.Pod {
			queue = ""
		}
		p.Printf("2: eth0@if%d: <BROADCAST,MULTICAST,UP,LOWER_UP%s> mtu %d qdisc noqueue state UP %s%s\n", v.veth, down, v.mtu(), group, queue)
		lladdr("ether "+v.mac, "ff:ff:ff:ff:ff:ff")
		brd := " brd " + v.broadcast()
		if v.vpc() {
			brd = ""
		}
		addr("inet", fmt.Sprintf("%s/%d%s", v.cfg.IP, v.bits(), brd), "global eth0")
		if v.cfg.Pod {
			addr("inet6", v.link6()+"/64", "link ")
		}
		return 0
	case strings.HasPrefix("route", object):
		for _, r := range v.routes() {
			mask := net.IPMask(net.ParseIP(r[2]).To4())
			ones, _ := mask.Size()
			switch {
			case ones == 32:
				p.Printf("%s dev eth0 scope link \n", r[0])
			case ones == 0:
				p.Printf("default via %s dev eth0 \n", r[1])
			case r[3] == "U" && iproute2:
				p.Printf("%s/%d dev eth0 proto kernel scope link src %s \n", r[0], ones, v.cfg.IP)
			case r[3] == "U":
				p.Printf("%s/%d dev eth0 scope link  src %s \n", r[0], ones, v.cfg.IP)
			default:
				p.Printf("%s/%d via %s dev eth0 \n", r[0], ones, r[1])
			}
		}
		return 0
	case strings.HasPrefix("neighbour", object):
		p.Printf("%s dev eth0 lladdr %s", v.gateway(), v.bridgeMAC())
		if !iproute2 {
			p.Printf(" ref 1 used 0/0/0 probes 4")
		}
		p.Printf(" REACHABLE\n")
		return 0
	default:
		return p.Delegate(ctx)
	}
}

const ipUsage = `Usage: ip [OPTIONS] address|route|link|tunnel|neigh|rule [ARGS]

OPTIONS := -f[amily] inet|inet6|link | -o[neline]

ip addr add|del IFADDR dev IFACE | show|flush [dev IFACE] [to PREFIX]
ip route list|flush|add|del|change|append|replace|test ROUTE
ip link set IFACE [up|down] [arp on|off] [multicast on|off]
	[promisc on|off] [mtu NUM] [name NAME] [qlen NUM] [address MAC]
	[master IFACE | nomaster] [netns PID]
ip tunnel add|change|del|show [NAME]
	[mode ipip|gre|sit] [remote ADDR] [local ADDR] [ttl TTL]
ip neigh show|flush [to PREFIX] [dev DEV] [nud STATE]
ip rule [list] | add|del SELECTOR ACTION`

const iproute2Usage = `Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }
       ip [ -force ] -batch filename
where  OBJECT := { address | addrlabel | amt | fou | help | ila | ioam | l2tp |
                   link | macsec | maddress | monitor | mptcp | mroute | mrule |
                   neighbor | neighbour | netconf | netns | nexthop | ntable |
                   ntbl | route | rule | sr | tap | tcpmetrics |
                   token | tunnel | tuntap | vrf | xfrm }
       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |
                    -h[uman-readable] | -iec | -j[son] | -p[retty] |
                    -f[amily] { inet | inet6 | mpls | bridge | link } |
                    -4 | -6 | -M | -B | -0 |
                    -l[oops] { maximum-addr-flush-attempts } | -echo | -br[ief] |
                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |
                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |
                    -c[olor]}`

func (v *view) bridgeMAC() string {
	h := sha(gateway(v.cfg.IP))
	return fmt.Sprintf("2e:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4])
}

func (v *view) ifconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eth0      Link encap:Ethernet  HWaddr %s  \n"+
		"          inet addr:%s  Bcast:%s  Mask:%s\n", strings.ToUpper(v.mac), v.cfg.IP, v.broadcast(), v.routes()[1][2])
	if v.cfg.Pod {
		p.Printf("          inet6 addr: %s/64 Scope:Link\n", v.link6())
	}
	txqueue := 0
	if v.cfg.Pod {
		txqueue = 1000
	}
	p.Printf("          UP BROADCAST RUNNING MULTICAST  MTU:%d  Metric:1\n"+
		"          RX packets:917 errors:0 dropped:0 overruns:0 frame:0\n"+
		"          TX packets:684 errors:0 dropped:0 overruns:0 carrier:0\n"+
		"          collisions:0 txqueuelen:%d \n"+
		"          RX bytes:1283911 (1.2 MiB)  TX bytes:82341 (80.4 KiB)\n\n"+
		"lo        Link encap:Local Loopback  \n"+
		"          inet addr:127.0.0.1  Mask:255.0.0.0\n"+
		"          inet6 addr: ::1/128 Scope:Host\n"+
		"          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n"+
		"          RX packets:0 errors:0 dropped:0 overruns:0 frame:0\n"+
		"          TX packets:0 errors:0 dropped:0 overruns:0 carrier:0\n"+
		"          collisions:0 txqueuelen:1000 \n"+
		"          RX bytes:0 (0.0 B)  TX bytes:0 (0.0 B)\n\n", v.mtu(), txqueue)
	return 0
}

// route prints the routing table, as route and netstat -r do.
func (v *view) route(p *shell.Proc, netstat bool) int {
	p.Printf("Kernel IP routing table\n")
	if netstat {
		p.Printf("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
	} else {
		p.Printf("Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	}
	for _, r := range v.routes() {
		p.Printf("%-15s %-15s %-15s %-5s ", r[0], r[1], r[2], r[3])
		if netstat {
			p.Printf("    0 0          0 eth0\n")
		} else {
			p.Printf("0      0        0 eth0\n")
		}
	}
	return 0
}

// netstat shows that nothing in the container listens or is connected.
func (v *view) netstat(_ context.Context, p *shell.Proc) int {
	flags := strings.Join(p.Args[1:], "")
	if strings.Contains(flags, "r") {
		return v.route(p, true)
	}
	which := "w/o servers"
	switch {
	case strings.Contains(flags, "a"):
		which = "servers and established"
	case strings.Contains(flags, "l"):
		which = "only servers"
	default:
	}
	program := ""
	if strings.Contains(flags, "p") {
		program = "PID/Program name    "
	}
	p.Printf("Active Internet connections (%s)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       %s\n", which, program)
	if !strings.ContainsAny(flags, "tuw") {
		p.Printf("Active UNIX domain sockets (%s)\nProto RefCnt Flags       Type       State         I-Node %sPath\n", which, program)
	}
	return 0
}

// arp shows the gateway, the one neighbour every container has spoken to.
func (v *view) arp(ctx context.Context, p *shell.Proc) int {
	if v.gnu() && (len(p.Args) < 2 || p.Args[1] != "-a") {
		return p.Delegate(ctx)
	}
	p.Printf("? (%s) at %s [ether]  on eth0\n", v.gateway(), v.bridgeMAC())
	return 0
}

// nslookup is BusyBox's, which asks for the name just as given.
func (v *view) nslookup(ctx context.Context, p *shell.Proc) int {
	var args []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			args = append(args, a)
		}
	}
	if len(args) == 0 {
		p.Errorf("%sUsage: nslookup [-type=QUERY_TYPE] [-debug] HOST [DNS_SERVER]\n\n"+
			"Query DNS about HOST\n\nQUERY_TYPE: soa,ns,a,aaaa,cname,mx,txt,ptr,srv,any", v.applet())
		return 1
	}
	server := ""
	if text, err := p.Sh.FS.ReadFile("/etc/resolv.conf"); err == nil {
		for line := range strings.Lines(string(text)) {
			if f := strings.Fields(line); server == "" && len(f) > 1 && f[0] == "nameserver" {
				server = f[1]
			}
		}
	}
	if len(args) > 1 {
		server = args[1]
	}
	p.Printf("Server:\t\t%s\nAddress:\t%s\n\n", server, net.JoinHostPort(server, "53"))
	name := strings.TrimSuffix(strings.ToLower(args[0]), ".")
	if ip := v.Names[name]; ip != "" {
		p.Printf("\nName:\t%s\nAddress: %s\n\n", name, ip)
		return 0
	}
	var found bool
	if p.Sh.Resolve != nil && strings.Contains(name, ".") && !strings.HasSuffix(name, ".cluster.local") {
		for _, six := range []bool{false, true} {
			p.Printf("Non-authoritative answer:\n")
			for _, a := range p.Sh.Resolve(ctx, name) {
				if a.Is6() == six {
					found = true
					p.Printf("Name:\t%s\nAddress: %s\n", name, a)
				}
			}
			p.Printf("\n")
		}
	}
	if found {
		return 0
	}
	p.Printf("** server can't find %[1]s: NXDOMAIN\n\n** server can't find %[1]s: NXDOMAIN\n\n", args[0])
	return 1
}
