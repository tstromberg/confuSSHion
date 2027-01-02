package container

import (
	"context"
	"debug/elf"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// A Node is the computer that runs a persona which is itself a container:
// Amazon Linux 2023, as EKS's machine images have it. Only containers that
// reach out of themselves see it.
type Node struct {
	Hostname, IP string
	Machine      *Machine // its Commands and Host are not used
	// Files are those it has besides the distribution's, by path.
	Files map[string]*vfs.Node
	Procs []linuxfs.ProcEntry
	Units []linuxcmd.Unit
	Links []Link
	// Extra are commands it has besides the distribution's, by path.
	Extra map[string]shell.Command

	base *vfs.Base
	view *view
}

// A Link is the interface that leads to a pod, and the pod's address.
type Link struct{ Name, IP string }

// Build makes the node's files, before which it has none.
func (n *Node) Build() error {
	tree, err := trees.get(n.Machine.Arch + "/" + amazonNode)
	if err != nil {
		return fmt.Errorf("node: %w", err)
	}
	m := *n.Machine
	m.Commands, m.Host = nil, nil
	nodes, boot := maps.Clone(tree), m.Boot
	for _, d := range []string{"/proc", "/sys", "/dev", "/run", "/dev/pts", "/dev/shm", "/tmp", "/root"} {
		if nodes[d] == nil {
			nodes[d] = dir(boot, 0o755)
		}
	}
	put := func(p, text string, mode uint32) {
		for d := path.Dir(p); nodes[d] == nil; d = path.Dir(d) {
			nodes[d] = dir(boot, 0o755)
		}
		nodes[p] = file(boot, text, unixMode(mode))
	}
	put("/etc/hostname", n.Hostname+"\n", 0o644)
	put("/etc/hosts", "127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n"+
		"::1         localhost6 localhost6.localdomain6\n", 0o644)
	linuxfs.Apply(nodes, &linuxfs.Spec{
		BootTime: boot, Hostname: n.Hostname, CgroupV2: true, KernelRelease: m.Kernel, KernelVersion: m.KernelVersion, CPUCores: m.CPUs,
		ELFHeader: env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machineOf(m.Arch)), Bits: 64, IPForward: "1",
		InitComm: "systemd", InitCmdline: "/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00--deserialize=32\x00",
		InitExe: "/usr/lib/systemd/systemd", InitCgroup: "0::/init.scope", SelfComm: "bash", SelfExe: "/usr/bin/bash",
		Interfaces: []linuxfs.NetInterface{
			{Name: "ens5", MAC: nodeMAC(n.IP), IPv4: n.IP, Gateway: gateway(n.IP), MTU: 9001, RxBytes: 48_283_911_204, TxBytes: 3_982_341_117},
		},
		Procs: n.Procs,
	})
	for p, f := range n.Files {
		for d := path.Dir(p); nodes[d] == nil; d = path.Dir(d) {
			nodes[d] = dir(boot, 0o755)
		}
		nodes[p] = f
	}
	v := &view{
		Machine: &m, nodes: nodes, daemon: nodes, now: time.Now().UTC(), image: amazonNode, roots: map[string]bool{},
		cfg: &env.ContainerConfig{Hostname: n.Hostname, IP: n.IP, HostPID: true, HostNetwork: true, Privileged: true},
	}
	v.mac = nodeMAC(n.IP)
	if mem := nodes["/proc/meminfo"]; mem != nil {
		v.mem = parseMeminfo(read(mem))
	}
	v.mounts = n.mounts(uint64(max(v.mem.TotalKB, 0)))
	var table strings.Builder
	for _, mt := range v.mounts {
		fmt.Fprintf(&table, "%s %s %s %s 0 0\n", mt.Device, mt.Mountpoint, mt.FSType, mt.Options)
	}
	put("/proc/mounts", table.String(), 0o444)
	v.procs = hostProcs(nodes)
	if n.base, err = vfs.NewBase(nodes); err != nil {
		return fmt.Errorf("node: %w", err)
	}
	n.view = v
	return nil
}

// mounts are the file systems of the node, with the containers' left out.
func (n *Node) mounts(memKB uint64) []linuxcmd.MountInfo {
	root := n.Machine.Disk
	root.Mountpoint = "/"
	efi := linuxcmd.MountInfo{
		Device: "/dev/nvme0n1p128", Mountpoint: "/boot/efi", FSType: "vfat", SizeKB: 10202, UsedKB: 1310, AvailKB: 8892,
		Options: "rw,noatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro",
	}
	ram := func(dev, dir, opts string, size, used uint64) linuxcmd.MountInfo {
		return linuxcmd.MountInfo{Device: dev, Mountpoint: dir, FSType: dev, Options: opts, SizeKB: size, UsedKB: used, AvailKB: size - used}
	}
	return []linuxcmd.MountInfo{
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,nosuid,nodev,noexec,seclabel,relatime"},
		ram("devtmpfs", "/dev", "rw,nosuid,seclabel,size=4096k,nr_inodes=1982016,mode=755", 4096, 0),
		ram("tmpfs", "/dev/shm", "rw,nosuid,nodev,seclabel", memKB/2, 0),
		ram("tmpfs", "/run", "rw,nosuid,nodev,seclabel,size="+strconv.FormatUint(memKB/5, 10)+"k,nr_inodes=819200,mode=755", memKB/5, 1324),
		root,
		ram("tmpfs", "/tmp", "rw,nosuid,nodev,seclabel,nr_inodes=1048576", memKB/2, 0),
		efi,
	}
}

// FS returns the node's files with what has been written over them.
func (n *Node) FS(over *vfs.Overlay) *vfs.FS {
	return &vfs.FS{Base: n.base, Over: over, User: "root", Group: "root"}
}

// Bash describes the node's shell.
func (*Node) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.2.15", MachType: "x86_64-amazon-linux-gnu"}
}

// Prompt is that of Amazon Linux's /etc/bashrc.
func (n *Node) Prompt(user, cwd string) string {
	sign, name := "$", path.Base(cwd)
	if user == "root" {
		sign = "#"
		if cwd == "/root" {
			name = "~"
		}
	}
	host, _, _ := strings.Cut(n.Hostname, ".")
	return fmt.Sprintf("[%s@%s %s]%s ", user, host, name, sign)
}

// Commands returns the node's programs, by path.
func (n *Node) Commands() map[string]shell.Command {
	cmds := n.view.commands()
	reg := func(fn shell.Command, names ...string) {
		for _, name := range names {
			for _, d := range binDirs {
				cmds[d+name] = fn
			}
		}
	}
	reg(n.ip, "ip")
	reg(shell.Bash, "bash", "sh")
	reg(func(ctx context.Context, p *shell.Proc) int {
		return linuxcmd.RunSystemctl(ctx, p, n.Hostname, n.Units)
	}, "systemctl")
	reg(linuxcmd.NewJournalctlCmd("/var/log/messages"), "journalctl")
	reg(unixcmd.ID(n.view.lookup, ""), "id")
	maps.Copy(cmds, n.Extra)
	return cmds
}

// nodeMAC returns an address of Amazon's network cards, which ip decides.
func nodeMAC(ip string) string {
	h := sha("mac|" + ip)
	return fmt.Sprintf("0a:ff:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3])
}

// ip is iproute2's, for what is asked most.
func (n *Node) ip(ctx context.Context, p *shell.Proc) int {
	args := slices.DeleteFunc(slices.Clone(p.Args[1:]), func(a string) bool { return a == "-4" || strings.HasPrefix(a, "-c") })
	if len(args) == 0 {
		p.Errorf("%s", iproute2Usage)
		return 255
	}
	if len(args) > 1 && !strings.HasPrefix("show", args[1]) && !strings.HasPrefix("list", args[1]) && args[1] != "ls" || len(args) > 2 {
		return p.Delegate(ctx)
	}
	addrs := strings.HasPrefix("address", args[0])
	switch {
	case addrs, strings.HasPrefix("link", args[0]):
		p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n" +
			"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n")
		if addrs {
			p.Printf("    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n" +
				"    inet6 ::1/128 scope host noprefixroute \n       valid_lft forever preferred_lft forever\n")
		}
		p.Printf("2: ens5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc mq state UP group default qlen 1000\n"+
			"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    altname enp0s5\n", n.view.mac)
		if addrs {
			p.Printf("    inet %s/24 metric 512 brd %s255 scope global dynamic ens5\n       valid_lft 2711sec preferred_lft 2711sec\n"+
				"    inet6 %s/64 scope link proto kernel_ll \n       valid_lft forever preferred_lft forever\n",
				n.IP, strings.TrimSuffix(gateway(n.IP), "1"), n.view.link6())
		}
		for i, l := range n.Links {
			h := sha("mac|" + l.Name)
			v := view{mac: fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", h[0]&0xfc|2, h[1], h[2], h[3], h[4], h[5])}
			p.Printf("%d: %s@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001 qdisc noqueue state UP group default \n"+
				"    link/ether %s brd ff:ff:ff:ff:ff:ff link-netnsid %d\n", 3+i, l.Name, v.mac, i)
			if addrs {
				p.Printf("    inet6 %s/64 scope link \n       valid_lft forever preferred_lft forever\n", v.link6())
			}
		}
		return 0
	case strings.HasPrefix("route", args[0]):
		gw := gateway(n.IP)
		p.Printf("default via %s dev ens5 proto dhcp src %s metric 512 \n", gw, n.IP)
		p.Printf("%s0/24 dev ens5 proto kernel scope link src %s metric 512 \n", strings.TrimSuffix(gw, "1"), n.IP)
		p.Printf("%s dev ens5 proto dhcp scope link src %s metric 512 \n", gw, n.IP)
		for _, l := range n.Links {
			p.Printf("%s dev %s scope link \n", l.IP, l.Name)
		}
		return 0
	default:
		return p.Delegate(ctx)
	}
}
