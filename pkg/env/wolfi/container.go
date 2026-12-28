package wolfi

import (
	"cmp"
	"context"
	"debug/elf"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const containerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

const alpineRelease = "3.25.1"

// ContainerView builds the images advertised by this persona's Docker daemon.
func (e *Env) ContainerView(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView {
	var alpine bool
	switch cfg.Image {
	case "alpine:latest":
		alpine = true
	case "cgr.dev/chainguard/wolfi-base:latest":
	default:
		return nil
	}
	daemon, err := host.SnapshotTree("/")
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	nodes := map[string]*vfs.Node{}
	for _, dir := range []string{
		"/", "/dev", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/root", "/run", "/tmp", "/usr", "/usr/bin", "/usr/sbin", "/var",
	} {
		nodes[dir] = containerDir(now)
	}
	nodes["/tmp"].Mode = fs.ModeDir | fs.ModeSticky | 0o777
	nodes["/root"].Mode = fs.ModeDir | 0o700
	for _, name := range []string{"null", "zero", "random", "urandom"} {
		p := "/dev/" + name
		if node := daemon[p]; node != nil {
			nodes[p] = node
		}
	}
	for _, p := range []string{"/etc/os-release", "/etc/passwd", "/etc/group", "/etc/resolv.conf"} {
		if node := daemon[p]; node != nil {
			nodes[p] = node
		}
	}
	nodes["/etc/hostname"] = containerFile(now, cfg.Hostname+"\n", 0o644)
	nodes["/etc/hosts"] = containerFile(now, "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n", 0o644)

	bb := e.busyboxConfig()
	bb.Hostname, bb.ShellPPID = cfg.Hostname, 0
	if !cfg.HostPID {
		bb.Processes = nil
	} else {
		bb.ShellPPID = 1
	}
	if !cfg.HostNetwork {
		bb.IPv4, bb.Gateway, bb.Sites = "", "", nil
	}
	bin := "/usr/bin"
	busyboxBin := daemon["/usr/bin/busybox"]
	if alpine {
		bin = "/bin"
		nodes["/bin"], nodes["/sbin"] = containerDir(now), containerDir(now)
		nodes["/etc/os-release"] = containerFile(now, "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID="+alpineRelease+
			"\nPRETTY_NAME=\"Alpine Linux v3.25\"\nHOME_URL=\"https://alpinelinux.org/\"\n", 0o644)
		nodes["/etc/alpine-release"] = containerFile(now, alpineRelease+"\n", 0o644)
		nodes["/etc/passwd"] = containerFile(now, "root:x:0:0:root:/root:/bin/ash\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n", 0o644)
		nodes["/etc/group"] = containerFile(now, "root:x:0:root\nbin:x:1:root\ndaemon:x:2:root\nsys:x:3:root\nadm:x:4:root\n"+
			"wheel:x:10:root\nnogroup:x:65533:\nnobody:x:65534:\n", 0o644)
		bb.Version, bb.BuildDate, bb.OS = "1.37.0", "", "Linux"
		bb.Applets = append(slices.Clone(bb.Applets), "wget")
		header := busybox.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64)
		busyboxBin = &vfs.Node{
			Mode: 0o755, Owner: "root", Group: "root", MTime: now,
			Source: &busybox.PaddedReader{Header: header, Size: 808960}, Size: 808960,
		}
	} else {
		nodes["/bin"] = containerLink(now, "usr/bin", "")
		nodes["/sbin"] = containerLink(now, "usr/bin", "")
	}
	nodes[bin+"/busybox"] = busyboxBin
	for _, name := range bb.Applets {
		nodes[bin+"/"+name] = containerLink(now, "busybox", "")
	}
	users := parseUsers(nodes)
	bb.LookupUser = func(name string) (env.User, bool) {
		for _, u := range users {
			if u.Name == name {
				return u, true
			}
		}
		return env.User{}, false
	}
	cmds := busybox.BaseCommands(bb)
	for p := range cmds {
		if name := path.Base(p); name != "busybox" && !slices.Contains(bb.Applets, name) {
			delete(cmds, p)
		}
	}
	netstat := e.cmdNetstat
	if !cfg.HostNetwork {
		netstat = func(_ context.Context, p *shell.Proc) int {
			p.Printf("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\n")
			return 0
		}
	}
	cmds[bin+"/netstat"] = netstat

	containerProc(nodes, daemon, cfg, bin+"/busybox", e.BootTime)
	permissions := mountContainerBinds(nodes, host, daemon, cfg.Mounts, cfg.HostPID, now)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil
	}
	var pid int
	if !cfg.HostPID {
		pid = 1
	}
	return &env.ContainerView{
		FS:       &vfs.FS{Base: base.WithMountPermissions(permissions), Over: vfs.NewOverlay(nil), User: host.User, Group: host.Group},
		Commands: cmds, PID: pid,
		Env: map[string]string{
			"HOME": "/root", "HOSTNAME": cfg.Hostname, "USER": host.User, "SHELL": "/bin/sh",
			"PATH": containerPath,
		},
	}
}

func containerProc(nodes, daemon map[string]*vfs.Node, cfg *env.ContainerConfig, busyboxPath string, boot time.Time) {
	for p, node := range daemon {
		if !strings.HasPrefix(p, "/proc/") {
			continue
		}
		part, _, _ := strings.Cut(strings.TrimPrefix(p, "/proc/"), "/")
		if _, err := strconv.Atoi(part); err == nil {
			if cfg.HostPID {
				nodes[p] = node
			}
			continue
		}
		if part != "self" && part != "mounts" && (part != "net" || cfg.HostNetwork) {
			nodes[p] = node
		}
	}
	init := "/bin/sh"
	if len(cfg.Argv) > 0 {
		init = cfg.Argv[0]
	}
	linuxfs.Apply(nodes, &linuxfs.Spec{
		BootTime: boot, Hostname: cfg.Hostname, ContainerPIDNS: true,
		KernelRelease: kernelRelease, KernelVersion: kernelVersion, CPUCores: cpuCount,
		ELFHeader: busybox.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64), Bits: 64,
		InitComm: path.Base(init), InitCmdline: strings.Join(cfg.Argv, "\x00") + "\x00",
		InitEnviron: "PATH=" + containerPath + "\x00HOSTNAME=" + cfg.Hostname + "\x00HOME=/root\x00",
		SelfComm:    "ash", SelfExe: busyboxPath, SelfPID: 1,
		Procs: []linuxfs.ProcEntry{},
	})
	nodes["/proc/sys/kernel/hostname"] = containerFile(boot, cfg.Hostname+"\n", 0o644)
}

func mountContainerBinds(
	nodes map[string]*vfs.Node, host *vfs.FS, daemon map[string]*vfs.Node,
	binds []env.ContainerMount, hostPID bool, now time.Time,
) map[string]bool {
	// Put enclosing mounts in place before mounts nested underneath them.
	binds = slices.Clone(binds[:min(len(binds), 32)])
	slices.SortStableFunc(binds, func(a, b env.ContainerMount) int {
		return cmp.Compare(strings.Count(path.Clean(a.Target), "/"), strings.Count(path.Clean(b.Target), "/"))
	})
	permissions := make(map[string]bool, len(binds))
	rootBind := ""
	var table strings.Builder
	table.WriteString("overlay / overlay rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n")
	for _, m := range binds {
		if !path.IsAbs(m.Target) || !path.IsAbs(m.Source) || path.Clean(m.Target) == "/" {
			continue
		}
		src, dst := path.Clean(m.Source), path.Clean(m.Target)
		tree := daemon
		if src != "/" {
			var err error
			tree, err = host.SnapshotTree(src)
			if err != nil {
				continue
			}
		}
		if !graftContainerTree(nodes, dst, tree, now) {
			continue
		}
		permissions[dst] = m.ReadOnly
		if src == "/" && rootBind == "" {
			rootBind = dst
		}
		mode := "rw"
		if m.ReadOnly {
			mode = "ro"
		}
		fmt.Fprintf(&table, "overlay %s overlay %s 0 0\n", mountEscape.Replace(dst), mode)
	}
	mountTable := table.String()
	nodes["/proc/mounts"] = containerFile(now, mountTable, 0o444)
	nodes["/proc/self/mountinfo"] = containerFile(now, mountInfo(mountTable), 0o444)
	nodes["/proc/self/root"] = containerLink(now, "/", "")
	if !hostPID {
		nodes["/proc/1/root"] = nodes["/proc/self/root"]
		nodes["/proc/1/mountinfo"] = nodes["/proc/self/mountinfo"]
		return permissions
	}
	if rootBind == "" {
		rootBind = "/proc/1/root"
		graftContainerTree(nodes, rootBind, daemon, now)
	}
	for p := range daemon {
		if strings.HasPrefix(p, "/proc/") && strings.HasSuffix(p, "/root") && p != rootBind && p != "/proc/self/root" {
			nodes[p] = containerLink(now, "/", rootBind)
		}
	}
	return permissions
}

func graftContainerTree(nodes map[string]*vfs.Node, target string, tree map[string]*vfs.Node, now time.Time) bool {
	for parent := path.Dir(target); parent != "/"; parent = path.Dir(parent) {
		if n := nodes[parent]; n != nil && !n.Mode.IsDir() {
			return false
		}
	}
	for parent := path.Dir(target); nodes[parent] == nil; parent = path.Dir(parent) {
		nodes[parent] = containerDir(now)
	}
	for p := range nodes {
		if strings.HasPrefix(p, target+"/") {
			delete(nodes, p)
		}
	}
	for p, n := range tree {
		if n.LinkPath == "/" {
			link := *n
			link.LinkPath = target
			n = &link
		}
		nodes[path.Join(target, p)] = n
	}
	return true
}

var mountEscape = strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)

func mountInfo(table string) string {
	var out strings.Builder
	for i, line := range strings.Split(strings.TrimSpace(table), "\n") {
		parts := strings.Fields(line)
		if len(parts) < 4 {
			continue
		}
		fmt.Fprintf(&out, "%d 30 0:%d / %s %s - %s %s %s\n", 30+i, 30+i, parts[1], strings.SplitN(parts[3], ",", 2)[0], parts[2], parts[0], parts[3])
	}
	return out.String()
}

func containerDir(now time.Time) *vfs.Node {
	return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 4096}
}

func containerLink(now time.Time, target, resolved string) *vfs.Node {
	return &vfs.Node{
		Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: now,
		Target: target, LinkPath: resolved, Size: int64(len(target)),
	}
}

func containerFile(now time.Time, contents string, mode fs.FileMode) *vfs.Node {
	return &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: []byte(contents), Size: int64(len(contents))}
}
