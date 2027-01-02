// Package container builds what programs in a container see: the image's own
// files and userland, the runtime's mounts and network, and the host's kernel
// and hardware. Docker and Kubernetes decoys run commands in it.
package container

import (
	"cmp"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// SearchPath is the PATH images and runtimes give a container.
const SearchPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Machine is the computer containers run on.
type Machine struct {
	Boot       time.Time
	Fetcher    *fetch.Client
	OnOutbound func(tool string, args []string)
	// Commands are the host's own, for a container that shares its network
	// or enters its root directory.
	Commands func() map[string]shell.Command
	// Host is the host's shell, for a container that enters its root
	// directory from a terminal; it may be nil.
	Host interface {
		Bash() shell.BashInfo
		Prompt(user, dir string) string
	}
	// Names are those the cluster's DNS has, and their addresses.
	Names map[string]string
	// Peers are the cluster's services, by name and address.
	Peers         map[string][]webapp.Site
	Kernel        string // uname -r
	KernelVersion string // uname -v
	Arch          string // amd64 or arm64
	Disk          linuxcmd.MountInfo
	Load          [3]float64
	CPUs          int
	// VPC says that pods have addresses of an Amazon network, not flannel's,
	// and that containerd runs on its own rather than as part of k3s.
	VPC bool
}

// view is one container being built.
type view struct {
	*Machine

	cfg    *env.ContainerConfig
	host   *vfs.FS
	daemon map[string]*vfs.Node // the host's files
	nodes  map[string]*vfs.Node
	now    time.Time
	image  string
	mem    unixcmd.Memory
	mounts []linuxcmd.MountInfo
	procs  []unixcmd.Proc  // besides the command's own
	binds  []bind          // innermost last
	roots  map[string]bool // directories that are the host's root
	mac    string
	veth   int
}

// bind is a directory of the host in the container.
type bind struct {
	source, target string
	readOnly       bool
}

// View returns what cfg's container, on the machine whose files are host's,
// sees, or nil to have its command run on the host.
func View(host *vfs.FS, cfg *env.ContainerConfig, m *Machine) *env.ContainerView {
	daemon, err := host.SnapshotTree("/")
	if err != nil {
		klog.Warningf("container: snapshot of host: %v", err)
		return nil
	}
	image := imageOf(cfg.Image, m.Arch)
	tree, err := trees.get(m.Arch + "/" + image)
	if err != nil {
		klog.Errorf("container: image %s: %v", image, err)
		return nil
	}
	v := &view{
		Machine: m, cfg: cfg, host: host, daemon: daemon, nodes: maps.Clone(tree), now: time.Now().UTC(), image: image, roots: map[string]bool{},
	}
	h := fnv.New64a()
	h.Write([]byte(cfg.Hostname + "|" + cfg.IP)) //nolint:errcheck // a hash takes everything
	sum := h.Sum64()
	v.mac = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", byte(sum)&0xfc|2, byte(sum>>8), byte(sum>>16), byte(sum>>24), byte(sum>>32), byte(sum>>40))
	v.mac = cmp.Or(cfg.MAC, v.mac)
	v.veth = int(sum>>48)%60 + 12
	if cfg.IP == "" && !cfg.HostNetwork {
		cfg.IP = "172.17.0." + strconv.Itoa(3+int(sum>>40)%9)
	}
	if n := daemon["/proc/meminfo"]; n != nil {
		v.mem = parseMeminfo(read(n))
	}
	v.files()
	v.proc()
	v.bind()
	v.mountTable()

	base, err := vfs.NewBase(v.nodes)
	if err != nil {
		klog.Errorf("container: image %s: %v", image, err)
		return nil
	}
	permissions := map[string]bool{"/sys": true, "/proc/sys": true}
	for _, b := range v.binds {
		permissions[b.target] = b.readOnly
	}
	over := cfg.Layer
	if over == nil {
		over = vfs.NewOverlay(nil)
	}
	over.SetOnChange(v.writeBack)
	out := &env.ContainerView{
		FS:       &vfs.FS{Base: base.WithMountPermissions(permissions).WithDirSize(4096), Over: over, User: "root", Group: "root"},
		Commands: v.commands(), Shell: "/bin/sh", BusyBox: busyBoxes[image].version, PID: 1,
		Env: map[string]string{"HOME": "/root", "HOSTNAME": cfg.Hostname, "PATH": SearchPath},
	}
	if len(cfg.Argv) > 0 && path.Base(cfg.Argv[0]) == "bash" && v.nodes["/usr/bin/bash"] != nil {
		out.Shell = "/bin/bash"
	}
	if cfg.Exec || cfg.HostPID {
		out.PID = 7 + rand.IntN(40)*6 //nolint:gosec // it protects nothing
	}
	if cfg.HostPID {
		out.PID += 4_000 + rand.IntN(60_000) //nolint:gosec // it protects nothing
	}
	for _, e := range cfg.Env {
		name, value, _ := strings.Cut(e, "=")
		out.Env[name] = value
	}
	return out
}

// read returns a node's text.
func read(n *vfs.Node) string {
	if n.Gen != nil {
		return string(n.Gen())
	}
	return string(n.Data)
}

func parseMeminfo(text string) unixcmd.Memory {
	kb := map[string]int{}
	for line := range strings.Lines(text) {
		if f := strings.Fields(line); len(f) >= 2 {
			kb[strings.TrimSuffix(f[0], ":")], _ = strconv.Atoi(f[1]) //nolint:errcheck // zero will do
		}
	}
	return unixcmd.Memory{
		TotalKB: kb["MemTotal"], FreeKB: kb["MemFree"], SharedKB: kb["Shmem"], BuffersKB: kb["Buffers"], CachedKB: kb["Cached"],
		SReclaimableKB: kb["SReclaimable"], AvailableKB: kb["MemAvailable"], SwapTotalKB: kb["SwapTotal"], SwapFreeKB: kb["SwapFree"], Drifts: true,
	}
}

func dir(now time.Time, mode fs.FileMode) *vfs.Node {
	return &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: now, Size: 4096}
}

// Link returns a symbolic link. Resolved is where it leads if not to target,
// as for those in /proc.
func link(now time.Time, target, resolved string) *vfs.Node {
	return &vfs.Node{
		Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: now, Target: target, LinkPath: resolved, Size: int64(len(target)),
	}
}

func file(now time.Time, contents string, mode fs.FileMode) *vfs.Node {
	return &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: []byte(contents), Size: int64(len(contents))}
}

// files adds what the runtime puts in every container.
func (v *view) files() {
	for _, p := range []string{"/", "/etc", "/run"} {
		n := *cmp.Or(v.nodes[p], dir(v.now, 0o755))
		n.MTime = v.now
		v.nodes[p] = &n
	}
	v.nodes["/proc"], v.nodes["/sys"] = dir(v.now, 0o555), dir(v.now, 0o555)
	for p := range v.nodes {
		if strings.HasPrefix(p, "/dev/") {
			delete(v.nodes, p)
		}
	}
	for _, p := range []string{"/dev", "/dev/pts", "/dev/shm", "/dev/mqueue"} {
		v.nodes[p] = dir(v.now, 0o755)
	}
	v.nodes["/dev/shm"].Mode = fs.ModeDir | fs.ModeSticky | 0o777
	v.nodes["/dev/mqueue"].Mode = fs.ModeDir | fs.ModeSticky | 0o777
	for name, minor := range map[string]int{"null": 3, "zero": 5, "full": 7, "random": 8, "urandom": 9, "tty": 0} {
		n := v.daemon["/dev/"+name]
		if n == nil {
			n = &vfs.Node{Major: 1, Minor: minor}
			if name == "tty" {
				n.Major = 5
			}
		}
		c := *n
		c.Mode, c.Owner, c.Group, c.MTime = fs.ModeDevice|fs.ModeCharDevice|0o666, "root", "root", v.now
		v.nodes["/dev/"+name] = &c
	}
	for name, to := range map[string]string{
		"core": "/proc/kcore", "fd": "/proc/self/fd", "ptmx": "pts/ptmx", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
	} {
		v.nodes["/dev/"+name] = link(v.now, to, "")
	}

	name := v.cfg.Hostname
	hosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::\tip6-localnet\nff00::\tip6-mcastprefix\n" +
		"ff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n" + v.cfg.IP + "\t" + name + "\n"
	resolv := ""
	if n := v.daemon["/etc/resolv.conf"]; n != nil {
		resolv = read(n)
	}
	if v.cfg.Pod {
		v.nodes["/dev/termination-log"] = file(v.now, "", 0o666)
		hosts = "# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::0\tip6-localnet\n" +
			"fe00::0\tip6-mcastprefix\nfe00::1\tip6-allnodes\nfe00::2\tip6-allrouters\n" + v.cfg.IP + "\t" + name + "\n"
	}
	if v.cfg.HostNetwork {
		if n := v.daemon["/etc/hosts"]; n != nil {
			hosts = read(n)
			if v.cfg.Pod {
				hosts = "# Kubernetes-managed hosts file (host network).\n" + hosts
			}
		}
	}
	v.nodes["/etc/hosts"], v.nodes["/etc/hostname"] = file(v.now, hosts, 0o644), file(v.now, name+"\n", 0o644)
	v.nodes["/etc/resolv.conf"] = file(v.now, resolv, 0o644)
	if !v.cfg.Pod {
		v.nodes["/.dockerenv"] = file(v.now, "", 0o755)
	}
	for p, data := range v.cfg.Files {
		if p = path.Clean(p); path.IsAbs(p) && p != "/" {
			v.projected(p, data)
		}
	}
}

// secrets is where a pod's service account is, as the kubelet mounts it.
const secrets = "/var/run/secrets/kubernetes.io/serviceaccount"

// projected adds a file of a volume. Those of a directory are links through
// one the kubelet replaces when they change.
func (v *view) projected(p, data string) {
	p = v.resolve(p)
	parent := path.Dir(p)
	for d := parent; v.nodes[d] == nil; d = path.Dir(d) {
		v.nodes[d] = dir(v.now, 0o755)
	}
	if parent != v.resolve(secrets) {
		v.nodes[p] = file(v.now, data, 0o644)
		return
	}
	stamp := v.now.Format("..2006_01_02_15_04_05.") + strconv.Itoa(1_000_000_000+v.veth*41_893_337)
	top := *v.nodes[parent]
	top.Mode, top.Size = fs.ModeDir|fs.ModeSticky|0o777, 140
	v.nodes[parent] = &top
	v.nodes[parent+"/"+stamp] = dir(v.now, 0o755)
	v.nodes[parent+"/"+stamp].Size = 100
	v.nodes[parent+"/..data"] = link(v.now, stamp, "")
	v.nodes[parent+"/"+stamp+"/"+path.Base(p)] = file(v.now, data, 0o644)
	v.nodes[p] = link(v.now, "..data/"+path.Base(p), "")
}

// resolve follows the links of p, such as /var/run.
func (v *view) resolve(p string) string {
	at, rest := "/", strings.Split(strings.Trim(p, "/"), "/")
	for hops := 0; len(rest) > 0; {
		next := path.Join(at, rest[0])
		rest = rest[1:]
		if n := v.nodes[next]; n != nil && n.Mode&fs.ModeSymlink != 0 && hops < 8 {
			hops++
			if path.IsAbs(n.Target) {
				at = "/"
			}
			rest = append(strings.Split(strings.Trim(n.Target, "/"), "/"), rest...)
			continue
		}
		at = next
	}
	return at
}

// proc adds /proc and /sys, and finds the processes in them.
func (v *view) proc() {
	for p, n := range v.daemon {
		if strings.HasPrefix(p, "/sys/") && !strings.HasPrefix(p, "/sys/class/net/") {
			v.nodes[p] = n
		}
		rest, ok := strings.CutPrefix(p, "/proc/")
		if !ok {
			continue
		}
		part, _, _ := strings.Cut(rest, "/")
		if _, err := strconv.Atoi(part); err == nil {
			if v.cfg.HostPID {
				v.nodes[p] = n
			}
			continue
		}
		if part != "self" && part != "thread-self" && part != "mounts" && (part != "net" || v.cfg.HostNetwork) {
			v.nodes[p] = n
		}
	}
	argv := v.cfg.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	environ := []string{"PATH=" + SearchPath}
	if !slices.Contains(v.cfg.Env, "HOSTNAME="+v.cfg.Hostname) {
		environ = append(environ, "HOSTNAME="+v.cfg.Hostname)
	}
	environ = append(environ, v.cfg.Env...)
	cgroup := "0::/"
	spec := linuxfs.Spec{
		BootTime: v.Boot, Hostname: v.cfg.Hostname, ContainerPIDNS: true, CgroupV2: true,
		KernelRelease: v.Kernel, KernelVersion: v.KernelVersion, CPUCores: v.CPUs,
		ELFHeader: env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machineOf(v.Arch)), Bits: 64,
		InitComm: path.Base(argv[0]), InitCmdline: strings.Join(argv, "\x00") + "\x00", InitCgroup: cgroup, SelfCgroup: cgroup,
		InitEnviron: strings.Join(environ, "\x00") + "\x00HOME=/root\x00",
		SelfComm:    "sh", SelfPID: 1, Procs: []linuxfs.ProcEntry{},
	}
	if !v.cfg.HostNetwork {
		spec.Interfaces = []linuxfs.NetInterface{
			{Name: "eth0", MAC: v.mac, IPv4: v.cfg.IP, Gateway: v.gateway(), MTU: v.mtu(), RxBytes: 1_283_911, TxBytes: 82_341},
		}
	}
	linuxfs.Apply(v.nodes, &spec)
	v.nodes["/proc/sys/kernel/hostname"] = file(v.now, v.cfg.Hostname+"\n", 0o644)
	switch {
	case v.cfg.HostPID:
		v.procs = hostProcs(v.daemon)
	case v.cfg.Exec:
		v.procs = []unixcmd.Proc{{
			Start: v.now.Add(-time.Minute), User: "root", TTY: "?", Stat: "Ss", Cmd: path.Base(argv[0]), Args: strings.Join(argv, " "),
			PID: 1, VSZKB: 2280, RSSKB: 1292, SHRKB: 1208,
		}}
	default:
	}
}

// hostProcs reads the processes of the host's /proc.
func hostProcs(daemon map[string]*vfs.Node) []unixcmd.Proc {
	var out []unixcmd.Proc
	for p, n := range daemon {
		rest, ok := strings.CutPrefix(p, "/proc/")
		if !ok || !strings.HasSuffix(rest, "/status") {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSuffix(rest, "/status"))
		if err != nil {
			continue
		}
		pr := unixcmd.Proc{PID: pid, User: "root", TTY: "?", Stat: "S"}
		for line := range strings.Lines(read(n)) {
			key, val, _ := strings.Cut(strings.TrimSpace(line), ":")
			num, _ := strconv.Atoi(strings.Fields(val + " 0")[0]) //nolint:errcheck // zero will do
			switch val = strings.TrimSpace(val); key {
			case "Name":
				pr.Cmd = val
			case "PPid":
				pr.PPID = num
			case "State":
				pr.Stat = val[:min(1, len(val))]
			case "Uid":
				if num != 0 {
					pr.User = strconv.Itoa(num)
				}
			case "VmSize":
				pr.VSZKB = num
			case "VmRSS":
				pr.RSSKB = num
			default:
			}
		}
		pr.Args = "[" + pr.Cmd + "]"
		if c := daemon["/proc/"+strconv.Itoa(pid)+"/cmdline"]; c != nil {
			if args := strings.TrimRight(strings.ReplaceAll(read(c), "\x00", " "), " "); args != "" {
				pr.Args = args
			}
		}
		out = append(out, pr)
	}
	slices.SortFunc(out, func(a, b unixcmd.Proc) int { return cmp.Compare(a.PID, b.PID) })
	return out
}

// bind puts the host's directories in place, enclosing ones first.
func (v *view) bind() {
	binds := slices.Clone(v.cfg.Mounts[:min(len(v.cfg.Mounts), 32)])
	slices.SortStableFunc(binds, func(a, b env.ContainerMount) int {
		return cmp.Compare(strings.Count(path.Clean(a.Target), "/"), strings.Count(path.Clean(b.Target), "/"))
	})
	for _, m := range binds {
		src, dst := path.Clean(m.Source), path.Clean(m.Target)
		if !path.IsAbs(dst) || !path.IsAbs(src) || dst == "/" {
			continue
		}
		tree := v.daemon
		if src != "/" {
			var err error
			if tree, err = v.host.SnapshotTree(src); err != nil {
				// The kubelet and dockerd create what is missing.
				tree = map[string]*vfs.Node{"/": dir(v.now, 0o755)}
			}
		}
		if Graft(v.nodes, dst, tree, v.now) {
			v.binds = append(v.binds, bind{src, dst, m.ReadOnly})
			v.roots[dst] = v.roots[dst] || src == "/"
		}
	}
	v.nodes["/proc/self/root"] = link(v.now, "/", "")
	if !v.cfg.HostPID {
		v.nodes["/proc/1/root"] = v.nodes["/proc/self/root"]
		return
	}
	root := "/proc/1/root"
	if i := slices.IndexFunc(v.binds, func(b bind) bool { return b.source == "/" }); i >= 0 {
		root = v.binds[i].target
	} else {
		Graft(v.nodes, root, v.daemon, v.now)
	}
	v.roots["/proc/1/root"] = true
	for p := range v.daemon {
		if strings.HasPrefix(p, "/proc/") && strings.HasSuffix(p, "/root") && p != root && p != "/proc/self/root" {
			v.nodes[p] = link(v.now, "/", root)
		}
	}
}

// Graft puts tree at target in nodes, reporting whether it could.
func Graft(nodes map[string]*vfs.Node, target string, tree map[string]*vfs.Node, now time.Time) bool {
	for parent := path.Dir(target); parent != "/"; parent = path.Dir(parent) {
		if n := nodes[parent]; n != nil && !n.Mode.IsDir() {
			return false
		}
	}
	for parent := path.Dir(target); nodes[parent] == nil; parent = path.Dir(parent) {
		nodes[parent] = dir(now, 0o755)
	}
	for p := range nodes {
		if strings.HasPrefix(p, target+"/") {
			delete(nodes, p)
		}
	}
	for p, n := range tree {
		if n.LinkPath == "/" {
			c := *n
			c.LinkPath = target
			n = &c
		}
		nodes[path.Join(target, p)] = n
	}
	return true
}

// writeBack makes a change below one of the host's directories there too.
func (v *view) writeBack(p string, n *vfs.Node, removed bool) {
	var at *bind
	for i := range v.binds {
		if b := &v.binds[i]; p == b.target || strings.HasPrefix(p, b.target+"/") {
			at = b
		}
	}
	if at == nil || at.readOnly {
		return
	}
	dst := path.Join(at.source, strings.TrimPrefix(p, at.target))
	// The container's hooks have seen the content.
	host := &vfs.FS{Base: v.host.Base, Over: v.host.Over, User: "root", Group: "root", SkipSampleHooks: true}
	var err error
	switch {
	case removed:
		err = host.Remove(dst)
	case n.Mode.IsDir():
		if _, missing := host.Stat(dst); missing != nil {
			err = host.Mkdir(dst, n.Mode.Perm())
		}
	case n.Mode&fs.ModeSymlink != 0:
		err = host.Symlink(n.Target, dst)
	case n.Mode.IsRegular() && (n.Data != nil || n.Size == 0):
		if err = host.WriteFile(dst, n.Data, n.Mode.Perm(), false); err == nil {
			err = host.Chmod(dst, n.Mode)
		}
	default:
	}
	if err != nil {
		klog.V(1).Infof("container: write to host's %s: %v", dst, err)
	}
}

// enter runs argv in the host's root directory, which the container has at
// one of v.roots, or in the container's own. Without argv, it is a shell.
func (v *view) enter(ctx context.Context, p *shell.Proc, hostRoot bool, argv []string) int {
	sub := p.Child(p.Env)
	sub.Dir = "/"
	if hostRoot && v.Commands != nil {
		fsys := *p.Sh.FS // it has the session's hooks
		fsys.Base, fsys.Over, fsys.ProcSelf, fsys.ShellPID = v.host.Base, v.host.Over, nil, p.PID
		sub.FS, sub.Cmds, sub.BusyBox = &fsys, v.Commands(), ""
		if v.Host != nil {
			sub.Bash = v.Host.Bash()
			sub.SetPrompt(func(cur *shell.Shell) string { return v.Host.Prompt(cur.FS.User, cur.Dir) })
		}
	}
	if len(argv) == 0 {
		argv = []string{p.Env["SHELL"]}
		if argv[0] == "" && !v.gnu() { // BusyBox asks the accounts where it arrives
			raw, err := sub.FS.ReadFile("/etc/passwd")
			if line, _, ok := strings.Cut(string(raw), "\n"); err == nil && ok && strings.HasPrefix(line, "root:") {
				argv[0] = line[strings.LastIndexByte(line, ':')+1:]
			}
		}
		argv[0] = cmp.Or(argv[0], "/bin/sh")
		if p.Terminal() {
			argv = append(argv, "-i")
		}
	}
	err := sub.CanRun(argv[0])
	if err == nil {
		return sub.Exec(ctx, argv[0], argv)
	}
	why, code := "No such file or directory", 127
	if errors.Is(err, vfs.ErrPerm) {
		why, code = "Permission denied", 126
	}
	name := path.Base(p.Args[0])
	switch {
	case !v.gnu():
		p.Errorf("%s: can't execute '%s': %s", name, argv[0], why)
	case name == "chroot":
		p.Errorf("chroot: failed to run command '%s': %s", argv[0], why)
	default:
		p.Errorf("%s: failed to execute %s: %s", name, argv[0], why)
	}
	return code
}

func (v *view) chroot(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		args = args[1:]
	}
	if len(args) > 0 && p.Sh.FS.User == "root" {
		if root := path.Clean(p.Abs(args[0])); v.roots[root] {
			return v.enter(ctx, p, true, args[1:])
		}
	}
	if len(args) == 0 {
		if v.gnu() {
			return linuxcmd.CmdChroot(ctx, p)
		}
		p.Errorf("%sUsage: chroot NEWROOT [PROG ARGS]\n\nRun PROG with root directory set to NEWROOT", v.applet())
		return 1
	}
	root, prog := p.Abs(args[0]), "/bin/sh"
	if n, err := p.Sh.FS.Stat(root); err != nil || !n.Mode.IsDir() {
		if v.gnu() {
			p.Errorf("chroot: cannot change root directory to '%s': No such file or directory", args[0])
			return 125
		}
		p.Errorf("chroot: can't change root directory to '%s': No such file or directory", args[0])
		return 1
	}
	if len(args) > 1 {
		prog = args[1]
	}
	found := slices.ContainsFunc(slices.Concat(binDirs, []string{"/"}), func(d string) bool {
		n, err := p.Sh.FS.Stat(path.Join(root, d, prog))
		return err == nil && n.Mode.IsRegular()
	})
	switch {
	case found || root == "/":
		return v.enter(ctx, p, false, args[1:])
	case v.gnu():
		p.Errorf("chroot: failed to run command '%s': No such file or directory", prog)
	default:
		p.Errorf("chroot: can't execute '%s': No such file or directory", prog)
	}
	return 127
}

// unshare needs CAP_SYS_ADMIN, which only a privileged container has.
func (v *view) unshare(ctx context.Context, p *shell.Proc) int {
	user, i := false, 1
	for ; i < len(p.Args) && strings.HasPrefix(p.Args[i], "-"); i++ {
		a := p.Args[i]
		user = user || a == "--user" || a == "--map-root-user" || !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "Ur")
	}
	switch {
	case v.cfg.Privileged:
		return v.enter(ctx, p, false, p.Args[i:])
	case user:
		p.Errorf("unshare: write failed /proc/self/uid_map: Operation not permitted")
	case v.gnu():
		p.Errorf("unshare: unshare failed: Operation not permitted")
	default:
		p.Errorf("unshare: unshare(0x20000): Operation not permitted")
	}
	return 1
}

// nsenter enters the namespaces of a process, which for the host's first
// one is the way out of a container.
func (v *view) nsenter(ctx context.Context, p *shell.Proc) int {
	target, mount, args := "", false, p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		args = args[1:]
		name, val, hasVal := strings.Cut(a, "=")
		switch {
		case a == "--":
		case name == "--target":
			if target = val; !hasVal && len(args) > 0 {
				target, args = args[0], args[1:]
			}
		case name == "--mount" || name == "--all":
			mount = true
		case strings.HasPrefix(name, "--"):
		default:
			for i, c := range a[1:] {
				switch c {
				case 'm', 'a':
					mount = true
				case 't':
					if target = a[i+2:]; target == "" && len(args) > 0 {
						target, args = args[0], args[1:]
					}
				default:
				}
				if c == 't' {
					break
				}
			}
		}
		if a == "--" {
			break
		}
	}
	if !v.gnu() && slices.ContainsFunc(p.Args[1:], func(a string) bool { return a == "-a" || a == "--all" }) {
		p.Errorf("nsenter: unrecognized option: a\n%s%s", v.applet(), nsenterUsage)
		return 1
	}
	if target == "" {
		p.Errorf("nsenter: no target PID specified for --all")
		return 1
	}
	if _, err := p.Sh.FS.Stat("/proc/" + target); err != nil {
		if v.gnu() {
			p.Errorf("nsenter: cannot open /proc/%s/ns/mnt: No such file or directory", target)
		} else {
			p.Errorf("nsenter: can't open '/proc/%s/ns/mnt': No such file or directory", target)
		}
		return 1
	}
	if !v.cfg.Privileged {
		if v.gnu() {
			p.Errorf("nsenter: reassociate to namespace 'ns/mnt' failed: Operation not permitted")
		} else {
			p.Errorf("nsenter: can't open '/proc/%s/ns/mnt': Permission denied", target)
		}
		return 1
	}
	return v.enter(ctx, p, mount && v.cfg.HostPID, args)
}

const nsenterUsage = `Usage: nsenter [OPTIONS] [PROG ARGS]

	-t PID		Target process to get namespaces from
	-m[FILE]	Enter mount namespace
	-u[FILE]	Enter UTS namespace (hostname etc)
	-i[FILE]	Enter System V IPC namespace
	-n[FILE]	Enter network namespace
	-p[FILE]	Enter pid namespace
	-U[FILE]	Enter user namespace
	-S UID		Set uid in entered namespace
	-G GID		Set gid in entered namespace
	--preserve-credentials	Don't touch uids or gids
	-r[DIR]		Set root directory
	-w[DIR]		Set working directory
	-F		Don't fork before exec'ing PROG`

// gnu reports whether the image has GNU's tools rather than BusyBox's.
func (v *view) gnu() bool {
	return v.image == ubuntu || v.image == bookworm || v.image == trixie || v.amazon()
}

// amazon reports whether the image is Amazon Linux, which is no Debian.
func (v *view) amazon() bool { return v.image == amazon || v.image == amazonNode }

// applet is the banner of BusyBox's usage messages.
func (v *view) applet() string {
	return "BusyBox v" + busyBoxes[v.image].version + " (" + busyBoxes[v.image].built + ") multi-call binary.\n\n"
}

var busyBoxes = map[string]struct{ version, built string }{
	alpine320: {"1.36.1", "2025-11-23 14:32:18 UTC"},
	alpine325: {"1.38.0", "2026-12-01 09:52:13 UTC"},
	busyBox:   {"1.38.0", "2026-05-13 02:21:49 UTC"},
}

// lookup finds an account of the image.
func (v *view) lookup(name string) (env.User, bool) {
	for _, u := range busybox.ParseUsers(v.nodes) {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{}, false
}
