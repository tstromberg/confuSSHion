package container

import (
	"context"
	"crypto/sha256"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/klog/v2"

	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func sha(s string) [32]byte { return sha256.Sum256([]byte(s)) }

var binDirs = []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"}

// A release is the versions of the programs an image has or can install.
type release struct{ coreutils, procps, curl, wget, python, perl string }

var releases = map[string]release{
	alpine320:  {curl: "8.14.1", wget: "1.24.5", python: "3.12.13", perl: "5.38.5"},
	alpine325:  {curl: "8.24.0", wget: "1.25.0", python: "3.14.11", perl: "5.44.0"},
	ubuntu:     {coreutils: "9.4", procps: "4.0.4", curl: "8.5.0", wget: "1.21.4", python: "3.12.3", perl: "5.38.2"},
	bookworm:   {coreutils: "9.1", procps: "4.0.2", curl: "7.88.1", wget: "1.21.3", python: "3.11.2", perl: "5.36.0"},
	trixie:     {coreutils: "9.7", procps: "4.0.4", curl: "8.14.1", wget: "1.25.0", python: "3.13.5", perl: "5.40.1"},
	amazon:     {coreutils: "8.32", procps: "3.3.17", curl: "8.21.0", wget: "1.21.3", python: "3.9.25", perl: "5.32.1"},
	amazonNode: {coreutils: "8.32", procps: "3.3.17", curl: "8.11.1", wget: "1.21.3", python: "3.9.23", perl: "5.32.1"},
}

// versions are what the images' programs print for --version, recorded on
// arm64, by name.
var versions = once[map[string]string]{load: func(image string) (map[string]string, error) {
	var texts map[string]string
	return texts, unpack("versions/"+image+".json", &texts)
}}

// tellVersions has the programs of cmds, and the image's others, print the
// versions of the image.
func (v *view) tellVersions(cmds map[string]shell.Command) {
	texts, err := versions.get(v.image)
	if err != nil {
		klog.Errorf("container: versions of image %s: %v", v.image, err)
		return
	}
	for name, text := range texts {
		for _, d := range binDirs {
			p := d + name
			next := cmds[p]
			cmds[p] = func(ctx context.Context, proc *shell.Proc) int {
				switch {
				case len(proc.Args) == 2 && proc.Args[1] == "--version" && (v.gnu() || v.added(proc, p)):
					proc.Printf("%s", strings.ReplaceAll(text, "aarch64", v.machine()))
					return 0
				case next == nil:
					return proc.Delegate(ctx)
				default:
					return next(ctx, proc)
				}
			}
		}
	}
}

// applets returns the names of BusyBox's programs in the image.
func (v *view) applets() map[string]bool {
	names, _ := appletNames.get(v.Arch + "/" + v.image) //nolint:errcheck // the tree has been loaded
	return names
}

var appletNames = sync.OnceValue(func() *once[map[string]bool] {
	return &once[map[string]bool]{load: func(name string) (map[string]bool, error) {
		tree, err := trees.get(name)
		names := map[string]bool{}
		for p, n := range tree {
			if slices.Contains(binDirs, path.Dir(p)+"/") &&
				(n.Target == "/bin/busybox" || path.Base(name) == busyBox && n.Mode.IsRegular()) {
				names[path.Base(p)] = true
			}
		}
		delete(names, "busybox")
		return names, err
	}}
})()

// added reports whether the program at p is a package's own, in place of
// BusyBox's.
func (v *view) added(proc *shell.Proc, p string) bool {
	n, err := proc.Sh.FS.Lstat(p)
	return err == nil && n.Mode.IsRegular() && v.image != busyBox
}

// commands returns the programs of the image, and those its package manager
// can add, which only run once their files are there.
func (v *view) commands() map[string]shell.Command {
	var cmds map[string]shell.Command
	reg := func(fn shell.Command, names ...string) {
		for _, n := range names {
			for _, d := range binDirs {
				cmds[d+n] = fn
			}
		}
	}
	rel := releases[v.image]
	xfer := posixcmd.TransferConfig{
		Fetcher: v.Fetcher, OnOutbound: v.OnOutbound, WgetUA: "Wget/" + rel.wget, CurlUA: "curl/" + rel.curl,
		Peers: v.Peers, LocalHosts: []string{v.cfg.Hostname, v.cfg.IP},
	}
	if v.gnu() {
		cmds = map[string]shell.Command{}
		v.glibc(reg)
	} else {
		cmds = v.busyBox(reg, xfer)
	}
	bbWget, gnuWget := cmds["/usr/bin/wget"], posixcmd.NewWgetCommand(xfer)
	reg(func(ctx context.Context, p *shell.Proc) int {
		if bbWget != nil && !v.added(p, "/usr/bin/wget") {
			return bbWget(ctx, p)
		}
		return gnuWget(ctx, p)
	}, "wget")
	reg(posixcmd.NewCurlCommand(xfer), "curl")
	reg(shell.Bash, "bash")
	if rel.python != "" {
		short := rel.python[:strings.LastIndexByte(rel.python, '.')]
		reg(linuxcmd.NewPython3Cmd(rel.python), "python3", "python"+short)
		perl := linuxcmd.NewPerlCmd(rel.perl)
		reg(func(ctx context.Context, p *shell.Proc) int {
			if len(p.Args) == 2 && p.Args[1] == "-v" {
				v.perlVersion(p, rel.perl)
				return 0
			}
			return perl(ctx, p)
		}, "perl")
	}
	reg(unixcmd.Outbound(v.OnOutbound), "ssh", "scp", "sftp", "ncat", "nc.openbsd", "nc.traditional")
	reg(posixcmd.NewNvidiaSMICommand(posixcmd.GPUConfig{}), "nvidia-smi")
	delete(cmds, "/usr/bin/nvidia-smi")

	if !v.cfg.HostNetwork {
		reg(v.ip, "ip", "ipaddr", "iplink", "iproute", "ipneigh")
		reg(v.ifconfig, "ifconfig")
		reg(v.arp, "arp")
		reg(v.netstat, "netstat")
		reg(func(_ context.Context, p *shell.Proc) int { return v.route(p, false) }, "route")
	} else if v.Commands != nil {
		host := v.Commands()
		for _, name := range []string{"ip", "ifconfig", "netstat", "ss", "route", "arp"} {
			for _, d := range binDirs {
				if fn := host[d+name]; fn != nil {
					reg(fn, name)
				}
			}
		}
	}
	if v.Commands != nil && v.gnu() { // they read what the kernel tells anyone
		host := v.Commands()
		for _, name := range []string{"lscpu", "lsblk", "lsmod"} {
			if fn := host["/usr/bin/"+name]; fn != nil {
				reg(fn, name)
			}
		}
	}
	reg(v.df, "df")
	reg(v.mount, "mount")
	reg(v.chroot, "chroot")
	reg(v.nsenter, "nsenter")
	reg(v.unshare, "unshare")
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "su")
	if !v.gnu() {
		adm := shell.UserAdmConfig{
			Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/sh", HashPrefix: "$6$", ShadowGroup: "shadow", MinUID: 1000,
		}
		reg(shell.NewUseraddCmd(adm), "adduser")
		reg(shell.NewUserdelCmd(adm), "deluser")
		reg(shell.NewGroupaddCmd(adm), "addgroup")
	}
	reg(func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s\n", v.machine())
		return 0
	}, "arch")
	reg(func(_ context.Context, p *shell.Proc) int {
		p.Printf("%d\n", max(v.CPUs, 1))
		return 0
	}, "nproc")
	if v.image != busyBox {
		v.tellVersions(cmds)
	}
	return cmds
}

// machine is uname -m.
func (v *view) machine() string { return machines[v.Arch].name }

// busyBox returns the commands of an image whose userland BusyBox is.
func (v *view) busyBox(reg func(shell.Command, ...string), xfer posixcmd.TransferConfig) map[string]shell.Command {
	applets := slices.Sorted(maps.Keys(v.applets()))
	cached := v.mem.CachedKB + v.mem.SReclaimableKB
	bb := &busybox.Config{
		BootTime: v.Boot, Fetcher: v.Fetcher, OnOutbound: v.OnOutbound, LookupUser: v.lookup, Hostname: v.cfg.Hostname, IPv4: v.cfg.IP,
		Version: busyBoxes[v.image].version, BuildDate: busyBoxes[v.image].built,
		Copyright: "BusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.",
		Blurb:     true, Installer: true, PsTime: true, TopShowCPUColumn: true, TopAllProcs: true, UptimeUsers: true, StrictUname: true,
		KernelRelease: v.Kernel, KernelVersion: v.KernelVersion, Machine: v.machine(), OS: "Linux", ShellName: "sh", Load: v.Load,
		TopRSS: v.image != alpine320, Applets: applets, Gateway: v.gateway(),
		Mem: busybox.Memory{
			TotalKB: v.mem.TotalKB, UsedKB: v.mem.TotalKB - v.mem.FreeKB - v.mem.BuffersKB - cached, FreeKB: v.mem.FreeKB, SharedKB: v.mem.SharedKB,
			BuffersKB: v.mem.BuffersKB, CachedKB: cached, AvailableKB: v.mem.AvailableKB,
			SwapTotalKB: v.mem.SwapTotalKB, SwapFreeKB: v.mem.SwapFreeKB, ModernFree: true,
		},
	}
	for _, pr := range v.procs {
		size := pr.VSZKB
		if bb.TopRSS {
			size = pr.RSSKB
		}
		bb.Processes = append(bb.Processes, busybox.Process{
			PID: pr.PID, PPID: pr.PPID, User: pr.User, VSZ: size, Stat: pr.Stat[:1], Cmd: pr.Cmd, Args: pr.Args,
		})
	}
	cmds := busybox.BaseCommands(bb)
	nc := cmds["/usr/bin/nc"]
	for p := range cmds {
		if name := path.Base(p); name != "busybox" && !v.applets()[name] {
			delete(cmds, p)
		}
	}
	for _, d := range binDirs {
		if fn := cmds["/usr/bin/["]; fn != nil {
			cmds[d+"[["] = fn
		}
	}
	all := cmds["/bin/busybox"]
	dispatch := func(ctx context.Context, p *shell.Proc) int {
		// What packages add is no applet, though it runs by itself.
		if path.Base(p.Args[0]) == "busybox" && len(p.Args) > 1 && !strings.HasPrefix(p.Args[1], "-") && !v.applets()[path.Base(p.Args[1])] {
			p.Errorf("%s: applet not found", p.Args[1])
			return 127
		}
		return all(ctx, p)
	}
	for _, d := range binDirs {
		cmds[d+"busybox"] = dispatch
	}
	xfer.BusyBoxWget, xfer.WgetUA = true, "Wget"
	xfer.WgetUsageBanner = ""
	wget := posixcmd.NewWgetCommand(xfer)
	for _, d := range binDirs {
		cmds[d+"wget"] = func(ctx context.Context, p *shell.Proc) int {
			if !slices.ContainsFunc(p.Args[1:], func(a string) bool { return !strings.HasPrefix(a, "-") }) {
				p.Errorf("%s%s", v.applet(), wgetUsage)
				return 1
			}
			return wget(ctx, p)
		}
		cmds[d+"dmesg"] = func(_ context.Context, p *shell.Proc) int {
			p.Errorf("dmesg: klogctl: Operation not permitted")
			return 1
		}
		cmds[d+"reboot"] = func(_ context.Context, p *shell.Proc) int {
			p.Errorf("%s: : Permission denied", path.Base(p.Args[0]))
			return 1
		}
		cmds[d+"halt"], cmds[d+"poweroff"] = cmds[d+"reboot"], cmds[d+"reboot"]
		cmds[d+"who"] = func(context.Context, *shell.Proc) int { return 0 } // it has no utmp
		if v.image != busyBox {
			cmds[d+"apk"] = v.apk
		}
		cmds[d+"nslookup"] = v.nslookup
		cmds[d+"nc"] = v.nc(nc)
		cmds[d+"hostname"] = func(ctx context.Context, p *shell.Proc) int {
			if slices.Contains(p.Args[1:], "-i") {
				p.Printf("%s\n", v.cfg.IP)
				return 0
			}
			return busybox.Hostname(bb)(ctx, p)
		}
	}
	return cmds
}

func (v *view) perlVersion(p *shell.Proc, version string) {
	part := strings.Split(version, ".")
	patches, arch := "", v.machine()+"-linux-gnu-thread-multi"
	switch v.image {
	case ubuntu:
		patches = "(with 68 registered patches, see perl -V for more detail)\n"
	case bookworm:
		patches = "(with 83 registered patches, see perl -V for more detail)\n"
	case trixie:
		patches = "(with 70 registered patches, see perl -V for more detail)\n"
	default:
		arch = v.machine() + "-linux-thread-multi"
	}
	year := map[string]int{"36": 2022, "38": 2023, "40": 2025, "44": 2026}[part[1]]
	p.Printf("\nThis is perl 5, version %s, subversion %s (v%s) built for %s\n%s\nCopyright 1987-%d, Larry Wall\n\n"+
		"Perl may be copied only under the terms of either the Artistic License or the\n"+
		"GNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
		"Complete documentation for Perl, including FAQ lists, should be found on\n"+
		"this system using \"man perl\" or \"perldoc perl\".  If you have access to the\n"+
		"Internet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n", part[1], part[2], version, arch, patches, year)
}

// nc is BusyBox's, whose usage names every option.
func (v *view) nc(connect shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) > 1 {
			return connect(ctx, p)
		}
		p.Errorf("%sUsage: nc [OPTIONS] HOST PORT  - connect\nnc [OPTIONS] -l -p PORT [HOST] [PORT]  - listen\n\n"+
			"\t-e PROG\tRun PROG after connect (must be last)\n\t-l\tListen mode, for inbound connects\n"+
			"\t-lk\tWith -e, provides persistent server\n\t-p PORT\tLocal port\n\t-s ADDR\tLocal address\n"+
			"\t-w SEC\tTimeout for connects and final net reads\n\t-i SEC\tDelay interval for lines sent\n"+
			"\t-n\tDon't do DNS resolution\n\t-u\tUDP mode\n\t-b\tAllow broadcasts\n\t-v\tVerbose\n"+
			"\t-o FILE\tHex dump traffic\n\t-z\tZero-I/O mode (scanning)", v.applet())
		return 1
	}
}

const wgetUsage = `Usage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]
	[--post-data STR | --post-file FILE] [-Y on/off]
	[-P DIR] [-U AGENT] [-T SEC] URL...

Retrieve files via HTTP or FTP

	--spider	Only check URL existence: $? is 0 if exists
	--header STR	Add STR (of form 'header: value') to headers
	--post-data STR	Send STR using POST method
	--post-file FILE	Send FILE using POST method
	-c		Continue retrieval of aborted transfer
	-q		Quiet
	-P DIR		Save to DIR (default .)
	-S    		Show server response
	-T SEC		Network read timeout is SEC seconds
	-O FILE		Save to FILE ('-' for stdout)
	-o LOGFILE	Log messages to FILE
	-U STR		Use STR for User-Agent header
	-Y on/off	Use proxy`

// glibc adds the commands of an Ubuntu or Debian image.
func (v *view) glibc(reg func(shell.Command, ...string)) {
	rel := releases[v.image]
	h := &unixcmd.Host{
		Style: unixcmd.Linux, Hostname: v.cfg.Hostname, Boot: v.Boot, Load: v.Load, CPUs: v.CPUs, Procps: rel.procps, Coreutils: rel.coreutils,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: v.Kernel, Version: v.KernelVersion, Machine: v.machine(), OS: "GNU/Linux",
		},
		Addrs: []string{v.cfg.IP},
	}
	if v.image == ubuntu { // its coreutils is patched to tell
		h.NoUser = "user"
		h.Kernel.Processor, h.Kernel.Platform = v.machine(), v.machine()
	}
	portable := posixcmd.PortableCommands()
	posixcmd.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	for name, fn := range portable {
		reg(fn, name)
	}
	if awk := portable["awk"]; awk != nil {
		reg(awk, "mawk", "nawk")
	}
	reg(linuxcmd.CmdWhich, "which", "which.debianutils")
	reg(shell.DashSh, "dash", "sh")
	reg(linuxcmd.CmdLs, "ls")
	reg(linuxcmd.Stat(rel.coreutils), "stat")
	reg(linuxcmd.CmdGNUTar, "tar")
	reg(posixcmd.CmdGNUChmod, "chmod")
	reg(posixcmd.CmdGNUDD, "dd")
	reg(posixcmd.CmdGNUCat, "cat")
	reg(posixcmd.CmdGNUEgrep, "egrep")
	reg(posixcmd.CmdGNUFgrep, "fgrep")
	reg(unixcmd.Uname(h), "uname")
	reg(unixcmd.Hostname(h), "hostname")
	reg(unixcmd.Free(h, v.mem), "free")
	reg(unixcmd.Vmstat(h, v.mem), "vmstat")
	reg(unixcmd.Uptime(h), "uptime")
	reg(unixcmd.PS(h, v.mem, v.processes), "ps")
	reg(unixcmd.Top(h, v.mem, v.processes), "top")
	reg(posixcmd.NewPgrepCommand(v.processes), "pgrep", "pkill", "killall", "pidof")
	reg(unixcmd.ID(v.lookup, ""), "id")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "who")
	reg(unixcmd.W(h), "w")
	reg(func(_ context.Context, p *shell.Proc) int {
		p.Printf("\nwtmp begins %s\n", v.now.Add(-time.Minute).Format(time.ANSIC))
		return 0
	}, "last")
	reg(unixcmd.Vi(unixcmd.ViVim), "vi", "vim", "vim.basic", "view")
	reg(func(_ context.Context, p *shell.Proc) int {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}, "dmesg")
	reg(linuxcmd.CmdSysctl, "sysctl")
	reg(linuxcmd.CmdChattr, "chattr")
	reg(linuxcmd.CmdLsattr, "lsattr")
	reg(linuxcmd.CmdChpasswd, "chpasswd")
	reg(linuxcmd.CmdIptables, "iptables", "ip6tables")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "passwd")
	iputils := posixcmd.PingIputils20240117
	switch {
	case v.image == bookworm:
		iputils = posixcmd.PingIputils20221126
	case v.image == trixie:
		iputils = posixcmd.PingIputils20240905
	case v.amazon():
		iputils = posixcmd.PingIputils20210202
	default:
	}
	reg(posixcmd.NewPingCommand(v.cfg.IP, v.gateway(), iputils), "ping", "ping6")
	adm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/sh", HashPrefix: "$y$j9T$", ShadowGroup: "shadow", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(adm), "useradd")
	reg(shell.NewUsermodCmd(adm), "usermod")
	reg(shell.NewUserdelCmd(adm), "userdel")
	reg(shell.NewGroupaddCmd(adm), "groupadd", "groupdel")
	if v.amazon() {
		reg(shell.Bash, "sh")
		return
	}
	reg(v.apt, "apt", "apt-get", "apt-cache")
	reg(v.dpkg, "dpkg")
}

// processes lists those of the container and the command p belongs to.
func (v *view) processes(p *shell.Proc) []unixcmd.Proc {
	rows := slices.Clone(v.procs)
	tty := unixcmd.SessionTTY(p)
	row := func(pid, ppid int, stat, name, args string, vsz int) {
		rows = append(rows, unixcmd.Proc{
			PID: pid, PPID: ppid, User: p.Sh.FS.User, TTY: tty, Stat: stat, Start: p.Sh.Login, VSZKB: vsz, RSSKB: vsz * 48 / 100,
			SHRKB: vsz * 40 / 100,
			Cmd:   name, Args: args,
		})
	}
	args := strings.Join(p.Args, " ")
	if p.ExecReplaced() {
		row(p.PID, 0, "Rs", path.Base(p.Path), args, 7640)
		return rows
	}
	sh := "sh"
	if len(p.Sh.Params) > 0 && strings.HasSuffix(p.Sh.Params[0], "bash") {
		sh = "bash"
	}
	line := sh
	if raw := p.CommandString(); raw != "" {
		line += " -c " + raw
	}
	row(p.Sh.PID, 0, "Ss", sh, line, 2892)
	row(p.PID, p.Sh.PID, "R", path.Base(p.Path), args, 7640)
	return rows
}
