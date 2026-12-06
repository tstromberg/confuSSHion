package hurd

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const metaTranslatorPrefix = "hurd:trans:"

// Commands returns the map of native Debian GNU/Hurd commands, maximizing
// shared GNU/POSIX binary implementations via unixcmd, debianriscv, solaris11,
// and shell while supplying authentic GNU/Hurd microkernel/translator tools.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 1482400, SharedKB: 8192, BuffersKB: 48120, CachedKB: 246800,
		AvailableKB: 1684120, SwapTotalKB: 524284, SwapFreeKB: 524284,
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdWhich, "/usr/bin/which", "/bin/which")
	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.POSIXSh, "/usr/bin/sh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat", "/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")

	// Shared unixcmd & solaris11 commands.
	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(unixcmd.Nproc(cpuCores), "/usr/bin/nproc", "/bin/nproc")
	reg(unixcmd.Free(h, mem), "/usr/bin/free", "/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat", "/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime", "/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines()), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top", "/bin/top")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/bin/pgrep", "/usr/bin/pkill", "/bin/pkill",
		"/usr/bin/killall", "/bin/killall", "/usr/bin/pidof", "/bin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w", "/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who", "/bin/who")
	reg(e.cmdLast, "/usr/bin/last", "/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog", "/bin/lastlog")
	reg(e.cmdID, "/usr/bin/id", "/bin/id")

	// Authentic GNU/Hurd translator & Mach inspection tools.
	reg(e.cmdShowtrans, "/usr/bin/showtrans", "/bin/showtrans")
	reg(cmdSettrans, "/usr/bin/settrans", "/bin/settrans")
	reg(e.cmdFsysopts, "/usr/bin/fsysopts", "/bin/fsysopts")
	reg(cmdPortinfo, "/usr/bin/portinfo", "/bin/portinfo")
	reg(cmdVminfo, "/usr/bin/vminfo", "/bin/vminfo")
	reg(cmdStoreinfo, "/usr/bin/storeinfo", "/bin/storeinfo")
	reg(cmdRpctrace, "/usr/bin/rpctrace", "/bin/rpctrace")
	reg(cmdDevprobe, "/usr/sbin/devprobe", "/sbin/devprobe")

	// Debian GNU/Hurd packaging, sysvinit, networking, Python.
	reg(cmdApt, "/usr/bin/apt", "/bin/apt", "/usr/bin/apt-get", "/bin/apt-get")
	reg(cmdAptCache, "/usr/bin/apt-cache", "/bin/apt-cache")
	reg(cmdDpkg, "/usr/bin/dpkg", "/bin/dpkg")
	reg(cmdService, "/usr/sbin/service", "/sbin/service")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(debianriscv.NewPython3Cmd("3.12.6"), "/usr/bin/python3", "/usr/bin/python3.12", "/bin/python3")

	listeners := []solaris11.PortListener{{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 248}}
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping")
	reg(solaris11.NewSshdCommand(DefaultSSHBanner), "/usr/sbin/sshd", "/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron", "/sbin/cron")

	// User admin, privilege, and transfers.
	reg(cmdPasswd, "/usr/bin/passwd", "/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$6$hurd09$", ShadowGroup: "shadow", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/sbin/useradd", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/sbin/groupadd", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(unixcmd.Su("su: Authentication failure"), "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""),
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		WgetUA: "Wget/1.24.5", CurlUA: "curl/8.9.1 (i686-pc-gnu)",
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:      e.BootTime,
		Hostname:  e.Config.Hostname,
		Domain:    e.Config.Domain,
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.88.0.2"),
		Procps:    "4.0.4",
		Coreutils: "9.4",
		Addrs:     []string{e.Config.IPv4},
		Load:      [3]float64{0.09, 0.07, 0.05},
		Style:     unixcmd.Linux,
		Kernel: unixcmd.Kernel{
			Name:    "GNU",
			Release: kernelRelease,
			Version: kernelVersion,
			Machine: "i686-AT386",
			OS:      "GNU",
		},
	}
}

func (e *Env) defaultTranslators() map[string]string {
	return map[string]string{
		"/":                 "/hurd/ext2fs.static --writable /dev/hd0s1",
		"/proc":             "/hurd/procfs -c",
		"/tmp":              "/hurd/tmpfs 512M",
		"/mnt/ftp":          "/hurd/hostmux /hurd/ftpfs /",
		"/dev/null":         "/hurd/null",
		"/dev/zero":         "/hurd/storeio -Tzero",
		"/dev/random":       "/hurd/random --seed-file /var/spool/random-seed",
		"/dev/urandom":      "/hurd/random --seed-file /var/spool/random-seed",
		"/servers/socket/1": "/hurd/pflocal",
		"/servers/socket/2": fmt.Sprintf("/hurd/pfinet --interface=/dev/eth0 --address=%s --gateway=%s --netmask=%s",
			e.Config.IPv4, e.Config.Gateway, defaultNetmask),
		"/servers/exec":     "/hurd/exec",
		"/servers/password": "/hurd/password",
		"/servers/crash":    "/hurd/crash",
	}
}

func dmesgLines() []string {
	return []string{
		"GNU Mach 1.8+git20240714-up-486",
		"CPU0: Intel(R) Pentium(R) 4 CPU 3.00GHz (family 15, model 4, stepping 1)",
		"AT386 boot: physical memory from 0x0 to 0x7ff00000 (2047MB)",
		"hd0: WDC WD400BB-00DEA0, 38166MB w/2048kB Cache, CHS=4865/255/63",
		"Partition check: hd0: hd0s1 hd0s5",
		"eth0: Intel PRO/1000 MT via NetDDE (" + defaultMAC + ")",
		"Hurd server bootstrap: ext2fs[part:1:device:hd0] exec startup proc auth",
	}
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	procs := []unixcmd.Proc{
		{PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", VSZKB: 4120, RSSKB: 1280, CPU: 2 * time.Second, Cmd: "init", Args: "/sbin/init"},
		{PID: 2, PPID: 0, User: "root", TTY: "?", Stat: "Ss", VSZKB: 6840, RSSKB: 2420, CPU: 4 * time.Second, Cmd: "startup", Args: "/hurd/startup"},
		{
			PID: 3, PPID: 2, User: "root", TTY: "?", Stat: "Ss", VSZKB: 14820, RSSKB: 6420,
			CPU: 11 * time.Second, Cmd: "ext2fs.static", Args: "/hurd/ext2fs.static --writable /dev/hd0s1",
		},
		{PID: 4, PPID: 2, User: "root", TTY: "?", Stat: "Ss", VSZKB: 8240, RSSKB: 2810, CPU: 3 * time.Second, Cmd: "proc", Args: "/hurd/proc"},
		{PID: 5, PPID: 2, User: "root", TTY: "?", Stat: "Ss", VSZKB: 6120, RSSKB: 1840, CPU: time.Second, Cmd: "auth", Args: "/hurd/auth"},
		{PID: 6, PPID: 2, User: "root", TTY: "?", Stat: "Ss", VSZKB: 7420, RSSKB: 2140, CPU: 2 * time.Second, Cmd: "exec", Args: "/hurd/exec"},
		{
			PID: 18, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 9840, RSSKB: 3420,
			CPU: 5 * time.Second, Cmd: "mach-defpager", Args: "/hurd/mach-defpager",
		},
		{PID: 42, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 18420, RSSKB: 7210, CPU: 7 * time.Second, Cmd: "netdde", Args: "/hurd/netdde"},
		{
			PID: 54, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 14210, RSSKB: 5120,
			CPU: 6 * time.Second, Cmd: "pfinet", Args: "/hurd/pfinet --interface=/dev/eth0 --address=" + e.Config.IPv4,
		},
		{PID: 58, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 6420, RSSKB: 1920, CPU: time.Second, Cmd: "pflocal", Args: "/hurd/pflocal"},
		{
			PID: 64, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 7820, RSSKB: 2480,
			CPU: 2 * time.Second, Cmd: "procfs", Args: "/hurd/procfs -c",
		},
		{
			PID: 192, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 8120, RSSKB: 2640,
			CPU: time.Second, Cmd: "rsyslogd", Args: "/usr/sbin/rsyslogd",
		},
		{PID: 214, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 5840, RSSKB: 1820, CPU: time.Second, Cmd: "cron", Args: "/usr/sbin/cron"},
		{
			PID: 248, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 12480, RSSKB: 4820,
			CPU: 2 * time.Second, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, unixcmd.Proc{
			Start: time.Now(), PID: vp.PID, PPID: 1, User: vp.User, TTY: "?", Stat: "S",
			VSZKB: 8420, RSSKB: 2480, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	procs = append(procs, unixcmd.Proc{
		Start: time.Now(), PID: p.Sh.PID, PPID: 248, User: p.Sh.FS.User, TTY: unixcmd.SessionTTY(p), Stat: "Ss",
		VSZKB: 8940, RSSKB: 3820, Cmd: "bash", Args: "-bash",
	})
	return procs
}

func (e *Env) lookupTranslator(p *shell.Proc, target string) (string, bool) {
	abs := p.Abs(target)
	if v, ok := p.Sh.FS.Meta(metaTranslatorPrefix + abs); ok {
		return v, v != ""
	}
	tr, ok := e.defaultTranslators()[abs]
	return tr, ok
}

func (e *Env) cmdShowtrans(_ context.Context, p *shell.Proc) int {
	var paths []string
	prefix := false
	for _, arg := range p.Args[1:] {
		switch {
		case arg == "-p" || arg == "--prefix":
			prefix = true
		case strings.HasPrefix(arg, "-"):
		default:
			paths = append(paths, arg)
		}
	}
	if len(paths) == 0 {
		p.Errorf("Usage: showtrans [OPTION...] FILE...")
		return 1
	}
	for _, target := range paths {
		if _, err := p.Sh.FS.Stat(p.Abs(target)); err != nil {
			p.Errorf("showtrans: %s: No such file or directory", target)
			return 1
		}
		if tr, ok := e.lookupTranslator(p, target); ok {
			if prefix || len(paths) > 1 {
				p.Printf("%s: %s\n", target, tr)
			} else {
				p.Printf("%s\n", tr)
			}
		}
	}
	return 0
}

func cmdSettrans(_ context.Context, p *shell.Proc) int {
	var rest []string
	create := false
	for _, arg := range p.Args[1:] {
		if len(rest) == 0 && strings.HasPrefix(arg, "-") {
			if arg == "--create" || (!strings.HasPrefix(arg, "--") && strings.Contains(arg, "c")) {
				create = true
			}
			continue
		}
		rest = append(rest, arg)
	}
	if len(rest) == 0 {
		p.Errorf("Usage: settrans [OPTION...] NODE [TRANSLATOR [ARG...]]")
		return 1
	}
	abs := p.Abs(rest[0])
	if p.Sh.FS.User != "root" && !strings.HasPrefix(abs, "/home/"+p.Sh.FS.User+"/") && !strings.HasPrefix(abs, "/tmp/") {
		p.Errorf("settrans: %s: Operation not permitted", rest[0])
		return 1
	}
	if _, err := p.Sh.FS.Stat(abs); err != nil {
		if !create {
			p.Errorf("settrans: %s: No such file or directory", rest[0])
			return 1
		}
		if wErr := p.Sh.FS.WriteFile(abs, nil, 0o644, false); wErr != nil {
			p.Errorf("settrans: %s: %v", rest[0], wErr)
			return 1
		}
	}
	if len(rest) == 1 {
		p.Sh.FS.SetMeta(metaTranslatorPrefix+abs, "")
		return 0
	}
	p.Sh.FS.SetMeta(metaTranslatorPrefix+abs, strings.Join(rest[1:], " "))
	return 0
}

func (e *Env) cmdFsysopts(_ context.Context, p *shell.Proc) int {
	target := "/"
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if tr, ok := e.lookupTranslator(p, target); ok {
		p.Printf("%s\n", tr)
		return 0
	}
	p.Errorf("fsysopts: %s: No translator set", target)
	return 1
}

func cmdPortinfo(_ context.Context, p *shell.Proc) int {
	pid := "1"
	if len(p.Args) >= 2 && !strings.HasPrefix(p.Args[1], "-") {
		pid = p.Args[1]
	}
	p.Printf("Task %s Mach port rights:\n", pid)
	p.Printf("    1: send (refs: 3) — task self\n")
	p.Printf("    2: send (refs: 1) — proc server (/hurd/proc)\n")
	p.Printf("    3: send (refs: 2) — auth server (/hurd/auth)\n")
	p.Printf("    4: receive (refs: 1) — signal thread reply port\n")
	return 0
}

func cmdVminfo(_ context.Context, p *shell.Proc) int {
	p.Printf(" 0x08048000[0x12000] (prot=r-x, max_prot=rwx, mem_obj=24)\n")
	p.Printf(" 0x0805a000[0x04000] (prot=rw-, max_prot=rwx, mem_obj=24)\n")
	p.Printf(" 0x01020000[0x1d4000] (prot=r-x, max_prot=rwx, /lib/i386-gnu/libc.so.0.3)\n")
	return 0
}

func cmdStoreinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("device (hd0s1): 512: 33554432: 17179869184\n")
	return 0
}

func cmdRpctrace(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: rpctrace [OPTION...] COMMAND [ARG...]")
		return 1
	}
	p.Printf("task42(pid%d)->dir_lookup (\"etc/passwd\" 1 0) = 0 1 \"\" (pn{ 14})\n", p.PID)
	p.Printf("task42(pid%d)->io_read_request (-1 4096) = 0\n", p.PID)
	return 0
}

func cmdDevprobe(_ context.Context, p *shell.Proc) int {
	known := []string{"hd0", "eth0", "console", "time"}
	if len(p.Args) < 2 {
		for _, d := range known {
			p.Printf("%s\n", d)
		}
		return 0
	}
	found := false
	for _, arg := range p.Args[1:] {
		if slices.Contains(known, arg) {
			p.Printf("%s\n", arg)
			found = true
		}
	}
	if !found {
		return 1
	}
	return 0
}

func cmdApt(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "update" {
		p.Printf("Hit:1 http://deb.debian.org/debian-ports unstable InRelease\n" +
			"Hit:2 http://deb.debian.org/debian-ports unreleased InRelease\n" +
			"Reading package lists... Done\nBuilding dependency tree... Done\n" +
			"All packages are up to date.\n")
		return 0
	}
	p.Printf("Reading package lists... Done\nBuilding dependency tree... Done\n" +
		"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	return 0
}

func cmdAptCache(_ context.Context, p *shell.Proc) int {
	pkg := "hurd"
	if len(p.Args) >= 3 && p.Args[1] == "policy" {
		pkg = p.Args[2]
	}
	p.Printf("%s:\n  Installed: 1:0.9.git20240714-4\n  Candidate: 1:0.9.git20240714-4\n"+
		"  Version table:\n *** 1:0.9.git20240714-4 500\n"+
		"        500 http://deb.debian.org/debian-ports unstable/main hurd-i386 Packages\n", pkg)
	return 0
}

func cmdDpkg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--print-architecture") {
		p.Printf("hurd-i386\n")
		return 0
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n" +
		"+++-========================-=======================-============-===========================================\n" +
		"ii  bash                     5.2.32-1                hurd-i386    GNU Bourne Again SHell\n" +
		"ii  gnumach-image-1.8-486    2:1.8+git20240714-2     hurd-i386    GNU version of the Mach microkernel\n" +
		"ii  hurd                     1:0.9.git20240714-4     hurd-i386    GNU Hurd\n" +
		"ii  hurd-libs0.3             1:0.9.git20240714-4     hurd-i386    GNU Hurd (libraries)\n" +
		"ii  libc0.3                  2.39-6                  hurd-i386    GNU C Library: Shared libraries\n" +
		"ii  mig                      1.8+git20231217-2       hurd-i386    GNU Mach Interface Generator\n" +
		"ii  netdde                   0.0.20200330-9          hurd-i386    Linux network drivers glued by the DDE layer\n" +
		"ii  openssh-server           1:9.7p1-7               hurd-i386    secure shell (SSH) server\n" +
		"ii  sysvinit-core            3.09-2                  hurd-i386    System-V-like init\n")
	return 0
}

func cmdService(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--status-all") {
		p.Printf(" [ + ]  cron\n [ + ]  networking\n [ + ]  rsyslog\n [ + ]  ssh\n")
		return 0
	}
	if len(p.Args) >= 3 && p.Args[2] == "status" {
		p.Printf(" * %s is running\n", p.Args[1])
		return 0
	}
	p.Printf("Usage: service < option > | --status-all | [ service_name [ command ] ]\n")
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-h") {
		p.Printf("Filesystem      Size  Used Avail Use%% Mounted on\n")
		p.Printf("/dev/hd0s1       16G  3.4G   12G  23%% /\n")
		p.Printf("none            512M  1.2M  511M   1%% /tmp\n")
		return 0
	}
	p.Printf("Filesystem     1K-blocks    Used Available Use%% Mounted on\n")
	p.Printf("/dev/hd0s1      16448212 3564120  12041920  23%% /\n")
	p.Printf("none              524288    1228    523060   1%% /tmp\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/hd0s1 on / type ext2fs (rw)\n")
	p.Printf("none on /proc type procfs (rw)\n")
	p.Printf("none on /tmp type tmpfs (rw)\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("lo        Link encap:Local Loopback\n" +
		"          inet addr:127.0.0.1  Mask:255.0.0.0\n" +
		"          UP LOOPBACK RUNNING  MTU:3924  Metric:1\n\n")
	p.Printf("/dev/eth0 Link encap:Ethernet  HWaddr %s\n"+
		"          inet addr:%s  Bcast:10.88.0.255  Mask:%s\n"+
		"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n",
		defaultMAC, e.Config.IPv4, defaultNetmask)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n")
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.88.0.2")+":50412")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.88.0.2")
	now := time.Now().UTC()
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jump, now.Format("Mon Jan _2 15:04"))
	p.Printf("gnu      pts/1        %-16s %s - %s  (00:26)\n",
		jump, now.Add(-5*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-5*time.Hour+26*time.Minute).Format("15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: password updated successfully")
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }
