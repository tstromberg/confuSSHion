package os400

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	paseDir = "/QOpenSys/usr/bin/"
	rpmDir  = "/QOpenSys/pkgs/bin/"
)

// Commands returns the persona's native commands: PASE's utilities, the
// open-source RPMs, and the IBM i bridges (system, qsh, sysval).
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}
	portable := solaris11.PortableCommands()
	for _, name := range paseBin {
		if fn := portable[name]; fn != nil {
			reg(fn, paseDir+name)
		}
	}
	for _, name := range rpmBin {
		if fn := portable[name]; fn != nil {
			reg(fn, rpmDir+name)
		}
	}
	reg(portable["awk"], paseDir+"nawk")
	reg(portable["more"], rpmDir+"less")
	reg(paseCat(portable["cat"]), paseDir+"cat")
	reg(paseFile(portable["file"]), paseDir+"file")
	reg(shell.Sh, paseDir+"sh", paseDir+"ksh", paseDir+"ksh93", paseDir+"bsh")
	reg(shell.Bash, rpmDir+"bash")
	reg(debianriscv.CmdLs, paseDir+"ls")
	reg(debianriscv.CmdGNUTar, paseDir+"tar")
	reg(solaris11.NewSshdCommand(DefaultSSHBanner), "/QOpenSys/usr/sbin/sshd")

	reg(e.cmdUname, paseDir+"uname")
	reg(e.cmdHostname, paseDir+"hostname")
	reg(e.cmdID, paseDir+"id")
	reg(e.cmdPs, paseDir+"ps")
	reg(cmdDf, paseDir+"df")
	reg(e.cmdSystem, paseDir+"system")
	reg(e.cmdQsh, paseDir+"qsh", paseDir+"qsh_out", paseDir+"qsh_inout")
	reg(e.cmdSysval, paseDir+"sysval")
	reg(e.cmdGetjobid, paseDir+"getjobid")
	reg(cmdRpm, rpmDir+"rpm")
	reg(cmdYum, rpmDir+"yum")
	reg(cmdPython, rpmDir+"python3", rpmDir+"python3.9")
	reg(cmdNode, rpmDir+"node")

	java := webapp.JavaCommand(javaVersion, func(p *shell.Proc, jar string, _ []string) int {
		p.Errorf("no main manifest attribute, in %s", jar)
		return 1
	})
	reg(java, paseDir+"java", "/QOpenSys/QIBM/ProdData/JavaVM/jdk80/64bit/bin/java")

	xfer := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.4", CurlUA: "curl/8.9.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xfer), rpmDir+"wget")
	reg(solaris11.NewCurlCommand(xfer), rpmDir+"curl")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.IPv4), e.pg.Bin+"/psql")
	reg(e.cmdOutbound, paseDir+"ssh", paseDir+"scp", paseDir+"sftp")
	reg(e.cmdGit, rpmDir+"git")
	return cmds
}

// javaVersion is what IBM Technology for Java 8 on IBM i prints.
const javaVersion = "java version \"1.8.0_431\"\n" +
	"Java(TM) SE Runtime Environment (build 8.0.8.35 - pap6480sr8fp35-20241018_01(SR8 FP35))\n" +
	"IBM J9 VM (build 2.9, JRE 1.8.0 OS/400 ppc64-64-Bit Compressed References 20241010_95046 (JIT enabled, AOT enabled)\n" +
	"OpenJ9   - 2d78def\nOMR      - 5c2a2b6\nIBM      - 4d4bc44)\nJCL - 20241009_01 based on Oracle jdk8u431-b10"

func (e *Env) cmdUname(_ context.Context, p *shell.Proc) int {
	var parts []string
	add := map[rune]func(){
		's': func() { parts = append(parts, "OS400") },
		'n': func() { parts = append(parts, e.Config.Hostname) },
		'r': func() { parts = append(parts, "5") },
		'v': func() { parts = append(parts, "7") },
		'm': func() { parts = append(parts, machineID) },
		'p': func() { parts = append(parts, "powerpc") },
		'M': func() { parts = append(parts, "IBM,"+machineType+"-"+machineModel) },
		'L': func() { parts = append(parts, "3 "+e.systemName()) },
		'u': func() { parts = append(parts, "IBM,02"+serialNumber) },
	}
	var flags strings.Builder
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			p.Errorf("Usage: uname [-snlrvmapfFMuLW] | [-S Name] | [-T Name]")
			return 1
		}
		for _, ch := range arg[1:] {
			if ch == 'a' {
				flags.WriteString("snrvm")
				continue
			}
			if _, ok := add[ch]; !ok {
				p.Errorf("uname: Not a recognized flag: %c\nUsage: uname [-snlrvmapfFMuLW] | [-S Name] | [-T Name]", ch)
				return 1
			}
			flags.WriteRune(ch)
		}
	}
	if flags.Len() == 0 {
		flags.WriteString("s")
	}
	set := flags.String()
	for _, ch := range "snrvmpMLu" {
		if strings.ContainsRune(set, ch) {
			add[ch]()
		}
	}
	p.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 {
		p.Errorf("hostname: 0403-030 Cannot set the host name: not owner.")
		return 1
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

// cmdID is AIX id(1) over IBM i profiles: a group profile shows as the
// primary group, and a profile without one has GID 0, which has no name.
func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	var optU, optG, optN bool
	target := p.Sh.FS.User
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'u':
				optU = true
			case 'g', 'G':
				optG = true
			case 'n':
				optN = true
			case 'r':
			default:
				p.Errorf("id: Not a recognized flag: %c\nUsage: id [-G [-n]] | [-g [-r] [-n]] | [-u [-r] [-n]] | [-a] [User]", ch)
				return 1
			}
		}
	}
	u, ok := e.LookupPersonaUser(target)
	if !ok && target != p.Sh.FS.User {
		p.Errorf("3004-820 User %s does not exist.", target)
		return 1
	}
	group := func() string {
		if u.GID == 0 {
			return "0"
		}
		return u.Group
	}
	switch {
	case optU && optN:
		p.Printf("%s\n", u.Name)
	case optU:
		p.Printf("%d\n", u.UID)
	case optG && optN:
		p.Printf("%s\n", group())
	case optG:
		p.Printf("%d\n", u.GID)
	case u.GID == 0:
		p.Printf("uid=%d(%s) gid=0\n", u.UID, u.Name)
	default:
		p.Printf("uid=%d(%s) gid=%d(%s)\n", u.UID, u.Name, u.GID, u.Group)
	}
	return 0
}

// paseProc is a PASE process: IBM i jobs that run ILE programs do not
// appear in PASE's ps, only the jobs running PASE programs.
type paseProc struct {
	started time.Time
	user    string
	cmd     string
	tty     string
	pid     int
	ppid    int
	cpu     time.Duration
}

const sshdPID = 4587542

func (e *Env) paseProcs(p *shell.Proc) []paseProc {
	boot := e.BootTime.Add(4 * time.Minute)
	jvm := "/QOpenSys/QIBM/ProdData/JavaVM/jdk80/64bit/bin/java -Xmx2048m -Dcom.ibm.lwi.admin="
	procs := []paseProc{
		{user: "qsecofr", cmd: "/QOpenSys/usr/sbin/sshd", tty: "-", pid: sshdPID, ppid: 1, started: boot, cpu: 61 * time.Second},
	}
	for i, inst := range []string{"admin1", "admin2", "admin3", "admin4", "admin5"} {
		procs = append(procs, paseProc{
			user: "qlwisvr", cmd: jvm + inst + " -jar /QIBM/ProdData/OS/WebSphere/Liberty/lib/ws-server.jar " + strings.ToUpper(inst),
			tty: "-", pid: 4325631 + i*65537, ppid: 1, started: boot.Add(time.Duration(40+i*3) * time.Second),
			cpu: time.Duration(1873-i*350) * time.Second,
		})
	}
	ds := e.pg.Daemons()
	for i := range ds {
		d := &ds[i]
		procs = append(procs, paseProc{user: d.User, cmd: d.Args, tty: "-", pid: d.PID, ppid: d.PPID, started: d.Started, cpu: d.CPU})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, paseProc{user: vp.User, cmd: vp.Args, tty: "-", pid: vp.PID, ppid: vp.PPID, started: time.Unix(vp.Started, 0)})
	}
	user := p.Sh.FS.User
	procs = append(procs,
		paseProc{user: user, cmd: "sshd: " + user + "@pts/0", tty: "-", pid: p.Sh.PID - 2, ppid: sshdPID, started: p.Sh.Login},
		paseProc{user: user, cmd: "-bash", tty: "pts/0", pid: p.Sh.PID, ppid: p.Sh.PID - 2, started: p.Sh.Login},
	)
	return procs
}

// stime formats a start time as AIX ps does.
func stime(t, now time.Time) string {
	if now.Sub(t) < 24*time.Hour {
		return t.UTC().Format("15:04:05")
	}
	return t.UTC().Format("Jan 02")
}

func cpuTime(d time.Duration) string {
	return strconv.Itoa(int(d.Minutes())) + ":" + strconv.Itoa(int(d.Seconds())%60/10) + strconv.Itoa(int(d.Seconds())%10)
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	all, full, bsd := false, false, false
	for _, arg := range p.Args[1:] {
		a := strings.TrimPrefix(arg, "-")
		if !strings.HasPrefix(arg, "-") && strings.ContainsAny(a, "au") {
			bsd = true
		}
		all = all || strings.ContainsAny(a, "eA")
		full = full || strings.Contains(a, "f")
	}
	now := time.Now()
	procs := e.paseProcs(p)
	self := paseProc{user: p.Sh.FS.User, cmd: "ps " + strings.Join(p.Args[1:], " "), tty: "pts/0", pid: p.PID, ppid: p.Sh.PID, started: now}
	procs = append(procs, self)
	switch {
	case bsd:
		p.Printf("USER         PID %%CPU %%MEM   SZ  RSS    TTY STAT    STIME  TIME COMMAND\n")
		for _, pr := range procs {
			p.Printf("%-8s %8d  0.0  0.0 %4d %4d %6s A    %8s %5s %s\n", pr.user, pr.pid,
				1024+pr.pid%4096, 896+pr.pid%2048, pr.tty, stime(pr.started, now), cpuTime(pr.cpu), strings.TrimSpace(pr.cmd))
		}
	case all || full:
		p.Printf("     UID      PID     PPID   C    STIME    TTY  TIME CMD\n")
		for _, pr := range procs {
			if !all && pr.tty == "-" {
				continue
			}
			p.Printf("%8s %8d %8d   0 %8s %6s %5s %s\n",
				pr.user, pr.pid, pr.ppid, stime(pr.started, now), pr.tty, cpuTime(pr.cpu), strings.TrimSpace(pr.cmd))
		}
	default:
		p.Printf("     PID    TTY  TIME CMD\n")
		for _, pr := range procs {
			if pr.tty != "pts/0" {
				continue
			}
			p.Printf("%8d %6s %5s %s\n", pr.pid, pr.tty, cpuTime(pr.cpu), path.Base(strings.Fields(strings.TrimPrefix(pr.cmd, "-"))[0]))
		}
	}
	return 0
}

// cmdDf is PASE df: one file system, the IFS on the system ASP.
func cmdDf(_ context.Context, p *shell.Proc) int {
	unit, label := int64(512), "512-blocks"
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'k':
				unit, label = 1024, "1024-blocks"
			case 'm':
				unit, label = 1<<20, "MB blocks"
			case 'g':
				unit, label = 1<<30, "GB blocks"
			case 'P', 'I', 'M', 'i', 't', 'v', 's':
			default:
				p.Errorf("df: Not a recognized flag: %c\nUsage: df [-P] | [-IMitv] [-k] [-m] [-g] [-s] [FileSystem ...| File ...]", ch)
				return 1
			}
		}
	}
	const total, free = int64(2014315855872), int64(736889348096) // the 1876 GB system ASP, 63.4% used
	used := float64(total-free) / float64(total) * 100
	val := func(n int64) string {
		if unit >= 1<<20 {
			return strconv.FormatFloat(float64(n)/float64(unit), 'f', 2, 64)
		}
		return strconv.FormatInt(n/unit, 10)
	}
	p.Printf("Filesystem    %10s      Free %%Used    Iused %%Iused Mounted on\n", label)
	p.Printf("%-13s %10s %9s %4.0f%% %8d %5d%% %s\n", "/dev/QASP01", val(total), val(free), used, 18403382, 2, "/")
	return 0
}

// paseFile wraps file to name PASE's XCOFF binaries as AIX's file does.
func paseFile(file shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		keep := []string{p.Args[0]}
		for _, arg := range p.Args[1:] {
			data, err := p.Sh.FS.ReadFile(p.Abs(arg))
			switch {
			case strings.HasPrefix(arg, "-") || err != nil || len(data) < 2:
				keep = append(keep, arg)
			case data[0] == 0x01 && data[1] == 0xf7:
				p.Printf("%s: 64-bit XCOFF executable or object module not stripped\n", arg)
			case data[0] == 0x01 && data[1] == 0xdf:
				p.Printf("%s: executable (RISC System/6000) or object module not stripped\n", arg)
			default:
				keep = append(keep, arg)
			}
		}
		if len(keep) == 1 && len(p.Args) > 1 {
			return 0
		}
		sub := *p
		sub.Args = keep
		return file(ctx, &sub)
	}
}

// paseCat wraps cat with PASE's AIX messages: a missing file, or an object
// in QSYS.LIB other than a database member, cannot be opened.
func paseCat(cat shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		keep := []string{p.Args[0]}
		code, files := 0, 0
		for _, arg := range p.Args[1:] {
			if strings.HasPrefix(arg, "-") && arg != "-" {
				keep = append(keep, arg)
				continue
			}
			files++
			abs := p.Abs(arg)
			n, err := p.Sh.FS.Stat(abs)
			qsys := strings.HasPrefix(strings.ToUpper(abs), "/QSYS.LIB/") && !n.Mode.IsDir() && !strings.HasSuffix(strings.ToUpper(abs), ".MBR")
			if arg != "-" && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, vfs.ErrNotDir) || qsys) {
				p.Errorf("cat: 0652-050 Cannot open %s.", arg)
				code = 2
				continue
			}
			keep = append(keep, arg)
		}
		if files > 0 && len(keep) == countFlags(keep)+1 {
			return code
		}
		sub := *p
		sub.Args = keep
		if c := cat(ctx, &sub); c != 0 {
			return c
		}
		return code
	}
}

func countFlags(args []string) int {
	n := 0
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && a != "-" {
			n++
		}
	}
	return n
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	switch {
	case len(args) == 0:
		p.Errorf("RPM version 4.13.0.1\nCopyright (C) 1998-2002 - Red Hat, Inc.\nUsage: rpm [OPTION...]")
		return 1
	case slices.Contains(args, "--version"):
		p.Printf("RPM version 4.13.0.1\n")
	case slices.Contains(args, "-qa") || slices.Contains(args, "-aq"):
		for _, pkg := range rpmPackages {
			p.Printf("%s\n", strings.TrimSuffix(strings.TrimSuffix(pkg, ".ppc64"), ".noarch"))
		}
	case args[0] == "-q" && len(args) > 1:
		code := 0
		for _, want := range args[1:] {
			found := false
			for _, pkg := range rpmPackages {
				if strings.HasPrefix(pkg, want+"-") {
					p.Printf("%s\n", strings.TrimSuffix(strings.TrimSuffix(pkg, ".ppc64"), ".noarch"))
					found = true
				}
			}
			if !found {
				p.Printf("package %s is not installed\n", want)
				code = 1
			}
		}
		return code
	case strings.HasPrefix(args[0], "-i") || strings.HasPrefix(args[0], "-U"):
		if p.Sh.FS.User != "qsecofr" {
			p.Errorf("error: can't create transaction lock on /QOpenSys/var/lib/rpm/.rpm.lock (Permission denied)")
			return 1
		}
		if len(args) < 2 {
			p.Errorf("rpm: no packages given for install")
			return 1
		}
		if _, err := p.Sh.FS.Stat(p.Abs(args[1])); err != nil {
			p.Errorf("error: open of %s failed: No such file or directory", args[1])
			return 1
		}
		p.Errorf("error: %s: not an rpm package (or package manifest)", args[1])
		return 1
	default:
		p.Errorf("rpm: no arguments given for query")
		return 1
	}
	return 0
}

func cmdYum(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) == 0 {
		p.Errorf("Loaded plugins: product-id\nYou need to give some command\nUsage: yum [options] COMMAND")
		return 1
	}
	switch args[0] {
	case "list":
		p.Printf("Loaded plugins: product-id\nInstalled Packages\n")
		for _, pkg := range rpmPackages {
			i := strings.LastIndex(pkg, ".")
			nv, arch := pkg[:i], pkg[i+1:]
			parts := strings.Split(nv, "-")
			name := strings.Join(parts[:len(parts)-2], "-")
			p.Printf("%-40s %-24s @ibm\n", name+"."+arch, parts[len(parts)-2]+"-"+parts[len(parts)-1])
		}
	case "install", "update", "upgrade", "remove", "erase", "localinstall":
		if p.Sh.FS.User != "qsecofr" {
			p.Errorf("You need to be root to perform this command.")
			return 1
		}
		p.Printf("Loaded plugins: product-id\n")
		p.Errorf("Could not retrieve mirrorlist https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/repo-base-7.5/repodata/repomd.xml\n" +
			"error was 14: curl#6 - \"Could not resolve host: public.dhe.ibm.com\"")
		return 1
	case "repolist":
		p.Printf("Loaded plugins: product-id\n" +
			"repo id                          repo name                          status\n" +
			"ibm                              ibm                                 1,214\n" +
			"ibm-7.5                          ibm-7.5                               386\n" +
			"repolist: 1,600\n")
	default:
		p.Errorf("Loaded plugins: product-id\nNo such command: %s. Please use /QOpenSys/pkgs/bin/yum --help", args[0])
		return 1
	}
	return 0
}

// cmdPython answers version queries; anything else is rare enough to
// leave to the shell's fallback.
func cmdPython(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && (p.Args[1] == "-V" || p.Args[1] == "--version") {
		p.Printf("Python 3.9.20\n")
		return 0
	}
	return p.Delegate(ctx)
}

func cmdNode(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && (p.Args[1] == "-v" || p.Args[1] == "--version") {
		p.Printf("v20.17.0\n")
		return 0
	}
	return p.Delegate(ctx)
}

// cmdGit is git from the RPMs: remote operations reach for the network,
// and Raj's clone in his home directory is the only repository.
func (e *Env) cmdGit(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: git [--version] [--help] [-C <path>] [-c <name>=<value>] <command> [<args>]")
		return 1
	}
	switch p.Args[1] {
	case "--version", "version":
		p.Printf("git version 2.45.2\n")
		return 0
	case "clone", "fetch", "pull", "push", "ls-remote":
		return e.cmdOutbound(ctx, p)
	default:
	}
	if !strings.HasPrefix(p.Sh.Dir+"/", "/home/RPATEL/erp-src/") {
		p.Errorf("fatal: not a git repository (or any of the parent directories): .git")
		return 128
	}
	switch p.Args[1] {
	case "status":
		p.Printf("On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n")
	case "log":
		p.Printf("commit 8f3c2a41d07e9b6c5a1f2e4d3b7a9c0e1f2d3a4b\nAuthor: Raj Patel <rpatel@greatlakes-supply.com>\n"+
			"Date:   %s\n\n    ORD110R: backorder qty when warehouse 020 short\n", e.built.AddDate(0, 0, -1).Format("Mon Jan 2 15:04:05 2006 -0700"))
	case "remote":
		p.Printf("origin\n")
	default:
		return p.Delegate(ctx)
	}
	return 0
}

func (e *Env) cmdOutbound(ctx context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	host := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			host = a
			if i := strings.LastIndexByte(host, '@'); i >= 0 {
				host = host[i+1:]
			}
			host, _, _ = strings.Cut(host, ":")
			break
		}
	}
	if tool == "git" {
		p.Errorf("ssh: Could not resolve hostname gitlab.greatlakes-supply.com: Hostname and service name not provided or found\n" +
			"fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.")
		return 128
	}
	p.Errorf("ssh: connect to host %s port 22: Connection timed out", host)
	return 255
}
