package os400

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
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
	reg(aixLs(debianriscv.CmdLs), paseDir+"ls")
	reg(paseDate(portable["date"]), paseDir+"date")
	reg(cmdLocale, paseDir+"locale")
	reg(cmdGetconf, paseDir+"getconf")
	reg(debianriscv.CmdGNUTar, paseDir+"tar")
	reg(solaris11.NewSshdCommand(DefaultSSHBanner), "/QOpenSys/usr/sbin/sshd")

	reg(e.cmdUname, paseDir+"uname")
	reg(e.cmdHostname, paseDir+"hostname")
	reg(e.cmdID, paseDir+"id")
	reg(e.cmdPs, paseDir+"ps")
	reg(unixcmd.Vi(unixcmd.ViClassic), paseDir+"vi", paseDir+"view")
	reg(unixcmd.Vi(unixcmd.ViVim), rpmDir+"vim")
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
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.20.3", CurlUA: "curl/8.12.0",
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
			case 'r', 'a':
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
	sz, rss int // KB, as ps aux shows them
}

const sshdPID = 4587542

func (e *Env) paseProcs(p *shell.Proc) []paseProc {
	boot := e.BootTime.Add(4 * time.Minute)
	jvm := "/QOpenSys/QIBM/ProdData/JavaVM/jdk80/64bit/bin/java -Xmx2048m -Dcom.ibm.lwi.admin="
	procs := []paseProc{
		{user: "qsecofr", cmd: "/QOpenSys/usr/sbin/sshd", tty: "-", pid: sshdPID, ppid: 1, started: boot, cpu: 61 * time.Second, sz: 1876, rss: 1512},
	}
	for i, inst := range []string{"admin1", "admin2", "admin3", "admin4", "admin5"} {
		procs = append(procs, paseProc{
			user: "qlwisvr", cmd: jvm + inst + " -jar /QIBM/ProdData/OS/WebSphere/Liberty/lib/ws-server.jar " + strings.ToUpper(inst),
			tty: "-", pid: 4325631 + i*65537, ppid: 1, started: boot.Add(time.Duration(40+i*3) * time.Second),
			cpu: time.Duration(1873-i*350) * time.Second, sz: 812_544 - i*61_440, rss: 655_872 - i*58_112,
		})
	}
	ds := e.pg.Daemons()
	for i := range ds {
		d := &ds[i]
		procs = append(procs, paseProc{
			user: d.User, cmd: d.Args, tty: "-", pid: d.PID, ppid: d.PPID, started: d.Started, cpu: d.CPU,
			sz: 18_240 + i*512, rss: 9_216 + i*384,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, paseProc{
			user: vp.User, cmd: vp.Args, tty: "-", pid: vp.PID, ppid: vp.PPID, started: time.Unix(vp.Started, 0), sz: 1_024, rss: 812,
		})
	}
	user, tty := p.Sh.FS.User, sessionTTY(p)
	sshd, login := "sshd: "+user+"@notty", "bash"
	if tty != "-" {
		sshd, login = "sshd: "+user+"@"+tty, "-bash"
	}
	procs = append(procs,
		paseProc{user: user, cmd: sshd, tty: "-", pid: p.Sh.PID - 2, ppid: sshdPID, started: p.Sh.Login, sz: 2_112, rss: 1_744},
		paseProc{user: user, cmd: login, tty: tty, pid: p.Sh.PID, ppid: p.Sh.PID - 2, started: p.Sh.Login, sz: 1_388, rss: 1_096},
	)
	return procs
}

// sessionTTY is the session's terminal: a pty for a login, none for a
// command run over ssh without one.
func sessionTTY(p *shell.Proc) string {
	if p.Sh.TTY == nil {
		return "-"
	}
	return "pts/0"
}

// stime formats a start time as AIX ps does.
func stime(t, now time.Time) string {
	if now.Sub(t) < 24*time.Hour {
		return t.In(shopZone).Format("15:04:05")
	}
	return t.In(shopZone).Format("Jan 02")
}

func cpuTime(d time.Duration) string {
	return strconv.Itoa(int(d.Minutes())) + ":" + strconv.Itoa(int(d.Seconds())%60/10) + strconv.Itoa(int(d.Seconds())%10)
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	allProcs, allUsers, noTTY, full, bsdUser := false, false, false, false, false
	for _, arg := range p.Args[1:] {
		a := strings.TrimPrefix(arg, "-")
		if !strings.HasPrefix(arg, "-") && strings.Contains(a, "u") {
			bsdUser = true
		}
		allProcs = allProcs || strings.ContainsAny(a, "eA")
		allUsers = allUsers || strings.Contains(a, "a")
		noTTY = noTTY || strings.Contains(a, "x")
		full = full || strings.Contains(a, "f")
	}
	now := time.Now()
	all := e.paseProcs(p)
	tty := sessionTTY(p)
	curUser := p.Sh.FS.User
	self := paseProc{
		user: curUser, cmd: "ps " + strings.Join(p.Args[1:], " "), tty: tty, pid: p.PID, ppid: p.Sh.PID, started: now,
		sz: 1_420, rss: 1_132,
	}
	all = append(all, self)
	hasScope := allUsers || noTTY
	procs := make([]paseProc, 0, len(all))
	for _, pr := range all {
		var keep bool
		switch {
		case allProcs || (allUsers && noTTY):
			keep = true
		case hasScope:
			userOK := allUsers || pr.user == curUser
			ttyOK := noTTY || pr.tty != "-"
			keep = userOK && ttyOK
		default:
			keep = pr.user == curUser && pr.tty == tty
		}
		if keep {
			procs = append(procs, pr)
		}
	}
	switch {
	case bsdUser:
		p.Printf("USER         PID %%CPU %%MEM     SZ    RSS    TTY STAT    STIME  TIME COMMAND\n")
		for _, pr := range procs {
			p.Printf("%-8s %8d  0.0  %3.1f %6d %6d %6s A    %8s %5s %s\n", pr.user, pr.pid,
				float64(pr.rss)/(64<<20)*100, pr.sz, pr.rss, pr.tty, stime(pr.started, now), cpuTime(pr.cpu), strings.TrimSpace(pr.cmd))
		}
	case allProcs || full:
		p.Printf("     UID      PID     PPID   C    STIME    TTY  TIME CMD\n")
		for _, pr := range procs {
			p.Printf("%8s %8d %8d   0 %8s %6s %5s %s\n",
				pr.user, pr.pid, pr.ppid, stime(pr.started, now), pr.tty, cpuTime(pr.cpu), strings.TrimSpace(pr.cmd))
		}
	default:
		p.Printf("     PID    TTY  TIME CMD\n")
		for _, pr := range procs {
			cmd := path.Base(strings.Fields(strings.TrimPrefix(pr.cmd, "-"))[0])
			if noTTY || allUsers {
				cmd = strings.TrimSpace(pr.cmd)
			}
			p.Printf("%8d %6s %5s %s\n", pr.pid, pr.tty, cpuTime(pr.cpu), cmd)
		}
	}
	return 0
}

// cmdDf is PASE df: one file system, the IFS on the system ASP.
func cmdDf(_ context.Context, p *shell.Proc) int {
	unit, label := int64(512), "512-blocks"
	posix := false
	var operands []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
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
			case 'P':
				posix = true
			case 'I', 'M', 'i', 't', 'v', 's':
			default:
				p.Errorf("df: Not a recognized flag: %c\nUsage: df [-P] | [-IMitv] [-k] [-m] [-g] [-s] [FileSystem ...| File ...]", ch)
				return 1
			}
		}
	}
	exitCode := 0
	rows := 1
	if len(operands) > 0 {
		rows = 0
		for _, op := range operands {
			if _, err := p.Sh.FS.Stat(p.Abs(op)); err != nil {
				p.Errorf("df: %s: A file or directory in the path name does not exist.", op)
				exitCode = 1
				continue
			}
			rows++
		}
		if rows == 0 {
			return exitCode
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
	if posix {
		p.Printf("Filesystem    %11s %11s %11s Capacity Mounted on\n", label, "Used", "Available")
		for range rows {
			p.Printf("%-13s %11s %11s %11s %7.0f%% %s\n", "/dev/QASP01", val(total), val(total-free), val(free), used, "/")
		}
		return exitCode
	}
	p.Printf("Filesystem    %10s      Free %%Used    Iused %%Iused Mounted on\n", label)
	for range rows {
		p.Printf("%-13s %10s %9s %4.0f%% %8d %5d%% %s\n", "/dev/QASP01", val(total), val(free), used, 18403382, 2, "/")
	}
	return exitCode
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
		p.Errorf("rpm: no operation specified\nUsage: rpm [OPTION...]")
		return 1
	case slices.Contains(args, "--version"):
		p.Printf("RPM version 4.16.1.3\n")
	case slices.Contains(args, "-qa") || slices.Contains(args, "-aq"):
		for _, pkg := range rpmPackages {
			p.Printf("%s\n", pkg)
		}
	case args[0] == "-q" && len(args) > 1:
		code := 0
		for _, want := range args[1:] {
			found := false
			for _, pkg := range rpmPackages {
				if name, _, _ := rpmName(pkg); name == want || pkg == want {
					p.Printf("%s\n", pkg)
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
		if !p.Sh.FS.Superuser() {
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

// rpmName splits name-version-release.arch.
func rpmName(pkg string) (name, versionRelease, arch string) {
	i := strings.LastIndex(pkg, ".")
	nvr, arch := pkg[:i], pkg[i+1:]
	r := strings.LastIndex(nvr, "-")
	v := strings.LastIndex(nvr[:r], "-")
	return nvr[:v], nvr[v+1:], arch
}

func cmdYum(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) == 0 {
		p.Errorf("You need to give some command\nUsage: yum [options] COMMAND")
		return 1
	}
	switch args[0] {
	case "list":
		p.Printf("Installed Packages\n")
		for _, pkg := range rpmPackages {
			name, vr, arch := rpmName(pkg)
			p.Printf("%-40s %-28s @ibmi-base\n", name+"."+arch, vr)
		}
	case "install", "update", "upgrade", "remove", "erase", "localinstall":
		if !p.Sh.FS.Superuser() {
			p.Errorf("You need to be root to perform this command.")
			return 1
		}
		p.Errorf("https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/repo-base-7.3/repodata/repomd.xml: " +
			"[Errno 14] curl#6 - \"Could not resolve host: public.dhe.ibm.com\"\nTrying other mirror.\n" +
			"Error: Cannot retrieve repository metadata (repomd.xml) for repository: ibmi-base. Please verify its path and try again")
		return 1
	case "repolist":
		p.Printf("repo id                          repo name                                    status\n" +
			"ibmi-base                        IBM i base repository                         1,968\n" +
			"ibmi-release                     IBM i 7.5 release repository                    112\n" +
			"repolist: 2,080\n")
	default:
		p.Errorf("No such command: %s. Please use /QOpenSys/pkgs/bin/yum --help", args[0])
		return 1
	}
	return 0
}

// cmdPython answers version queries; anything else is rare enough to
// leave to the shell's fallback.
func cmdPython(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && (p.Args[1] == "-V" || p.Args[1] == "--version") {
		p.Printf("Python 3.9.21\n")
		return 0
	}
	return p.Delegate(ctx)
}

func cmdNode(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && (p.Args[1] == "-v" || p.Args[1] == "--version") {
		p.Printf("v20.20.1\n")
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
		p.Printf("git version 2.47.0\n")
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

// sshVersion is what ssh -V prints for OpenSSH from 5733-SC1.
const sshVersion = "OpenSSH_9.6p1, OpenSSL 3.0.10 1 Aug 2023"

const sshUsage = "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n" +
	"           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n" +
	"           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n" +
	"           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n" +
	"           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n" +
	"           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n" +
	"           destination [command [argument ...]]\n" +
	"       ssh [-Q query_option]"

// cmdOutbound is ssh, scp and sftp, which reach for the network.
func (e *Env) cmdOutbound(ctx context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	host := ""
	for i := 1; i < len(p.Args); i++ {
		a := p.Args[i]
		if tool == "ssh" && a == "-V" {
			p.Errorf("%s", sshVersion)
			return 0
		}
		if strings.HasPrefix(a, "-") {
			// Options that take a value, given as a separate word.
			if len(a) == 2 && strings.ContainsRune("BbcDEeFIiJLlmOoPpQRSWw", rune(a[1])) {
				i++
			}
			continue
		}
		if host == "" {
			host = a
		}
	}
	if host == "" {
		switch tool {
		case "ssh":
			p.Errorf("%s", sshUsage)
			return 255
		case "scp":
			p.Errorf("usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n" +
				"           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n" +
				"           [-P port] [-S program] [-X sftp_option] source ... target")
			return 1
		default:
		}
	}
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	host, _, _ = strings.Cut(host, ":")
	if tool == "git" {
		p.Errorf("ssh: Could not resolve hostname gitlab.greatlakes-supply.com: Hostname and service name not provided or found\n" +
			"fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.")
		return 128
	}
	p.Errorf("ssh: connect to host %s port 22: Connection timed out", host)
	return 255
}

// aixLs wraps ls with AIX's message for a name that does not exist.
func aixLs(ls shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		keep := []string{p.Args[0]}
		code, files := 0, 0
		for _, arg := range p.Args[1:] {
			if strings.HasPrefix(arg, "-") && arg != "-" {
				keep = append(keep, arg)
				continue
			}
			files++
			if _, err := p.Sh.FS.Lstat(p.Abs(arg)); errors.Is(err, fs.ErrNotExist) || errors.Is(err, vfs.ErrNotDir) {
				p.Errorf("ls: 0653-341 The file %s does not exist.", arg)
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
		if rc := ls(ctx, &sub); rc != 0 {
			return rc
		}
		return code
	}
}

// cmdLocale is AIX locale in PASE, which starts jobs in the C locale.
func cmdLocale(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && p.Args[1] == "-a" {
		p.Printf("C\nPOSIX\nEN_US\nEN_US.UTF-8\nen_US\nen_US.ISO8859-1\n")
		return 0
	}
	lang := p.Env["LANG"]
	if lang == "" {
		lang = "C"
	}
	p.Printf("LANG=%s\n", lang)
	for _, c := range []string{"LC_COLLATE", "LC_CTYPE", "LC_MONETARY", "LC_NUMERIC", "LC_TIME", "LC_MESSAGES"} {
		p.Printf("%s=\"%s\"\n", c, lang)
	}
	p.Printf("LC_ALL=\n")
	return 0
}

// cmdGetconf is AIX getconf: a 32-bit program on a 64-bit kernel.
func cmdGetconf(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: getconf [ -v specification ] system_var\n       getconf [ -v specification ] path_var pathname")
		return 1
	}
	vals := map[string]string{
		"LONG_BIT": "32", "KERNEL_BITMODE": "64", "HARDWARE_BITMODE": "64", "PAGE_SIZE": "4096", "PAGESIZE": "4096",
		"CLK_TCK": "100", "ARG_MAX": "1048576", "OPEN_MAX": "65534", "CHILD_MAX": "128", "LINE_MAX": "2048",
		"NGROUPS_MAX": "2048", "PATH_MAX": "1023", "NAME_MAX": "255",
	}
	v, ok := vals[p.Args[1]]
	if !ok {
		p.Errorf("getconf: Invalid argument")
		return 1
	}
	p.Printf("%s\n", v)
	return 0
}

// paseDate is date in the job's time zone: PASE takes it from QTIMZON
// when TZ is not set.
func paseDate(date shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if _, ok := p.Env["TZ"]; ok {
			return date(ctx, p)
		}
		sub := *p
		sub.Env = maps.Clone(p.Env)
		sub.Env["TZ"] = shopZone.String()
		return date(ctx, &sub)
	}
}
