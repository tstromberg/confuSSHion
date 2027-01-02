// Package busybox implements a shared BusyBox multi-call userland and common
// embedded Linux command suite for BusyBox-based personas (OpenWrt, Netlink
// GPON, HiSilicon DVR, and future embedded Linux devices).
package busybox

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Process describes one static background daemon shown by BusyBox ps, top,
// pgrep, pkill, killall, and pidof.
type Process struct {
	User string
	Stat string
	Cmd  string
	Args string
	PID  int
	PPID int
	VSZ  int
	CPU  int
}

// Memory describes a BusyBox host's memory accounting in KiB.
type Memory struct {
	TotalKB     int
	UsedKB      int
	FreeKB      int
	SharedKB    int
	BuffersKB   int
	CachedKB    int
	AvailableKB int
	SwapTotalKB int
	SwapFreeKB  int
	// ModernFree switches free(1) from classic BusyBox (Mem:/Swap:/Total:)
	// to BusyBox 1.33+ (buff/cache + available).
	ModernFree bool
}

// Config configures a shared BusyBox userland for one embedded Linux persona.
type Config struct {
	BootTime          time.Time
	Fetcher           *fetch.Client
	OnOutbound        func(tool string, args []string)
	LookupUser        func(name string) (env.User, bool)
	Version           string // e.g. "1.20.2", "1.22.1", "1.36.1"
	BuildDate         string // e.g. "2018-04-12 10:15:32 CST"
	Copyright         string // optional extra banner lines after the first line
	Hostname          string
	KernelRelease     string
	KernelVersion     string
	Machine           string // e.g. "armv7l", "mips"
	OS                string // optional uname -o string, e.g. "GNU/Linux"
	IPv4              string
	Gateway           string
	ShellName         string // e.g. "sh" or "ash" (used in ps / top)
	AshBanner         string // banner printed by a new interactive ash
	WgetUA            string
	CurlUA            string
	DropbearVersion   string // e.g. "Dropbear v2016.74"
	DropbearListenErr string // optional custom error when running dropbear
	OutboundErrFormat string // optional printf format taking tool name
	TopCPUSummary     string
	Applets           []string
	Processes         []Process
	Sites             []webapp.Site
	Peers             map[string][]webapp.Site // of other machines simulated here, by name and address
	ShellPPID         int                      // PPID shown for the interactive shell in ps/top
	SSHPID            int                      // optional PPID override for SSH sessions (when SSH_CLIENT/SSH_CONNECTION is set)
	Load              [3]float64
	Mem               Memory
	StrictUname       bool // reject unknown uname flags with BusyBox error
	StrictFree        bool // BusyBox < 1.24 free(1) takes no unit flags (-b/-k/-m/-g)
	CompactID         bool // use shell.RunIDCompact (OpenWrt) instead of shell.RunID
	TopShowCPUColumn  bool // BusyBox 1.36+ top shows a CPU column before %CPU
	TopRSS            bool // BusyBox 1.37+ top shows resident memory rather than virtual
	TopAllProcs       bool // show full process table in top (vs top 3 daemons)
	// The options below follow the BusyBox build configuration.
	PsTime      bool // CONFIG_DESKTOP + FEATURE_PS_TIME: ps prints PID USER TIME COMMAND
	TopDecimals bool // FEATURE_TOP_DECIMALS: top prints %VSZ and %CPU as N.N
	UptimeUsers bool // FEATURE_UPTIME_UTMP_SUPPORT: uptime counts utmp users
	Users       int  // logged-in users in utmp, for UptimeUsers
	Installer   bool // FEATURE_INSTALLER: the help lists busybox --install
	Blurb       bool // the help explains what a multi-call binary is, as 1.18+ does
}

// BaseCommands returns the standard BusyBox + shared Linux command map for cfg.
// Callers may add or override device-specific commands in the returned map;
// the registered /bin/busybox dispatcher resolves applets dynamically through
// that same map.
func BaseCommands(cfg *Config) map[string]shell.Command {
	cmds := make(map[string]shell.Command, 192)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := posixcmd.PortableCommands()
	posixcmd.ApplyBusyBoxCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands()) // BusyBox's od, hexdump and xxd print as GNU's do
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name)
	}

	ash := shell.BusyBoxSh
	if cfg.AshBanner != "" {
		ash = shell.BusyBoxShWithBanner(cfg.AshBanner)
	}
	reg(ash, "/bin/sh", "/bin/ash", "/usr/bin/sh")
	reg(linuxcmd.CmdWhich, "/bin/which", "/usr/bin/which")
	reg(linuxcmd.CmdBusyBoxLs, "/bin/ls", "/usr/bin/ls")
	reg(linuxcmd.CmdBusyBoxStat, "/bin/stat", "/usr/bin/stat")
	reg(linuxcmd.BusyBoxTar(cfg.Version, cfg.BuildDate), "/bin/tar", "/usr/bin/tar")
	reg(posixcmd.CmdGNUDD, "/bin/dd", "/usr/bin/dd")
	reg(posixcmd.CmdBusyBoxCat, "/bin/cat", "/usr/bin/cat")
	reg(posixcmd.CmdBusyBoxBase64, "/bin/base64", "/usr/bin/base64")
	reg(posixcmd.CmdBusyBoxChmod, "/bin/chmod", "/usr/bin/chmod")
	reg(linuxcmd.CmdLsmod, "/sbin/lsmod", "/usr/sbin/lsmod", "/bin/lsmod", "/usr/bin/lsmod")
	reg(linuxcmd.CmdSysctl, "/sbin/sysctl", "/usr/sbin/sysctl")
	reg(linuxcmd.CmdIptables, "/sbin/iptables", "/usr/sbin/iptables", "/sbin/ip6tables", "/usr/sbin/ip6tables")
	reg(linuxcmd.CmdIptablesSave, "/sbin/iptables-save", "/usr/sbin/iptables-save")
	reg(linuxcmd.CmdIptablesRestore, "/sbin/iptables-restore", "/usr/sbin/iptables-restore")
	reg(linuxcmd.CmdChpasswd, "/sbin/chpasswd", "/usr/sbin/chpasswd", "/bin/chpasswd")

	reg(Uname(cfg), "/bin/uname", "/usr/bin/uname")
	reg(Hostname(cfg), "/bin/hostname", "/usr/bin/hostname")
	reg(Uptime(cfg), "/bin/uptime", "/usr/bin/uptime")
	reg(Free(cfg), "/bin/free", "/usr/bin/free")
	reg(Ps(cfg), "/bin/ps", "/usr/bin/ps")
	reg(Top(cfg), "/bin/top", "/usr/bin/top")
	reg(PgrepPkill(cfg),
		"/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof",
		"/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof")
	reg(ID(cfg), "/bin/id", "/usr/bin/id")
	reg(Who(cfg), "/bin/who", "/usr/bin/who")
	if slices.Contains(cfg.Applets, "w") {
		reg(Who(cfg), "/bin/w", "/usr/bin/w")
	}
	reg(Passwd(cfg), "/bin/passwd", "/usr/bin/passwd")
	reg(unixcmd.Power, "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")
	reg(Ping(cfg), "/bin/ping", "/usr/bin/ping")
	if slices.Contains(cfg.Applets, "traceroute") {
		reg(Traceroute(cfg), "/bin/traceroute", "/usr/bin/traceroute")
	}
	if slices.Contains(cfg.Applets, "traceroute6") {
		reg(Traceroute(cfg), "/bin/traceroute6", "/usr/bin/traceroute6")
	}

	wgetUA := cfg.WgetUA
	if wgetUA == "" {
		wgetUA = "Wget"
	}
	curlUA := cfg.CurlUA
	if curlUA == "" {
		curlUA = "curl/7.61.0"
	}
	xferCfg := posixcmd.TransferConfig{
		Fetcher:     cfg.Fetcher,
		OnOutbound:  cfg.OnOutbound,
		WgetUA:      wgetUA,
		CurlUA:      curlUA,
		BusyBoxWget: true,
		Sites:       cfg.Sites,
		Peers:       cfg.Peers,
		LocalHosts:  []string{cfg.Hostname, cfg.IPv4},
	}
	if cfg.Version == "1.22.1" {
		xferCfg.WgetUsageBanner = fmt.Sprintf("BusyBox v%s (%s) multi-call binary.", cfg.Version, cfg.BuildDate)
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/bin/wget", "/usr/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/bin/curl", "/usr/bin/curl")
	reg(OutboundStub(cfg),
		"/bin/nc", "/usr/bin/nc",
		"/bin/tftp", "/usr/bin/tftp",
		"/bin/telnet", "/usr/bin/telnet")

	if cfg.DropbearVersion != "" {
		reg(Dropbear(cfg), "/usr/sbin/dropbear")
	}

	bb := NewCommand(cfg, cmds)
	reg(bb, "/bin/busybox", "/usr/bin/busybox")
	return cmds
}

// NewCommand returns a BusyBox multi-call binary dispatcher. It supports
// symlink invocation (argv[0] != "busybox"), banner/--help output, --list and
// --list-full, applet dispatch through cmds (or p.Sh.Cmds), and authentic
// "<applet>: applet not found" (exit 127) errors for unknown applets.
func NewCommand(cfg *Config, cmds map[string]shell.Command) shell.Command {
	banner := formatBanner(cfg)
	applets := slices.Clone(cfg.Applets)
	slices.Sort(applets)
	// missing answers an applet with no handler: one this build has goes to
	// the shell's fallback, any other is not compiled in.
	missing := func(ctx context.Context, p *shell.Proc, name string) int {
		if _, ok := slices.BinarySearch(applets, name); ok {
			if code, ok := p.Netcat(ctx); ok { // such as ftpget
				return code
			}
			if p.Sh.Unknown != nil {
				return p.Delegate(ctx)
			}
		}
		p.Errorf("%s: applet not found", name)
		return 127
	}

	resolve := func(p *shell.Proc, name string) (string, shell.Command) {
		lookup := p.Sh.Cmds
		if len(lookup) == 0 {
			lookup = cmds
		}
		for _, dir := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"} {
			if fn := lookup[dir+name]; fn != nil {
				return dir + name, fn
			}
		}
		return "", nil
	}

	return func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) > 0 {
			invoked := path.Base(p.Args[0])
			if invoked != "busybox" {
				if resolved, fn := resolve(p, invoked); fn != nil {
					sub := *p
					sub.Path = resolved
					return fn(ctx, &sub)
				}
				return missing(ctx, p, invoked)
			}
		}
		if len(p.Args) <= 1 || p.Args[1] == "--help" {
			p.Printf("%s", banner)
			return 0
		}
		if p.Args[1] == "--list" || p.Args[1] == "--list-full" {
			prefix := ""
			if p.Args[1] == "--list-full" {
				prefix = "bin/"
			}
			for _, a := range applets {
				p.Printf("%s%s\n", prefix, a)
			}
			return 0
		}
		applet := path.Base(p.Args[1])
		if resolved, fn := resolve(p, applet); fn != nil {
			sub := *p
			sub.Args = p.Args[1:]
			sub.Path = resolved
			return fn(ctx, &sub)
		}
		sub := *p
		sub.Args = p.Args[1:]
		return missing(ctx, &sub, applet)
	}
}

func formatBanner(cfg *Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "BusyBox v%s (%s) multi-call binary.\n", cfg.Version, cfg.BuildDate)
	if cfg.Copyright != "" {
		b.WriteString(cfg.Copyright)
		if !strings.HasSuffix(cfg.Copyright, "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString("\nUsage: busybox [function [arguments]...]\n")
	b.WriteString("   or: busybox --list[-full]\n")
	if cfg.Installer {
		b.WriteString("   or: busybox --install [-s] [DIR]\n")
	}
	b.WriteString("   or: function [arguments]...\n\n")
	if cfg.Blurb {
		b.WriteString("\tBusyBox is a multi-call binary that combines many common Unix\n" +
			"\tutilities into a single executable.  Most people will create a\n" +
			"\tlink to busybox for each function they wish to use and BusyBox\n" +
			"\twill act like whatever it was invoked as.\n\n")
	}
	b.WriteString("Currently defined functions:\n")
	applets := slices.Clone(cfg.Applets)
	slices.Sort(applets)
	line := "\t"
	for i, a := range applets {
		sep := ""
		if i > 0 {
			sep = ", "
		}
		if len(line)+len(sep)+len(a) > 84 {
			b.WriteString(line)
			b.WriteString(",\n")
			line = "\t" + a
		} else {
			line += sep + a
		}
	}
	if line != "\t" {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// Uname returns BusyBox uname(1) for cfg.
func Uname(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		var showS, showN, showR, showV, showM, showO bool
		anyFlag := false
		for _, arg := range p.Args[1:] {
			if !strings.HasPrefix(arg, "-") || arg == "-" {
				continue
			}
			for _, ch := range arg[1:] {
				anyFlag = true
				switch ch {
				case 'a':
					showS, showN, showR, showV, showM = true, true, true, true, true
					if cfg.OS != "" {
						showO = true
					}
				case 's':
					showS = true
				case 'n':
					showN = true
				case 'r':
					showR = true
				case 'v':
					showV = true
				case 'm', 'p':
					showM = true
				case 'o':
					showO = true
				default:
					if cfg.StrictUname {
						p.Errorf("uname: unrecognized option: %c", ch)
						return 1
					}
				}
			}
		}
		if !anyFlag {
			showS = true
		}
		var out []string
		if showS {
			out = append(out, "Linux")
		}
		if showN {
			out = append(out, cfg.Hostname)
		}
		if showR {
			out = append(out, cfg.KernelRelease)
		}
		if showV {
			out = append(out, cfg.KernelVersion)
		}
		if showM {
			out = append(out, cfg.Machine)
		}
		if showO {
			osName := cfg.OS
			if osName == "" {
				osName = "GNU/Linux"
			}
			out = append(out, osName)
		}
		p.Printf("%s\n", strings.Join(out, " "))
		return 0
	}
}

// Hostname returns BusyBox hostname(1).
func Hostname(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s\n", cfg.Hostname)
		return 0
	}
}

// Uptime returns BusyBox uptime(1), formatted as procps/uptime.c does.
func Uptime(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		now := time.Now().UTC()
		dur := max(now.Sub(cfg.BootTime), time.Minute)
		days := int(dur / (24 * time.Hour))
		hours := int((dur % (24 * time.Hour)) / time.Hour)
		mins := int((dur % time.Hour) / time.Minute)
		var b strings.Builder
		fmt.Fprintf(&b, " %s up ", now.Format("15:04:05"))
		switch {
		case days == 1:
			b.WriteString("1 day, ")
		case days > 1:
			fmt.Fprintf(&b, "%d days, ", days)
		default:
		}
		if hours != 0 {
			fmt.Fprintf(&b, "%2d:%02d", hours, mins)
		} else {
			fmt.Fprintf(&b, "%d min", mins)
		}
		if cfg.UptimeUsers {
			fmt.Fprintf(&b, ",  %d users", cfg.Users)
		}
		l := p.Sh.FS.Workload().AddLoad(env.LoadAverages(cfg.Load, cfg.BootTime, now))
		fmt.Fprintf(&b, ",  load average: %.2f, %.2f, %.2f\n", l[0], l[1], l[2])
		p.Printf("%s", b.String())
		return 0
	}
}

func scaleMemKB(kb int, unit byte) int64 {
	switch unit {
	case 'b':
		return int64(kb) * 1024
	case 'm':
		return int64(kb) / 1024
	case 'g':
		return int64(kb) / (1024 * 1024)
	default:
		return int64(kb)
	}
}

// Free returns BusyBox free(1) matching procps/free.c.
func Free(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		unit := byte('k')
		for _, arg := range p.Args[1:] {
			if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
				continue
			}
			if cfg.StrictFree {
				p.Errorf("BusyBox v%s (%s) multi-call binary.\n\nUsage: free",
					cfg.Version, cfg.BuildDate)
				return 1
			}
			switch arg[1] {
			case 'b', 'k', 'm', 'g':
				unit = arg[1]
			default:
				p.Errorf("BusyBox v%s (%s) multi-call binary.\n\nUsage: free [-b/k/m/g]", cfg.Version, cfg.BuildDate)
				return 1
			}
		}
		m := cfg.Mem
		swapUsed := m.SwapTotalKB - m.SwapFreeKB
		if m.ModernFree {
			buffCache := m.BuffersKB + m.CachedKB
			p.Printf("              total        used        free      shared  buff/cache   available\n")
			p.Printf("Mem:         %6d      %6d      %6d        %4d      %6d      %6d\n",
				scaleMemKB(m.TotalKB, unit), scaleMemKB(m.UsedKB, unit), scaleMemKB(m.FreeKB, unit),
				scaleMemKB(m.SharedKB, unit), scaleMemKB(buffCache, unit), scaleMemKB(m.AvailableKB, unit))
			p.Printf("Swap:        %6d      %6d      %6d\n",
				scaleMemKB(m.SwapTotalKB, unit), scaleMemKB(swapUsed, unit), scaleMemKB(m.SwapFreeKB, unit))
			return 0
		}
		bufUsed := max(m.UsedKB-m.BuffersKB, 0)
		bufFree := m.FreeKB + m.BuffersKB
		p.Printf("     %13s%13s%13s%13s%13s\n", "total", "used", "free", "shared", "buffers")
		p.Printf("Mem: %13d%13d%13d%13d%13d\n",
			scaleMemKB(m.TotalKB, unit), scaleMemKB(m.UsedKB, unit), scaleMemKB(m.FreeKB, unit),
			scaleMemKB(m.SharedKB, unit), scaleMemKB(m.BuffersKB, unit))
		p.Printf("-/+ buffers:      %13d%13d\n",
			scaleMemKB(bufUsed, unit), scaleMemKB(bufFree, unit))
		p.Printf("Swap:%13d%13d%13d\n",
			scaleMemKB(m.SwapTotalKB, unit), scaleMemKB(swapUsed, unit), scaleMemKB(m.SwapFreeKB, unit))
		return 0
	}
}

func procRows(cfg *Config, p *shell.Proc) []Process {
	rows := make([]Process, 0, len(cfg.Processes)+5)
	rows = append(rows, cfg.Processes...)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, Process{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, VSZ: max(vp.RSSKB*2, 2048), Stat: cmp.Or(vp.State, "S"), Cmd: vp.Cmd, Args: vp.Args, CPU: int(vp.CPUPct),
		})
	}
	shName := cfg.ShellName
	if shName == "" {
		shName = "sh"
	}
	shPPID := cfg.ShellPPID
	if cfg.SSHPID != 0 && (p.Env["SSH_CLIENT"] != "" || p.Env["SSH_CONNECTION"] != "") {
		shPPID = cfg.SSHPID
	}
	if parent := p.Sh.FS.ShellParentPID; parent > 0 {
		shPPID = parent
	}
	chain := p.Lineage()
	login := chain[0]
	// Dropbear forks a per-connection child from the listening daemon to host
	// each SSH session rather than spawning shells directly under the listener.
	if login.PID-1 > shPPID {
		for _, r := range cfg.Processes {
			if r.PID == shPPID && r.Cmd == "dropbear" {
				sessPID := login.PID - 1
				rows = append(rows, Process{
					PID: sessPID, PPID: shPPID, User: "root", VSZ: r.VSZ, Stat: "S", Cmd: "dropbear", Args: r.Args,
				})
				shPPID = sessPID
				break
			}
		}
	}
	cmdRow := Process{
		PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, VSZ: 1380, Stat: "R",
		Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
	}
	if p.ExecReplaced() {
		cmdRow.PPID = shPPID
		return append(rows, cmdRow)
	}
	shArgs := "-" + shName
	if p.Sh.TTY == nil && len(chain) == 1 {
		if raw := p.CommandString(); raw != "" {
			shArgs = shName + " -c " + raw
		}
	}
	rows = append(rows, Process{PID: login.PID, PPID: shPPID, User: login.User, VSZ: 1412, Stat: "S", Cmd: shName, Args: shArgs})
	for _, proc := range chain[1:] {
		rows = append(rows, Process{PID: proc.PID, PPID: proc.PPID, User: proc.User, VSZ: 1412, Stat: "S", Cmd: proc.Cmd, Args: proc.Args})
	}
	return append(rows, cmdRow)
}

// Ps returns BusyBox ps(1).
func Ps(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if cfg.PsTime { // procps/ps.c DEFAULT_O_STR "pid,user,time,args"
			p.Printf("PID   USER     TIME  COMMAND\n")
			for _, r := range procRows(cfg, p) {
				p.Printf("%5d %-8.8s  0:00 %s\n", r.PID, r.User, r.Args)
			}
			return 0
		}
		p.Printf("  PID USER       VSZ STAT COMMAND\n")
		for _, r := range procRows(cfg, p) {
			p.Printf("%5d %-8.8s %5d %-4s %s\n", r.PID, r.User, r.VSZ, r.Stat, r.Args)
		}
		return 0
	}
}

// Top returns BusyBox top(1), running interactively on a PTY unless -b or -n 1
// is given.
func Top(cfg *Config) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		opts := unixcmd.ParseProcpsTopOpts(p.Args[1:], 2*time.Second)
		return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
			Interval:  opts.Delay,
			MaxFrames: opts.Iterations,
			Batch:     opts.Batch,
			AltScreen: false,
			Render: func(st unixcmd.MonitorState) string {
				return renderBusyBoxTopFrame(cfg, p, st)
			},
		})
	}
}

func renderBusyBoxTopFrame(cfg *Config, p *shell.Proc, st unixcmd.MonitorState) string {
	var sb strings.Builder
	m := cfg.Mem
	rows := procRows(cfg, p)
	usedK := m.TotalKB - m.FreeKB
	if !m.ModernFree {
		usedK = m.UsedKB
	}
	fmt.Fprintf(&sb, "Mem: %dK used, %dK free, %dK shrd, %dK buff, %dK cached\n",
		usedK, m.FreeKB, m.SharedKB, m.BuffersKB, m.CachedKB)
	_, _, busyFrac := p.Sh.FS.Workload().Snapshot()
	cpuLine := cfg.TopCPUSummary
	if busyFrac > 0 {
		busyPct := min(int(busyFrac*100+0.5), 99)
		sysPct := min(max(busyPct/10, 1), 15)
		usrPct := max(busyPct-sysPct, 0)
		idlePct := max(100-usrPct-sysPct, 0)
		cpuLine = fmt.Sprintf("CPU: %3d%% usr %3d%% sys   0%% nic %3d%% idle   0%% io   0%% irq   0%% sirq", usrPct, sysPct, idlePct)
	} else if cpuLine == "" {
		usr := 2 + st.Tick%2
		sys := 1
		idle := 100 - usr - sys
		cpuLine = fmt.Sprintf("CPU: %3d%% usr %3d%% sys   0%% nic %3d%% idle   0%% io   0%% irq   0%% sirq", usr, sys, idle)
	}
	fmt.Fprintf(&sb, "%s\n", cpuLine)
	l := p.Sh.FS.Workload().AddLoad(env.LoadAverages(cfg.Load, cfg.BootTime, time.Now()))
	load0 := max(l[0]+unixcmd.MonitorLoadJitter(st.Tick), 0.0)
	totalTasks := max(len(rows)+unixcmd.LiveProcCountDelta(st), 1)
	running := 1
	for _, r := range rows {
		if r.Stat == "R" && r.PID != p.PID {
			running++
		}
	}
	fmt.Fprintf(&sb, "Load average: %.2f %.2f %.2f %d/%d %d\n",
		load0, l[1], l[2], running, totalTasks, p.PID)
	if cfg.TopShowCPUColumn {
		sb.WriteString("  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND\n")
	} else {
		sb.WriteString("  PID  PPID USER     STAT   VSZ %VSZ %CPU COMMAND\n")
	}
	if cfg.TopRSS {
		frame := strings.Replace(sb.String(), "  VSZ %VSZ", "  RSS %RSS", 1)
		sb.Reset()
		sb.WriteString(frame)
	}
	display := slices.Clone(rows)
	if !cfg.TopAllProcs && len(cfg.Processes) > 0 {
		display = slices.Clone(cfg.Processes)
		workers, _, _ := p.Sh.FS.Workload().Snapshot()
		for _, w := range workers {
			if i := slices.IndexFunc(rows, func(row Process) bool { return row.PID == w.PID }); i >= 0 {
				display = append(display, rows[i])
			}
		}
	}
	slices.SortStableFunc(display, func(a, b Process) int {
		var c int
		switch st.Sort {
		case unixcmd.SortMem:
			c = cmp.Compare(b.VSZ, a.VSZ)
		case unixcmd.SortPID:
			c = cmp.Compare(b.PID, a.PID)
		default:
			c = cmp.Compare(b.CPU, a.CPU)
		}
		if st.Reverse {
			c = -c
		}
		if c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})
	for _, r := range display {
		if cfg.TopDecimals { // procps/top.c: "%5u %5u %-8.8s %s  %.5s" FMT " %3d" FMT
			tenths := 0
			if r.VSZ > 0 && m.TotalKB > 0 {
				tenths = (r.VSZ*1000 + m.TotalKB/2) / m.TotalKB
			}
			fmt.Fprintf(&sb, "%5d %5d %-8.8s %-3s  %s %3d.%d   0 %3d.0 %s\n",
				r.PID, r.PPID, r.User, r.Stat, topVSZ(r.VSZ), tenths/10, tenths%10, r.CPU, r.Args)
			continue
		}
		memPct := 0
		if r.VSZ > 0 && m.TotalKB > 0 {
			memPct = max((r.VSZ*100+m.TotalKB/2)/m.TotalKB, 1)
		}
		if cfg.TopShowCPUColumn {
			fmt.Fprintf(&sb, "%5d %5d %-8.8s %-4s %s %3d%%   0 %3d%% %s\n",
				r.PID, r.PPID, r.User, r.Stat, topVSZ(r.VSZ), memPct, r.CPU, r.Args)
		} else {
			fmt.Fprintf(&sb, "%5d %5d %-8.8s %-4s %s %3d%% %3d%% %s\n",
				r.PID, r.PPID, r.User, r.Stat, topVSZ(r.VSZ), memPct, r.CPU, r.Args)
		}
	}
	return sb.String()
}

// topVSZ is top's VSZ column, BusyBox's smart_ulltoa5 with the " mgtpezy"
// scale: kilobytes up to 99999, then five characters scaled by 1024, such
// as "1388m" or "92.1m".
func topVSZ(kb int) string {
	if kb <= 99999 {
		return fmt.Sprintf("%5d", kb)
	}
	v, idx := kb*10, 0
	for {
		v /= 1024
		idx++
		if v < 100000 {
			break
		}
	}
	if u := v / 10; u < 100 {
		return fmt.Sprintf("%2d.%d%c", u, v%10, " mgtpezy"[idx])
	}
	return fmt.Sprintf("%4d%c", v/10, " mgtpezy"[idx])
}

// PgrepPkill returns BusyBox pgrep, pkill, killall, and pidof.
func PgrepPkill(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		rows := procRows(cfg, p)
		procs := make([]posixcmd.ProcessInfo, len(rows))
		for i, r := range rows {
			procs[i] = posixcmd.ProcessInfo{PID: r.PID, PPID: r.PPID, User: r.User, Cmd: r.Cmd, Args: r.Args}
		}
		return posixcmd.RunPgrepPkill(p, procs)
	}
}

// ID returns BusyBox id(1).
func ID(cfg *Config) shell.Command {
	lookup := func(name string) shell.IDInfo {
		if cfg.LookupUser != nil {
			if u, ok := cfg.LookupUser(name); ok || u.Name != "" {
				return shell.IDInfo{User: u.Name, Group: u.Group, UID: u.UID, GID: u.GID}
			}
		}
		return shell.IDInfo{User: name, Group: "root", UID: 0, GID: 0}
	}
	return func(_ context.Context, p *shell.Proc) int {
		if cfg.CompactID {
			return shell.RunIDCompact(p, lookup)
		}
		return shell.RunID(p, lookup)
	}
}

// Who returns BusyBox who(1) (and w(1) when enabled), formatted as coreutils/who.c.
func Who(cfg *Config) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		showHeader := len(p.Args) > 0 && path.Base(p.Args[0]) == "w"
		for _, a := range p.Args[1:] {
			if len(a) < 2 || a[0] != '-' {
				continue
			}
			for _, r := range a[1:] {
				switch r {
				case 'a':
				case 'H':
					showHeader = true
				default:
					p.Errorf("%s: invalid option -- '%c'", path.Base(p.Args[0]), r)
					p.Errorf("BusyBox v%s (%s) multi-call binary.\n\nUsage: who [-a]\n\nShow who is logged on\n\n"+
						"\t-a\tShow all\n\t-H\tPrint column headers\n", cfg.Version, cfg.BuildDate)
					return 1
				}
			}
		}
		if showHeader {
			p.Printf("USER\t\tTTY\t\tIDLE\tTIME\t\t HOST\n")
		}
		if unixcmd.Users(p) == 0 {
			return 0
		}
		host := cfg.Gateway
		if clientFields := strings.Fields(p.Env["SSH_CLIENT"]); len(clientFields) > 0 {
			host = clientFields[0]
		}
		p.Printf("%-15s %-15s %-7s %-12s %s\n",
			p.Sh.FS.User, "pts/0", "00:00", p.Sh.Login.UTC().Format("Jan _2 15:04"), host)
		return 0
	}
}

// Passwd returns BusyBox passwd(1), matching loginutils/passwd.c. Prompts
// go to stdout and answers come from stdin, piped or not, a line each;
// obscure() vets the new password, and root is only warned. From 1.26 on
// bb_info_msg reports success on stderr; older releases printed it on stdout.
func Passwd(cfg *Config) shell.Command {
	var major, minor int
	fmt.Sscanf(cfg.Version, "%d.%d", &major, &minor) //nolint:errcheck,gosec // an unknown version reads as old
	modern := major > 1 || (major == 1 && minor >= 26)
	return func(_ context.Context, p *shell.Proc) int {
		caller := cmp.Or(p.Sh.FS.User, "root")
		isRoot := caller == "root"
		if info, ok := shell.ResolveIDFromFS(p.Sh.FS, caller); ok {
			isRoot = info.UID == 0
		}
		target := caller
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case arg == "-a" && i+1 < len(p.Args):
				i++
			case strings.HasPrefix(arg, "-"):
			default:
				if target == caller {
					target = arg
				}
			}
		}
		if !isRoot && target != caller {
			p.Errorf("passwd: %s can't change password for %s", caller, target)
			return 1
		}
		p.Printf("Changing password for %s\n", target)
		unchanged := func() int {
			p.Errorf("passwd: password for %s is unchanged", target)
			return 1
		}
		r := unixcmd.NewPassReader(p, unixcmd.BusyBoxStdin)
		var old string
		if !isRoot {
			var ok bool
			if old, ok = r.Read("Old password:"); !ok {
				return unchanged()
			}
			if !unixcmd.IsCurrentPassword(p, target, old) {
				p.Printf("Incorrect password\n")
				return unchanged()
			}
		}
		pw, ok := r.Read("New password:")
		if !ok {
			return unchanged()
		}
		var gecos string
		if cfg.LookupUser != nil {
			if u, found := cfg.LookupUser(target); found {
				gecos = u.GECOS
			}
		}
		if msg := obscure(old, pw, target, gecos, cfg.Hostname); msg != "" {
			// Root is told, then allowed the weak password anyway.
			p.Printf("Bad password: %s\n", msg)
			if !isRoot {
				return unchanged()
			}
		}
		again, ok := r.Read("Retype password:")
		if !ok {
			return unchanged()
		}
		if again != pw {
			p.Printf("Passwords don't match\n")
			return unchanged()
		}
		pwFile := "/etc/passwd"
		if _, err := p.Sh.FS.Stat("/etc/shadow"); err == nil {
			pwFile = "/etc/shadow"
		}
		if p.Sh.FS.ReadOnly(pwFile) {
			p.Errorf("passwd: can't create '%s+': Read-only file system", pwFile)
			p.Errorf("passwd: can't update password file %s", pwFile)
			return 1
		}
		p.Sh.FS.NotifyPasswordChange(target, pw)
		if modern {
			p.Errorf("passwd: password for %s changed by %s", target, caller)
		} else {
			p.Printf("Password for %s changed by %s\n", target, caller)
		}
		return 0
	}
}

// obscure is libbb's obscure_msg with CONFIG_PASSWORD_MINLEN=6: why pw is
// too weak, or "".
func obscure(old, pw, user, gecos, hostname string) string {
	similar := func(a, b string) bool {
		if b == "" {
			return false
		}
		la, lb := strings.ToLower(a), strings.ToLower(b)
		rev := []byte(la)
		slices.Reverse(rev)
		for _, s := range []string{la, string(rev)} {
			if strings.Contains(lb, s) || strings.Contains(s, lb) {
				return true
			}
		}
		return false
	}
	const minLen = 6
	n := len(pw)
	switch {
	case n < minLen:
		return "too short"
	case similar(pw, user):
		return "similar to username"
	case gecos != "" && similar(pw, gecos):
		return "similar to gecos"
	case similar(pw, hostname):
		return "similar to hostname"
	}
	var mixed int
	for i := range n {
		c := pw[i]
		switch {
		case c >= 'a' && c <= 'z':
			mixed |= 1
		case c >= 'A' && c <= 'Z':
			mixed |= 2
		case c >= '0' && c <= '9':
			mixed |= 4
		default:
			mixed |= 8
		}
		if strings.Count(pw, string(c))*2 >= n {
			return "too many similar characters"
		}
	}
	size := minLen + 2*4
	for bit := 1; bit <= 8; bit <<= 1 {
		if mixed&bit != 0 {
			size -= 2
		}
	}
	if n < size {
		return "too weak"
	}
	if old != "" && similar(pw, old) {
		return "similar to old password"
	}
	return ""
}

// OutboundStub runs the outbound network clients the shell's Netcat hook
// simulates (nc, tftp), and blocks the rest (telnet, ssh), reporting each
// blocked attempt via cfg.OnOutbound.
func OutboundStub(cfg *Config) shell.Command {
	errFmt := cfg.OutboundErrFormat
	if errFmt == "" {
		errFmt = "%s: can't connect to remote host: Connection timed out"
	}
	return func(ctx context.Context, p *shell.Proc) int {
		tool := path.Base(p.Args[0])
		if code, ok := p.Netcat(ctx); ok {
			return code
		}
		if cfg.OnOutbound != nil {
			cfg.OnOutbound(tool, p.Args[1:])
		}
		p.Errorf(errFmt, tool)
		return 1
	}
}

// Dropbear returns an embedded Dropbear SSH daemon stub.
func Dropbear(cfg *Config) shell.Command {
	listenErr := cfg.DropbearListenErr
	if listenErr == "" {
		listenErr = "dropbear: Address already in use"
	}
	return func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "-V") {
			p.Errorf("%s", cfg.DropbearVersion)
			return 0
		}
		p.Errorf("%s", listenErr)
		return 1
	}
}

// Ping returns BusyBox ping(1) with a usage banner matching cfg.Version and
// cfg.BuildDate, delegating actual pings to posixcmd.NewPingCommand.
func Ping(cfg *Config) shell.Command {
	base := posixcmd.NewPingCommand(cfg.IPv4, "busybox")
	return func(ctx context.Context, p *shell.Proc) int {
		hasTarget := false
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case (arg == "-c" || arg == "-W" || arg == "-w" || arg == "-i" || arg == "-s" || arg == "-I" || arg == "-t") && i+1 < len(p.Args):
				i++
			case strings.HasPrefix(arg, "-"):
			default:
				hasTarget = true
			}
		}
		if !hasTarget {
			p.Errorf("BusyBox v%s (%s) multi-call binary.\n\nUsage: ping [OPTIONS] HOST", cfg.Version, cfg.BuildDate)
			return 1
		}
		return base(ctx, p)
	}
}

// Traceroute returns BusyBox traceroute(8) with a usage banner matching
// cfg.Version and cfg.BuildDate, delegating to posixcmd.NewTracerouteCommand.
func Traceroute(cfg *Config) shell.Command {
	base := posixcmd.NewTracerouteCommand(cfg.IPv4, cfg.Gateway, "busybox")
	return func(ctx context.Context, p *shell.Proc) int {
		pos := 0
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case (arg == "-f" || arg == "-m" || arg == "-q" || arg == "-p" ||
				arg == "-t" || arg == "-w" || arg == "-s" || arg == "-i") && i+1 < len(p.Args):
				i++
			case strings.HasPrefix(arg, "-"):
			default:
				pos++
			}
		}
		if pos == 0 || pos > 2 {
			prog := path.Base(p.Args[0])
			if prog == "" || prog == "." || prog == "/" {
				prog = "traceroute"
			}
			p.Errorf(
				"BusyBox v%s (%s) multi-call binary.\n\n"+
					"Usage: %s [-FIlnrv] [-f 1ST_TTL] [-m MAXTTL] [-q PROBES] [-p PORT] "+
					"[-t TOS] [-w WAIT_SEC] [-s SRC_IP] [-i IFACE] HOST [BYTES]",
				cfg.Version, cfg.BuildDate, prog)
			return 1
		}
		return base(ctx, p)
	}
}
