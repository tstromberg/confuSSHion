package debianriscv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showI, showO bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			proc.Errorf("uname: extra operand '%s'\nTry 'uname --help' for more information.", arg)
			return 1
		}
		if strings.HasPrefix(arg, "--") {
			anyFlag = true
			switch arg {
			case "--all":
				showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
			case "--kernel-name":
				showS = true
			case "--nodename":
				showN = true
			case "--kernel-release":
				showR = true
			case "--kernel-version":
				showV = true
			case "--machine":
				showM = true
			case "--processor":
				showP = true
			case "--hardware-platform":
				showI = true
			case "--operating-system":
				showO = true
			case "--help":
				proc.Printf("Usage: uname [OPTION]...\nPrint certain system information.  With no OPTION, same as -s.\n")
				return 0
			case "--version":
				proc.Printf("uname (GNU coreutils) 9.7\n")
				return 0
			default:
				proc.Errorf("uname: unrecognized option '%s'\nTry 'uname --help' for more information.", arg)
				return 1
			}
			continue
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'a':
				showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm':
				showM = true
			case 'p':
				showP = true
			case 'i':
				showI = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", arg[i])
				return 1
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
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, kernelRelease)
	}
	if showV {
		out = append(out, kernelVersion)
	}
	if showM {
		out = append(out, e.Hardware.Arch)
	}
	if showP {
		out = append(out, "unknown")
	}
	if showI {
		out = append(out, "unknown")
	}
	if showO {
		out = append(out, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdArch(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Hardware.Arch)
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-f", "--fqdn", "--long":
			p.Printf("%s\n", e.FQDN())
			return 0
		case "-d", "--domain":
			p.Printf("%s\n", e.Config.Domain)
			return 0
		case "-I", "--all-ip-addresses", "-i", "--ip-address":
			p.Printf("%s\n", e.Config.IPv4)
			return 0
		default:
		}
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func (e *Env) cmdHostid(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Hardware.HostID)
	return 0
}

func (e *Env) cmdNproc(_ context.Context, p *shell.Proc) int {
	p.Printf("%d\n", e.Hardware.Cores)
	return 0
}

// CheckTopTTY enforces Linux procps-ng top's TTY requirement when -b/--batch
// is not supplied, returning false after writing the authentic error message.
func CheckTopTTY(p *shell.Proc) bool {
	for _, arg := range p.Args[1:] {
		if arg == "--batch" || (len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.ContainsRune(arg[1:], 'b')) {
			return true
		}
	}
	if p.Terminal() {
		return true
	}
	if strings.TrimSpace(p.Env["TERM"]) == "" {
		p.Errorf("TERM environment variable not set.")
	} else {
		p.Errorf("top: failed tty get")
	}
	return false
}

// PrintLscpu prints util-linux lscpu output: indented tree on a TTY, flat
// key-value columns when piped or redirected.
func PrintLscpu(p *shell.Proc, lines []string) {
	if p.Terminal() {
		for _, l := range lines {
			p.Printf("%s\n", l)
		}
		return
	}
	for _, l := range lines {
		trimmed := strings.TrimLeft(l, " ")
		if key, val, ok := strings.Cut(trimmed, ":"); ok && val != "" {
			p.Printf("%-26s%s\n", key+":", strings.TrimLeft(val, " "))
		} else {
			p.Printf("%s\n", trimmed)
		}
	}
}

func (e *Env) cmdLscpu(_ context.Context, p *shell.Proc) int {
	PrintLscpu(p, []string{
		fmt.Sprintf("Architecture:            %s", e.Hardware.Arch),
		"  Byte Order:            Little Endian",
		fmt.Sprintf("CPU(s):                  %d", e.Hardware.Cores),
		fmt.Sprintf("  On-line CPU(s) list:   0-%d", e.Hardware.Cores-1),
		"Vendor ID:               0x489",
		fmt.Sprintf("  Model name:            %s", e.Hardware.CPUModel),
		"    Thread(s) per core:  1",
		fmt.Sprintf("    Core(s) per socket:  %d", e.Hardware.Cores),
		"    Socket(s):           1",
		fmt.Sprintf("    CPU max MHz:         %d.0000", e.Hardware.ClockMHz),
		"    CPU min MHz:         375.0000",
		fmt.Sprintf("  ISA:                   %s", e.Hardware.ISA),
		fmt.Sprintf("  MMU:                   %s", e.Hardware.MMU),
		"Caches (sum of all):",
		"  L1d:                   128 KiB (4 instances)",
		"  L1i:                   128 KiB (4 instances)",
		"  L2:                    2 MiB (1 instance)",
	})
	return 0
}

func (*Env) cmdLsblk(_ context.Context, p *shell.Proc) int {
	return RunLsblk(p, defaultDisks())
}

func (*Env) cmdFdisk(_ context.Context, p *shell.Proc) int {
	return RunFdisk(p, defaultDisks())
}

func (*Env) cmdBlkid(_ context.Context, p *shell.Proc) int {
	return RunBlkid(p, defaultDisks())
}

func (e *Env) cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return RunFindmnt(p, e.Mounts)
}

func (*Env) cmdSwapon(_ context.Context, p *shell.Proc) int {
	return RunSwapon(p)
}

func (*Env) cmdLsusb(_ context.Context, p *shell.Proc) int {
	return RunLsusb(p, defaultUSB())
}

func (e *Env) cmdFree(_ context.Context, p *shell.Proc) int {
	human := false
	div := 1
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-h", "--human":
			human = true
		case "-m", "--mebi":
			div = 1024
		case "-g", "--gibi":
			div = 1024 * 1024
		default:
		}
	}
	if human {
		p.Printf("               total        used        free      shared  buff/cache   available\n")
		p.Printf("Mem:           7.7Gi       1.0Gi       4.7Gi       1.4Mi       2.0Gi       6.5Gi\n")
		p.Printf("Swap:          2.0Gi          0B       2.0Gi\n")
		return 0
	}
	tot := e.Hardware.MemoryKB / div
	used := 1060440 / div
	free := 4921340 / div
	shared := 1428 / div
	cache := 2076632 / div
	avail := 6814200 / div
	swapTot := 2097148 / div
	p.Printf("               total        used        free      shared  buff/cache   available\n")
	p.Printf("Mem:     %11d %11d %11d %11d %11d %11d\n", tot, used, free, shared, cache, avail)
	p.Printf("Swap:    %11d %11d %11d\n", swapTot, 0, swapTot)
	return 0
}

func (*Env) cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	p.Printf(" 1  0      0 4921340 184220 1892412    0    0     2     8   42   89  1  1 98  0  0  0\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	dur := max(now.Sub(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	for _, arg := range p.Args[1:] {
		if arg == "-p" || arg == "--pretty" {
			p.Printf("%s\n", formatPrettyUptime(dur))
			return 0
		}
		if arg == "-s" || arg == "--since" {
			p.Printf("%s\n", e.BootTime.Format("2006-01-02 15:04:05"))
			return 0
		}
	}
	p.Printf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.08, 0.12, 0.09\n",
		now.Format("15:04:05"), days, hours, mins)
	return 0
}

func formatPrettyUptime(dur time.Duration) string {
	dur = max(dur, time.Minute)
	totalDays := int(dur / (24 * time.Hour))
	weeks := totalDays / 7
	days := totalDays % 7
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	var parts []string
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	if weeks > 0 {
		parts = append(parts, plural(weeks, "week"))
	}
	if days > 0 {
		parts = append(parts, plural(days, "day"))
	}
	if hours > 0 {
		parts = append(parts, plural(hours, "hour"))
	}
	if mins > 0 || len(parts) == 0 {
		parts = append(parts, plural(mins, "minute"))
	}
	return "up " + strings.Join(parts, ", ")
}

func (e *Env) cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	for _, line := range e.dmesgLines() {
		p.Printf("%s\n", line)
	}
	return 0
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	aux := false
	full := false
	for _, arg := range p.Args[1:] {
		clean := strings.TrimPrefix(arg, "-")
		if strings.Contains(clean, "u") {
			aux = true
		}
		if strings.Contains(clean, "f") {
			full = true
		}
	}
	procs := e.allProcesses(p)
	if aux {
		p.Printf("%-10s %5s %4s %4s %7s %6s %-8s %-4s %-6s %5s %s\n",
			"USER", "PID", "%CPU", "%MEM", "VSZ", "RSS", "TTY", "STAT", "START", "TIME", "COMMAND")
		for i := range procs {
			pr := &procs[i]
			memPct := float64(pr.RSSKB) * 100.0 / float64(e.Hardware.MemoryKB)
			p.Printf("%-10s %5d %4.1f %4.1f %7d %6d %-8s %-4s %-6s %2d:%02d %s\n",
				pr.User, pr.PID, 0.0, memPct, pr.VSZKB, pr.RSSKB, pr.TTY, pr.Stat,
				pr.Start.Format("Jan02"), int(pr.CPUTime/time.Minute), int((pr.CPUTime%time.Minute)/time.Second), pr.Args)
		}
		return 0
	}
	if full {
		p.Printf("%-10s %5s %5s %2s %-6s %-8s %8s %s\n", "UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD")
		for i := range procs {
			pr := &procs[i]
			p.Printf("%-10s %5d %5d %2d %-6s %-8s %02d:%02d:%02d %s\n",
				pr.User, pr.PID, pr.PPID, 0, pr.Start.Format("Jan02"), pr.TTY,
				int(pr.CPUTime/time.Hour), int((pr.CPUTime%time.Hour)/time.Minute), int((pr.CPUTime%time.Minute)/time.Second), pr.Args)
		}
		return 0
	}
	p.Printf("    PID TTY          TIME CMD\n")
	p.Printf("%7d pts/0    00:00:00 bash\n", p.Sh.PID)
	p.Printf("%7d pts/0    00:00:00 ps\n", p.PID)
	return 0
}

func (e *Env) allProcesses(p *shell.Proc) []Process {
	now := time.Now().UTC()
	out := slices.Clone(e.Processes)
	seenPID := make(map[int]bool, len(out)+8)
	for i := range out {
		seenPID[out[i].PID] = true
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		if seenPID[vp.PID] {
			continue
		}
		seenPID[vp.PID] = true
		start := time.Unix(vp.Started, 0).UTC()
		tty := "?"
		if vp.Unit == "" {
			tty = "pts/0"
		}
		out = append(out, Process{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: tty, Stat: "Ssl", Start: start,
			VSZKB: 32768, RSSKB: 12480, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	for _, job := range p.Sh.Jobs() {
		if seenPID[job.PID] {
			continue
		}
		seenPID[job.PID] = true
		out = append(out, Process{
			PID: job.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: "pts/0", Stat: "S", Start: job.Start,
			VSZKB: 16384, RSSKB: 6144, Cmd: shell.ExtractCmdName(job.Cmd), Args: job.Cmd,
		})
	}
	out = append(out,
		Process{
			PID: p.Sh.PID, PPID: 446, User: p.Sh.FS.User, TTY: "pts/0", Stat: "Ss", Start: now,
			VSZKB: 8420, RSSKB: 4120, Cmd: "bash", Args: "-bash",
		},
		Process{
			PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: "pts/0", Stat: "R+", Start: now,
			VSZKB: 7210, RSSKB: 3180, Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
		},
	)
	return out
}

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	if !CheckTopTTY(p) {
		return 1
	}
	now := time.Now().UTC()
	dur := max(now.Sub(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	procs := e.allProcesses(p)
	p.Printf("top - %s up %d days,  1 user,  load average: 0.08, 0.12, 0.09\n", now.Format("15:04:05"), days)
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(procs), len(procs)-1)
	p.Printf("%%Cpu(s):  0.8 us,  0.4 sy,  0.0 ni, 98.8 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :   7869.5 total,   4806.0 free,   1035.6 used,   2027.9 buff/cache\n")
	p.Printf("MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.   6654.5 avail Mem\n\n")
	p.Printf("    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n")
	for i := range procs {
		pr := &procs[i]
		memPct := float64(pr.RSSKB) * 100.0 / float64(e.Hardware.MemoryKB)
		p.Printf("%7d %-9s 20   0 %7d %6d %6d %s   0.0  %4.1f   0:%05.2f %s\n",
			pr.PID, pr.User, pr.VSZKB, pr.RSSKB, pr.RSSKB/2, pr.Stat[:1], memPct, pr.CPUTime.Seconds(), pr.Cmd)
	}
	return 0
}

func (e *Env) cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	raw := e.allProcesses(p)
	procs := make([]solaris11.ProcessInfo, len(raw))
	for i := range raw {
		procs[i] = solaris11.ProcessInfo{
			PID:  raw[i].PID,
			Cmd:  raw[i].Cmd,
			Args: raw[i].Args,
		}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func cmdSystemdDetectVirt(_ context.Context, p *shell.Proc) int {
	quiet := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-q", "--quiet":
			quiet = true
		case "--list":
			p.Printf("qemu\nkvm\namazon\nzvm\nvmware\nmicrosoft\noracle\npowervm\nxen\nbochs\numl\nparallels\nbhyve\nqnx\nacrn\n" +
				"apple\nsre\ngoogle\nfirecracker\n" +
				"systemd-nspawn\nlxc-libvirt\nlxc\nopenvz\ndocker\npodman\nrkt\nwsl\nproot\npouch\n")
			return 0
		default:
		}
	}
	if !quiet {
		p.Printf("none\n")
	}
	return 1
}

// cmdChroot implements GNU chroot(8). The persona has one filesystem, so
// the command runs in it as is: chrooting into the host's root through a
// container's bind mount, the common escape, lands where it would.
func cmdChroot(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		stop := args[0] == "--"
		args = args[1:]
		if stop {
			break
		}
	}
	if len(args) == 0 {
		p.Errorf("chroot: missing operand\nTry 'chroot --help' for more information.")
		return 125
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("chroot: cannot change root directory to '%s': Operation not permitted", args[0])
		return 125
	}
	n, err := p.Sh.FS.Stat(p.Abs(args[0]))
	switch {
	case err != nil:
		p.Errorf("chroot: cannot change root directory to '%s': No such file or directory", args[0])
		return 125
	case !n.Mode.IsDir():
		p.Errorf("chroot: cannot change root directory to '%s': Not a directory", args[0])
		return 125
	case len(args) == 1:
		return 0 // an interactive shell, with no input to read
	default:
	}
	quoted := make([]string, len(args)-1)
	for i, a := range args[1:] {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	sub := shell.New(p.Sh.FS, p.PID, "/", p.Env)
	sub.Cmds, sub.Unknown, sub.OnUnsupported = p.Sh.Cmds, p.Sh.Unknown, p.Sh.OnUnsupported
	sub.Stdin, sub.Stdout, sub.Stderr = p.Stdin, p.Stdout, p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func cmdChattr(_ context.Context, p *shell.Proc) int {
	force := false
	settingRestricted := false
	var targets []string
	endOpts := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && (arg[0] == '-' || arg[0] == '+' || arg[0] == '=') {
			if (arg == "-v" || arg == "-p") && i+1 < len(p.Args) {
				i++
				continue
			}
			if arg == "-f" {
				force = true
				continue
			}
			if (arg[0] == '+' || arg[0] == '=') && strings.ContainsAny(arg[1:], "ia") {
				settingRestricted = true
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		p.Errorf("Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuF] [-v version] files...")
		return 1
	}
	status := 0
	for _, target := range targets {
		if _, err := p.Sh.FS.Stat(p.Abs(target)); err != nil {
			if !force {
				p.Errorf("chattr: No such file or directory while trying to stat %s", target)
				status = 1
			}
			continue
		}
		if settingRestricted && p.Sh.FS.User != "root" {
			if !force {
				p.Errorf("chattr: Operation not permitted while setting flags on %s", target)
				status = 1
			}
		}
	}
	return status
}

func cmdLsattr(_ context.Context, p *shell.Proc) int {
	var targets []string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		names, err := p.Sh.FS.ReadDir(p.Sh.Dir)
		if err != nil {
			return 1
		}
		for _, n := range names {
			if !strings.HasPrefix(n, ".") {
				targets = append(targets, n)
			}
		}
	}
	status := 0
	for _, target := range targets {
		if _, err := p.Sh.FS.Stat(p.Abs(target)); err != nil {
			p.Errorf("lsattr: No such file or directory while trying to stat %s", target)
			status = 1
			continue
		}
		p.Printf("--------------e------- %s\n", target)
	}
	return status
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s (%s)\n",
		p.Sh.FS.User, time.Now().UTC().Format("2006-01-02 15:04"), env.SubnetJumpIP(e.Config.IPv4, "10.24.6.2"))
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	days := int(max(now.Sub(e.BootTime), time.Minute) / (24 * time.Hour))
	p.Printf(" %s up %d days,  1 user,  load average: 0.08, 0.12, 0.09\n", now.Format("15:04:05"), days)
	p.Printf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n")
	p.Printf("%-8s pts/0    %-16s %s    0.00s  0.04s  0.00s w\n",
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.24.6.2"), now.Format("15:04"))
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	t1 := time.Now().UTC().Add(-27 * time.Hour)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.24.6.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jumpIP, time.Now().UTC().Format("Mon Jan _2 15:04"))
	p.Printf("%-8s pts/0        %-16s %s - %s  (00:18)\n", "ops", jumpIP, t1.Format("Mon Jan _2 15:04"), t1.Add(18*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\n", kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"))
	p.Printf("wtmp begins %s\n", e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		u, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: u.Name, Group: u.Group, UID: u.UID, GID: u.GID}
	})
}

func (e *Env) cmdDf(_ context.Context, p *shell.Proc) int {
	return RunDf(p, e.Mounts)
}

func (e *Env) cmdMount(_ context.Context, p *shell.Proc) int {
	return RunMount(p, e.Mounts)
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	sub := "addr"
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		sub = arg
		break
	}
	switch {
	case strings.HasPrefix(sub, "r"): // route
		p.Printf("default via %s dev end0 proto dhcp src %s metric 100\n", e.Config.Gateway, e.Config.IPv4)
		p.Printf("10.24.6.0/24 dev end0 proto kernel scope link src %s metric 100\n", e.Config.IPv4)
	case strings.HasPrefix(sub, "n"): // neigh
		p.Printf("%s dev end0 lladdr 52:54:00:1a:2b:3c REACHABLE\n", e.Config.Gateway)
	case strings.HasPrefix(sub, "l"): // link
		for i, iface := range e.Interfaces {
			p.Printf("%d: %s: <%s> mtu %d qdisc mq state %s mode DEFAULT group default qlen 1000\n",
				i+1, iface.Name, iface.Flags, iface.MTU, iface.State)
			kind := "link/ether"
			if iface.Name == "lo" {
				kind = "link/loopback"
			}
			p.Printf("    %s %s brd ff:ff:ff:ff:ff:ff\n", kind, iface.MAC)
		}
	default: // addr
		for i, iface := range e.Interfaces {
			p.Printf("%d: %s: <%s> mtu %d qdisc mq state %s group default qlen 1000\n",
				i+1, iface.Name, iface.Flags, iface.MTU, iface.State)
			kind := "link/ether"
			if iface.Name == "lo" {
				kind = "link/loopback"
			}
			p.Printf("    %s %s brd ff:ff:ff:ff:ff:ff\n", kind, iface.MAC)
			p.Printf("    inet %s/%d scope global %s\n", iface.IPv4, iface.CIDR, iface.Name)
			p.Printf("       valid_lft forever preferred_lft forever\n")
			if iface.IPv6 != "" {
				p.Printf("    inet6 %s scope link\n", iface.IPv6)
				p.Printf("       valid_lft forever preferred_lft forever\n")
			}
		}
	}
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n")
	p.Printf("udp   UNCONN 0      0      127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=344,fd=14))\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=446,fd=3))\n")
	p.Printf("tcp   LISTEN 0      128    127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=344,fd=15))\n")
	socks := e.webSockets()
	for i := range socks {
		p.Printf("%s", socks[i].SSLine())
	}
	p.Printf("tcp   LISTEN 0      128    [::]:22             [::]:*            users:((\"sshd\",pid=446,fd=4))\n")
	p.Printf("tcp   ESTAB  0      0      %s:22      10.24.6.2:51942   users:((\"sshd\",pid=1108,fd=4))\n", e.Config.IPv4)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || !strings.Contains(arg, "r") {
			continue
		}
		p.Printf("Kernel IP routing table\n")
		p.Printf("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
		p.Printf("0.0.0.0         %-15s 0.0.0.0         UG        0 0          0 end0\n", e.Config.Gateway)
		p.Printf("10.24.6.0       0.0.0.0         255.255.255.0   U         0 0          0 end0\n")
		return 0
	}
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      446/sshd: /usr/sbin\n")
	p.Printf("tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN      344/systemd-resolve\n")
	socks := e.webSockets()
	for i := range socks {
		p.Printf("%s", socks[i].NetstatLine())
	}
	p.Printf("tcp        0      0 %-23s 10.24.6.2:51942         ESTABLISHED 1108/sshd\n", e.Config.IPv4+":22")
	p.Printf("tcp6       0      0 :::22                   :::*                    LISTEN      446/sshd: /usr/sbin\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	for _, iface := range e.Interfaces {
		p.Printf("%s: flags=4163<%s>  mtu %d\n", iface.Name, iface.Flags, iface.MTU)
		p.Printf("        inet %s  netmask %s\n", iface.IPv4, e.Config.Netmask)
		if iface.IPv6 != "" {
			p.Printf("        inet6 %s  prefixlen 64  scopeid 0x20<link>\n", strings.Split(iface.IPv6, "/")[0])
		}
		if iface.Name != "lo" {
			p.Printf("        ether %s  txqueuelen 1000  (Ethernet)\n", iface.MAC)
		}
		p.Printf("        RX packets 3841920  bytes 4829140212 (4.4 GiB)\n")
		p.Printf("        TX packets 2184910  bytes 1924812044 (1.7 GiB)\n\n")
	}
	return 0
}

func (e *Env) cmdSystemctl(_ context.Context, proc *shell.Proc) int {
	nowFlag := false
	var pos []string
	for _, arg := range proc.Args[1:] {
		if arg == "--now" {
			nowFlag = true
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			pos = append(pos, arg)
		}
	}
	if len(pos) == 0 || pos[0] == "list-units" {
		proc.Printf("  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION\n")
		count := 0
		for _, u := range e.Units {
			proc.Printf("  %-27s %-6s %-6s %-7s %s\n", u.Name, u.Load, u.Active, u.Sub, u.Description)
			count++
		}
		for _, vp := range shell.ListProcs(proc.Sh.FS) {
			if vp.Unit == "" {
				continue
			}
			desc, _ := proc.Sh.FS.Meta("systemctl:desc:" + vp.Unit)
			if desc == "" {
				desc = vp.Cmd
			}
			proc.Printf("  %-27s %-6s %-6s %-7s %s\n", vp.Unit, "loaded", "active", "running", desc)
			count++
		}
		proc.Printf("\n%d loaded units listed.\n", count)
		return 0
	}
	switch pos[0] {
	case "status":
		return e.systemctlStatus(proc, pos[1:])
	case "is-active":
		return e.systemctlIsActive(proc, pos[1:])
	case "daemon-reload":
		if proc.Sh.FS.User != "root" {
			proc.Errorf("Failed to daemon-reload: Interactive authentication required.")
			return 1
		}
		return 0
	case "enable", "disable", "start", "stop", "restart", "reload":
		return systemctlMutate(proc, pos[0], pos[1:], nowFlag)
	default:
		if proc.Sh.FS.User != "root" {
			proc.Errorf("Failed to %s: Interactive authentication required.", pos[0])
			return 1
		}
		return 0
	}
}

func normalizeSystemdUnit(name string) string {
	if !strings.Contains(name, ".") {
		return name + ".service"
	}
	return name
}

func (e *Env) systemctlStatus(proc *shell.Proc, targets []string) int {
	if len(targets) == 0 {
		proc.Printf("● %s\n    State: running\n     Units: %d loaded\n", e.Config.Hostname, len(e.Units))
		return 0
	}
	target := normalizeSystemdUnit(targets[0])
	for _, u := range e.Units {
		if u.Name != target {
			continue
		}
		proc.Printf("● %s - %s\n", u.Name, u.Description)
		proc.Printf("     Loaded: loaded (/usr/lib/systemd/system/%s; enabled; preset: enabled)\n", u.Name)
		proc.Printf("     Active: active (%s) since %s UTC\n", u.Sub, u.Since.Format("Mon 2006-01-02 15:04:05"))
		if u.MainPID > 0 {
			proc.Printf("   Main PID: %d\n", u.MainPID)
		}
		return 0
	}
	_, etcErr := proc.Sh.FS.Stat("/etc/systemd/system/" + target)
	_, libErr := proc.Sh.FS.Stat("/usr/lib/systemd/system/" + target)
	if etcErr == nil || libErr == nil {
		state, _ := proc.Sh.FS.Meta("systemctl:active:" + target)
		enabled := "disabled"
		if en, ok := proc.Sh.FS.Meta("systemctl:enabled:" + target); ok && en == "1" {
			enabled = "enabled"
		}
		desc, _ := proc.Sh.FS.Meta("systemctl:desc:" + target)
		if desc != "" {
			proc.Printf("● %s - %s\n", target, desc)
		} else {
			proc.Printf("● %s\n", target)
		}
		proc.Printf("     Loaded: loaded (/etc/systemd/system/%s; %s; preset: enabled)\n", target, enabled)
		if state == "active" {
			proc.Printf("     Active: active (running)\n")
			for _, vp := range shell.ListProcs(proc.Sh.FS) {
				if vp.Unit == target {
					proc.Printf("   Main PID: %d (%s)\n", vp.PID, vp.Cmd)
					break
				}
			}
			return 0
		}
		proc.Printf("     Active: inactive (dead)\n")
		return 3
	}
	proc.Errorf("Unit %s could not be found.", target)
	return 4
}

func (e *Env) systemctlIsActive(proc *shell.Proc, targets []string) int {
	if len(targets) == 0 {
		return 3
	}
	target := normalizeSystemdUnit(targets[0])
	for _, u := range e.Units {
		if u.Name == target {
			proc.Printf("%s\n", u.Active)
			return 0
		}
	}
	if state, ok := proc.Sh.FS.Meta("systemctl:active:" + target); ok && state == "active" {
		proc.Printf("active\n")
		return 0
	}
	proc.Printf("inactive\n")
	return 3
}

func startSystemdUnitProc(proc *shell.Proc, unit string) {
	raw, err := proc.Sh.FS.ReadFile("/etc/systemd/system/" + unit)
	if err != nil {
		raw, _ = proc.Sh.FS.ReadFile("/usr/lib/systemd/system/" + unit) //nolint:errcheck // best-effort unit lookup
	}
	unitUser := "root"
	execStart := strings.TrimSuffix(unit, ".service")
	desc := ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ExecStart="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
			val = strings.TrimLeft(val, "-@+!:")
			if val != "" {
				execStart = val
			}
		case strings.HasPrefix(line, "User="):
			if val := strings.TrimSpace(strings.TrimPrefix(line, "User=")); val != "" {
				unitUser = val
			}
		case strings.HasPrefix(line, "Description="):
			desc = strings.TrimSpace(strings.TrimPrefix(line, "Description="))
		default:
		}
	}
	if desc != "" {
		proc.Sh.FS.SetMeta("systemctl:desc:"+unit, desc)
	}
	proc.Sh.FS.SetMeta("systemctl:active:"+unit, "active")
	cmdName := shell.ExtractCmdName(execStart)
	if cmdName == "" {
		cmdName = strings.TrimSuffix(unit, ".service")
	}
	shell.RegisterProc(proc.Sh.FS, shell.VirtualProc{
		PPID: 1,
		User: unitUser,
		Cmd:  cmdName,
		Args: execStart,
		Unit: unit,
	})
}

func systemctlMutate(proc *shell.Proc, action string, targets []string, nowFlag bool) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("Failed to %s: Interactive authentication required.", action)
		return 1
	}
	for _, name := range targets {
		unit := normalizeSystemdUnit(name)
		switch action {
		case "enable":
			proc.Sh.FS.SetMeta("systemctl:enabled:"+unit, "1")
			proc.Printf("Created symlink /etc/systemd/system/multi-user.target.wants/%s → /etc/systemd/system/%s.\n", unit, unit)
			if nowFlag {
				startSystemdUnitProc(proc, unit)
			}
		case "disable":
			proc.Sh.FS.SetMeta("systemctl:enabled:"+unit, "0")
			if nowFlag {
				proc.Sh.FS.SetMeta("systemctl:active:"+unit, "inactive")
				shell.StopUnitProc(proc.Sh.FS, unit)
			}
		case "start", "restart", "reload":
			startSystemdUnitProc(proc, unit)
		case "stop":
			proc.Sh.FS.SetMeta("systemctl:active:"+unit, "inactive")
			shell.StopUnitProc(proc.Sh.FS, unit)
		default:
		}
	}
	return 0
}

func (e *Env) cmdDpkg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--print-architecture") {
		p.Printf("%s\n", e.Hardware.Arch)
		return 0
	}
	raw, err := p.Sh.FS.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
		p.Printf("+++-==============================-==============================-============-=========================================\n")
		p.Printf("ii  base-files                     13.8+deb13u8                   riscv64      Debian base system miscellaneous files\n")
		p.Printf("ii  bash                           5.2.37-2+b10                   riscv64      GNU Bourne Again SHell\n")
		p.Printf("ii  coreutils                      9.7-3                          riscv64      GNU core utilities\n")
		return 0
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n")
	p.Printf("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
	p.Printf("+++-==============================-==============================-============-=========================================\n")
	for stanza := range strings.SplitSeq(string(raw), "\n\n") {
		var pkg, ver, arch, desc string
		for line := range strings.Lines(stanza) {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(line, "Package: "):
				pkg = strings.TrimPrefix(line, "Package: ")
			case strings.HasPrefix(line, "Version: "):
				ver = strings.TrimPrefix(line, "Version: ")
			case strings.HasPrefix(line, "Architecture: "):
				arch = strings.TrimPrefix(line, "Architecture: ")
			case strings.HasPrefix(line, "Description: "):
				desc = strings.TrimPrefix(line, "Description: ")
			default:
			}
		}
		if pkg != "" {
			p.Printf("ii  %-30s %-30s %-12s %s\n", pkg, ver, arch, desc)
		}
	}
	return 0
}

func (*Env) cmdApt(_ context.Context, p *shell.Proc) int {
	sub := ""
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			sub = arg
			break
		}
	}
	switch sub {
	case "update":
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)")
			return 100
		}
		p.Printf("Hit:1 http://deb.debian.org/debian trixie InRelease\n")
		p.Printf("Hit:2 http://deb.debian.org/debian trixie-updates InRelease\n")
		p.Printf("Hit:3 http://deb.debian.org/debian-security trixie-security InRelease\n")
		p.Printf("All packages are up to date.\n")
		return 0
	case "install", "upgrade", "dist-upgrade", "remove":
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)")
			return 100
		}
		p.Printf("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
		p.Errorf("E: Unable to locate package or temporary failure resolving 'deb.debian.org'")
		return 100
	default:
		p.Printf("apt 3.0.4 (riscv64)\nUsage: apt [options] command\n")
		return 0
	}
}

func (*Env) cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: password updated successfully")
}

func (*Env) cmdChpasswd(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("chpasswd: Permission denied.")
		return 1
	}
	encrypted := false
	for _, arg := range proc.Args[1:] {
		if arg == "-e" || arg == "--encrypted" {
			encrypted = true
		}
	}
	if proc.Stdin != nil {
		raw, _ := io.ReadAll(io.LimitReader(proc.Stdin, 64<<10)) //nolint:errcheck // best-effort stdin read
		if !encrypted {
			for line := range strings.SplitSeq(string(raw), "\n") {
				line = strings.TrimSuffix(line, "\r")
				if line == "" {
					continue
				}
				user, pass, ok := strings.Cut(line, ":")
				if ok && user != "" && pass != "" {
					proc.Sh.FS.NotifyPasswordChange(user, pass)
				}
			}
		}
	}
	return 0
}

func (*Env) cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("su: Authentication failure")
	return 1
}

func (*Env) cmdSudo(ctx context.Context, p *shell.Proc) int {
	return solaris11.RunSudo(ctx, p, "sudo")
}

func (*Env) cmdPower(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("%s: Operation not permitted", path.Base(p.Args[0]))
		return 1
	}
	p.Sh.Exited = true
	p.Printf("Broadcast message from %s on pts/0:\nThe system is going down for reboot NOW!\n", p.Sh.FS.User)
	return 0
}

type lsItem struct {
	name  string
	node  vfs.Node
	links int
}

type lsOpts struct {
	showAll    bool
	almostAll  bool
	longFmt    bool
	human      bool
	dirOnly    bool
	reverse    bool
	byTime     bool
	bySize     bool
	classify   bool
	onePerLine bool
	columns    bool
}

func parseLsArgs(args []string) (opts lsOpts, targets []string) {
	endOpts := false
	for _, arg := range args {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch arg {
			case "--all":
				opts.showAll = true
			case "--almost-all":
				opts.almostAll = true
			case "--human-readable":
				opts.human = true
			case "--directory":
				opts.dirOnly = true
			case "--reverse":
				opts.reverse = true
			case "--classify":
				opts.classify = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'a':
					opts.showAll = true
				case 'A':
					opts.almostAll = true
				case 'l':
					opts.longFmt = true
					opts.onePerLine = false
					opts.columns = false
				case '1':
					opts.onePerLine = true
					opts.longFmt = false
					opts.columns = false
				case 'C':
					opts.columns = true
					opts.longFmt = false
					opts.onePerLine = false
				case 'h':
					opts.human = true
				case 'd':
					opts.dirOnly = true
				case 'r':
					opts.reverse = true
				case 't':
					opts.byTime = true
				case 'S':
					opts.bySize = true
				case 'F':
					opts.classify = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	return opts, targets
}

func sortLsItems(items []lsItem, opts lsOpts) {
	slices.SortFunc(items, func(a, b lsItem) int {
		var cmp int
		switch {
		case opts.byTime:
			if a.node.MTime.After(b.node.MTime) {
				cmp = -1
			} else if a.node.MTime.Before(b.node.MTime) {
				cmp = 1
			}
		case opts.bySize:
			if a.node.Size > b.node.Size {
				cmp = -1
			} else if a.node.Size < b.node.Size {
				cmp = 1
			}
		default:
		}
		if cmp == 0 {
			cmp = strings.Compare(a.name, b.name)
		}
		if opts.reverse {
			return -cmp
		}
		return cmp
	})
}

func (*Env) cmdLs(_ context.Context, p *shell.Proc) int {
	opts, targets := parseLsArgs(p.Args[1:])
	status := 0
	var fileItems []lsItem
	var dirTargets []string
	for _, tgt := range targets {
		abs := p.Abs(tgt)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			p.Errorf("ls: cannot access '%s': %s", tgt, vfsErrText(err))
			status = 2
			continue
		}
		if node.Mode&fs.ModeSymlink != 0 && !opts.dirOnly && !opts.longFmt {
			if targetNode, sErr := p.Sh.FS.Stat(abs); sErr == nil && targetNode.Mode.IsDir() {
				node = targetNode
			}
		}
		if node.Mode.IsDir() && !opts.dirOnly {
			dirTargets = append(dirTargets, tgt)
		} else {
			fileItems = append(fileItems, lsItem{name: tgt, node: node, links: lsLinkCount(p.Sh.FS, abs, node)})
		}
	}

	if len(fileItems) > 0 {
		sortLsItems(fileItems, opts)
		printLsBatch(p, fileItems, opts)
		if len(dirTargets) > 0 {
			p.Printf("\n")
		}
	}

	for i, tgt := range dirTargets {
		if len(targets) > 1 {
			if i > 0 {
				p.Printf("\n")
			}
			p.Printf("%s:\n", tgt)
		}
		if listLsDir(p, tgt, opts) != 0 {
			status = 2
		}
	}
	return status
}

func listLsDir(p *shell.Proc, tgt string, opts lsOpts) int {
	abs := p.Abs(tgt)
	names, err := p.Sh.FS.ReadDir(abs)
	if err != nil {
		p.Errorf("ls: cannot open directory '%s': %s", tgt, vfsErrText(err))
		return 2
	}
	var items []lsItem
	if opts.showAll {
		if dot, dErr := p.Sh.FS.Stat(abs); dErr == nil {
			items = append(items, lsItem{name: ".", node: dot, links: lsLinkCount(p.Sh.FS, abs, dot)})
		}
		parent := path.Dir(abs)
		if dotdot, dErr := p.Sh.FS.Stat(parent); dErr == nil {
			items = append(items, lsItem{name: "..", node: dotdot, links: lsLinkCount(p.Sh.FS, parent, dotdot)})
		}
	}
	for _, name := range names {
		if !opts.showAll && !opts.almostAll && strings.HasPrefix(name, ".") {
			continue
		}
		childPath := path.Join(abs, name)
		child, cErr := p.Sh.FS.Lstat(childPath)
		if cErr != nil {
			continue
		}
		items = append(items, lsItem{name: name, node: child, links: lsLinkCount(p.Sh.FS, childPath, child)})
	}
	sortLsItems(items, opts)
	if opts.longFmt {
		var totalKB int64
		for j := range items {
			n := items[j].node
			if n.Mode&fs.ModeSymlink != 0 || n.Mode&fs.ModeDevice != 0 || n.Size <= 0 {
				continue
			}
			totalKB += ((n.Size + 4095) / 4096) * 4
		}
		p.Printf("total %d\n", totalKB)
	}
	printLsBatch(p, items, opts)
	return 0
}

func lsLinkCount(fsys *vfs.FS, abs string, node vfs.Node) int {
	if !node.Mode.IsDir() {
		return 1
	}
	links := 2
	names, err := fsys.ReadDir(abs)
	if err != nil {
		return links
	}
	for _, name := range names {
		if child, cErr := fsys.Lstat(path.Join(abs, name)); cErr == nil && child.Mode.IsDir() {
			links++
		}
	}
	return links
}

func lsTermWidth(p *shell.Proc) int {
	if raw := p.Env["COLUMNS"]; raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	if p.Sh != nil && p.Sh.Cols > 0 {
		return p.Sh.Cols
	}
	return 80
}

func printLsColumns(p *shell.Proc, names []string, width int) {
	n := len(names)
	if n == 0 {
		return
	}
	const gutter = 2
	bestRows := n
	var bestWidths []int
	for rows := 1; rows <= n; rows++ {
		cols := (n + rows - 1) / rows
		widths := make([]int, cols)
		total := 0
		for c := range cols {
			maxW := 0
			for r := range rows {
				idx := c*rows + r
				if idx >= n {
					break
				}
				if l := len(names[idx]); l > maxW {
					maxW = l
				}
			}
			widths[c] = maxW
			total += maxW
		}
		if cols > 1 {
			total += (cols - 1) * gutter
		}
		if total <= width {
			bestRows = rows
			bestWidths = widths
			break
		}
	}
	if bestWidths == nil {
		for _, name := range names {
			p.Printf("%s\n", name)
		}
		return
	}
	cols := len(bestWidths)
	for r := range bestRows {
		var line strings.Builder
		lastCol := -1
		for c := range cols {
			if c*bestRows+r < n {
				lastCol = c
			}
		}
		for c := 0; c <= lastCol; c++ {
			name := names[c*bestRows+r]
			line.WriteString(name)
			if c < lastCol {
				pad := bestWidths[c] - len(name) + gutter
				line.WriteString(strings.Repeat(" ", pad))
			}
		}
		p.Printf("%s\n", line.String())
	}
}

func printLsBatch(p *shell.Proc, items []lsItem, opts lsOpts) {
	if !opts.longFmt {
		if opts.columns || (!opts.onePerLine && p.Terminal()) {
			names := make([]string, len(items))
			for i := range items {
				names[i] = items[i].name + lsClassifySuffix(items[i].node.Mode, opts.classify)
			}
			printLsColumns(p, names, lsTermWidth(p))
			return
		}
		for i := range items {
			p.Printf("%s%s\n", items[i].name, lsClassifySuffix(items[i].node.Mode, opts.classify))
		}
		return
	}
	human, classify := opts.human, opts.classify
	type formattedRow struct {
		mode, links, owner, group, size, mtime, disp string
	}
	now := time.Now().UTC()
	rows := make([]formattedRow, len(items))
	var wLinks, wOwner, wGroup, wSize int
	for i := range items {
		it := &items[i]
		owner := it.node.Owner
		if owner == "" {
			owner = "root"
		}
		group := it.node.Group
		if group == "" {
			group = "root"
		}
		var sizeStr string
		switch {
		case it.node.Mode&fs.ModeDevice != 0:
			sizeStr = fmt.Sprintf("%d, %3d", it.node.Major, it.node.Minor)
		case human && it.node.Size >= 1024:
			sizeStr = GNUHumanKB(uint64(it.node.Size) / 1024)
		default:
			sizeStr = strconv.FormatInt(it.node.Size, 10)
		}
		disp := it.name + lsClassifySuffix(it.node.Mode, classify)
		if it.node.Mode&fs.ModeSymlink != 0 && it.node.Target != "" {
			disp += " -> " + it.node.Target
		}
		linksStr := strconv.Itoa(it.links)
		rows[i] = formattedRow{
			mode:  formatPOSIXMode(it.node.Mode),
			links: linksStr,
			owner: owner,
			group: group,
			size:  sizeStr,
			mtime: formatLsTime(it.node.MTime, now),
			disp:  disp,
		}
		wLinks = max(wLinks, len(linksStr))
		wOwner = max(wOwner, len(owner))
		wGroup = max(wGroup, len(group))
		wSize = max(wSize, len(sizeStr))
	}
	for i := range rows {
		r := &rows[i]
		p.Printf("%s %*s %-*s %-*s %*s %s %s\n",
			r.mode, wLinks, r.links, wOwner, r.owner, wGroup, r.group, wSize, r.size, r.mtime, r.disp)
	}
}

func lsClassifySuffix(mode fs.FileMode, enabled bool) string {
	if !enabled {
		return ""
	}
	switch {
	case mode.IsDir():
		return "/"
	case mode&fs.ModeSymlink != 0:
		return "@"
	case mode&fs.ModeNamedPipe != 0:
		return "|"
	case mode&fs.ModeSocket != 0:
		return "="
	case mode&0o111 != 0:
		return "*"
	default:
		return ""
	}
}

func formatPOSIXMode(mode fs.FileMode) string {
	var buf [10]byte
	switch {
	case mode.IsDir():
		buf[0] = 'd'
	case mode&fs.ModeSymlink != 0:
		buf[0] = 'l'
	case mode&fs.ModeCharDevice != 0:
		buf[0] = 'c'
	case mode&fs.ModeDevice != 0:
		buf[0] = 'b'
	case mode&fs.ModeNamedPipe != 0:
		buf[0] = 'p'
	case mode&fs.ModeSocket != 0:
		buf[0] = 's'
	default:
		buf[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	perm := mode.Perm()
	for i := range 9 {
		if perm&(1<<uint(8-i)) != 0 {
			buf[i+1] = rwx[i]
		} else {
			buf[i+1] = '-'
		}
	}
	if mode&fs.ModeSetuid != 0 {
		if buf[3] == 'x' {
			buf[3] = 's'
		} else {
			buf[3] = 'S'
		}
	}
	if mode&fs.ModeSetgid != 0 {
		if buf[6] == 'x' {
			buf[6] = 's'
		} else {
			buf[6] = 'S'
		}
	}
	if mode&fs.ModeSticky != 0 {
		if buf[9] == 'x' {
			buf[9] = 't'
		} else {
			buf[9] = 'T'
		}
	}
	return string(buf[:])
}

func formatLsTime(t, now time.Time) string {
	if t.IsZero() {
		return "Jan  1  1970"
	}
	const sixMonths = 180 * 24 * time.Hour
	if now.Sub(t) > sixMonths || t.Sub(now) > sixMonths {
		return t.Format("Jan _2  2006")
	}
	return t.Format("Jan _2 15:04")
}

func vfsErrText(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	default:
		return err.Error()
	}
}

func (*Env) cmdStat(_ context.Context, p *shell.Proc) int {
	format := ""
	deref := false
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-L" || arg == "--dereference" {
			deref = true
			continue
		}
		if (arg == "-c" || arg == "--format") && i+1 < len(p.Args) {
			i++
			format = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
			format = arg[2:]
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--format="); ok {
			format = val
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	status := 0
	for _, name := range files {
		var node vfs.Node
		var err error
		if deref {
			node, err = p.Sh.FS.Stat(p.Abs(name))
		} else {
			node, err = p.Sh.FS.Lstat(p.Abs(name))
		}
		if err != nil {
			p.Errorf("stat: cannot statx '%s': %s", name, vfsErrText(err))
			status = 1
			continue
		}
		modeStr := formatPOSIXMode(node.Mode)
		if format != "" {
			r := strings.NewReplacer(
				"%s", strconv.FormatInt(node.Size, 10),
				"%a", fmt.Sprintf("%o", node.Mode.Perm()),
				"%A", modeStr,
				"%U", node.Owner,
				"%G", node.Group,
				"%n", name,
				"%Y", strconv.FormatInt(node.MTime.Unix(), 10),
			)
			p.Printf("%s\n", r.Replace(format))
			continue
		}
		p.Printf("  File: %s\n  Size: %-15d Blocks: %-10d IO Block: 4096\n", name, node.Size, (node.Size+511)/512)
		p.Printf("Access: (%04o/%s)  Uid: (%s)  Gid: (%s)\n", node.Mode.Perm(), modeStr, node.Owner, node.Group)
		p.Printf("Modify: %s\n", node.MTime.Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return status
}

func cmdWhichSilent(_ context.Context, p *shell.Proc) int {
	return runWhich(p, false)
}

func cmdWhichGNU(_ context.Context, p *shell.Proc) int {
	return runWhich(p, true)
}

func runWhich(p *shell.Proc, gnuStderr bool) int {
	showAll := false
	silent := false
	var names []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'a':
					showAll = true
				case 's':
					silent = true
				default:
				}
			}
			continue
		}
		names = append(names, arg)
	}
	if len(names) == 0 {
		return 1
	}
	pathEnv := p.Env["PATH"]
	if pathEnv == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	dirs := strings.Split(pathEnv, ":")
	status := 0
	for _, name := range names {
		var matches []string
		if strings.Contains(name, "/") {
			if n, err := p.Sh.FS.Stat(p.Abs(name)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
				matches = append(matches, name)
			}
		} else {
			for _, dir := range dirs {
				if dir == "" {
					dir = "."
				}
				cand := path.Join(dir, name)
				if n, err := p.Sh.FS.Stat(p.Abs(cand)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
					matches = append(matches, cand)
					if !showAll {
						break
					}
				}
			}
		}
		if len(matches) > 0 {
			if !silent {
				for _, m := range matches {
					p.Printf("%s\n", m)
				}
			}
			continue
		}
		status = 1
		if gnuStderr && !silent {
			p.Errorf("/usr/bin/which: no %s in (%s)", name, pathEnv)
		}
	}
	return status
}

func cmdGNUTar(_ context.Context, proc *shell.Proc) int {
	extract, list, useGzip, verbose := false, false, false, false
	archive, chdir := "", ""
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-C" && i+1 < len(proc.Args):
			i++
			chdir = proc.Args[i]
		case arg == "-f" && i+1 < len(proc.Args):
			i++
			archive = proc.Args[i]
		case strings.HasPrefix(arg, "--file="):
			archive = strings.TrimPrefix(arg, "--file=")
		case arg == "--extract" || arg == "--get":
			extract = true
		case arg == "--list":
			list = true
		case arg == "--verbose":
			verbose = true
		case arg == "--gzip" || arg == "--gunzip":
			useGzip = true
		case strings.HasPrefix(arg, "--"):
		case strings.HasPrefix(arg, "-") || i == 1:
			flags := strings.TrimPrefix(arg, "-")
		flagLoop:
			for j := range len(flags) {
				switch flags[j] {
				case 'x':
					extract = true
				case 't':
					list = true
				case 'v':
					verbose = true
				case 'z':
					useGzip = true
				case 'f':
					if j+1 < len(flags) {
						archive = flags[j+1:]
						break flagLoop
					} else if i+1 < len(proc.Args) {
						i++
						archive = proc.Args[i]
					}
				default:
				}
			}
		default:
		}
	}
	if !extract && !list {
		proc.Errorf("tar: You must specify one of the '-Acdtrux' options")
		return 2
	}
	var raw []byte
	var err error
	if archive == "" || archive == "-" {
		raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
	} else {
		raw, err = proc.Sh.FS.ReadFile(proc.Abs(archive))
	}
	if err != nil {
		proc.Errorf("tar: %s: Cannot open: No such file or directory", archive)
		return 2
	}
	var reader io.Reader = bytes.NewReader(raw)
	if useGzip || bytes.HasPrefix(raw, []byte("\x1f\x8b")) {
		gz, gzErr := gzip.NewReader(reader)
		if gzErr != nil {
			proc.Errorf("tar: %v", gzErr)
			return 2
		}
		defer gz.Close() //nolint:errcheck // read-only gzip stream
		reader = io.LimitReader(gz, vfs.MaxBytes)
	}
	baseDir := proc.Sh.Dir
	if chdir != "" {
		baseDir = proc.Abs(chdir)
	}
	return extractTarStream(proc, tar.NewReader(reader), baseDir, extract, verbose)
}

func extractTarStream(p *shell.Proc, tr *tar.Reader, baseDir string, extract, verbose bool) int {
	const maxEntries = 2048
	entries := 0
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			p.Errorf("tar: Error is not recoverable: exiting now")
			return 2
		}
		entries++
		if entries > maxEntries {
			p.Errorf("tar: archive exceeds entry limit")
			return 2
		}
		if !extract {
			p.Printf("%s\n", hdr.Name)
			continue
		}
		if verbose {
			p.Printf("%s\n", hdr.Name)
		}
		rel := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if rel == "" {
			continue
		}
		dst := path.Join(baseDir, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = mkdirParents(p.Sh.FS, dst, fs.FileMode(hdr.Mode&0o777)) //nolint:errcheck // best-effort dir create
		case tar.TypeSymlink:
			_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			_ = p.Sh.FS.Symlink(hdr.Linkname, dst)          //nolint:errcheck // best-effort symlink
		case tar.TypeLink:
			linkRel := strings.TrimPrefix(path.Clean("/"+hdr.Linkname), "/")
			linkSrc := path.Join(baseDir, linkRel)
			if linkRel != "" && linkSrc != dst {
				if data, rErr := p.Sh.FS.ReadFile(linkSrc); rErr == nil {
					_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
					_ = p.Sh.FS.WriteFile(dst, data, 0o755, false)  //nolint:errcheck // best-effort hardlink copy
				}
			}
		case tar.TypeReg:
			rem := int64(vfs.MaxBytes) - totalBytes
			if rem <= 0 {
				p.Errorf("tar: %s: No space left on device", hdr.Name)
				return 2
			}
			_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			data, readErr := io.ReadAll(io.LimitReader(tr, rem+1))
			if readErr != nil || int64(len(data)) > rem {
				p.Errorf("tar: %s: No space left on device", hdr.Name)
				return 2
			}
			totalBytes += int64(len(data))
			mode := fs.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			if err := p.Sh.FS.WriteFile(dst, data, mode, false); err != nil {
				p.Errorf("tar: %s: %v", hdr.Name, err)
				return 2
			}
		default:
		}
	}
}

func mkdirParents(fsys *vfs.FS, abs string, mode fs.FileMode) error {
	abs = path.Clean("/" + abs)
	if abs == "/" {
		return nil
	}
	if n, err := fsys.Stat(abs); err == nil && n.Mode.IsDir() {
		return nil
	}
	if err := mkdirParents(fsys, path.Dir(abs), 0o755); err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o755
	}
	err := fsys.Mkdir(abs, mode)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}
