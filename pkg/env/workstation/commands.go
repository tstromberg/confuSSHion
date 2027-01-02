package workstation

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Commands installs only tools available on the selected release or explicitly
// documented as local ports; GNU/Linux-only utilities are not seeded.
func (e *Env) Commands() map[string]shell.Command {
	cmds := map[string]shell.Command{}
	portable := posixcmd.PortableCommands()
	if e.Profile.Name != "irix" {
		posixcmd.ApplyBSDCoreutils(portable)
	}
	names := "cat echo printf pwd env printenv which basename dirname tee sync tty stty users hostid xargs nice renice " +
		"cmp diff expr more rm mkdir rmdir cp mv touch chmod chown ln find strings dd head tail grep egrep fgrep " +
		"wc sort uniq cut tr sed awk date whoami logname groups crontab true false test [ sleep nohup"
	for name := range strings.FieldsSeq(names) {
		if fn := portable[name]; fn != nil {
			cmds["/usr/bin/"+name] = fn
		}
	}
	for _, name := range []string{"cat", "echo", "pwd", "rm", "mkdir", "rmdir", "cp", "mv", "chmod", "ln", "date", "test", "[", "sleep", "dd"} {
		if fn := portable[name]; fn != nil {
			cmds["/bin/"+name] = fn
		}
	}
	switch e.Profile.Name {
	case "macos":
		// /bin/sh runs bash in POSIX mode unless sh has been pointed elsewhere.
		cmds["/bin/sh"], cmds["/bin/bash"] = shell.Bash, shell.Bash
	case "nextstep":
		cmds["/bin/sh"], cmds["/bin/csh"] = shell.V7Sh, shell.CshSh
	case "irix":
		cmds["/bin/sh"], cmds["/bin/ksh"], cmds["/bin/csh"] = shell.Sh, shell.Sh, shell.CshSh
	default: // Rhapsody
		cmds["/bin/sh"] = shell.POSIXSh
	}
	for _, name := range []string{"uname", "hostname", "id", "file"} {
		if name == "uname" && e.Profile.Name == "nextstep" {
			continue
		}
		cmds["/usr/bin/"+name] = e.command
	}
	cmds["/bin/ls"], cmds["/bin/ps"], cmds["/bin/df"] = e.command, e.command, e.command
	cmds["/sbin/mount"], cmds["/sbin/ifconfig"] = e.command, e.command
	if e.Profile.Name == "nextstep" {
		delete(cmds, "/sbin/mount")
		delete(cmds, "/sbin/ifconfig")
		cmds["/usr/etc/mount"], cmds["/usr/etc/ifconfig"] = e.command, e.command
		cmds["/usr/etc/ping"] = posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingNeXTSTEP)
	}
	h := e.host()
	cmds["/usr/bin/uptime"] = unixcmd.Uptime(h)
	cmds["/usr/bin/w"] = e.w(h)
	cmds["/usr/bin/who"] = unixcmd.Who(h)
	cmds["/usr/bin/netstat"] = e.command
	if e.Profile.Name == "macos" {
		cmds["/usr/bin/su"] = unixcmd.Su(unixcmd.SuConfig{
			Denied: "su: Authentication failed", Unknown: "su: unknown login: %s", Prompt: "Password:",
		})
	} else {
		cmds["/usr/bin/su"] = unixcmd.Su(unixcmd.SuBSD)
	}
	if e.Profile.Name == "nextstep" {
		cmds["/bin/passwd"] = e.passwd()
	} else {
		cmds["/usr/bin/passwd"] = e.passwd()
	}
	for p := range e.Profile.Native {
		cmds[p] = e.command
	}
	if e.Profile.Name == "irix" {
		cmds["/usr/sbin/top"] = e.irixTop
		cmds["/usr/etc/ping"] = posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingIRIX)
		cmds["/usr/etc/traceroute"] = posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd")
	}
	if e.Profile.Name == "rhapsody" {
		cmds["/sbin/ping"] = posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingRhapsody)
		cmds["/usr/sbin/traceroute"] = posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd")
		cmds["/usr/bin/wc"] = bsd44Wc
	}
	if e.Profile.Name == "macos" {
		cmds["/usr/bin/top"] = e.macTop
		cmds["/sbin/ping"] = posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingMacOS)
		cmds["/usr/bin/vi"] = unixcmd.Vi(unixcmd.ViVim)
		cmds["/usr/bin/vim"] = unixcmd.Vi(unixcmd.ViVim)
		cmds["/usr/bin/view"] = unixcmd.Vi(unixcmd.ViVim)
		cmds["/usr/sbin/traceroute"] = posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd")
		cmds["/usr/sbin/traceroute6"] = posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd")
		cmds["/sbin/md5"] = posixcmd.CmdBSDChecksum
		cmds["/usr/bin/base64"] = portable["base64"]
		cmds["/usr/bin/curl"] = posixcmd.NewCurlCommand(posixcmd.TransferConfig{
			Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, CurlUA: "curl/7.79.1",
		})
	} else {
		cmds["/usr/bin/vi"] = unixcmd.Vi(unixcmd.ViClassic)
		cmds["/usr/bin/view"] = unixcmd.Vi(unixcmd.ViClassic)
		// Locally built wget is deliberately visible under /usr/local, never
		// presented as a factory-supplied program on the historical releases.
		cmds["/usr/local/bin/wget"] = posixcmd.NewWgetCommand(posixcmd.TransferConfig{
			Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.9.1",
		})
	}
	return cmds
}

func (e *Env) command(ctx context.Context, p *shell.Proc) int {
	name := path.Base(p.Path)
	if family := e.Profile.Native[p.Path]; family != "" {
		name = family
	}
	switch name {
	case "uname":
		return e.uname(p)
	case "hostname":
		if len(p.Args) > 1 {
			p.Errorf("hostname: operation not permitted")
			return 1
		}
		p.Printf("%s\n", e.Config.Hostname)
	case "id":
		return e.id(ctx, p)
	case "ls":
		return e.ls(p)
	case "file":
		return e.file(ctx, p)
	case "ps":
		return e.ps(ctx, p)
	case "mount":
		if len(p.Args) > 1 {
			p.Errorf("mount: operation not permitted")
			return 1
		}
		p.Printf("%s", e.expand(e.Profile.Mounts))
	case "df":
		return e.df(p)
	case "ifconfig":
		return e.ifconfig(p)
	case "netstat":
		return e.netstat(p)
	default:
		return e.native(ctx, p, name)
	}
	return 0
}

// df implements BSD/macOS/IRIX df(1) with -P, -k, and path operand filtering.
func (e *Env) df(p *shell.Proc) int {
	raw := e.expand(e.Profile.DF)
	if len(p.Args) == 1 {
		p.Printf("%s", raw)
		return 0
	}
	var kilo, posix bool
	var operands []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'k':
					kilo = true
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}

	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if len(lines) < 2 {
		p.Printf("%s", raw)
		return 0
	}
	header := lines[0]
	is512 := strings.Contains(header, "512-blocks")
	hasType := strings.Contains(header, " Type ")

	type dfRow struct {
		fs, capPct, mount, rawLine string
		totalKB, usedKB, availKB   int64
	}
	var allRows []dfRow
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		off := 0
		if hasType {
			off = 1
		}
		if len(fields) < 6+off {
			continue
		}
		tot, _ := strconv.ParseInt(fields[1+off], 10, 64)
		used, _ := strconv.ParseInt(fields[2+off], 10, 64)
		avail, _ := strconv.ParseInt(fields[3+off], 10, 64)
		if is512 {
			tot /= 2
			used /= 2
			avail /= 2
		}
		capPct := fields[4+off]
		if !strings.HasSuffix(capPct, "%") {
			capPct += "%"
		}
		allRows = append(allRows, dfRow{
			fs:      fields[0],
			totalKB: tot,
			usedKB:  used,
			availKB: avail,
			capPct:  capPct,
			mount:   fields[len(fields)-1],
			rawLine: line,
		})
	}

	selected := allRows
	exitCode := 0
	if len(operands) > 0 {
		selected = nil
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range allRows {
				mp := allRows[idx].mount
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, allRows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	}

	if posix || kilo {
		mult := int64(1)
		unitHdr := "1024-blocks"
		if posix && !kilo {
			mult = 2
			unitHdr = "512-blocks"
		}
		p.Printf("Filesystem     %11s %10s %10s Capacity Mounted on\n", unitHdr, "Used", "Available")
		for _, r := range selected {
			p.Printf("%-14s %11d %10d %10d %8s %s\n", r.fs, r.totalKB*mult, r.usedKB*mult, r.availKB*mult, r.capPct, r.mount)
		}
		return exitCode
	}

	p.Printf("%s\n", header)
	for _, r := range selected {
		p.Printf("%s\n", r.rawLine)
	}
	return exitCode
}

// host describes this machine to the shared Unix commands. Each release's
// uptime(1) and w(1) descend from a different BSD w.c: NeXTSTEP and IRIX
// keep 4.3BSD's, Rhapsody's 4.4BSD-Lite userland predates Darwin's 24-hour
// clock, and macOS prints Darwin's.
func (e *Env) host() *unixcmd.Host {
	h := &unixcmd.Host{
		Style:    unixcmd.BSD43,
		Hostname: e.Config.Hostname,
		Boot:     e.BootTime,
		Load:     [3]float64{0.08, 0.06, 0.04},
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.0.0.2"),
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
		TTY:      "ttyp0",
	}
	switch e.Profile.Name {
	case "macos":
		h.Style, h.TTY, h.Who = unixcmd.Darwin, "ttys000", unixcmd.WhoFreeBSD
	case "rhapsody":
		h.Style = unixcmd.BSD
	case "irix":
		h.TTY = "ttyq0" // IRIX names its pseudo-terminals /dev/ttyq*
	default:
	}
	return h
}

// w prints w(1): the shared uptime line, then this lineage's columns with a
// row only for a session utmp records.
func (*Env) w(h *unixcmd.Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		users := unixcmd.Users(p)
		p.Printf("%s\n", unixcmd.UptimeLineFor(h, p, users))
		switch h.Style {
		case unixcmd.BSD43:
			p.Printf("User     tty       login@  idle   JCPU   PCPU  what\n")
		case unixcmd.BSD:
			// 4.4BSD-Lite / Rhapsody shell_cmds-2/w/w.c HEADER.
			p.Printf("USER    TTY FROM              LOGIN@  IDLE WHAT\n")
		default:
			p.Printf("USER     TTY      FROM              LOGIN@  IDLE WHAT\n")
		}
		if users == 0 {
			return 0
		}
		switch h.Style {
		case unixcmd.BSD43:
			p.Printf("%-8s %-9s %7s         0      0      0  w\n", p.Sh.FS.User, h.TTY, h.Login(p).Format("3:04pm"))
		case unixcmd.BSD:
			p.Printf("%-8.8s %-2.2s %-16.16s %6s     - w\n", p.Sh.FS.User, strings.TrimPrefix(h.TTY, "tty"), h.From(p), h.Login(p).Format("3:04PM"))
		default:
			p.Printf("%-8s %-8s %-17s %6s     - w\n", p.Sh.FS.User, strings.TrimPrefix(h.TTY, "tty"), h.From(p), h.Login(p).Format("15:04"))
		}
		return 0
	}
}

func (e *Env) uname(p *shell.Proc) int {
	var flagText strings.Builder
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			p.Errorf("uname: extra operand: %s", arg)
			return 1
		}
		flagText.WriteString(strings.TrimPrefix(arg, "-"))
	}
	flags := flagText.String()
	if flags == "" {
		flags = "s"
	}
	if e.Profile.Name == "irix" && strings.Contains(flags, "R") {
		if flags == "R" {
			p.Printf("6.5 6.5.30f\n")
			return 0
		}
	}
	machine := e.Profile.Machine
	if machine == "" {
		machine = e.Profile.Arch
	}
	fields := []struct {
		value string
		flag  byte
	}{
		{flag: 's', value: e.Profile.Sysname},
		{flag: 'n', value: e.Config.Hostname},
		{flag: 'r', value: e.Profile.Release},
		{flag: 'v', value: e.Profile.Version},
		{flag: 'm', value: machine},
	}
	var out []string
	for _, f := range fields {
		if strings.ContainsRune(flags, 'a') || strings.ContainsRune(flags, rune(f.flag)) {
			out = append(out, f.value)
			if f.flag == 'r' && e.Profile.Name == "irix" && strings.Contains(flags, "R") {
				out = append(out, "6.5.30f")
			}
		}
	}
	for _, flag := range flags {
		if !strings.ContainsRune("asnrvmpR", flag) || flag == 'R' && e.Profile.Name != "irix" {
			p.Errorf("uname: illegal option -- %c", flag)
			return 1
		}
	}
	if strings.ContainsRune(flags, 'p') {
		processor := e.Profile.Arch
		if e.Profile.Name == "macos" {
			processor = "i386"
		}
		out = append(out, processor)
	}

	p.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) id(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	var flagText strings.Builder
	for _, arg := range p.Args[1:] {
		if flag, ok := strings.CutPrefix(arg, "-"); ok {
			flagText.WriteString(flag)
		} else {
			user = arg
		}
	}
	flags := flagText.String()
	id, ok := shell.ResolveIDFromFS(p.Sh.FS, user)
	if !ok {
		p.Errorf("id: %s: no such user", user)
		return 1
	}
	switch {
	case strings.Contains(flags, "u"):
		if strings.Contains(flags, "n") {
			p.Printf("%s\n", id.User)
		} else {
			p.Printf("%d\n", id.UID)
		}
	case strings.Contains(flags, "g"):
		if strings.Contains(flags, "n") {
			p.Printf("%s\n", id.Group)
		} else {
			p.Printf("%d\n", id.GID)
		}
	default:
		p.Printf("uid=%d(%s) gid=%d(%s)", id.UID, id.User, id.GID, id.Group)
		if e.Profile.Name != "irix" {
			p.Printf(" groups=%d(%s)", id.GID, id.Group)
		}
		p.Printf("\n")
	}
	return 0
}

func (e *Env) ls(p *shell.Proc) int {
	var allowed string
	switch e.Profile.Name {
	case "rhapsody":
		// 4.4BSD-Lite / Darwin 0.3 file_cmds-1/ls/ls.c: no -h (added in FreeBSD 4.5).
		allowed = "1ACFLRSTWacdfgiklnoqrstux"
	case "nextstep":
		allowed = "1ACFLRacdfgilqrstu"
	case "irix":
		allowed = "1ACFLRabcdfgilmnopqrstux"
	default:
	}
	var targets []string
	var flagText strings.Builder
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			flag := arg[1:]
			if allowed != "" {
				for i := range len(flag) {
					if strings.IndexByte(allowed, flag[i]) < 0 {
						p.Errorf("ls: illegal option -- %c", flag[i])
						p.Errorf("usage: ls [-%s] [file ...]", allowed)
						return 1
					}
				}
			}
			flagText.WriteString(flag)
		} else {
			endOpts = true
			targets = append(targets, arg)
		}
	}
	flags := flagText.String()
	if len(targets) == 0 {
		targets = []string{"."}
	}
	code := 0
	stat := p.Sh.FS.Stat
	if strings.Contains(flags, "l") && !strings.Contains(flags, "L") {
		stat = p.Sh.FS.Lstat
	}
	for _, target := range targets {
		abs := p.Abs(target)
		node, err := stat(abs)
		if strings.HasSuffix(target, "/") {
			node, err = p.Sh.FS.Stat(abs)
		}
		if err != nil {
			p.Errorf("ls: %s: No such file or directory", target)
			code = 1
			continue
		}
		paths := []string{abs}
		if node.Mode.IsDir() && !strings.Contains(flags, "d") {
			entries, err := p.Sh.FS.ReadDir(abs)
			if err != nil {
				p.Errorf("ls: %s: Permission denied", target)
				code = 1
				continue
			}
			paths = nil
			for _, entry := range entries {
				if strings.HasPrefix(entry, ".") && !strings.Contains(flags, "a") {
					continue
				}
				paths = append(paths, path.Join(abs, entry))
			}
			slices.Sort(paths)
			if strings.Contains(flags, "l") {
				p.Printf("total %d\n", len(paths)*8)
			}
		}
		for _, item := range paths {
			n, err := stat(item)
			if err != nil {
				continue
			}
			label := path.Base(item)
			if item == abs && !node.Mode.IsDir() {
				label = target
			}
			listEntry(p, &n, label, flags)
		}
	}
	return code
}

func (*Env) file(ctx context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		n, err := p.Sh.FS.Stat(p.Abs(arg))
		if err != nil {
			p.Printf("%s: cannot open (No such file or directory)\n", arg)
			continue
		}
		desc := "ASCII text"
		switch {
		case n.Mode.IsDir():
			desc = "directory"
		case n.Mode&fs.ModeCharDevice != 0:
			desc = "character special"
		case n.Mode&fs.ModeDevice != 0:
			desc = "block special"
		default:
			data, _ := p.Sh.FS.ReadFile(p.Abs(arg)) //nolint:errcheck // descriptive probe
			if len(data) >= 4 && string(data[:4]) == "\x7fELF" {
				sub := *p
				sub.Args = []string{"file", arg}
				posixcmd.PortableCommands()["file"](ctx, &sub)
				continue
			}
			if len(data) >= 8 {
				magic := binary.BigEndian.Uint32(data[:4])
				var cpu uint32
				bits := ""
				switch magic {
				case 0xfeedface, 0xfeedfacf:
					cpu = binary.BigEndian.Uint32(data[4:8])
					bits = "32"
					if magic == 0xfeedfacf {
						bits = "64"
					}
				case 0xcefaedfe, 0xcffaedfe:
					cpu = binary.LittleEndian.Uint32(data[4:8])
					bits = "32"
					if magic == 0xcffaedfe {
						bits = "64"
					}
				default:
				}
				if bits != "" {
					arch := map[uint32]string{6: "m68k", 7: "i386", 0x1000007: "x86_64", 0x100000c: "arm64"}[cpu]
					if bits == "64" {
						desc = "Mach-O 64-bit executable " + arch
					} else {
						desc = "Mach-O executable " + arch
					}
				}
			}
			if desc == "ASCII text" && slices.Contains(data, byte(0)) {
				desc = "data"
			}
		}
		p.Printf("%s: %s\n", arg, desc)
	}
	return 0
}

// ps prints ps(1). macOS ps is FreeBSD's, which the shared BSD ps serves;
// Rhapsody's takes 4.4BSD's -o, -O, and -p there too, while the forms bots
// run without them keep each release's fixed layout.
func (e *Env) ps(ctx context.Context, p *shell.Proc) int {
	if h := e.host(); h.Style == unixcmd.Darwin || h.Style != unixcmd.BSD43 && slices.ContainsFunc(p.Args[1:], func(a string) bool {
		return strings.HasPrefix(a, "-") && strings.ContainsAny(a, "oOp")
	}) {
		tt := unixcmd.BSDTTY{Header: "TT", None: "??", Session: h.TTY}
		return unixcmd.BSDPS(h, e.Profile.MemoryMB<<10, tt, e.procList)(ctx, p)
	}
	allProcs, allUsers, noTTY, bsd, full := false, false, false, false, false
	for _, a := range p.Args[1:] {
		clean := strings.TrimPrefix(a, "-")
		allProcs = allProcs || strings.ContainsAny(clean, "Ae")
		allUsers = allUsers || strings.Contains(clean, "a")
		noTTY = noTTY || strings.Contains(clean, "x")
		bsd = bsd || strings.Contains(clean, "u")
		full = full || strings.Contains(clean, "f")
	}
	if e.Profile.Name == "irix" && !bsd {
		return e.irixPS(p, allProcs || allUsers, full)
	}
	tty := e.host().TTY
	curUser := p.Sh.FS.User
	rows := append([]Process(nil), e.Profile.Processes...)
	sshdSessPID := max(p.Sh.PID-1, 220)
	rows = append(rows,
		Process{PID: sshdSessPID, PPID: 1, User: curUser, TTY: "??", Command: fmt.Sprintf("sshd: %s@%s", curUser, tty)},
		Process{PID: p.Sh.PID, PPID: sshdSessPID, User: curUser, TTY: tty, Command: e.Profile.Shell},
	)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, Process{PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "??", Command: vp.Args})
	}
	rows = append(rows, Process{PID: p.PID, PPID: p.Sh.PID, User: curUser, TTY: tty, Command: strings.Join(p.Args, " ")})
	switch {
	case bsd:
		p.Printf("USER       PID  %%CPU %%MEM      VSZ    RSS TT  STAT STARTED      TIME COMMAND\n")
	case full:
		p.Printf("  UID   PID  PPID   C STIME   TTY           TIME CMD\n")
	default:
		p.Printf("  PID TTY           TIME CMD\n")
	}
	hasScope := allUsers || noTTY
	for _, pr := range rows {
		var keep bool
		switch {
		case allProcs || (allUsers && noTTY):
			keep = true
		case hasScope:
			userOK := allUsers || pr.User == curUser
			ttyOK := noTTY || (pr.TTY != "??" && pr.TTY != "?")
			keep = userOK && ttyOK
		default:
			keep = pr.User == curUser && pr.TTY == tty
		}
		if !keep {
			continue
		}
		switch {
		case bsd:
			p.Printf("%-8s %5d   0.0  0.1    16384   1024 %-3s S    %s   0:00.02 %s\n", pr.User,
				pr.PID, strings.TrimPrefix(pr.TTY, "tty"), e.BootTime.Format("Jan02"), pr.Command) // BSD ps abbreviates TT
		case full:
			p.Printf("%-6s %5d %5d   0 %s %-8s   0:00.02 %s\n", pr.User, pr.PID, pr.PPID, e.BootTime.Format("Jan02"), pr.TTY, pr.Command)
		default:
			p.Printf("%5d %-8s   0:00.02 %s\n", pr.PID, pr.TTY, pr.Command)
		}
	}
	return 0
}

// procList is the process table as the shared BSD ps reads it: the
// profile's daemons since boot, then this session's shell and command.
func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	tty := e.host().TTY
	var rows []unixcmd.Proc
	add := func(pr Process, stat string, start time.Time) {
		name, _, _ := strings.Cut(pr.Command, " ")
		rows = append(rows, unixcmd.Proc{
			Start: start, User: pr.User, TTY: pr.TTY, Stat: stat, Cmd: strings.TrimPrefix(path.Base(name), "-"), Args: pr.Command,
			CPU: 20 * time.Millisecond, PID: pr.PID, PPID: pr.PPID, VSZKB: 16384, RSSKB: 1024,
		})
	}
	for _, pr := range e.Profile.Processes {
		add(pr, "Ss", time.Time{})
	}
	add(Process{PID: p.Sh.PID, PPID: 1, User: p.Sh.FS.User, TTY: tty, Command: "-" + path.Base(e.Profile.Shell)}, "Ss", p.Sh.Login)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		add(Process{PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "??", Command: vp.Args}, cmp.Or(vp.State, "S"), time.Unix(vp.Started, 0))
		row := &rows[len(rows)-1]
		row.CPU, row.CPUPct = vp.CPU, vp.CPUPct
		if vp.RSSKB > 0 {
			row.VSZKB, row.RSSKB = vp.RSSKB*2, vp.RSSKB
		}
	}
	add(Process{PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: tty, Command: strings.Join(p.Args, " ")}, "R+", time.Now())
	return rows
}

func (e *Env) ifconfig(p *shell.Proc) int {
	iface := e.Profile.Interface
	if len(p.Args) > 1 && p.Args[1] != "-a" && p.Args[1] != iface && p.Args[1] != "lo0" {
		p.Errorf("ifconfig: interface %s does not exist", p.Args[1])
		return 1
	}
	if len(p.Args) > 2 {
		p.Errorf("ifconfig: permission denied")
		return 1
	}
	showLoop := len(p.Args) == 1 || p.Args[1] == "-a" || p.Args[1] == "lo0"
	showEther := len(p.Args) == 1 || p.Args[1] != "lo0"
	broadcast := e.Config.IPv4[:strings.LastIndex(e.Config.IPv4, ".")+1] + "255"
	switch e.Profile.Name {
	case "nextstep", "rhapsody":
		if showLoop {
			p.Printf("lo0: flags=69<UP,LOOPBACK,NOTRAILERS,RUNNING>\n\tinet 127.0.0.1 netmask ff000000\n")
		}
		if showEther {
			p.Printf("%s: flags=63<UP,BROADCAST,NOTRAILERS,RUNNING>\n\tinet %s netmask ffffff00 broadcast %s\n",
				iface, e.Config.IPv4, broadcast)
		}
	case "irix":
		if showLoop {
			p.Printf("lo0: flags=1849<UP,LOOPBACK,RUNNING,MULTICAST,CKSUM>\n\tinet 127.0.0.1 netmask 0xff000000\n")
		}
		if showEther {
			p.Printf("%s: flags=c43<UP,BROADCAST,RUNNING,FILTMULTI,MULTICAST>\n\tinet %s netmask 0xffffff00 broadcast %s\n",
				iface, e.Config.IPv4, broadcast)
		}
	default:
		if showLoop {
			p.Printf("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n")
		}
		if showEther {
			p.Printf("%s: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n", iface)
			p.Printf("\tether %s\n\tinet %s netmask 0xffffff00 broadcast %s\n", e.Profile.MAC, e.Config.IPv4, broadcast)
		}
	}

	return 0
}

func (e *Env) netstat(p *shell.Proc) int {
	if slices.ContainsFunc(p.Args[1:], func(a string) bool { return strings.Contains(a, "r") }) {
		p.Printf(`Routing tables

Internet:
Destination        Gateway            Flags    Netif
default            %-18s UGSc     %s
`, e.Config.Gateway, e.Profile.Interface)
		return 0
	}
	p.Printf(`Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
`)
	for _, pr := range e.Profile.Processes {
		for _, port := range pr.Ports {
			p.Printf("tcp        0      0  *.%d                  *.*                    LISTEN\n", port)
		}
	}
	return 0
}

func listEntry(p *shell.Proc, n *vfs.Node, label, flags string) {
	if strings.Contains(flags, "l") {
		mode := n.Mode.String()
		if n.Mode&fs.ModeSymlink != 0 {
			mode = "l" + n.Mode.Perm().String()[1:]
			label += " -> " + n.Target
		}
		size := strconv.FormatInt(n.Size, 10)
		if strings.Contains(flags, "h") && n.Size >= 1024 {
			size = fmt.Sprintf("%.0fK", float64(n.Size)/1024)
		}
		stamp := lsTime(n.MTime)
		p.Printf("%s  1 %-8s %-8s %6s %s %s\n", mode, n.Owner, n.Group, size, stamp, label)
	} else {
		if strings.Contains(flags, "F") && n.Mode.IsDir() {
			label += "/"
		}
		p.Printf("%s\n", label)
	}
}

// lsTime formats mtime like 4.4BSD file_cmds-1/ls/print.c printtime():
// "Jan _2 15:04" within six months of now, otherwise "Jan _2  2006".
func lsTime(t time.Time) string {
	const sixMonths = (365 / 2) * 24 * time.Hour
	now := time.Now().UTC()
	if t.Add(sixMonths).After(now) && t.Add(-sixMonths).Before(now) {
		return t.Format("Jan _2 15:04")
	}
	return t.Format("Jan _2  2006")
}

// bsd44Wc implements 4.4BSD-Lite / Rhapsody text_cmds-1/wc/wc.c, whose
// print_counts() formats each count with " %7ld" followed by " %s\n"
// (passing "" for stdin).
func bsd44Wc(_ context.Context, p *shell.Proc) int {
	wantL, wantW, wantC := false, false, false
	var files []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'l':
					wantL = true
				case 'w':
					wantW = true
				case 'c', 'm':
					wantC = true
				default:
					p.Errorf("wc: illegal option -- %c", arg[i])
					p.Errorf("usage: wc [-clw] [files]")
					return 1
				}
			}
			continue
		}
		endOpts = true
		files = append(files, arg)
	}
	if !wantL && !wantW && !wantC {
		wantL, wantW, wantC = true, true, true
	}
	printCounts := func(l, w, c int, name string) {
		if wantL {
			p.Printf(" %7d", l)
		}
		if wantW {
			p.Printf(" %7d", w)
		}
		if wantC {
			p.Printf(" %7d", c)
		}
		p.Printf(" %s\n", name)
	}
	count := func(data []byte) (l, w, c int) {
		return strings.Count(string(data), "\n"), len(strings.Fields(string(data))), len(data)
	}
	if len(files) == 0 {
		var data []byte
		if p.Stdin != nil {
			data, _ = io.ReadAll(p.Stdin) //nolint:errcheck // best-effort stdin read
		}
		l, w, c := count(data)
		printCounts(l, w, c, "")
		return 0
	}
	var totL, totW, totC int
	status := 0
	for _, name := range files {
		data, err := p.Sh.FS.ReadFile(p.Abs(name))
		if err != nil {
			p.Errorf("wc: %s: No such file or directory", name)
			status = 1
			continue
		}
		l, w, c := count(data)
		totL += l
		totW += w
		totC += c
		printCounts(l, w, c, name)
	}
	if len(files) > 1 {
		printCounts(totL, totW, totC, "total")
	}
	return status
}
