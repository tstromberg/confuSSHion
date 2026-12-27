package solaris11

import (
	"cmp"
	"context"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// writeBytes writes raw bytes to stdout, matching shell utilities that ignore
// broken-pipe errors.
func writeBytes(w io.Writer, data []byte) {
	_, _ = w.Write(data) //nolint:errcheck // stdout writes ignore pipe errors
}

// Commands returns the map of native Solaris 11.2 commands keyed by their
// resolved filesystem paths, ready to assign to shell.Shell.Cmds.
//
// Commands absent from the Solaris 11.2 base image (such as finger and top)
// are intentionally omitted so PATH lookup returns a native "not found".
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 128)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	// Shells and basic utilities.
	reg(shell.Bash, "/usr/bin/bash", "/usr/bin/pfbash")
	reg(shell.Sh, "/usr/bin/sparcv7/ksh93", "/usr/bin/sparcv9/ksh93", "/usr/bin/ksh", "/usr/bin/ksh93", "/usr/bin/pfsh")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "/usr/bin/true", "/usr/gnu/bin/true")
	reg(func(context.Context, *shell.Proc) int { return 1 }, "/usr/bin/false", "/usr/gnu/bin/false")
	reg(shell.Echo, "/usr/bin/echo", "/usr/gnu/bin/echo")
	reg(shell.Test, "/usr/bin/test", "/usr/gnu/bin/test", "/usr/gnu/bin/[")
	reg(cmdSleep, "/usr/bin/sleep", "/usr/gnu/bin/sleep")
	reg(cmdNohup, "/usr/bin/nohup", "/usr/gnu/bin/nohup")
	reg(cmdSetsid, "/usr/bin/setsid")
	reg(cmdNice, "/usr/bin/nice", "/usr/gnu/bin/nice")
	reg(cmdTimeout, "/usr/bin/timeout", "/usr/gnu/bin/timeout")
	reg(cmdScreen, "/usr/bin/screen")
	reg(cmdTmux, "/usr/bin/tmux")
	reg(cmdUnzip, "/usr/bin/unzip")
	reg(cmdPwd, "/usr/bin/pwd", "/usr/gnu/bin/pwd")
	reg(cmdEnv, "/usr/bin/env", "/usr/gnu/bin/env")
	reg(cmdPrintenv, "/usr/bin/printenv", "/usr/gnu/bin/printenv", "/usr/ucb/printenv")
	reg(cmdWhich, "/usr/bin/which")
	reg(cmdBasename, "/usr/bin/basename", "/usr/gnu/bin/basename")
	reg(cmdDirname, "/usr/bin/dirname", "/usr/gnu/bin/dirname")
	reg(unixcmd.Nproc(e.host(), cmp.Or(e.Hardware.Strands, 8)), "/usr/bin/nproc")
	reg(e.cmdStat, "/usr/bin/stat")
	reg(cmdReadlink, "/usr/bin/readlink")
	reg(cmdRealpath, "/usr/bin/realpath", "/usr/gnu/bin/realpath")
	reg(cmdMktemp, "/usr/bin/mktemp", "/usr/gnu/bin/mktemp")
	reg(cmdTee, "/usr/bin/tee", "/usr/gnu/bin/tee")
	reg(cmdDu, "/usr/bin/du", "/usr/gnu/bin/du")
	reg(cmdSync, "/usr/sbin/sync", "/usr/bin/sync")
	reg(cmdClear, "/usr/bin/clear")
	reg(cmdTTY, "/usr/bin/tty")
	reg(cmdStty, "/usr/bin/stty")
	reg(cmdUsers, "/usr/ucb/users", "/usr/bin/users")
	reg(cmdTac, "/usr/gnu/bin/tac", "/usr/bin/tac")
	reg(cmdRev, "/usr/bin/rev")
	reg(cmdNl, "/usr/bin/nl")
	reg(cmdYes, "/usr/bin/yes", "/usr/gnu/bin/yes")
	reg(cmdCmp, "/usr/bin/cmp", "/usr/gnu/bin/cmp")
	reg(cmdDiff, "/usr/bin/diff", "/usr/gnu/bin/diff")
	reg(cmdExpr, "/usr/bin/expr", "/usr/xpg4/bin/expr", "/usr/gnu/bin/expr")
	reg(cmdSSHKeygen, "/usr/bin/ssh-keygen")
	reg(NewSshdCommand(e.SSHBanner), "/usr/lib/ssh/sshd", "/usr/sbin/sshd")
	reg(NewPingCommand(e.Config.IPv4, "solaris"), "/usr/sbin/ping", "/usr/bin/ping")
	reg(NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "solaris"), "/usr/sbin/traceroute", "/usr/bin/traceroute")
	reg(shell.PrintfCmd, "/usr/bin/printf", "/usr/gnu/bin/printf")
	reg(shell.KillCmd, "/usr/bin/kill")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(cmdSeq, "/usr/bin/seq")
	reg(cmdXargs, "/usr/bin/xargs")
	reg(cmdRenice, "/usr/bin/renice")
	reg(cmdStrip, "/usr/bin/strip")

	// File and archive commands.
	reg(e.cmdLs, "/usr/bin/ls", "/usr/gnu/bin/ls")
	reg(cmdCat, "/usr/bin/cat")
	reg(CmdGNUCat, "/usr/gnu/bin/cat")
	reg(cmdPager, "/usr/bin/more", "/usr/bin/less", "/usr/bin/pg")
	reg(cmdRm, "/usr/bin/rm")
	reg(CmdGNURm, "/usr/gnu/bin/rm")
	reg(cmdMkdir, "/usr/bin/mkdir", "/usr/gnu/bin/mkdir")
	reg(cmdRmdir, "/usr/bin/rmdir")
	reg(CmdGNURmdir, "/usr/gnu/bin/rmdir")
	reg(cmdCp, "/usr/bin/cp")
	reg(CmdGNUCp, "/usr/gnu/bin/cp")
	reg(cmdMv, "/usr/bin/mv")
	reg(CmdGNUMv, "/usr/gnu/bin/mv")
	reg(cmdTouch, "/usr/bin/touch", "/usr/gnu/bin/touch")
	reg(cmdChmod, "/usr/bin/chmod")
	reg(CmdGNUChmod, "/usr/gnu/bin/chmod")
	reg(cmdChown, "/usr/bin/chown", "/usr/gnu/bin/chown")
	reg(cmdLn, "/usr/bin/ln", "/usr/gnu/bin/ln")
	reg(cmdFind, "/usr/bin/find")
	reg(cmdFile, "/usr/bin/file")
	reg(cmdStrings, "/usr/bin/strings")
	reg(cmdDD, "/usr/bin/dd")
	reg(CmdGNUDD, "/usr/gnu/bin/dd")
	reg(cmdTar, "/usr/sbin/tar")
	reg(cmdGzip, "/usr/bin/gzip")
	reg(cmdGunzip, "/usr/bin/gunzip")
	reg(cmdChecksum, "/usr/bin/sha256sum", "/usr/bin/sha512sum", "/usr/bin/sha1sum", "/usr/bin/md5sum")
	reg(cmdDigest, "/usr/bin/digest")
	reg(cmdBase64, "/usr/bin/base64")
	reg(cmdOpenSSL, "/lib/openssl/default/openssl", "/lib/openssl/default/sparcv7/openssl", "/usr/bin/openssl")

	// Text processing commands.
	reg(cmdHead, "/usr/bin/head", "/usr/gnu/bin/head")
	reg(cmdTail, "/usr/bin/tail", "/usr/gnu/bin/tail")
	reg(cmdGrep, "/usr/bin/grep", "/usr/xpg4/bin/grep")
	reg(CmdGNUGrep, "/usr/gnu/bin/grep")
	reg(cmdEgrep, "/usr/bin/egrep", "/usr/xpg4/bin/egrep")
	reg(CmdGNUEgrepQuiet, "/usr/gnu/bin/egrep")
	reg(cmdFgrep, "/usr/bin/fgrep", "/usr/xpg4/bin/fgrep")
	reg(CmdGNUFgrepQuiet, "/usr/gnu/bin/fgrep")
	reg(cmdWc, "/usr/bin/wc", "/usr/gnu/bin/wc")
	reg(cmdSort, "/usr/bin/sort", "/usr/gnu/bin/sort")
	reg(cmdUniq, "/usr/bin/uniq", "/usr/gnu/bin/uniq")
	reg(cmdCut, "/usr/bin/cut", "/usr/gnu/bin/cut")
	reg(cmdTr, "/usr/bin/tr", "/usr/gnu/bin/tr")
	reg(cmdSed, "/usr/bin/sed", "/usr/gnu/bin/sed", "/usr/xpg4/bin/sed")
	reg(cmdAwk, "/usr/bin/awk", "/usr/bin/nawk", "/usr/gnu/bin/awk", "/usr/xpg4/bin/awk")

	// System and Solaris recon commands.
	reg(e.cmdUname, "/usr/sbin/uname", "/usr/bin/uname", "/usr/gnu/bin/uname")
	reg(e.cmdArch, "/usr/bin/arch")
	reg(e.cmdHostid, "/usr/bin/hostid", "/usr/gnu/bin/hostid")
	reg(e.cmdID, "/usr/bin/id", "/usr/gnu/bin/id")
	reg(cmdWhoami, "/usr/bin/whoami", "/usr/bin/logname", "/usr/gnu/bin/whoami", "/usr/gnu/bin/logname")
	reg(cmdGroups, "/usr/bin/groups", "/usr/gnu/bin/groups")
	reg(cmdGetent, "/usr/bin/getent")
	reg(e.cmdWho, "/usr/bin/who", "/usr/gnu/bin/who")
	reg(e.cmdW, "/usr/bin/w")
	reg(e.cmdPs, "/usr/bin/ps")
	reg(e.cmdPrstat, "/usr/bin/prstat")
	reg(unixcmd.Vi(unixcmd.ViClassic), "/usr/bin/vi", "/usr/bin/view", "/usr/has/bin/vi", "/usr/xpg4/bin/vi", "/usr/xpg6/bin/vi")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vim")
	reg(e.cmdVmstat, "/usr/bin/vmstat")
	reg(cmdSwap, "/usr/sbin/swap")
	reg(unixcmd.Uptime(e.host()), "/usr/bin/uptime", "/usr/gnu/bin/uptime")
	reg(cmdDate, "/usr/bin/date", "/usr/gnu/bin/date")
	reg(e.cmdHostname, "/usr/bin/hostname")
	reg(e.cmdDf, "/usr/sbin/df", "/usr/gnu/bin/df")
	reg(cmdMount, "/usr/sbin/mount")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig")
	reg(cmdDladm, "/usr/sbin/dladm")
	reg(e.cmdIpadm, "/usr/sbin/ipadm")
	reg(cmdIpfstat, "/usr/sbin/ipfstat")
	reg(cmdIpf, "/usr/sbin/ipf")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdLast, "/usr/bin/last")
	reg(cmdDmesg, "/usr/sbin/dmesg")
	reg(e.cmdPsrinfo, "/usr/sbin/psrinfo")
	reg(e.cmdPrtconf, "/usr/sbin/prtconf")
	reg(e.cmdPrtdiag, "/usr/sbin/prtdiag")
	reg(cmdScanpci, "/usr/bin/scanpci", "/usr/X11/bin/scanpci")
	reg(cmdIsainfo, "/usr/bin/isainfo")
	reg(cmdZonename, "/usr/sbin/zonename")
	reg(e.cmdZoneadm, "/usr/sbin/zoneadm")
	reg(e.cmdZfs, "/usr/sbin/zfs")
	reg(e.cmdZpool, "/usr/sbin/zpool")
	reg(cmdFormat, "/usr/sbin/format")
	reg(cmdIostat, "/usr/bin/iostat")
	reg(cmdPrtvtoc, "/usr/sbin/prtvtoc")
	reg(cmdCfgadm, "/usr/sbin/cfgadm")
	reg(cmdDumpadm, "/usr/sbin/dumpadm")
	reg(e.cmdBeadm, "/usr/sbin/beadm")
	reg(e.cmdSvcs, "/usr/bin/svcs")
	reg(e.cmdPkg, "/usr/bin/pkg")
	reg(cmdCrontab, "/usr/bin/crontab")
	e.registerAccountCommands(reg)

	// System shutdown and runlevel commands.
	reg(e.cmdShutdown, "/usr/sbin/shutdown")
	reg(cmdPower, "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff")
	reg(cmdInit, "/usr/sbin/init", "/sbin/init")
	reg(cmdUadmin, "/usr/sbin/uadmin", "/sbin/uadmin")

	// Transfer and remote commands.
	reg(NewWgetCommand(e.transferConfig()), "/usr/bin/wget")
	reg(NewCurlCommand(e.transferConfig()), "/usr/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
	reg(e.cmdFtp, "/usr/bin/ftp")
	reg(e.cmdScp, "/usr/bin/scp")
	reg(e.cmdSSH, "/usr/bin/ssh")
	reg(e.cmdTelnet, "/usr/bin/telnet")

	return cmds
}

// registerAccountCommands registers the account and privilege commands:
// passwd, the user and group administration tools, su, sudo, and man.
func (e *Env) registerAccountCommands(reg func(shell.Command, ...string)) {
	reg(unixcmd.SolarisPasswd(e.typedPasswd), "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/export/home", DefaultShell: "/usr/bin/bash",
		DefaultGroup: "staff", HashPrefix: "$5$", ShadowGroup: "sys", GroupPasswd: "", MinUID: 1001,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/groupdel")
	reg(e.cmdSu, "/usr/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/usr/bin/pfexec")
	reg(cmdMan, "/usr/bin/man", "/usr/bin/apropos", "/usr/bin/whatis")
}

// cmdSleep validates its duration argument and returns immediately without
// blocking, per honeypot policy.
func cmdSleep(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("sleep: missing operand")
		return 1
	}
	arg := strings.TrimRight(p.Args[1], "smhd")
	if _, err := strconv.ParseFloat(arg, 64); err != nil {
		p.Errorf("sleep: invalid time interval '%s'", p.Args[1])
		return 1
	}
	return 0
}

func cmdNohup(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("nohup: missing operand")
		return 125
	}
	if p.Terminal() {
		p.Errorf("nohup: ignoring input and appending output to 'nohup.out'")
	}
	var quoted []string
	for _, a := range p.Args[1:] {
		quoted = append(quoted, shellQuote(a))
	}
	sub := shell.New(p.Sh.FS, p.PID, p.Sh.Dir, p.Env)
	sub.Cmds = p.Sh.Cmds
	sub.Unknown = p.Sh.Unknown
	sub.OnUnsupported = p.Sh.OnUnsupported
	sub.Stdin = strings.NewReader("")
	sub.Stdout = p.Stdout
	sub.Stderr = p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cmdPwd(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", p.Sh.Dir)
	return 0
}

func cmdEnv(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	env := maps.Clone(p.Env)
	if len(args) > 0 && (args[0] == "-i" || args[0] == "-") {
		env = make(map[string]string)
		args = args[1:]
	}
	for len(args) > 0 {
		if args[0] == "-u" && len(args) >= 2 {
			delete(env, args[1])
			args = args[2:]
			continue
		}
		if k, v, ok := strings.Cut(args[0], "="); ok {
			env[k] = v
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(env)) {
			p.Printf("%s=%s\n", k, env[k])
		}
		return 0
	}
	var quoted []string
	for _, a := range args {
		quoted = append(quoted, shellQuote(a))
	}
	sub := shell.New(p.Sh.FS, p.PID, p.Sh.Dir, env)
	sub.Cmds = p.Sh.Cmds
	sub.Unknown = p.Sh.Unknown
	sub.OnUnsupported = p.Sh.OnUnsupported
	sub.Stdin = p.Stdin
	sub.Stdout = p.Stdout
	sub.Stderr = p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func cmdWhich(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		return 1
	}
	pathEnv := p.Env["PATH"]
	if pathEnv == "" {
		pathEnv = "/usr/bin:/usr/sbin"
	}
	dirs := strings.Split(pathEnv, ":")
	status := 0
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		found := ""
		if strings.Contains(name, "/") {
			if n, err := p.Sh.FS.Stat(p.Abs(name)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
				found = name
			}
		} else {
			for _, dir := range dirs {
				cand := path.Join(dir, name)
				if n, err := p.Sh.FS.Stat(cand); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
					found = cand
					break
				}
			}
		}
		if found != "" {
			p.Printf("%s\n", found)
		} else {
			p.Errorf("no %s in %s", name, strings.Join(dirs, " "))
			status = 1
		}
	}
	return status
}

func cmdBasename(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("basename: missing operand")
		return 1
	}
	base := path.Base(p.Args[1])
	if len(p.Args) >= 3 && p.Args[2] != "" && base != p.Args[2] {
		base = strings.TrimSuffix(base, p.Args[2])
	}
	p.Printf("%s\n", base)
	return 0
}

func cmdDirname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("dirname: missing operand")
		return 1
	}
	p.Printf("%s\n", path.Dir(p.Args[1]))
	return 0
}

// delegateUnknownFlags checks whether p.Args contains any short or long flag
// outside allowedShort / argFlags. When an unfamiliar flag is present and
// p.Sh.Unknown is configured, it delegates execution to p.Sh.Unknown (the LLM
// fallback) and returns (status, true).
func delegateUnknownFlags(ctx context.Context, p *shell.Proc, allowedShort, argFlags string) (int, bool) {
	if p.Sh == nil || p.Sh.Unknown == nil {
		return 0, false
	}
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		if arg[1] == '-' {
			return p.Sh.Unknown(ctx, p), true
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			if strings.IndexByte(argFlags, ch) >= 0 {
				if j == len(arg)-1 {
					i++ // consume separate flag argument
				}
				break
			}
			if strings.IndexByte(allowedShort, ch) < 0 {
				return p.Sh.Unknown(ctx, p), true
			}
		}
	}
	return 0, false
}
