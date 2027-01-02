package solaris11

import (
	"cmp"
	"context"
	"io"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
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

	p := posixcmd.PortableCommands()

	// Shells and basic utilities.
	reg(shell.Bash, "/usr/bin/bash", "/usr/bin/pfbash")
	reg(shell.Sh, "/usr/bin/sparcv7/ksh93", "/usr/bin/sparcv9/ksh93", "/usr/bin/ksh", "/usr/bin/ksh93", "/usr/bin/pfsh")
	reg(p["true"], "/usr/bin/true", "/usr/gnu/bin/true")
	reg(p["false"], "/usr/bin/false", "/usr/gnu/bin/false")
	reg(shell.Echo, "/usr/bin/echo", "/usr/gnu/bin/echo")
	reg(shell.Test, "/usr/bin/test", "/usr/gnu/bin/test", "/usr/gnu/bin/[")
	reg(p["sleep"], "/usr/bin/sleep", "/usr/gnu/bin/sleep")
	reg(p["nohup"], "/usr/bin/nohup", "/usr/gnu/bin/nohup")
	reg(p["setsid"], "/usr/bin/setsid")
	reg(p["nice"], "/usr/bin/nice", "/usr/gnu/bin/nice")
	reg(p["timeout"], "/usr/bin/timeout", "/usr/gnu/bin/timeout")
	reg(p["screen"], "/usr/bin/screen")
	reg(p["tmux"], "/usr/bin/tmux")
	reg(p["unzip"], "/usr/bin/unzip")
	reg(p["pwd"], "/usr/bin/pwd", "/usr/gnu/bin/pwd")
	reg(p["env"], "/usr/bin/env", "/usr/gnu/bin/env")
	reg(p["printenv"], "/usr/bin/printenv", "/usr/gnu/bin/printenv", "/usr/ucb/printenv")
	reg(p["which"], "/usr/bin/which")
	reg(p["basename"], "/usr/bin/basename", "/usr/gnu/bin/basename")
	reg(p["dirname"], "/usr/bin/dirname", "/usr/gnu/bin/dirname")
	reg(unixcmd.Nproc(e.host(), cmp.Or(e.Hardware.Strands, 8)), "/usr/bin/nproc")
	reg(e.cmdStat, "/usr/bin/stat")
	reg(p["readlink"], "/usr/bin/readlink")
	reg(p["realpath"], "/usr/bin/realpath", "/usr/gnu/bin/realpath")
	reg(p["mktemp"], "/usr/bin/mktemp", "/usr/gnu/bin/mktemp")
	reg(p["tee"], "/usr/bin/tee", "/usr/gnu/bin/tee")
	reg(p["du"], "/usr/bin/du", "/usr/gnu/bin/du")
	reg(p["sync"], "/usr/sbin/sync", "/usr/bin/sync")
	reg(p["clear"], "/usr/bin/clear")
	reg(p["tty"], "/usr/bin/tty")
	reg(p["stty"], "/usr/bin/stty")
	reg(p["users"], "/usr/ucb/users", "/usr/bin/users")
	reg(p["tac"], "/usr/gnu/bin/tac", "/usr/bin/tac")
	reg(p["rev"], "/usr/bin/rev")
	reg(p["nl"], "/usr/bin/nl")
	reg(p["yes"], "/usr/bin/yes", "/usr/gnu/bin/yes")
	reg(p["cmp"], "/usr/bin/cmp", "/usr/gnu/bin/cmp")
	reg(p["diff"], "/usr/bin/diff", "/usr/gnu/bin/diff")
	reg(p["expr"], "/usr/bin/expr", "/usr/xpg4/bin/expr", "/usr/gnu/bin/expr")
	reg(p["ssh-keygen"], "/usr/bin/ssh-keygen")
	reg(posixcmd.NewSshdCommand(e.SSHBanner), "/usr/lib/ssh/sshd", "/usr/sbin/sshd")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingSolaris), "/usr/sbin/ping", "/usr/bin/ping")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "solaris"), "/usr/sbin/traceroute", "/usr/bin/traceroute")
	reg(shell.PrintfCmd, "/usr/bin/printf", "/usr/gnu/bin/printf")
	reg(shell.KillCmd, "/usr/bin/kill")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(p["seq"], "/usr/bin/seq")
	reg(p["xargs"], "/usr/bin/xargs")
	reg(p["renice"], "/usr/bin/renice")
	reg(p["strip"], "/usr/bin/strip")

	// File and archive commands.
	reg(e.cmdLs, "/usr/bin/ls", "/usr/gnu/bin/ls")
	reg(p["cat"], "/usr/bin/cat")
	reg(posixcmd.CmdGNUCat, "/usr/gnu/bin/cat")
	reg(p["more"], "/usr/bin/more", "/usr/bin/less", "/usr/bin/pg")
	reg(p["rm"], "/usr/bin/rm")
	reg(posixcmd.CmdGNURm, "/usr/gnu/bin/rm")
	reg(p["mkdir"], "/usr/bin/mkdir", "/usr/gnu/bin/mkdir")
	reg(p["rmdir"], "/usr/bin/rmdir")
	reg(posixcmd.CmdGNURmdir, "/usr/gnu/bin/rmdir")
	reg(p["cp"], "/usr/bin/cp")
	reg(posixcmd.CmdGNUCp, "/usr/gnu/bin/cp")
	reg(p["mv"], "/usr/bin/mv")
	reg(posixcmd.CmdGNUMv, "/usr/gnu/bin/mv")
	reg(p["touch"], "/usr/bin/touch", "/usr/gnu/bin/touch")
	reg(p["chmod"], "/usr/bin/chmod")
	reg(posixcmd.CmdGNUChmod, "/usr/gnu/bin/chmod")
	reg(p["chown"], "/usr/bin/chown", "/usr/gnu/bin/chown")
	reg(p["ln"], "/usr/bin/ln", "/usr/gnu/bin/ln")
	reg(p["find"], "/usr/bin/find")
	reg(p["file"], "/usr/bin/file")
	reg(p["strings"], "/usr/bin/strings")
	reg(p["dd"], "/usr/bin/dd")
	reg(posixcmd.CmdGNUDD, "/usr/gnu/bin/dd")
	reg(posixcmd.CmdSolarisTar, "/usr/sbin/tar")
	reg(p["gzip"], "/usr/bin/gzip")
	reg(p["gunzip"], "/usr/bin/gunzip")
	reg(p["sha256sum"], "/usr/bin/sha256sum", "/usr/bin/sha512sum", "/usr/bin/sha1sum", "/usr/bin/md5sum")
	reg(posixcmd.CmdDigest, "/usr/bin/digest")
	reg(p["base64"], "/usr/bin/base64")
	reg(p["openssl"], "/lib/openssl/default/openssl", "/lib/openssl/default/sparcv7/openssl", "/usr/bin/openssl")

	// Text processing commands.
	reg(p["head"], "/usr/bin/head", "/usr/gnu/bin/head")
	reg(p["tail"], "/usr/bin/tail", "/usr/gnu/bin/tail")
	reg(p["grep"], "/usr/bin/grep", "/usr/xpg4/bin/grep")
	reg(posixcmd.CmdGNUGrep, "/usr/gnu/bin/grep")
	reg(p["egrep"], "/usr/bin/egrep", "/usr/xpg4/bin/egrep")
	reg(posixcmd.CmdGNUEgrepQuiet, "/usr/gnu/bin/egrep")
	reg(p["fgrep"], "/usr/bin/fgrep", "/usr/xpg4/bin/fgrep")
	reg(posixcmd.CmdGNUFgrepQuiet, "/usr/gnu/bin/fgrep")
	reg(p["wc"], "/usr/bin/wc", "/usr/gnu/bin/wc")
	reg(p["sort"], "/usr/bin/sort", "/usr/gnu/bin/sort")
	reg(p["uniq"], "/usr/bin/uniq", "/usr/gnu/bin/uniq")
	reg(p["cut"], "/usr/bin/cut", "/usr/gnu/bin/cut")
	reg(p["tr"], "/usr/bin/tr", "/usr/gnu/bin/tr")
	reg(p["sed"], "/usr/bin/sed", "/usr/xpg4/bin/sed")
	reg(posixcmd.CmdGNUSed, "/usr/gnu/bin/sed")
	reg(p["awk"], "/usr/bin/awk", "/usr/bin/nawk", "/usr/gnu/bin/awk", "/usr/xpg4/bin/awk")

	// System and Solaris recon commands.
	reg(e.cmdUname, "/usr/sbin/uname", "/usr/bin/uname", "/usr/gnu/bin/uname")
	reg(e.cmdArch, "/usr/bin/arch")
	reg(e.cmdHostid, "/usr/bin/hostid", "/usr/gnu/bin/hostid")
	reg(e.cmdID, "/usr/bin/id", "/usr/gnu/bin/id")
	reg(p["whoami"], "/usr/bin/whoami", "/usr/bin/logname", "/usr/gnu/bin/whoami", "/usr/gnu/bin/logname")
	reg(p["groups"], "/usr/bin/groups", "/usr/gnu/bin/groups")
	reg(p["getent"], "/usr/bin/getent")
	reg(e.cmdWho, "/usr/bin/who", "/usr/gnu/bin/who")
	reg(e.cmdW, "/usr/bin/w")
	reg(e.cmdPs, "/usr/bin/ps")
	reg(e.cmdPrstat, "/usr/bin/prstat")
	reg(unixcmd.Vi(unixcmd.ViClassic), "/usr/bin/vi", "/usr/bin/view", "/usr/has/bin/vi", "/usr/xpg4/bin/vi", "/usr/xpg6/bin/vi")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vim")
	reg(e.cmdVmstat, "/usr/bin/vmstat")
	reg(cmdSwap, "/usr/sbin/swap")
	reg(unixcmd.Uptime(e.host()), "/usr/bin/uptime", "/usr/gnu/bin/uptime")
	reg(p["date"], "/usr/bin/date", "/usr/gnu/bin/date")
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
	reg(p["crontab"], "/usr/bin/crontab")
	e.registerAccountCommands(reg, p["man"])

	// System shutdown and runlevel commands.
	reg(e.cmdShutdown, "/usr/sbin/shutdown")
	reg(cmdPower, "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff")
	reg(cmdInit, "/usr/sbin/init", "/sbin/init")
	reg(cmdUadmin, "/usr/sbin/uadmin", "/sbin/uadmin")

	// Transfer and remote commands.
	reg(posixcmd.NewWgetCommand(e.transferConfig()), "/usr/bin/wget")
	reg(posixcmd.NewCurlCommand(e.transferConfig()), "/usr/bin/curl")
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
func (e *Env) registerAccountCommands(reg func(shell.Command, ...string), manCmd shell.Command) {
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
	reg(func(ctx context.Context, proc *shell.Proc) int {
		return posixcmd.RunSudo(ctx, proc, path.Base(proc.Args[0]))
	}, "/usr/bin/sudo", "/usr/bin/pfexec")
	reg(manCmd, "/usr/bin/man", "/usr/bin/apropos", "/usr/bin/whatis")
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
