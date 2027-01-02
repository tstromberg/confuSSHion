// Package posixcmd implements the commands that Unix personas share.
package posixcmd

import (
	"context"
	"io/fs"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// PortableCommands returns OS-independent POSIX command implementations keyed
// by short command name so VFS-backed personas can register them at their own
// paths without duplicating code.
func PortableCommands() map[string]shell.Command {
	m := map[string]shell.Command{
		"true":       func(context.Context, *shell.Proc) int { return 0 },
		"false":      func(context.Context, *shell.Proc) int { return 1 },
		"echo":       shell.Echo,
		"printf":     shell.PrintfCmd,
		"kill":       shell.KillCmd,
		"test":       shell.Test,
		"[":          shell.Test,
		"sleep":      solarisWrapper.sleep,
		"unzip":      cmdUnzip,
		"pwd":        cmdPwd,
		"printenv":   cmdPrintenv,
		"which":      cmdWhich,
		"basename":   cmdBasename,
		"dirname":    cmdDirname,
		"readlink":   cmdReadlink,
		"realpath":   cmdRealpath,
		"mktemp":     cmdMktemp,
		"tee":        cmdTee,
		"du":         cmdDu,
		"locate":     cmdLocate,
		"sync":       cmdSync,
		"clear":      cmdClear,
		"tty":        cmdTTY,
		"stty":       cmdStty,
		"users":      cmdUsers,
		"hostid":     cmdHostid,
		"seq":        cmdSeq,
		"renice":     cmdRenice,
		"strip":      cmdStrip,
		"cat":        cmdCat,
		"tac":        cmdTac,
		"rev":        cmdRev,
		"nl":         cmdNl,
		"yes":        cmdYes,
		"cmp":        cmdCmp,
		"diff":       cmdDiff,
		"expr":       cmdExpr,
		"more":       cmdPager,
		"less":       cmdPager,
		"rm":         cmdRm,
		"mkdir":      cmdMkdir,
		"mkfifo":     cmdMkfifo,
		"rmdir":      cmdRmdir,
		"cp":         cmdCp,
		"mv":         cmdMv,
		"touch":      cmdTouch,
		"chmod":      cmdChmod,
		"chown":      cmdChown,
		"ln":         cmdLn,
		"find":       cmdFind,
		"file":       cmdFile,
		"strings":    cmdStrings,
		"dd":         cmdDD,
		"gzip":       cmdGzip,
		"gunzip":     cmdGunzip,
		"sha256sum":  cmdChecksum,
		"sha512sum":  cmdChecksum,
		"sha1sum":    cmdChecksum,
		"md5sum":     cmdChecksum,
		"base64":     cmdBase64,
		"openssl":    cmdOpenSSL,
		"ssh-keygen": cmdSSHKeygen,
		"head":       cmdHead,
		"tail":       cmdTail,
		"grep":       cmdGrep,
		"egrep":      cmdEgrep,
		"fgrep":      cmdFgrep,
		"wc":         cmdWc,
		"sort":       cmdSort,
		"uniq":       cmdUniq,
		"cut":        cmdCut,
		"tr":         cmdTr,
		"sed":        cmdSed,
		"awk":        cmdAwk,
		"date":       cmdDate,
		"whoami":     cmdWhoami,
		"logname":    cmdWhoami,
		"groups":     cmdGroups,
		"getent":     cmdGetent,
		"crontab":    cmdCrontab,
		"man":        cmdMan,
		"apropos":    cmdMan,
		"whatis":     cmdMan,
	}
	solarisWrapper.commands(m)
	return m
}

// CmdSolarisTar implements Solaris tar(1).
func CmdSolarisTar(ctx context.Context, proc *shell.Proc) int { return cmdTar(ctx, proc) }

// CmdDigest implements Solaris digest(1).
func CmdDigest(ctx context.Context, proc *shell.Proc) int { return cmdDigest(ctx, proc) }

// FormatMode formats an fs.FileMode as a 10-character ls mode string.
func FormatMode(mode fs.FileMode) string { return formatMode(mode) }

// ClassifySuffix returns the ls -F indicator suffix for mode when enabled.
func ClassifySuffix(mode fs.FileMode, enabled bool) string { return classifySuffix(mode, enabled) }

// FormatLsTime formats a timestamp for ls -l output.
func FormatLsTime(t, now time.Time) string { return formatLsTime(t, now) }

// FormatLsSize formats a file size or device major/minor for ls -l output.
func FormatLsSize(n vfs.Node, human bool) string { return formatLsSize(n, human) }

// FormatHumanBytes formats a byte count with K/M/G suffixes.
func FormatHumanBytes(n uint64) string { return formatHumanBytes(n) }

// DefaultRoot returns "root" when name is empty.
func DefaultRoot(name string) string { return defaultRoot(name) }

// ResolveGroupIDFromFS resolves a group name or numeric GID against /etc/group.
func ResolveGroupIDFromFS(fsys *vfs.FS, group string) (int, bool) {
	return resolveGroupIDFromFS(fsys, group)
}

// StatFileType returns the human-readable file type string for stat(1).
func StatFileType(mode fs.FileMode) string { return statFileType(mode) }

// CopyPath copies src to dst within fsys (optionally recursively).
func CopyPath(fsys *vfs.FS, src, dst string, recursive bool) error {
	return copyPath(fsys, src, dst, recursive)
}

// ApplyGNUCoreutils replaces Solaris-flavored file and text commands in
// portable with GNU coreutils / GNU grep equivalents so Linux, Hurd, Haiku,
// and ArcaOS personas never leak Solaris error wording or exit codes.
// Personas shipping GNU grep >= 3.8 may additionally override egrep/fgrep
// with CmdGNUEgrep and CmdGNUFgrep for the obsolescence warning.
func ApplyGNUCoreutils(portable map[string]shell.Command) {
	gnuWrapper.commands(portable)
	portable["chmod"] = CmdGNUChmod
	portable["cp"] = CmdGNUCp
	portable["date"] = cmdGNUDate
	portable["mv"] = CmdGNUMv
	portable["rm"] = CmdGNURm
	portable["rmdir"] = CmdGNURmdir
	portable["dd"] = CmdGNUDD
	portable["grep"] = CmdGNUGrep
	portable["egrep"] = CmdGNUEgrepQuiet
	portable["fgrep"] = CmdGNUFgrepQuiet
	portable["sed"] = CmdGNUSed
}

// ApplyBSDCoreutils replaces Solaris-flavored file and text commands in
// portable with BSD equivalents for FreeBSD, OpenBSD, NetBSD, DragonFly BSD,
// macOS, Rhapsody, NeXTSTEP, and ULTRIX personas.
func ApplyBSDCoreutils(portable map[string]shell.Command) {
	bsdWrapper.commands(portable)
	portable["chmod"] = CmdBSDChmod
	portable["cp"] = CmdBSDCp
	portable["mv"] = CmdBSDMv
	portable["rm"] = CmdBSDRm
	portable["rmdir"] = CmdBSDRmdir
	portable["grep"] = CmdBSDGrep
	portable["egrep"] = CmdBSDEgrep
	portable["fgrep"] = CmdBSDFgrep
	portable["sed"] = CmdBSDSed
}

// ApplyBusyBoxCoreutils replaces Solaris-flavored file and text commands in
// portable with BusyBox equivalents.
func ApplyBusyBoxCoreutils(portable map[string]shell.Command) {
	busyBoxWrapper.commands(portable)
	portable["cat"] = CmdBusyBoxCat
	portable["base64"] = CmdBusyBoxBase64
	portable["chmod"] = CmdBusyBoxChmod
	portable["cp"] = CmdBusyBoxCp
	portable["mv"] = CmdBusyBoxMv
	portable["rm"] = CmdBusyBoxRm
	portable["rmdir"] = CmdBusyBoxRmdir
	portable["grep"] = CmdBusyBoxGrep
	portable["egrep"] = CmdBusyBoxEgrep
	portable["fgrep"] = CmdBusyBoxFgrep
	portable["sed"] = CmdBusyBoxSed
}
