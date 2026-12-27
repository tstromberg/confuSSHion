package debianriscv

import (
	"context"
	"io/fs"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Shared Linux command handlers exported for sibling Debian-family personas
// (such as Ubuntu 24.04 amd64) so firewall, sysctl, archive, and attribute
// logic stays in a single place.

// CmdSysctl handles Linux VFS-backed sysctl(8).
func CmdSysctl(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdSysctl(ctx, proc)
}

// CmdLsmod handles Linux lsmod(8) reading /proc/modules.
func CmdLsmod(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdLsmod(ctx, proc)
}

// CmdModprobe handles Linux modprobe(8).
func CmdModprobe(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdModprobe(ctx, proc)
}

// CmdIptables handles Linux iptables(8) and ip6tables(8).
func CmdIptables(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdIptables(ctx, proc)
}

// CmdIptablesSave handles Linux iptables-save(8) and ip6tables-save(8).
func CmdIptablesSave(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdIptablesSave(ctx, proc)
}

// CmdIptablesRestore handles Linux iptables-restore(8) and ip6tables-restore(8).
func CmdIptablesRestore(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdIptablesRestore(ctx, proc)
}

// CmdNft handles Linux nft(8).
func CmdNft(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdNft(ctx, proc)
}

// CmdUfw handles ufw(8).
func CmdUfw(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdUfw(ctx, proc)
}

// CmdSystemdDetectVirt handles systemd-detect-virt(1).
func CmdSystemdDetectVirt(ctx context.Context, proc *shell.Proc) int {
	return cmdSystemdDetectVirt(ctx, proc)
}

// CmdChroot handles chroot(8).
func CmdChroot(ctx context.Context, proc *shell.Proc) int {
	return cmdChroot(ctx, proc)
}

// CmdChattr handles chattr(1).
func CmdChattr(ctx context.Context, proc *shell.Proc) int {
	return cmdChattr(ctx, proc)
}

// CmdLsattr handles lsattr(1).
func CmdLsattr(ctx context.Context, proc *shell.Proc) int {
	return cmdLsattr(ctx, proc)
}

// CmdChpasswd handles chpasswd(8).
func CmdChpasswd(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdChpasswd(ctx, proc)
}

// CmdGNUTar handles GNU tar(1).
func CmdGNUTar(ctx context.Context, proc *shell.Proc) int {
	return cmdGNUTar(ctx, proc)
}

// CmdStat handles GNU stat(1).
func CmdStat(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdStat(ctx, proc)
}

// CmdLs handles GNU ls(1).
func CmdLs(ctx context.Context, proc *shell.Proc) int {
	return (*Env)(nil).cmdLs(ctx, proc)
}

// CmdBusyBoxLs handles BusyBox ls(1) with fixed-width long-listing columns
// and BusyBox error wording.
func CmdBusyBoxLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsBusyBox)
}

// CmdSysVLs handles SVR4-derived ls(1), as commercial Unix of the 1990s
// shipped it: fixed-width long-listing columns, and errors that name only the
// file ("/x: No such file or directory").
func CmdSysVLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsSysV)
}

// CmdUltrixLs handles the pathname diagnostics of ULTRIX ls(1).
func CmdUltrixLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsUltrix)
}

// CmdWhich handles Debian/Ubuntu debianutils which(1) (silent exit 1 when missing).
func CmdWhich(ctx context.Context, proc *shell.Proc) int {
	return cmdWhichSilent(ctx, proc)
}

// CmdGNUWhich handles GNU which(1) (prints "no <cmd> in (...)" to stderr when missing).
func CmdGNUWhich(ctx context.Context, proc *shell.Proc) int {
	return cmdWhichGNU(ctx, proc)
}

// FormatPOSIXMode formats an fs.FileMode as a standard 10-char POSIX ls mode
// string (using lowercase 'l' for symlinks rather than Go's 'L').
func FormatPOSIXMode(mode fs.FileMode) string {
	return formatPOSIXMode(mode)
}

// PrintLsColumns formats ls entries into terminal-width columns matching the
// active PTY width (or COLUMNS env var).
func PrintLsColumns(proc *shell.Proc, names []string) {
	printLsColumns(proc, names, lsTermWidth(proc))
}

// RunSystemctl executes systemctl(1) against the provided host and unit list.
func RunSystemctl(ctx context.Context, proc *shell.Proc, hostname string, units []Unit) int {
	e := &Env{Config: Config{Hostname: hostname}, Units: units}
	return e.cmdSystemctl(ctx, proc)
}
