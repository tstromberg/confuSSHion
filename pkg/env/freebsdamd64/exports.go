package freebsdamd64

import (
	"context"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Shared BSD command handlers exported for sibling FreeBSD-derived personas
// (such as DragonFly BSD) so ls, stat, sysctl, pfctl, and fetch stay in a
// single place.

// CmdLs handles BSD ls(1).
func CmdLs(ctx context.Context, proc *shell.Proc) int { return cmdLs(ctx, proc) }

// CmdStat handles BSD stat(1).
func CmdStat(ctx context.Context, proc *shell.Proc) int { return cmdStat(ctx, proc) }

// PSState returns the ps(1) STAT a BSD host shows for a web daemon.
func PSState(d *webapp.Daemon) string { return psState(d) }

// CmdJls handles jls(8) on a host with no jails.
func CmdJls(ctx context.Context, proc *shell.Proc) int { return cmdJls(ctx, proc) }
