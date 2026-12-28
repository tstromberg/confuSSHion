package unixcmd

import (
	"context"
	"slices"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// ZFSConfig configures shared zpool(8) and zfs(8) commands for OpenZFS hosts.
type ZFSConfig struct {
	Version       string // e.g. "zfs-2.4.4-1\nzfs-kmod-2.4.4-1\n"
	RequireSubcmd bool   // print usage and exit 2 when invoked with no subcommand
	Status        string
	PoolList      string
	IOStat        string
	DatasetList   string
	SnapshotList  string
	GetOutput     string
}

// ZFS returns zpool(8) and zfs(8) commands backed by cfg.
func ZFS(cfg ZFSConfig) (zpoolCmd, zfsCmd shell.Command) {
	zpoolCmd = func(_ context.Context, p *shell.Proc) int {
		if len(p.Args) < 2 {
			if cfg.RequireSubcmd {
				p.Errorf("missing command\nusage: zpool command args ...")
				return 2
			}
		}
		sub := "status"
		if len(p.Args) > 1 {
			sub = p.Args[1]
		}
		switch sub {
		case "status":
			if slices.Contains(p.Args[2:], "-x") {
				p.Printf("all pools are healthy\n")
				return 0
			}
			p.Printf("%s", cfg.Status)
		case "list":
			p.Printf("%s", cfg.PoolList)
		case "iostat":
			if cfg.IOStat != "" {
				p.Printf("%s", cfg.IOStat)
				return 0
			}
			p.Printf("%s", cfg.PoolList)
		case "--version", "version":
			if cfg.Version != "" {
				p.Printf("%s", cfg.Version)
				return 0
			}
		default:
			if cfg.RequireSubcmd {
				p.Errorf("zpool: unrecognized command '%s'", sub)
				return 2
			}
			if p.Sh.FS.User != "root" {
				p.Errorf("cannot %s: permission denied", sub)
				return 1
			}
		}
		return 0
	}

	zfsCmd = func(_ context.Context, p *shell.Proc) int {
		if len(p.Args) < 2 && cfg.RequireSubcmd {
			p.Errorf("missing command\nusage: zfs command args ...")
			return 2
		}
		sub := "list"
		if len(p.Args) > 1 {
			sub = p.Args[1]
		}
		switch sub {
		case "--version", "version":
			if cfg.Version != "" {
				p.Printf("%s", cfg.Version)
				return 0
			}
		case "list":
			if cfg.SnapshotList != "" && (slices.Contains(p.Args[2:], "snapshot") || slices.Contains(p.Args[2:], "all")) {
				p.Printf("%s", cfg.SnapshotList)
				return 0
			}
			p.Printf("%s", cfg.DatasetList)
		case "get":
			if cfg.GetOutput != "" {
				p.Printf("%s", cfg.GetOutput)
				return 0
			}
			if p.Sh.FS.User != "root" {
				p.Errorf("cannot get: permission denied")
				return 1
			}
		default:
			if cfg.RequireSubcmd {
				p.Errorf("zfs: unrecognized command '%s'", sub)
				return 2
			}
			if p.Sh.FS.User != "root" {
				p.Errorf("cannot %s: permission denied", sub)
				return 1
			}
		}
		return 0
	}

	return zpoolCmd, zfsCmd
}
