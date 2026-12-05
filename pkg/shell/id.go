package shell

import (
	"fmt"
	"strings"
)

// IDInfo describes a user's numeric and named identity for POSIX id(1).
type IDInfo struct {
	User        string
	Group       string
	ExtraGroups string // e.g. ",0(wheel)" or ",2(bin),3(sys)"
	ExtraGIDs   string // space-separated extra numeric GIDs for `id -G`, e.g. "0"
	ExtraNames  string // space-separated extra group names for `id -Gn`, e.g. "wheel"
	Suffix      string // optional trailing metadata, e.g. " context=unconfined_u:..."
	UID         int
	GID         int
}

// RunID implements POSIX id(1) supporting -u, -g, -G, -n, and optional target
// username arguments so `id`, `id -u`, `id -un`, `id -g`, `id -gn`, `id -G`,
// `id -Gn`, and `id <user>` all work consistently across personas.
func RunID(proc *Proc, lookup func(name string) IDInfo) int {
	var optU, optG, optBigG, optN bool
	target := proc.Sh.FS.User
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'u':
					optU = true
				case 'g':
					optG = true
				case 'G':
					optBigG = true
				case 'n':
					optN = true
				default:
				}
			}
			continue
		}
		target = arg
	}
	if target == "" {
		target = "root"
	}
	info := lookup(target)
	if info.User == "" {
		info.User = target
	}
	if info.Group == "" {
		info.Group = info.User
	}
	switch {
	case optU && optN:
		proc.Printf("%s\n", info.User)
	case optU:
		proc.Printf("%d\n", info.UID)
	case optG && optN:
		proc.Printf("%s\n", info.Group)
	case optG:
		proc.Printf("%d\n", info.GID)
	case optBigG && optN:
		if info.ExtraNames != "" {
			proc.Printf("%s %s\n", info.Group, info.ExtraNames)
		} else {
			proc.Printf("%s\n", info.Group)
		}
	case optBigG:
		if info.ExtraGIDs != "" {
			proc.Printf("%d %s\n", info.GID, info.ExtraGIDs)
		} else {
			proc.Printf("%d\n", info.GID)
		}
	default:
		proc.Printf("uid=%d(%s) gid=%d(%s) groups=%d(%s)%s%s\n",
			info.UID, info.User, info.GID, info.Group, info.GID, info.Group, info.ExtraGroups, info.Suffix)
	}
	return 0
}

// RunIDCompact formats id(1) without the `groups=` field (used by BusyBox
// OpenWrt and vintage ULTRIX) while still supporting -u/-g/-G/-n flags.
func RunIDCompact(proc *Proc, lookup func(name string) IDInfo) int {
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.ContainsAny(arg[1:], "ugGn") {
			return RunID(proc, lookup)
		}
	}
	target := proc.Sh.FS.User
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}
	if target == "" {
		target = "root"
	}
	info := lookup(target)
	if info.User == "" {
		info.User = target
	}
	if info.Group == "" {
		info.Group = info.User
	}
	proc.Printf("%s\n", fmt.Sprintf("uid=%d(%s) gid=%d(%s)", info.UID, info.User, info.GID, info.Group))
	return 0
}
