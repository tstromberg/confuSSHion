package shell

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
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

type groupEntry struct {
	name    string
	members []string
	gid     int
}

func parseGroupsFromFS(fsys *vfs.FS) (entries []groupEntry, byGID map[int]string) {
	if fsys == nil {
		return nil, nil
	}
	raw, err := fsys.ReadFile("/etc/group")
	if err != nil {
		return nil, nil
	}
	byGID = make(map[int]string)
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 3 {
			continue
		}
		gid, convErr := strconv.Atoi(f[2])
		if convErr != nil {
			continue
		}
		if _, exists := byGID[gid]; !exists {
			byGID[gid] = f[0]
		}
		var members []string
		if len(f) >= 4 && f[3] != "" {
			for m := range strings.SplitSeq(f[3], ",") {
				m = strings.TrimSpace(m)
				if m != "" {
					members = append(members, m)
				}
			}
		}
		entries = append(entries, groupEntry{name: f[0], gid: gid, members: members})
	}
	return entries, byGID
}

// ResolveIDFromFS looks up target (by username or numeric UID) in /etc/passwd
// and /etc/group inside fsys, populating primary and all supplementary groups.
func ResolveIDFromFS(fsys *vfs.FS, target string) (IDInfo, bool) {
	if fsys == nil || target == "" {
		return IDInfo{}, false
	}
	raw, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return IDInfo{}, false
	}
	groups, byGID := parseGroupsFromFS(fsys)

	targetUID, isNumeric := strconv.Atoi(target)
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 4 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		if f[0] != target && (isNumeric != nil || uid != targetUID) {
			continue
		}
		grpName := byGID[gid]
		if grpName == "" {
			grpName = strconv.Itoa(gid)
		}
		info := IDInfo{
			User:  f[0],
			Group: grpName,
			UID:   uid,
			GID:   gid,
		}
		populateExtraGroups(&info, groups)
		return info, true
	}
	return IDInfo{}, false
}

func populateExtraGroups(info *IDInfo, groups []groupEntry) {
	var extraPairs, extraGIDs, extraNames []string
	seenGIDs := map[int]bool{info.GID: true}
	for _, g := range groups {
		if seenGIDs[g.gid] || !slices.Contains(g.members, info.User) {
			continue
		}
		seenGIDs[g.gid] = true
		extraPairs = append(extraPairs, fmt.Sprintf(",%d(%s)", g.gid, g.name))
		extraGIDs = append(extraGIDs, strconv.Itoa(g.gid))
		extraNames = append(extraNames, g.name)
	}
	info.ExtraGroups = strings.Join(extraPairs, "")
	info.ExtraGIDs = strings.Join(extraGIDs, " ")
	info.ExtraNames = strings.Join(extraNames, " ")
}

// UserGroupsFromFS returns the ordered list of primary + supplementary group
// names for user by reading /etc/passwd and /etc/group from fsys.
func UserGroupsFromFS(fsys *vfs.FS, user string) ([]string, bool) {
	info, ok := ResolveIDFromFS(fsys, user)
	if !ok {
		return nil, false
	}
	out := []string{info.Group}
	if info.ExtraNames != "" {
		out = append(out, strings.Fields(info.ExtraNames)...)
	}
	return out, true
}

// RunID implements POSIX id(1) supporting -u, -g, -G, -n, and optional target
// username arguments so `id`, `id -u`, `id -un`, `id -g`, `id -gn`, `id -G`,
// `id -Gn`, and `id <user>` all work consistently across personas.
func RunID(proc *Proc, lookup func(name string) IDInfo) int {
	var optU, optG, optBigG, optN bool
	explicitTarget := false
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
		explicitTarget = true
	}
	if target == "" {
		target = "root"
	}

	var info IDInfo
	if fsInfo, ok := ResolveIDFromFS(proc.Sh.FS, target); ok {
		info = fsInfo
		if lookup != nil {
			base := lookup(fsInfo.User)
			info.Suffix = base.Suffix
			if info.ExtraGroups == "" && base.ExtraGroups != "" {
				info.ExtraGroups = base.ExtraGroups
				info.ExtraGIDs = base.ExtraGIDs
				info.ExtraNames = base.ExtraNames
			}
		}
	} else {
		if explicitTarget && target != proc.Sh.FS.User {
			// Check whether /etc/passwd exists; if it does and target isn't in it, report no such user.
			if proc.Sh != nil && proc.Sh.FS != nil {
				if _, err := proc.Sh.FS.Stat("/etc/passwd"); err == nil {
					proc.Errorf("id: '%s': no such user", target)
					return 1
				}
			}
		}
		if lookup != nil {
			info = lookup(target)
		}
	}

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
	explicitTarget := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			explicitTarget = true
		}
	}
	if target == "" {
		target = "root"
	}
	var info IDInfo
	if fsInfo, ok := ResolveIDFromFS(proc.Sh.FS, target); ok {
		info = fsInfo
	} else {
		if explicitTarget && target != proc.Sh.FS.User {
			if proc.Sh != nil && proc.Sh.FS != nil {
				if _, err := proc.Sh.FS.Stat("/etc/passwd"); err == nil {
					proc.Errorf("id: %s: no such user", target)
					return 1
				}
			}
		}
		if lookup != nil {
			info = lookup(target)
		}
	}
	if info.User == "" {
		info.User = target
	}
	if info.Group == "" {
		info.Group = info.User
	}
	proc.Printf("%s\n", fmt.Sprintf("uid=%d(%s) gid=%d(%s)", info.UID, info.User, info.GID, info.Group))
	return 0
}

// PasswdHomeShell returns the home directory and login shell /etc/passwd
// gives user.
func PasswdHomeShell(fsys *vfs.FS, user string) (home, loginShell string, ok bool) {
	if fsys == nil || user == "" {
		return "", "", false
	}
	raw, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return "", "", false
	}
	for line := range strings.Lines(string(raw)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 7 && f[0] == user {
			return f[5], f[6], true
		}
	}
	return "", "", false
}
