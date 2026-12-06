package env

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// GroupSpec describes a Unix group entry to merge into /etc/group.
type GroupSpec struct {
	Name    string
	Passwd  string
	Members []string
	GID     int
}

// ReadNodeText reads regular file content from a VFS node backed by either
// in-memory Data or an io.ReaderAt Source.
func ReadNodeText(n *vfs.Node) string {
	if n == nil {
		return ""
	}
	if len(n.Data) > 0 {
		return string(n.Data)
	}
	if n.Source != nil && n.Size > 0 {
		if raw, err := io.ReadAll(io.NewSectionReader(n.Source, 0, n.Size)); err == nil {
			return string(raw)
		}
	}
	return ""
}

// MergeColonEntries preserves existing (or fallback when existing is empty)
// and appends any colon-delimited entry whose key (field 0) is not yet present.
func MergeColonEntries(existing, fallback string, entries []string) string {
	base := existing
	if strings.TrimSpace(base) == "" {
		base = fallback
	}
	seen := make(map[string]bool)
	var lines []string
	for line := range strings.Lines(base) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if key, _, ok := strings.Cut(trimmed, ":"); ok {
			seen[key] = true
		}
		lines = append(lines, trimmed)
	}
	for _, entry := range entries {
		trimmed := strings.TrimRight(entry, "\r\n")
		if trimmed == "" {
			continue
		}
		key, _, ok := strings.Cut(trimmed, ":")
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		lines = append(lines, trimmed)
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// MergeGroupEntries preserves existing /etc/group (or fallback when empty),
// appends missing groups, and merges missing members into existing groups
// without duplicating usernames.
func MergeGroupEntries(existing, fallback string, specs []GroupSpec) string {
	base := existing
	if strings.TrimSpace(base) == "" {
		base = fallback
	}
	var lines []string
	idxByName := make(map[string]int)
	for line := range strings.Lines(base) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok {
			idxByName[name] = len(lines)
		}
		lines = append(lines, trimmed)
	}

	for _, spec := range specs {
		if idx, ok := idxByName[spec.Name]; ok {
			parts := strings.Split(lines[idx], ":")
			for len(parts) < 4 {
				parts = append(parts, "")
			}
			var members []string
			for m := range strings.SplitSeq(parts[3], ",") {
				m = strings.TrimSpace(m)
				if m != "" && !slices.Contains(members, m) {
					members = append(members, m)
				}
			}
			for _, m := range spec.Members {
				if m != "" && !slices.Contains(members, m) {
					members = append(members, m)
				}
			}
			parts[3] = strings.Join(members, ",")
			lines[idx] = strings.Join(parts, ":")
			continue
		}
		pw := spec.Passwd
		if pw == "" {
			pw = "x"
		}
		idxByName[spec.Name] = len(lines)
		lines = append(lines, fmt.Sprintf("%s:%s:%d:%s",
			spec.Name, pw, spec.GID, strings.Join(spec.Members, ",")))
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// EnsureShadowSync merges existingShadow with passwdContent so every account in
// /etc/passwd has a corresponding /etc/shadow line with realistic varied change
// dates and OS-authentic hashes for entries in hashOverrides.
func EnsureShadowSync(existingShadow, passwdContent string, hashOverrides map[string]string, defaultLock string) string {
	if defaultLock == "" {
		defaultLock = "*"
	}
	existing := make(map[string]string)
	for line := range strings.Lines(existingShadow) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok {
			existing[name] = trimmed
		}
	}

	var out []string
	seen := make(map[string]bool)
	for line := range strings.Lines(passwdContent) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		name, _, ok := strings.Cut(trimmed, ":")
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		day := shadowEpochDay(name)
		if hash, overridden := hashOverrides[name]; overridden {
			out = append(out, fmt.Sprintf("%s:%s:%d:0:99999:7:::", name, hash, day))
			continue
		}
		if prev, hasPrev := existing[name]; hasPrev {
			out = append(out, prev)
			continue
		}
		out = append(out, fmt.Sprintf("%s:%s:%d:0:99999:7:::", name, defaultLock, day))
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// EnsureMasterPasswdSync synchronizes BSD /etc/master.passwd with /etc/passwd
// while preserving existing base entries and applying hashOverrides for
// interactive accounts.
func EnsureMasterPasswdSync(existingMaster, passwdContent string, hashOverrides map[string]string) string {
	existing := make(map[string]string)
	for line := range strings.Lines(existingMaster) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok {
			existing[name] = trimmed
		}
	}

	var out []string
	seen := make(map[string]bool)
	for line := range strings.Lines(passwdContent) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 7 || seen[f[0]] {
			continue
		}
		name := f[0]
		seen[name] = true
		if prev, hasPrev := existing[name]; hasPrev {
			hash, overridden := hashOverrides[name]
			if !overridden {
				out = append(out, prev)
				continue
			}
			pf := strings.Split(prev, ":")
			if len(pf) >= 10 {
				pf[1] = hash
				out = append(out, strings.Join(pf, ":"))
				continue
			}
		}
		pw := "*"
		if hash, overridden := hashOverrides[name]; overridden {
			pw = hash
		}
		class := ""
		if name == "root" {
			class = "daemon"
		} else if uid, err := strconv.Atoi(f[2]); err == nil && uid >= 1000 && uid < 30000 {
			class = "staff"
		}
		out = append(out, fmt.Sprintf("%s:%s:%s:%s:%s:0:0:%s:%s:%s",
			name, pw, f[2], f[3], class, f[4], f[5], f[6]))
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// ParsePasswdUsers parses /etc/passwd and /etc/group into env.User records.
func ParsePasswdUsers(passwdText, groupText string) []User {
	groupNames := make(map[int]string)
	for line := range strings.Lines(groupText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 3 {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				if _, exists := groupNames[gid]; !exists {
					groupNames[gid] = f[0]
				}
			}
		}
	}
	var users []User
	for line := range strings.Lines(passwdText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := groupNames[gid]
		if grp == "" {
			grp = strconv.Itoa(gid)
		}
		users = append(users, User{
			Name:  f[0],
			UID:   uid,
			GID:   gid,
			Group: grp,
			GECOS: f[4],
			Home:  f[5],
			Shell: f[6],
		})
	}
	return users
}

// IsInteractiveUser reports whether u represents a real interactive login
// account (as opposed to a locked, disabled, or service account using nologin/false).
func IsInteractiveUser(u User) bool {
	name := strings.TrimSpace(u.Name)
	if u.Locked || name == "" {
		return false
	}
	lowerName := strings.ToLower(name)
	if lowerName == "nobody" || lowerName == "nfsnobody" {
		return false
	}
	shell := strings.ToLower(strings.TrimSpace(u.Shell))
	if shell == "" {
		return false
	}
	if shell == "dcl" {
		return true
	}
	switch shell {
	case "/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin",
		"/bin/sync", "/usr/sbin/sync", "/sbin/halt", "/sbin/shutdown",
		"/usr/lib/uucp/uucico", "/bin/true", "/usr/bin/true":
		return false
	default:
		if strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false") {
			return false
		}
	}
	// On Unix systems, UIDs 1..99 belong to system/service accounts (daemon,
	// bin, sys, operator, news, uucp, sshd, etc.) rather than human logins.
	if u.UID > 0 && u.UID < 100 {
		return false
	}
	return true
}

// SubnetJumpIP derives a realistic jump-host IP on the persona's own /24 subnet
// (e.g. "10.32.4.14" -> "10.32.4.2") for Last-login and auth log entries.
func SubnetJumpIP(ipv4, fallback string) string {
	parts := strings.Split(strings.TrimSpace(ipv4), ".")
	if len(parts) == 4 {
		last := "2"
		if parts[3] == "2" {
			last = "3"
		}
		return parts[0] + "." + parts[1] + "." + parts[2] + "." + last
	}
	if fallback != "" {
		return fallback
	}
	return "10.0.0.2"
}

func shadowEpochDay(user string) int {
	sum := sha256.Sum256([]byte("shadow-day:" + user))
	// Varied realistic dates between 2024 and late 2026 (epoch days 19850..20450).
	return 19850 + int(binary.LittleEndian.Uint32(sum[:4])%600)
}

// ResolveNumericOwners replaces numeric Owner and Group IDs (such as "0" from
// BSD base tarballs that omit /etc/passwd) with names from /etc/passwd and
// /etc/group in nodes.
func ResolveNumericOwners(nodes map[string]*vfs.Node) {
	users := make(map[string]string)
	for line := range strings.Lines(ReadNodeText(nodes["/etc/passwd"])) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 3 && users[f[2]] == "" {
			users[f[2]] = f[0]
		}
	}
	groups := make(map[string]string)
	for line := range strings.Lines(ReadNodeText(nodes["/etc/group"])) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 3 && groups[f[2]] == "" {
			groups[f[2]] = f[0]
		}
	}
	if len(users) == 0 && len(groups) == 0 {
		return
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if name := users[n.Owner]; name != "" {
			n.Owner = name
		}
		if name := groups[n.Group]; name != "" {
			n.Group = name
		}
	}
}
