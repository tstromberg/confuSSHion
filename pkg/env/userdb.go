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

func shadowEpochDay(user string) int {
	sum := sha256.Sum256([]byte("shadow-day:" + user))
	// Varied realistic dates between 2024 and late 2026 (epoch days 19850..20450).
	return 19850 + int(binary.LittleEndian.Uint32(sum[:4])%600)
}
