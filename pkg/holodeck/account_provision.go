package holodeck

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// ensureSessionAccount guarantees that the authenticated SSH user has an
// authentic home directory and a matching entry in the per-IP VFS user database
// (e.g. /etc/passwd, /etc/group, /etc/shadow, /etc/master.passwd, Windows
// win:accounts, OpenVMS DSA0:[USERS.<USER>], Plan 9 /usr/<user>, or Haiku
// /boot/system/settings/etc/passwd). It returns the resolved env.User and home.
func ensureSessionAccount(
	base *vfs.Base, overlay *vfs.Overlay, curEnv env.Persona, usr env.User, known bool,
) (resolved env.User, home string) {
	if base == nil || overlay == nil {
		if usr.Home != "" {
			return usr, usr.Home
		}
		return usr, "/tmp"
	}

	rootFS := &vfs.FS{Base: base, Over: overlay, User: "root", Group: "root", SkipSampleHooks: true}
	if known {
		if usr.Home != "" {
			ensureDirOwned(rootFS, usr.Home, usr.Name, usr.Group)
			return usr, usr.Home
		}
		return usr, "/tmp"
	}

	name := strings.TrimSpace(usr.Name)
	if !isSafeHomeUser(name) {
		return usr, "/tmp"
	}

	if prov, ok := curEnv.(env.AccountProvisioner); ok {
		home := prov.ProvisionUser(rootFS, usr)
		if home != "" {
			usr.Home = home
			return usr, home
		}
		return usr, "/tmp"
	}

	return provisionUnixAccount(rootFS, usr, name)
}

func ensureDirOwned(rootFS *vfs.FS, dir, owner, group string) {
	if dir == "" || dir == "/" || dir == "/tmp" {
		return
	}
	if _, err := rootFS.Stat(dir); err == nil {
		return
	}
	if mkErr := rootFS.Mkdir(dir, 0o750); mkErr == nil {
		grp := group
		if grp == "" {
			grp = owner
		}
		_ = rootFS.Chown(dir, owner, grp) //nolint:errcheck // best-effort home ownership
	}
}

func provisionUnixAccount(rootFS *vfs.FS, usr env.User, name string) (resolved env.User, home string) {
	homeParent := detectHomeParent(rootFS)
	home = "/tmp"
	if homeParent != "" {
		home = path.Join(homeParent, name)
	}

	rawPasswd, hasPasswd := readTextFile(rootFS, "/etc/passwd")
	if !hasPasswd {
		ensureDirOwned(rootFS, home, name, usr.Group)
		usr.Home = home
		return usr, home
	}

	// If already dynamically provisioned in this IP's overlay on an earlier
	// session, reuse its UID/GID/Home from /etc/passwd.
	if existing, found := lookupPasswdLine(rawPasswd, rootFS, name); found {
		ensureDirOwned(rootFS, existing.Home, existing.Name, existing.Group)
		return existing, existing.Home
	}

	pwField, rootShell := inspectRootPasswd(rawPasswd)
	shellPath := usr.Shell
	if shellPath == "" || !env.IsInteractiveUser(env.User{Name: name, Shell: shellPath, UID: 1000}) {
		shellPath = rootShell
	}
	if shellPath == "" {
		shellPath = "/bin/sh"
	}

	uid := allocateDynamicUID(rawPasswd, name)
	grpName, gid := provisionUnixGroup(rootFS, name, usr.Group, uid, pwField)

	usr.Name = name
	usr.UID = uid
	usr.GID = gid
	usr.Group = grpName
	usr.Home = home
	usr.Shell = shellPath

	ensureDirOwned(rootFS, home, name, grpName)

	passwdEntry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", name, pwField, uid, gid, name, home, shellPath)
	updatedPasswd := env.MergeColonEntries(rawPasswd, "", []string{passwdEntry})
	writePreservingMeta(rootFS, "/etc/passwd", updatedPasswd, 0o644)

	provisionUnixShadow(rootFS, updatedPasswd, name, pwField)
	return usr, home
}

func detectHomeParent(rootFS *vfs.FS) string {
	for _, candidate := range []string{"/export/home", "/usr/users", "/home"} {
		if st, err := rootFS.Stat(candidate); err == nil && st.Mode.IsDir() {
			return candidate
		}
	}
	return ""
}

func readTextFile(rootFS *vfs.FS, p string) (string, bool) {
	raw, err := rootFS.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func writePreservingMeta(rootFS *vfs.FS, p, content string, defaultMode fs.FileMode) {
	mode := defaultMode
	owner, group := "root", "root"
	if st, err := rootFS.Stat(p); err == nil {
		if perm := st.Mode.Perm(); perm != 0 {
			mode = perm
		}
		if st.Owner != "" {
			owner = st.Owner
		}
		if st.Group != "" {
			group = st.Group
		}
	}
	_ = rootFS.WriteFile(p, []byte(content), mode, false) //nolint:errcheck // best-effort account provisioning
	_ = rootFS.Chown(p, owner, group)                     //nolint:errcheck // best-effort meta preserve
}

func inspectRootPasswd(passwdText string) (pwField, shell string) {
	pwField = "x"
	shell = "/bin/sh"
	for line := range strings.Lines(passwdText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || f[0] != "root" {
			continue
		}
		switch f[1] {
		case "x", "*", "!":
			pwField = f[1]
		default:
			if len(f[1]) == 13 {
				// ULTRIX / legacy DES crypt placeholder directly in /etc/passwd.
				pwField = "Qp8sT4uW2yA6c" //nolint:gosec // synthetic placeholder DES crypt hash for honeypot VFS
			}
		}
		if f[6] != "" {
			shell = f[6]
		}
		break
	}
	return pwField, shell
}

func allocateDynamicUID(passwdText, name string) int {
	used := make(map[int]bool)
	for line := range strings.Lines(passwdText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			used[uid] = true
		}
	}
	sum := sha256.Sum256([]byte("dynamic-uid:" + name))
	base := 1500 + int(binary.LittleEndian.Uint32(sum[:4])%1000)
	for uid := base; uid < 60000; uid++ {
		if !used[uid] {
			return uid
		}
	}
	return 29999
}

func lookupPasswdLine(passwdText string, rootFS *vfs.FS, name string) (env.User, bool) {
	groupText, _ := readTextFile(rootFS, "/etc/group")
	for _, u := range env.ParsePasswdUsers(passwdText, groupText) {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{}, false
}

func provisionUnixGroup(rootFS *vfs.FS, name, hintGroup string, uid int, pwField string) (grpName string, gid int) {
	rawGroup, ok := readTextFile(rootFS, "/etc/group")
	if !ok {
		return name, uid
	}
	grpPw := pwField
	if len(grpPw) > 1 {
		grpPw = "*"
	}

	// Check if a shared non-privileged group (staff / users) matches hintGroup,
	// or if a group with the user's own name already exists.
	byName := make(map[string]int)
	for line := range strings.Lines(rawGroup) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 {
			continue
		}
		if g, err := strconv.Atoi(f[2]); err == nil {
			byName[f[0]] = g
		}
	}

	if existingGID, exists := byName[name]; exists {
		return name, existingGID
	}
	if hintGroup != "" && hintGroup != "root" && hintGroup != "wheel" && hintGroup != "system" {
		if existingGID, exists := byName[hintGroup]; exists {
			updated := env.MergeGroupEntries(rawGroup, "", []env.GroupSpec{
				{Name: hintGroup, Passwd: grpPw, GID: existingGID, Members: []string{name}},
			})
			writePreservingMeta(rootFS, "/etc/group", updated, 0o644)
			return hintGroup, existingGID
		}
	}

	updated := env.MergeGroupEntries(rawGroup, "", []env.GroupSpec{
		{Name: name, Passwd: grpPw, GID: uid},
	})
	writePreservingMeta(rootFS, "/etc/group", updated, 0o644)
	return name, uid
}

func provisionUnixShadow(rootFS *vfs.FS, updatedPasswd, name, pwField string) {
	if rawShadow, ok := readTextFile(rootFS, "/etc/shadow"); ok {
		hash := "$y$j9T$Z1a5bC9dE3fG7hI1jK5lM9$2oQ6sU0wY4aC8eG2iK6mO0qS4uW8yA2cE6gI0kM4oQ8"
		if strings.Contains(rawShadow, "$5$") && !strings.Contains(rawShadow, "$y$") {
			hash = "$5$Dy91kLmN$x7QpR4tV8wY2zA5bC9dE1fG3hJ6kL0mN2pQ4rS7tU9/"
		}
		updated := env.EnsureShadowSync(rawShadow, updatedPasswd, map[string]string{name: hash}, "*")
		writePreservingMeta(rootFS, "/etc/shadow", updated, 0o640)
	}
	if rawMaster, ok := readTextFile(rootFS, "/etc/master.passwd"); ok {
		hash := "$6$Dy91kLmN2pQ4rS6t$2aC4eG6iK8mO0qS2uW4yA6cE8gI0kM2oQ4sU6wY8aC0"
		switch {
		case strings.Contains(rawMaster, "$2b$"):
			hash = "$2b$10$Dy91kLmN2pQ4rS6tV8wX0yZ2aB4cD6eF8gH0jK2lM4nP6qR8sT0u"
		case strings.Contains(rawMaster, "$sha1$"):
			hash = "$sha1$24000$d9Y1kLmN2pQ4$3cE5gI7kM9oQ1sU3wY5aC7eG9iK1mO3q"
		default:
		}
		updated := env.EnsureMasterPasswdSync(rawMaster, updatedPasswd, map[string]string{name: hash})
		writePreservingMeta(rootFS, "/etc/master.passwd", updated, 0o600)
	}
	if pwField == "!" {
		rawSec, ok := readTextFile(rootFS, "/etc/security/passwd")
		if ok && !strings.Contains(rawSec, "\n"+name+":\n") && !strings.HasPrefix(rawSec, name+":\n") {
			var sb strings.Builder
			sb.WriteString(rawSec)
			if rawSec != "" && !strings.HasSuffix(rawSec, "\n") {
				sb.WriteByte('\n')
			}
			fmt.Fprintf(&sb, "\n%s:\n\tpassword = {ssha512}06$5a6b7c8d9e0f1a2b$"+
				"z5AbC8dE1fG4hI7jK0lM3nO6pQ9rS2tU5vW8xY1zA4bC7dE0fG3hI6jK9lM2nO5pQ8rS1tU4vW7xY0zA3bC6d\n"+
				"\tlastupdate = 1759449600\n", name)
			writePreservingMeta(rootFS, "/etc/security/passwd", sb.String(), 0o600)
		}
	}
}
