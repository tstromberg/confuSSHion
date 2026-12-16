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
	"k8s.io/klog/v2"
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

	rootFS := &vfs.FS{Base: base, Over: overlay, User: "root", Group: "root", SkipSampleHooks: true, System: true}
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

// seedDynamicUnixHome populates standard dotfiles (from /etc/skel when present)
// and a realistic shell history for newly provisioned Unix accounts so probes
// checking ~/.bash_history or home directory contents see a lived-in account.
func seedDynamicUnixHome(rootFS *vfs.FS, home, owner, group, shellPath string) {
	if home == "" || home == "/" || home == "/tmp" {
		return
	}
	grp := group
	if grp == "" {
		grp = owner
	}
	putIfMissing := func(rel, body string, mode fs.FileMode) {
		p := path.Join(home, rel)
		if _, err := rootFS.Stat(p); err == nil {
			return
		}
		_ = rootFS.WriteFile(p, []byte(body), mode, false) //nolint:errcheck // best-effort home seeding
		_ = rootFS.Chown(p, owner, grp)                    //nolint:errcheck // best-effort home ownership
	}

	// Copy /etc/skel dotfiles if present in the base image.
	skelCopied := false
	if entries, err := rootFS.ReadDir("/etc/skel"); err == nil {
		for _, name := range entries {
			src := path.Join("/etc/skel", name)
			st, statErr := rootFS.Stat(src)
			if statErr != nil || st.Mode.IsDir() {
				continue
			}
			if data, readErr := rootFS.ReadFile(src); readErr == nil {
				mode := st.Mode.Perm()
				if mode == 0 {
					mode = 0o644
				}
				putIfMissing(name, string(data), mode)
				skelCopied = true
			}
		}
	}
	if !skelCopied {
		putIfMissing(".profile", "# ~/.profile: executed by the command interpreter for login shells.\n"+
			"if [ -n \"$BASH_VERSION\" ] && [ -f \"$HOME/.bashrc\" ]; then\n"+
			"    . \"$HOME/.bashrc\"\n"+
			"fi\n"+
			"PATH=\"$HOME/bin:$HOME/.local/bin:$PATH\"\n", 0o644)
		if strings.HasSuffix(shellPath, "bash") {
			putIfMissing(".bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\n"+
				"PS1='\\u@\\h:\\w\\$ '\n"+
				"alias ll='ls -alF'\n"+
				"alias la='ls -A'\n", 0o644)
		}
	}

	histName := ".bash_history"
	switch {
	case strings.HasSuffix(shellPath, "/ash") || shellPath == "ash":
		histName = ".ash_history"
	case strings.HasSuffix(shellPath, "/csh") || strings.HasSuffix(shellPath, "/tcsh"):
		histName = ".history"
	case strings.HasSuffix(shellPath, "/sh") || strings.HasSuffix(shellPath, "/dash") || strings.HasSuffix(shellPath, "/ksh"):
		histName = ".sh_history"
	default:
	}
	putIfMissing(histName, buildDynamicHistory(owner, histName), 0o600)

	// Seed a minimal ~/.ssh directory so `cd .ssh` succeeds on newly provisioned
	// accounts rather than exposing an uninitialized home directory.
	sshDir := path.Join(home, ".ssh")
	if _, err := rootFS.Stat(sshDir); err != nil {
		if mkErr := rootFS.Mkdir(sshDir, 0o700); mkErr == nil {
			_ = rootFS.Chown(sshDir, owner, grp) //nolint:errcheck // best-effort ssh dir ownership
		}
	}
	putIfMissing(".ssh/known_hosts", "", 0o644)
}

// ensureSessionSSHAuth makes the VFS consistent with how the user just
// authenticated over SSH. When a session authenticates via publickey, the
// accepted key must appear in the account's authorized_keys file (and in
// Dropbear / Windows administrators_authorized_keys where applicable) so
// checking `cd .ssh && cat authorized_keys` never contradicts the login.
func ensureSessionSSHAuth(
	base *vfs.Base, overlay *vfs.Overlay, curEnv env.Persona,
	usr env.User, home, authMethod, publicKey string,
) {
	if base == nil || overlay == nil {
		return
	}
	if authMethod != "publickey" {
		return
	}
	key := strings.TrimSpace(publicKey)
	if key == "" || home == "" || home == "/tmp" || strings.HasPrefix(home, ">") {
		return
	}
	rootFS := &vfs.FS{Base: base, Over: overlay, User: "root", Group: "root", SkipSampleHooks: true, System: true}
	owner := usr.Name
	if owner == "" {
		owner = "root"
	}
	grp := usr.Group
	if grp == "" {
		grp = owner
	}
	ensureKeyFile := func(keyPath, fileOwner, fileGroup string, dirMode, fileMode fs.FileMode) {
		dir := path.Dir(keyPath)
		if dir != "/" && dir != "." {
			if _, err := rootFS.Stat(dir); err != nil {
				if mkErr := rootFS.Mkdir(dir, dirMode); mkErr == nil {
					_ = rootFS.Chown(dir, fileOwner, fileGroup) //nolint:errcheck // best-effort dir ownership
				}
			}
		}
		existing, _ := readTextFile(rootFS, keyPath)
		for line := range strings.Lines(existing) {
			if strings.TrimSpace(line) == key {
				return
			}
		}
		var sb strings.Builder
		sb.WriteString(existing)
		if existing != "" && !strings.HasSuffix(existing, "\n") {
			sb.WriteByte('\n')
		}
		sb.WriteString(key)
		sb.WriteByte('\n')
		_ = rootFS.WriteFile(keyPath, []byte(sb.String()), fileMode, false) //nolint:errcheck // best-effort authorized_keys seeding
		_ = rootFS.Chown(keyPath, fileOwner, fileGroup)                     //nolint:errcheck // best-effort ownership
	}

	// OpenVMS: seed native SSH2 authorization directory.
	if strings.HasPrefix(home, "/DSA0/") || strings.HasPrefix(home, "/SYS$") {
		ssh2Dir := path.Join(home, "SSH2")
		if _, err := rootFS.Stat(ssh2Dir); err != nil {
			_ = rootFS.Mkdir(ssh2Dir, 0o700) //nolint:errcheck // best-effort VMS SSH2 dir
			_ = rootFS.Chown(ssh2Dir, owner, grp)
		}
		ensureKeyFile(path.Join(ssh2Dir, "PUBLIC_KEY.PUB"), owner, grp, 0o700, 0o600)
		authPath := path.Join(ssh2Dir, "AUTHORIZATION.")
		if _, err := rootFS.Stat(authPath); err != nil {
			_ = rootFS.WriteFile(authPath, []byte("Key PUBLIC_KEY.PUB\r\n"), 0o600, false) //nolint:errcheck // best-effort VMS SSH2 auth file
			_ = rootFS.Chown(authPath, owner, grp)                                         //nolint:errcheck // best-effort ownership
		}
		return
	}

	// Windows OpenSSH: user's .ssh/authorized_keys, plus administrators_authorized_keys
	// when authenticating as Administrator on modern Windows with ProgramData\ssh.
	if strings.HasPrefix(home, "/C/") || strings.HasPrefix(home, "/c/") {
		ensureKeyFile(path.Join(home, ".ssh/authorized_keys"), owner, grp, 0o700, 0o600)
		if strings.EqualFold(owner, "Administrator") {
			if _, err := rootFS.Stat("/C/ProgramData/ssh"); err == nil {
				ensureKeyFile("/C/ProgramData/ssh/administrators_authorized_keys", "Administrator", "Administrators", 0o750, 0o644)
			}
		}
		return
	}

	// POSIX / Linux / BSD / macOS / Solaris / AIX / UnixWare / ULTRIX / Haiku / z/OS / OS/400.
	sshDir := path.Join(home, ".ssh")
	ensureKeyFile(path.Join(sshDir, "authorized_keys"), owner, grp, 0o700, 0o600)
	knownPath := path.Join(sshDir, "known_hosts")
	if data, err := rootFS.ReadFile(knownPath); err != nil || len(data) == 0 {
		knownLine := ""
		if curEnv != nil && curEnv.Info().IPv4 != "" {
			jumpIP := env.SubnetJumpIP(curEnv.Info().IPv4, "")
			if jumpIP != "" {
				knownLine = jumpIP + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKm7pQ2vR8sT1uW4xY7zA0bC3dE6fG9hJ2kL5mN8pQ1r\n"
			}
		}
		_ = rootFS.WriteFile(knownPath, []byte(knownLine), 0o644, false) //nolint:errcheck // best-effort known_hosts seeding
		_ = rootFS.Chown(knownPath, owner, grp)                          //nolint:errcheck // best-effort ownership
	}
	// OpenWrt / Dropbear also checks /etc/dropbear/authorized_keys for root.
	if owner == "root" {
		if st, err := rootFS.Stat("/etc/dropbear"); err == nil && st.Mode.IsDir() {
			ensureKeyFile("/etc/dropbear/authorized_keys", "root", "root", 0o700, 0o600)
		}
	}
}

func buildDynamicHistory(owner, histName string) string {
	pool := []string{
		"ls -la",
		"pwd",
		"uptime",
		"df -h",
		"free -h",
		"ps aux | head -n 20",
		"who",
		"last -n 10",
		"cat /etc/os-release",
		"uname -a",
		"ip -br a",
		"ss -tuln",
		"du -sh ~/*",
		"ls -lh /var/log",
		"tail -n 30 ~/.bashrc",
		"env | sort",
		"date",
		"id",
		"crontab -l",
		"find ~ -maxdepth 2 -ls",
		"top -b -n 1 | head -n 20",
		"cat /proc/loadavg",
		"lsblk",
		"mount | column -t",
		"grep -i error /var/log/syslog 2>/dev/null | tail -n 10",
		"ps -ef | grep sshd",
		"cat /etc/hosts",
		"cat /etc/resolv.conf",
		"w",
		"df -i",
		"free -m",
		"dmesg | tail -n 20",
		"systemctl list-units --failed",
		"systemctl list-timers --no-pager",
		"ls -la /tmp",
		"history | tail -n 20",
		"screen -ls",
		"tmux ls",
		"tar -tzf backup.tar.gz 2>/dev/null | head",
		"scp -V",
		"ssh -V",
		"which python3 git curl",
		"python3 --version",
		"clear",
		"exit",
	}
	if histName == ".ash_history" {
		pool = []string{
			"ls -la",
			"pwd",
			"uptime",
			"df -h",
			"free -m",
			"ps",
			"cat /etc/os-release",
			"uname -a",
			"netstat -tln",
			"netstat -tan",
			"du -sh ~/*",
			"ls -lh /var/log",
			"cat /etc/profile",
			"env | sort",
			"date",
			"id",
			"find ~ -maxdepth 2",
			"top -bn1 | head -n 20",
			"cat /proc/loadavg",
			"cat /proc/meminfo | head -n 10",
			"cat /proc/net/dev",
			"cat /etc/hosts",
			"cat /etc/resolv.conf",
			"hostname -i",
			"nproc",
			"apk info | wc -l",
			"apk info -v | head -n 20",
			"curl -V",
			"which curl apk sshd",
			"ls -la /tmp",
			"ls -la /var/lib/db/sbom",
			"cat /etc/apk/repositories",
			"cat /etc/apk/world",
			"busybox --list | wc -l",
			"wc -l /etc/passwd",
			"stat /etc/os-release",
			"sha256sum /etc/os-release",
			"ls -la /usr/lib | head -n 20",
			"cat /proc/mounts",
			"ls -la /run/secrets/kubernetes.io/serviceaccount",
			"clear",
			"exit",
		}
	}
	sum := sha256.Sum256([]byte("dynamic-history:" + owner))
	// Deterministically select 34-44 lines per username so accounts look lived-in
	// and varied rather than uniform.
	count := 34 + int(sum[0]%11)
	offset := int(sum[1]) % len(pool)
	lines := make([]string, 0, count)
	for i := range count - 1 {
		lines = append(lines, pool[(offset+i)%len(pool)])
	}
	lines = append(lines, "exit")
	return strings.Join(lines, "\n") + "\n"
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
	seedDynamicUnixHome(rootFS, home, name, grpName, shellPath)

	passwdEntry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", name, pwField, uid, gid, name, home, shellPath)
	updatedPasswd := env.MergeColonEntries(rawPasswd, "", []string{passwdEntry})
	writePreservingMeta(rootFS, "/etc/passwd", updatedPasswd, 0o644)

	provisionUnixShadow(rootFS, updatedPasswd, name, pwField)
	return usr, home
}

func detectHomeParent(rootFS *vfs.FS) string {
	for _, candidate := range []string{"/export/home", "/usr/users", "/Users", "/usr/people", "/home"} {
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
		switch {
		case f[1] == "x" || f[1] == "*" || f[1] == "!":
			pwField = f[1]
		case strings.HasPrefix(f[1], "$1$"):
			// Embedded Linux (e.g. BusyBox / uClibc) MD5 crypt hash directly in /etc/passwd.
			pwField = "$1$9kLmN2pQ$r4S8tU2vW6xY0zA3bC7dE1" //nolint:gosec // synthetic placeholder MD5 crypt hash for honeypot VFS
		case len(f[1]) == 13:
			// ULTRIX / legacy DES crypt placeholder directly in /etc/passwd.
			pwField = "Qp8sT4uW2yA6c" //nolint:gosec // synthetic placeholder DES crypt hash for honeypot VFS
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

// provisionServiceAccount adds acct to the per-IP user database as the
// application that runs as it would have created it: a system account with
// its own home, no login shell and no dotfiles, and its UID when that is
// free. An account already there, or a persona without /etc/passwd, is left
// alone.
func provisionServiceAccount(rootFS *vfs.FS, acct env.User) {
	name := acct.Name
	rawPasswd, ok := readTextFile(rootFS, "/etc/passwd")
	if !ok || !isSafeHomeUser(name) {
		return
	}
	if _, found := lookupPasswdLine(rawPasswd, rootFS, name); found {
		return
	}
	rawGroup, _ := readTextFile(rootFS, "/etc/group")
	pwField, _ := inspectRootPasswd(rawPasswd)
	uid := freeServiceID(acct.UID, rawPasswd, rawGroup)
	group, gid := provisionUnixGroup(rootFS, name, acct.Group, uid, pwField)
	shell := acct.Shell
	if shell == "" {
		shell = nologinShell(rawPasswd)
	}
	home := acct.Home
	if home == "" {
		home = "/"
	}
	entry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", name, pwField, uid, gid, acct.GECOS, home, shell)
	updated := env.MergeColonEntries(rawPasswd, "", []string{entry})
	writePreservingMeta(rootFS, "/etc/passwd", updated, 0o644)
	if rawShadow, ok := readTextFile(rootFS, "/etc/shadow"); ok {
		writePreservingMeta(rootFS, "/etc/shadow", env.EnsureShadowSync(rawShadow, updated, nil, "*"), 0o640)
	}
	if rawMaster, ok := readTextFile(rootFS, "/etc/master.passwd"); ok {
		writePreservingMeta(rootFS, "/etc/master.passwd", env.EnsureMasterPasswdSync(rawMaster, updated, nil), 0o600)
	}
	ensureDirOwned(rootFS, home, name, group)
	klog.Infof("provisioned service account %s uid=%d gid=%d home=%s shell=%s", name, uid, gid, home, shell)
}

// nologinShell returns the shell the persona's own system accounts are
// given to refuse logins, such as /usr/sbin/nologin on Debian or
// /usr/bin/nologin on Arch, or /bin/false when none has one.
func nologinShell(rawPasswd string) string {
	for line := range strings.Lines(rawPasswd) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 7 && path.Base(f[6]) == "nologin" {
			return f[6]
		}
	}
	return "/bin/false"
}

// freeServiceID returns want if no account or group uses it, or else the
// first free ID in its range: below 1000, counting down as useradd --system
// does, or from want up for an ordinary user.
func freeServiceID(want int, rawPasswd, rawGroup string) int {
	used := make(map[int]bool)
	for _, text := range []string{rawPasswd, rawGroup} {
		for line := range strings.Lines(text) {
			if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 3 {
				if id, err := strconv.Atoi(f[2]); err == nil {
					used[id] = true
				}
			}
		}
	}
	if want > 0 && !used[want] {
		return want
	}
	if want >= 1000 {
		for id := want; id < 60000; id++ {
			if !used[id] {
				return id
			}
		}
	}
	for id := 999; id >= 100; id-- {
		if !used[id] {
			return id
		}
	}
	return allocateDynamicUID(rawPasswd, "service:"+strconv.Itoa(want))
}
