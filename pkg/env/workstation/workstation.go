package workstation

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// Config describes the deployment's identity, independently of its OS release.
type Config struct{ Hostname, Domain, IPv4, Gateway, RoleDescription string }

// File describes a lived-in file, including its ownership and age.
type File struct {
	Path, Text, Owner string
	Mode              fs.FileMode
	Age               time.Duration
}

// Process is one native process, shared by process and socket views.
type Process struct {
	User    string
	TTY     string
	Command string
	Ports   []int
	PID     int
	PPID    int
}

// Profile is the evidence-backed description of one installed workstation.
type Profile struct {
	Bash   shell.BashInfo // the release's GNU bash, if it ships one
	Native map[string]string
	// Passwords holds /etc/passwd password fields by account, for a system
	// whose /etc/passwd holds its hashes; any other account gets "*", as
	// /etc/passwd shows where a directory service holds them or the account
	// cannot log in.
	Passwords   map[string]string
	MAC         string
	SSHBanner   string
	Hostname    string
	Domain      string
	IPv4        string
	Gateway     string
	Arch        string
	Sysname     string
	Interface   string
	Version     string
	Shell       string
	RootHome    string
	UserHome    string
	User        string
	Display     string
	Group       string
	Release     string
	RootGroup   string
	Machine     string
	Hardware    string
	DF          string
	Mounts      string
	Name        string
	Header      []byte
	Files       []File
	Processes   []Process
	BootAge     time.Duration
	ReleaseDate time.Time
	CPUs        int
	MemoryMB    int
	GID         int
	UID         int
	CPU         uint32
	Telnet      bool
}

// Env is the shared implementation used by the four concrete personalities.
type Env struct {
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(string, []string)
	BootTime   time.Time
	Config     Config
	Profile    *Profile
	Users      []env.User
}

var (
	_ env.Persona            = (*Env)(nil)
	_ env.AccountProvisioner = (*Env)(nil)
)

// New constructs an isolated tree; caller-supplied nodes are never modified.
func New(nodes map[string]*vfs.Node, cfg Config, profile *Profile) (*Env, error) {
	return NewWithSeed(nodes, cfg, profile, nil)
}

// NewWithSeed adds persona-specific files after the shared workstation tree
// has been built, before it becomes the read-only VFS base.
func NewWithSeed(nodes map[string]*vfs.Node, cfg Config, profile *Profile, extra func(*Env, map[string]*vfs.Node)) (*Env, error) {
	p := *profile
	if p.RootGroup == "" {
		p.RootGroup = "wheel"
	}
	if p.Name == "irix" {
		p.RootGroup = "sys"
	}
	if cfg.Hostname == "" {
		cfg.Hostname = p.Hostname
	}
	if cfg.Domain == "" {
		cfg.Domain = p.Domain
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = p.IPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = p.Gateway
	}
	e := &Env{Config: cfg, Profile: &p, BootTime: time.Now().UTC().Truncate(time.Second).Add(-p.BootAge)}
	e.Users = []env.User{
		{Name: "root", Group: p.RootGroup, Home: p.RootHome, Shell: p.Shell, UID: 0, GID: 0, GECOS: "System Administrator"},
		{Name: p.User, Group: p.Group, Home: p.UserHome, Shell: p.Shell, UID: p.UID, GID: p.GID, GECOS: "Mara Ellis"},
		{Name: "daemon", Group: "daemon", Home: "/var/empty", Shell: "/bin/false", UID: 1, GID: 1, GECOS: "System Services"},
		{Name: "nobody", Group: "nobody", Home: "/var/empty", Shell: "/bin/false", UID: 65534, GID: 65534, GECOS: "Unprivileged User"},
	}
	nobody := &e.Users[len(e.Users)-1]
	nobody.UID, nobody.GID = -2, -2
	if p.Name == "irix" {
		nobody.UID, nobody.GID = 60001, 60001
	}
	if p.Name == "macos" {
		e.Users = append(e.Users, env.User{
			Name: "_mdnsresponder", Group: "_mdnsresponder", Home: "/var/empty", Shell: "/usr/bin/false", UID: 65, GID: 65,
		})
	}
	tree := maps.Clone(nodes)
	for p, n := range tree {
		if n != nil {
			copyNode := *n
			tree[p] = &copyNode
		}
	}
	if tree == nil {
		tree = make(map[string]*vfs.Node)
	}
	e.seed(tree)
	if extra != nil {
		extra(e, tree)
	}
	base, err := vfs.NewBase(tree)
	if err != nil {
		return nil, fmt.Errorf("%s base: %w", p.Name, err)
	}
	e.Base = base
	if p.Name == "macos" {
		// The sealed system volume is read-only. These device and Data volume
		// paths still accept writes, including /tmp through /private/tmp.
		e.Base = base.ReadOnly(
			"/dev", "/System/Volumes/Data", "/Applications", "/Library",
			"/Users", "/Volumes", "/cores", "/opt", "/private", "/usr/local",
		)
	}
	return e, nil
}

// Info returns the selected release and transport presentation.
func (e *Env) Info() env.Info {
	p := e.Profile
	info := env.Info{
		Base:          e.Base,
		Name:          p.Name,
		OSDisplayName: p.Display,
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          p.Arch,
		TTY:           e.host().TTY,
		SSHBanner:     p.SSHBanner,
	}
	if p.Telnet {
		info.Telnet = &env.TelnetConfig{
			Banner:         "\r\n" + p.Sysname + " (" + e.Config.Hostname + ")\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password:",
			FailMessage:    "Login incorrect\r\n",
		}
	}
	return info
}

// Bash names the release's GNU bash build; it is zero for releases without
// bash.
func (e *Env) Bash() shell.BashInfo {
	return e.Profile.Bash
}

// LoginBanner uses a stable pre-boot last login until a real per-IP login
// exists. Since Catalina, Apple's bash follows it with a notice that zsh is
// the default shell.
func (e *Env) LoginBanner(time.Time) string {
	last := e.BootTime.Add(-17*time.Hour - 23*time.Minute - 41*time.Second)
	peer := env.SubnetJumpIP(e.Config.IPv4, "10.0.0.2")
	banner := fmt.Sprintf("Last login: %s from %s\n", last.Format("Mon Jan _2 15:04:05 2006"), peer)
	if e.Profile.Name == "macos" {
		banner += "\nThe default interactive shell is now zsh.\n" +
			"To update your account to use zsh, please run `chsh -s /bin/zsh`.\n" +
			"For more details, please visit https://support.apple.com/kb/HT208050.\n"
	}
	return banner
}

// Prompt matches the explicitly configured remote Bourne/Bash account.
func (e *Env) Prompt(user, cwd string) string {
	sign := "$ "
	if user == "root" {
		sign = "# "
	}
	if e.Profile.Name == "macos" {
		label := path.Base(cwd)
		u, _ := e.LookupPersonaUser(user)
		if cwd == u.Home {
			label = "~"
		}
		return e.Config.Hostname + ":" + label + " " + user + sign
	}
	if e.Profile.Name == "irix" && user == "root" {
		return "# "
	}
	return e.Config.Hostname + " " + sign
}

// InitialEnv exposes only installed paths, with the account's configured shell.
func (e *Env) InitialEnv(user string) map[string]string {
	u, _ := e.LookupPersonaUser(user)
	paths := "/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin"
	if e.Profile.Name == "nextstep" {
		paths = "/bin:/usr/bin:/usr/ucb:/usr/etc:/etc:/usr/local/bin"
	}
	if e.Profile.Name == "irix" {
		paths = "/usr/sbin:/usr/bsd:/sbin:/usr/bin:/bin:/usr/etc:/usr/local/bin:/usr/freeware/bin"
	}
	return map[string]string{
		"HOME":     u.Home,
		"USER":     u.Name,
		"LOGNAME":  u.Name,
		"SHELL":    u.Shell,
		"PATH":     paths,
		"PWD":      u.Home,
		"HOSTNAME": e.Config.Hostname,
		"TERM":     "vt100",
		"LANG":     "C",
		"TZ":       "UTC",
		"PS1":      e.Prompt(user, u.Home),
	}
}

// LookupPersonaUser returns installed users, or an account suitable for provisioning.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	home := path.Join(path.Dir(e.Profile.UserHome), name)
	return env.User{Name: name, Group: e.Profile.Group, Home: home, Shell: e.Profile.Shell, UID: e.Profile.UID + 1, GID: e.Profile.GID}, false
}

// ProvisionUser implements env.AccountProvisioner by creating the account's
// native home directory (under /Users or /usr/people), adding it to
// /etc/passwd (which nidump/niutil/dscl also read), and seeding OS-appropriate
// dotfiles without Linux-only commands.
func (e *Env) ProvisionUser(fsys *vfs.FS, usr env.User) string {
	name := strings.TrimSpace(usr.Name)
	if name == "" || strings.ContainsAny(name, "/: \t\r\n") || name == "." || name == ".." {
		return ""
	}
	homeParent := path.Dir(e.Profile.UserHome)
	home := path.Join(homeParent, name)
	grp := e.Profile.Group
	if grp == "" {
		grp = e.Profile.RootGroup
	}
	shPath := e.Profile.Shell
	if shPath == "" {
		shPath = "/bin/sh"
	}

	rawPasswd, _ := fsys.ReadFile("/etc/passwd") //nolint:errcheck // best-effort user database read
	passwdText := string(rawPasswd)
	usedUIDs := map[int]bool{}
	for line := range strings.Lines(passwdText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 {
			continue
		}
		if f[0] == name && f[5] != "" {
			e.ensureUserHome(fsys, f[5], name, grp, shPath)
			return f[5]
		}
		var id int
		if _, err := fmt.Sscanf(f[2], "%d", &id); err == nil {
			usedUIDs[id] = true
		}
	}

	uid := usr.UID
	if uid <= 0 || usedUIDs[uid] {
		uid = e.Profile.UID + 1
		for usedUIDs[uid] {
			uid++
		}
	}
	gid := e.Profile.GID
	pwField := "*"
	if len(e.Profile.Passwords) > 0 {
		pwField = "Qp8sT4uW2yA6c"
	}
	entry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", name, pwField, uid, gid, name, home, shPath)
	updated := env.MergeColonEntries(passwdText, "", []string{entry})
	_ = fsys.WriteFile("/etc/passwd", []byte(updated), 0o644, false) //nolint:errcheck // best-effort account provisioning
	_ = fsys.Chown("/etc/passwd", "root", e.Profile.RootGroup)       //nolint:errcheck // best-effort ownership

	e.ensureUserHome(fsys, home, name, grp, shPath)
	return home
}

func (e *Env) ensureUserHome(fsys *vfs.FS, home, user, group, shPath string) {
	if _, err := fsys.Stat(home); err != nil {
		if mkErr := fsys.Mkdir(home, 0o750); mkErr == nil {
			_ = fsys.Chown(home, user, group) //nolint:errcheck // best-effort ownership
		}
	}
	sshDir := path.Join(home, ".ssh")
	if _, err := fsys.Stat(sshDir); err != nil {
		if mkErr := fsys.Mkdir(sshDir, 0o700); mkErr == nil {
			_ = fsys.Chown(sshDir, user, group) //nolint:errcheck // best-effort ownership
		}
	}
	putIfMissing := func(rel, body string, mode fs.FileMode) {
		p := path.Join(home, rel)
		if _, err := fsys.Stat(p); err == nil {
			return
		}
		_ = fsys.WriteFile(p, []byte(body), mode, false) //nolint:errcheck // best-effort home seeding
		_ = fsys.Chown(p, user, group)                   //nolint:errcheck // best-effort ownership
	}
	putIfMissing(".ssh/known_hosts", "", 0o644)
	switch e.Profile.Name {
	case "rhapsody":
		putIfMissing(".profile", "PATH=/bin:/usr/bin:/usr/sbin:/usr/local/bin; export PATH\nNEXT_ROOT=/; export NEXT_ROOT\n", 0o644)
		putIfMissing(".sh_history", "uname -a\nhostinfo\nps aux\ndf\nw\nls -la\n", 0o600)
	case "nextstep":
		putIfMissing(".profile", "PATH=/bin:/usr/bin:/usr/ucb:/usr/etc:/usr/local/bin; export PATH\n", 0o644)
		putIfMissing(".sh_history", "hostinfo\nps aux\ndf\nw\nls -la\n", 0o600)
	case "irix":
		putIfMissing(".profile", "PATH=/usr/sbin:/usr/bsd:/sbin:/usr/bin:/bin:/usr/etc:/usr/local/bin; export PATH\n", 0o644)
		putIfMissing(".sh_history", "uname -aR\nhinv\nps -ef\ndf\nw\nls -la\n", 0o600)
	default:
		if strings.HasSuffix(shPath, "bash") {
			putIfMissing(".bash_profile", "export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\n", 0o644)
			putIfMissing(".bash_history", "sw_vers\nuname -a\ndf -h\nw\nls -la\n", 0o600)
		} else {
			putIfMissing(".profile", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH\n", 0o644)
			putIfMissing(".sh_history", "uname -a\ndf\nw\nls -la\n", 0o600)
		}
	}
}

// LookupPersonaUID resolves a numeric account identifier.
func (e *Env) LookupPersonaUID(uid int) (env.User, bool) {
	for _, u := range e.Users {
		if u.UID == uid {
			return u, true
		}
	}
	return env.User{}, false
}

// CheckELF checks ELF and Mach-O uploads against the selected CPU and ABI.
func (e *Env) CheckELF(data []byte, arg string) string {
	bad := false
	if len(data) >= 20 && string(data[:4]) == "\x7fELF" {
		bad = e.Profile.Name != "irix" || data[4] != byte(elf.ELFCLASS32) ||
			data[5] != byte(elf.ELFDATA2MSB) || binary.BigEndian.Uint16(data[18:20]) != uint16(elf.EM_MIPS)
	} else if len(data) >= 8 {
		magic := binary.BigEndian.Uint32(data[:4])
		var cpu uint32
		switch magic {
		case 0xfeedface, 0xfeedfacf:
			cpu = binary.BigEndian.Uint32(data[4:8])
		case 0xcefaedfe, 0xcffaedfe:
			cpu = binary.LittleEndian.Uint32(data[4:8])
		default:
			return ""
		}
		bad = e.Profile.Name == "irix" || cpu != e.Profile.CPU
	}
	if bad {
		return fmt.Sprintf("%s: cannot execute binary file", arg)
	}
	return ""
}

// ExecDelay does not stall command streams; the actual shell remains bounded.
func (*Env) ExecDelay(context.Context, string) {}

// LoginDelay leaves transport deadlines to the server.
func (*Env) LoginDelay(context.Context, bool) {}

// LLMPromptHeader keeps unsupported-program fallback tied to this exact release.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf("%s; arch=%s; host=%s; user=%s; cwd=%s; shell=%s. %s\nReturn raw command output, never Linux tools or host commands.\n",
		e.Profile.Display,
		e.Profile.Arch,
		e.Config.Hostname,
		user,
		cwd,
		e.Profile.Shell,
		e.Config.RoleDescription)
}

func (e *Env) seed(nodes map[string]*vfs.Node) {
	var dir func(string, string, fs.FileMode)
	dir = func(p, owner string, mode fs.FileMode) {
		if _, ok := nodes[p]; ok {
			return
		}
		if p != "/" {
			dir(path.Dir(p), "root", 0o755)
		}
		group := e.Profile.RootGroup
		if owner == e.Profile.User {
			group = e.Profile.Group
		}
		nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: e.BootTime.Add(-90 * 24 * time.Hour), Size: 512}
	}
	file := func(p, text, owner string, mode fs.FileMode, age time.Duration) {
		dir(path.Dir(p), owner, 0o755)
		group := e.Profile.RootGroup
		if owner == e.Profile.User {
			group = e.Profile.Group
		}
		nodes[p] = &vfs.Node{
			Mode: mode, Owner: owner, Group: group, MTime: e.BootTime.Add(e.Profile.BootAge).Add(-age),
			Data: []byte(text), Size: int64(len(text)),
		}
	}
	for _, p := range []string{
		"/", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/etc", "/var/log", "/var/run", "/var/empty", "/dev",
	} {
		dir(p, "root", 0o755)
	}
	for _, p := range []string{"/tmp", "/var/tmp"} {
		dir(p, "root", 0o1777)
	}
	dir(e.Profile.RootHome, "root", 0o700)
	dir(e.Profile.UserHome, e.Profile.User, 0o750)
	var passwd strings.Builder
	for _, u := range e.Users {
		pw := e.Profile.Passwords[u.Name]
		if pw == "" {
			pw = "*"
		}
		fmt.Fprintf(&passwd, "%s:%s:%d:%d:%s:%s:%s\n", u.Name, pw, u.UID, u.GID, u.GECOS, u.Home, u.Shell)
		dir(u.Home, u.Name, 0o750)
	}
	file("/etc/passwd", passwd.String(), "root", 0o644, 24*time.Hour)
	file("/etc/group",
		fmt.Sprintf("%s:*:0:root\ndaemon:*:1:\n%s:*:%d:%s\nnobody:*:%d:\n",

			e.Profile.RootGroup, e.Profile.Group, e.Profile.GID, e.Profile.User, nobodyGID(e)),
		"root",
		0o644,
		24*time.Hour)
	file("/etc/hosts",
		fmt.Sprintf("127.0.0.1 localhost\n%s %s.%s %s\n%s nas01.%s nas01\n",
			e.Config.IPv4,
			e.Config.Hostname,
			e.Config.Domain,
			e.Config.Hostname,
			env.SubnetJumpIP(e.Config.IPv4,
				"10.0.0.2"),
			e.Config.Domain),
		"root",
		0o644,
		22*24*time.Hour)
	if e.Profile.Name == "macos" {
		groups := nodes["/etc/group"]
		extra := "_mdnsresponder:*:65:\noperator:*:5:\n"
		groups.Data = append(groups.Data, []byte(extra)...)
		groups.Size = int64(len(groups.Data))
	}
	file("/etc/resolv.conf", "domain "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n", "root", 0o644, 22*24*time.Hour)
	shells := "/bin/sh\n"
	if e.Profile.Shell != "" && e.Profile.Shell != "/bin/sh" {
		shells += e.Profile.Shell + "\n"
	}
	file("/etc/shells", shells, "root", 0o644, 80*24*time.Hour)
	file("/etc/motd", "", "root", 0o644, 80*24*time.Hour)
	for _, d := range []string{"null", "zero", "tty", "random", "urandom"} {
		nodes["/dev/"+d] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: e.Profile.RootGroup, MTime: e.BootTime}
	}
	for _, f := range e.Profile.Files {
		owner := f.Owner
		if owner == "" {
			owner = "root"
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		text := e.expand(f.Text)
		if strings.HasSuffix(f.Path, "/system.log") || strings.HasSuffix(f.Path, "/messages") || strings.HasSuffix(f.Path, "/SYSLOG") {
			var dated strings.Builder
			lines := strings.Count(strings.TrimSuffix(text, "\n"), "\n")
			stamp := e.BootTime.Add(e.Profile.BootAge).Add(-f.Age).Add(-time.Duration(lines) * time.Minute)
			for line := range strings.Lines(text) {
				dated.WriteString(stamp.Format("Jan _2 15:04:05 ") + line + "\n")
				stamp = stamp.Add(time.Minute)
			}
			text = dated.String()
		}
		file(e.expand(f.Path), text, owner, mode, f.Age)
	}
	executable := func(p string) {
		dir(path.Dir(p), "root", 0o755)
		if n, ok := nodes[p]; ok && n.Mode&0o111 != 0 {
			return
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(e.Profile.Name + "|" + p))
		mtime := e.BootTime.Add(-120 * 24 * time.Hour)
		if !e.Profile.ReleaseDate.IsZero() && !strings.HasPrefix(p, "/usr/local/") && !strings.HasPrefix(p, "/usr/freeware/") {
			mtime = e.Profile.ReleaseDate
		}
		f := webapp.Files{Nodes: nodes, Owner: "root", Group: e.Profile.RootGroup, MTime: mtime}
		f.Synthetic(p, "root", e.Profile.RootGroup, 0o755, e.Profile.Header, int64(24576+h.Sum32()%196608))
	}
	for p := range e.Commands() {
		executable(p)
	}
	for _, pr := range e.Profile.Processes {
		args := strings.Fields(pr.Command)
		if len(args) > 0 {
			executable(args[0])
		}
	}
	e.layout(nodes, dir, executable)
}

func (e *Env) layout(nodes map[string]*vfs.Node, dir func(string, string, fs.FileMode), executable func(string)) {
	kernel := "/mach"
	switch e.Profile.Name {
	case "macos":
		kernel = "/System/Library/Kernels/kernel"
	case "rhapsody":
		kernel = "/mach_kernel"
	case "irix":
		kernel = "/unix"
	default:
	}
	executable(kernel)
	if e.Profile.Name == "macos" {
		for _, p := range []string{
			"/Applications",
			"/Library/Developer/CommandLineTools",
			"/System/Volumes/Data",
			"/Volumes/Macintosh HD",
			"/Users/Shared",
		} {
			dir(p, "root", 0o755)
		}
		nodes["/Users/Shared"].Mode = fs.ModeDir | 0o1777
		for _, p := range []string{"/dev/disk0", "/dev/disk0s1", "/dev/disk0s2", "/dev/disk1", "/dev/disk1s1", "/dev/disk1s5", "/dev/disk1s5s1"} {
			nodes[p] = &vfs.Node{Mode: fs.ModeDevice | 0o640, Owner: "root", Group: "operator", MTime: e.BootTime}
		}
	}
	if e.Profile.Name == "macos" {
		for alias, target := range map[string]string{
			"/System/Volumes/Data/Users":        "/Users",
			"/System/Volumes/Data/private":      "/private",
			"/System/Volumes/Data/Applications": "/Applications",
			"/Volumes/Macintosh HD":             "/",
		} {
			nodes[alias] = &vfs.Node{
				Mode: fs.ModeSymlink | 0o755, Owner: "root", Group: e.Profile.RootGroup, Target: target, Size: int64(len(target)), MTime: e.BootTime,
			}
		}
	}
	if e.Profile.Name == "irix" {
		for _, p := range []string{"/lib", "/lib32", "/usr/lib", "/usr/lib32"} {
			dir(p, "root", 0o755)
		}
		keys := slices.Sorted(maps.Keys(nodes))
		for _, p := range keys {
			if p == "/etc/config" || strings.HasPrefix(p, "/etc/config/") {
				nodes[strings.Replace(p, "/etc/config", "/var/config", 1)] = nodes[p]
				delete(nodes, p)
			}
		}
		nodes["/etc/config"] = &vfs.Node{Mode: fs.ModeSymlink | 0o755, Owner: "root", Group: "sys", Target: "../var/config", MTime: e.BootTime}
	}
	if e.Profile.Name != "irix" {
		dir("/private", "root", 0o755)
		for _, prefix := range []string{"/etc", "/var", "/tmp"} {
			// Work from a snapshot so canonicalization cannot revisit newly added keys.
			keys := slices.Sorted(maps.Keys(nodes))
			for _, p := range keys {
				if p == prefix || strings.HasPrefix(p, prefix+"/") {
					nodes["/private"+p] = nodes[p]
					delete(nodes, p)
				}
			}
			nodes[prefix] = &vfs.Node{
				Mode:   fs.ModeSymlink | 0o755,
				Owner:  "root",
				Group:  "wheel",
				Target: "private" + prefix,
				Size:   int64(len("private" + prefix)),
				MTime:  e.BootTime,
			}
		}
	}
}

func (e *Env) expand(s string) string {
	return strings.NewReplacer("@HOST@",
		e.Config.Hostname,
		"@DOMAIN@",
		e.Config.Domain,
		"@IP@",
		e.Config.IPv4,
		"@GATEWAY@",
		e.Config.Gateway,
		"@HOME@",
		e.Profile.UserHome,
		"@USER@",
		e.Profile.User).Replace(s)
}

func nobodyGID(e *Env) int {
	for _, u := range e.Users {
		if u.Name == "nobody" {
			return u.GID
		}
	}
	return -2
}
