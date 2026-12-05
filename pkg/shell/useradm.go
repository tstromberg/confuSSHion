package shell

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// UserDBStyle selects the OS-specific password database files maintained when
// mutating local accounts inside the VFS overlay.
type UserDBStyle int

const (
	// UserDBShadow updates /etc/passwd, /etc/group, and /etc/shadow (Linux, Solaris, OpenWrt).
	UserDBShadow UserDBStyle = iota
	// UserDBMasterPasswd updates /etc/passwd, /etc/group, and /etc/master.passwd (OpenBSD, FreeBSD, NetBSD).
	UserDBMasterPasswd
	// UserDBAIX updates /etc/passwd, /etc/group, and /etc/security/passwd (IBM AIX).
	UserDBAIX
	// UserDBClassicPasswd stores 13-char DES hashes directly in /etc/passwd plus /etc/group (ULTRIX).
	UserDBClassicPasswd
	// UserDBPasswdOnly updates /etc/passwd and /etc/group (Haiku).
	UserDBPasswdOnly
)

// UserAdmConfig parameterizes OS-authentic local user and group management commands.
type UserAdmConfig struct {
	DefaultHome  string // e.g. "/home", "/export/home", "/usr/users"
	DefaultShell string // e.g. "/bin/bash", "/bin/ksh", "/bin/sh"
	DefaultGroup string // "" creates a user private group; otherwise uses named primary group
	HashPrefix   string // e.g. "$y$j9T$", "$6$", "$2b$10$", "$5$", "$sha1$24000$"
	ShadowGroup  string // e.g. "shadow", "root", "sys"
	GroupPasswd  string // "x", "*", "!", or ""
	Style        UserDBStyle
	MinUID       int
	AllowNonRoot bool // true on single-user Haiku where UID 0 is "user"
}

type passwdRecord struct {
	name   string
	pw     string
	gecos  string
	home   string
	shell  string
	uid    int
	gid    int
	exists bool
}

type userAddOpts struct {
	user       string
	home       string
	shell      string
	comment    string
	primaryGrp string
	password   string
	extraGrps  []string
	uid        int
	hasUID     bool
	nonUnique  bool
	createHome bool
	noHome     bool
	systemAcct bool
}

// NewUseraddCmd returns a Command implementing POSIX/Linux/BSD/Solaris/BusyBox
// useradd(8) and adduser(8), mutating /etc/passwd, /etc/group, and the OS
// shadow/master.passwd database inside the session VFS overlay.
func NewUseraddCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		cmdName := path.Base(p.Args[0])
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("%s: Permission denied.", cmdName)
			return 1
		}
		isAdduser := cmdName == "adduser"
		opts, rc := parseUserAddArgs(p, cmdName, p.Args[1:], isAdduser)
		if rc != 0 {
			return rc
		}
		return applyUserAdd(p, cfg, cmdName, opts)
	}
}

// NewUsermodCmd returns a Command implementing usermod(8), supporting
// supplementary groups (-aG/-G), primary group (-g), shell (-s), home (-d),
// comment (-c), password (-p), lock/unlock (-L/-U), and rename (-l).
func NewUsermodCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		cmdName := path.Base(p.Args[0])
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("%s: Permission denied.", cmdName)
			return 1
		}
		return runUserMod(p, cfg, cmdName, p.Args[1:])
	}
}

// NewUserdelCmd returns a Command implementing userdel(8) / deluser(8).
func NewUserdelCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		cmdName := path.Base(p.Args[0])
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("%s: Permission denied.", cmdName)
			return 1
		}
		return runUserDel(p, cfg, cmdName, p.Args[1:])
	}
}

// NewGroupaddCmd returns a Command implementing groupadd(8) / addgroup(8) /
// groupdel(8) / delgroup(8).
func NewGroupaddCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		cmdName := path.Base(p.Args[0])
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("%s: Permission denied.", cmdName)
			return 1
		}
		if cmdName == "groupdel" || cmdName == "delgroup" {
			return runGroupDel(p, cmdName, p.Args[1:])
		}
		return runGroupAdd(p, cfg, cmdName, p.Args[1:])
	}
}

// NewGpasswdCmd returns a Command implementing gpasswd(1) (-a/-d).
func NewGpasswdCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("gpasswd: Permission denied.")
			return 1
		}
		return runGpasswd(p, p.Args[1:])
	}
}

// NewBSDUserCmd returns a Command implementing OpenBSD/NetBSD user(8) and
// group(8) frontends (`user add|mod|del|info`, `group add|del|info`).
func NewBSDUserCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		base := path.Base(p.Args[0])
		if len(p.Args) < 2 {
			p.Errorf("usage: %s add|mod|del|info ...", base)
			return 1
		}
		sub := p.Args[1]
		rest := p.Args[2:]
		if base == "group" {
			return dispatchBSDGroup(p, cfg, sub, rest)
		}
		switch sub {
		case "add":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("useradd: Permission denied.")
				return 1
			}
			opts, rc := parseUserAddArgs(p, "useradd", rest, false)
			if rc != 0 {
				return rc
			}
			return applyUserAdd(p, cfg, "useradd", opts)
		case "mod":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("usermod: Permission denied.")
				return 1
			}
			return runUserMod(p, cfg, "usermod", rest)
		case "del":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("userdel: Permission denied.")
				return 1
			}
			return runUserDel(p, cfg, "userdel", rest)
		case "info":
			return runBSDUserInfo(p, rest)
		default:
			p.Errorf("user: unknown subcommand %q", sub)
			return 1
		}
	}
}

// NewFreeBSDPwCmd returns a Command implementing FreeBSD pw(8)
// (`pw useradd`, `pw user add`, `pw usermod`, `pw userdel`, `pw usershow`,
// `pw groupadd`, `pw groupmod`, `pw groupdel`, `pw groupshow`).
func NewFreeBSDPwCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		if len(p.Args) < 2 {
			p.Errorf("pw: missing subcommand")
			return 1
		}
		action, rest := normalizePwAction(p.Args[1:])
		switch action {
		case "useradd":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			opts, rc := parsePwUserArgs(p, rest, true)
			if rc != 0 {
				return rc
			}
			return applyUserAdd(p, cfg, "pw", opts)
		case "usermod":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			return runPwUserMod(p, cfg, rest)
		case "userdel":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			return runPwUserDel(p, cfg, rest)
		case "usershow":
			return runPwUserShow(p, rest)
		case "groupadd":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			return runPwGroupAdd(p, cfg, rest)
		case "groupmod":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			return runPwGroupMod(p, rest)
		case "groupdel":
			if !isUserAdminAllowed(p, cfg) {
				p.Errorf("pw: permission denied")
				return 1
			}
			return runGroupDel(p, "pw", stripPwNameFlag(rest))
		case "groupshow":
			return runPwGroupShow(p, rest)
		default:
			p.Errorf("pw: unknown command %q", action)
			return 1
		}
	}
}

// NewAIXMkuserCmd returns a Command implementing AIX mkuser(8), chuser(8),
// rmuser(8), mkgroup(8), and lsuser(8).
func NewAIXMkuserCmd(cfg UserAdmConfig) Command {
	return func(_ context.Context, p *Proc) int {
		cmdName := path.Base(p.Args[0])
		if cmdName == "lsuser" {
			return runAIXLsuser(p, p.Args[1:])
		}
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("%s: 3004-687 Permission denied.", cmdName)
			return 1
		}
		switch cmdName {
		case "mkuser":
			return runAIXMkuser(p, cfg, p.Args[1:])
		case "chuser":
			return runAIXChuser(p, cfg, p.Args[1:])
		case "rmuser":
			return runUserDel(p, cfg, "rmuser", p.Args[1:])
		case "mkgroup":
			return runAIXMkgroup(p, cfg, p.Args[1:])
		default:
			p.Errorf("%s: unsupported operation", cmdName)
			return 1
		}
	}
}

func isUserAdminAllowed(p *Proc, cfg UserAdmConfig) bool {
	if cfg.AllowNonRoot {
		return true
	}
	if p.Sh.FS.User == "root" {
		return true
	}
	if info, ok := ResolveIDFromFS(p.Sh.FS, p.Sh.FS.User); ok && info.UID == 0 {
		return true
	}
	return false
}

func validAccountName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || (c == '$' && i == len(name)-1)
		if !ok {
			return false
		}
	}
	return name[0] != '-' && name[0] != '.'
}

func parseUserAddArgs(p *Proc, cmdName string, args []string, isAdduser bool) (opts userAddOpts, exitCode int) {
	opts = userAddOpts{createHome: isAdduser}
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		nextVal := func() (string, bool) {
			if i+1 >= len(args) {
				p.Errorf("%s: option requires an argument -- '%s'", cmdName, arg)
				return "", false
			}
			i++
			return args[i], true
		}
		if parseLongEqUserAddOpt(&opts, arg) {
			continue
		}
		switch {
		case arg == "-m" || arg == "--create-home":
			opts.createHome = true
		case arg == "-M" || arg == "--no-create-home" || arg == "-H":
			opts.noHome = true
			opts.createHome = false
		case arg == "-o" || arg == "--non-unique":
			opts.nonUnique = true
		case arg == "-r" || arg == "--system" || arg == "-S":
			opts.systemAcct = true
		case isIgnoredUserAddFlag(arg):
			// Accepted standard flags.
		case arg == "-d" || arg == "--home-dir" || arg == "--home" || arg == "-h",
			arg == "-s" || arg == "--shell",
			arg == "-c" || arg == "--comment" || arg == "--gecos",
			arg == "-g" || arg == "--gid" || arg == "--ingroup",
			arg == "-G" || arg == "--groups",
			arg == "-u" || arg == "--uid",
			arg == "-p" || arg == "--password":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			if rc := applyUserAddValueOpt(p, cmdName, &opts, arg, v); rc != 0 {
				return opts, rc
			}
		case arg == "-b" || arg == "-e" || arg == "-f" || arg == "-k" || arg == "-L" || arg == "-K":
			if _, ok := nextVal(); !ok {
				return opts, 2
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			if rc := parseBundledUserAddFlags(&opts, arg, nextVal); rc != 0 {
				return opts, rc
			}
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) == 0 {
		p.Errorf("Usage: %s [options] LOGIN", cmdName)
		return opts, 2
	}
	opts.user = positional[0]
	if isAdduser && len(positional) == 2 {
		opts.extraGrps = append(opts.extraGrps, positional[1])
	}
	return opts, 0
}

func isIgnoredUserAddFlag(arg string) bool {
	switch arg {
	case "-D", "--disabled-password", "--disabled-login", "-N", "--no-user-group", "-U", "--user-group", "-l":
		return true
	default:
		return false
	}
}

func parseLongEqUserAddOpt(opts *userAddOpts, arg string) bool {
	key, val, ok := strings.Cut(arg, "=")
	if !ok || !strings.HasPrefix(key, "--") {
		return false
	}
	switch key {
	case "--shell":
		opts.shell = val
	case "--home", "--home-dir":
		opts.home = val
	case "--gecos", "--comment":
		opts.comment = val
	case "--groups":
		opts.extraGrps = append(opts.extraGrps, splitCSV(val)...)
	case "--ingroup":
		opts.primaryGrp = val
	default:
		return false
	}
	return true
}

func applyUserAddValueOpt(p *Proc, cmdName string, opts *userAddOpts, flag, val string) int {
	switch flag {
	case "-d", "--home-dir", "--home", "-h":
		opts.home = val
	case "-s", "--shell":
		opts.shell = val
	case "-c", "--comment", "--gecos":
		opts.comment = val
	case "-g", "--gid", "--ingroup":
		opts.primaryGrp = val
	case "-G", "--groups":
		opts.extraGrps = append(opts.extraGrps, splitCSV(val)...)
	case "-p", "--password":
		opts.password = val
	case "-u", "--uid":
		uid, err := strconv.Atoi(val)
		if err != nil || uid < 0 {
			p.Errorf("%s: invalid user ID '%s'", cmdName, val)
			return 3
		}
		opts.uid = uid
		opts.hasUID = true
	default:
	}
	return 0
}

func parseBundledUserAddFlags(opts *userAddOpts, arg string, nextVal func() (string, bool)) int {
	for j := 1; j < len(arg); j++ {
		switch arg[j] {
		case 'm':
			opts.createHome = true
		case 'M':
			opts.noHome = true
			opts.createHome = false
		case 'o':
			opts.nonUnique = true
		case 'r':
			opts.systemAcct = true
		case 's', 'd', 'g', 'G', 'c', 'u', 'p':
			rest := arg[j+1:]
			if rest == "" {
				var ok bool
				if rest, ok = nextVal(); !ok {
					return 2
				}
			}
			assignShortUserAddOpt(opts, arg[j], rest)
			return 0
		default:
		}
	}
	return 0
}

func assignShortUserAddOpt(opts *userAddOpts, flag byte, val string) {
	switch flag {
	case 's':
		opts.shell = val
	case 'd':
		opts.home = val
	case 'g':
		opts.primaryGrp = val
	case 'G':
		for g := range strings.SplitSeq(val, ",") {
			if g = strings.TrimSpace(g); g != "" {
				opts.extraGrps = append(opts.extraGrps, g)
			}
		}
	case 'c':
		opts.comment = val
	case 'p':
		opts.password = val
	case 'u':
		if uid, err := strconv.Atoi(val); err == nil && uid >= 0 {
			opts.uid = uid
			opts.hasUID = true
		}
	default:
	}
}

func applyUserAdd(proc *Proc, cfg UserAdmConfig, cmdName string, opts userAddOpts) int {
	if !validAccountName(opts.user) {
		proc.Errorf("%s: invalid user name '%s'", cmdName, opts.user)
		return 3
	}
	fsys := proc.Sh.FS
	records := readPasswdRecords(fsys)
	groups := readGroupLines(fsys)

	// Support Debian `adduser <existing-user> <group>`.
	if cmdName == "adduser" && len(opts.extraGrps) == 1 && findPasswdRecord(records, opts.user) >= 0 {
		grpName := opts.extraGrps[0]
		if !addMemberToGroup(&groups, grpName, opts.user) {
			proc.Errorf("adduser: The group `%s' does not exist.", grpName)
			return 1
		}
		if err := writeGroupLines(fsys, groups); err != nil {
			proc.Errorf("adduser: %v", err)
			return 1
		}
		proc.Printf("Adding user `%s' to group `%s' ...\nDone.\n", opts.user, grpName)
		return 0
	}

	if findPasswdRecord(records, opts.user) >= 0 {
		proc.Errorf("%s: user '%s' already exists", cmdName, opts.user)
		return 9
	}

	uid := allocateUID(records, cfg, opts)
	if opts.hasUID && !opts.nonUnique && hasUID(records, uid) {
		proc.Errorf("%s: UID %d is not unique", cmdName, uid)
		return 4
	}

	gid, grpErr := resolveOrCreatePrimaryGroup(&groups, cfg, opts, uid)
	if grpErr != "" {
		proc.Errorf("%s: %s", cmdName, grpErr)
		return 6
	}
	for _, eg := range opts.extraGrps {
		if !addMemberToGroup(&groups, eg, opts.user) {
			proc.Errorf("%s: group '%s' does not exist", cmdName, eg)
			return 6
		}
	}

	home := opts.home
	if home == "" {
		baseHome := cfg.DefaultHome
		if baseHome == "" {
			baseHome = "/home"
		}
		if baseHome == "/boot/home" {
			home = baseHome
		} else {
			home = path.Join(baseHome, opts.user)
		}
	}
	shellPath := opts.shell
	if shellPath == "" {
		shellPath = cfg.DefaultShell
		if shellPath == "" {
			shellPath = "/bin/sh"
		}
	}

	rec := passwdRecord{
		name:  opts.user,
		pw:    passwdFieldForStyle(cfg, opts.user, opts.password),
		uid:   uid,
		gid:   gid,
		gecos: opts.comment,
		home:  home,
		shell: shellPath,
	}
	records = append(records, rec)

	if err := writePasswdRecords(fsys, records); err != nil {
		proc.Errorf("%s: cannot update /etc/passwd: %v", cmdName, err)
		return 1
	}
	if err := writeGroupLines(fsys, groups); err != nil {
		proc.Errorf("%s: cannot update /etc/group: %v", cmdName, err)
		return 1
	}
	if err := syncAuthDBAdd(fsys, cfg, rec, opts.password); err != nil {
		proc.Errorf("%s: cannot update shadow database: %v", cmdName, err)
		return 1
	}

	if opts.createHome && !opts.noHome && home != "" && home != "/" && home != "/nonexistent" {
		ensureHomeDir(fsys, home)
	}
	if cmdName == "adduser" {
		proc.Printf("Adding user `%s' ...\nAdding new user `%s' (%d) with group (%d) ...\n", opts.user, opts.user, uid, gid)
		if opts.createHome && !opts.noHome {
			proc.Printf("Creating home directory `%s' ...\n", home)
		}
	}
	return 0
}

type userModOpts struct {
	target     string
	primaryGrp string
	newShell   string
	newHome    string
	newComment string
	newPass    string
	lockMode   string
	newLogin   string
	extraGrps  []string
	appendGrps bool
	setGrps    bool
	hasComment bool
	hasPass    bool
}

func parseUserModArgs(proc *Proc, cmdName string, args []string) (opts userModOpts, exitCode int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		nextVal := func() (string, bool) {
			if i+1 >= len(args) {
				proc.Errorf("%s: option requires an argument -- '%s'", cmdName, arg)
				return "", false
			}
			i++
			return args[i], true
		}
		switch arg {
		case "-a", "--append":
			opts.appendGrps = true
		case "-aG":
			opts.appendGrps = true
			opts.setGrps = true
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.extraGrps = splitCSV(v)
		case "-G", "--groups":
			opts.setGrps = true
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.extraGrps = splitCSV(v)
		case "-g", "--gid":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.primaryGrp = v
		case "-s", "--shell":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.newShell = v
		case "-d", "--home":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.newHome = v
		case "-c", "--comment":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.newComment = v
			opts.hasComment = true
		case "-p", "--password":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.newPass = v
			opts.hasPass = true
		case "-l", "--login":
			v, ok := nextVal()
			if !ok {
				return opts, 2
			}
			opts.newLogin = v
		case "-L", "--lock":
			opts.lockMode = "lock"
		case "-U", "--unlock":
			opts.lockMode = "unlock"
		default:
			if !strings.HasPrefix(arg, "-") {
				opts.target = arg
			}
		}
	}
	if opts.target == "" {
		proc.Errorf("Usage: %s [options] LOGIN", cmdName)
		return opts, 2
	}
	return opts, 0
}

func runUserMod(proc *Proc, cfg UserAdmConfig, cmdName string, args []string) int {
	opts, rc := parseUserModArgs(proc, cmdName, args)
	if rc != 0 {
		return rc
	}
	fsys := proc.Sh.FS
	records := readPasswdRecords(fsys)
	idx := findPasswdRecord(records, opts.target)
	if idx < 0 {
		proc.Errorf("%s: user '%s' does not exist", cmdName, opts.target)
		return 6
	}
	groups := readGroupLines(fsys)
	target := opts.target

	if opts.primaryGrp != "" {
		gid, ok := findGroupGID(groups, opts.primaryGrp)
		if !ok {
			proc.Errorf("%s: group '%s' does not exist", cmdName, opts.primaryGrp)
			return 6
		}
		records[idx].gid = gid
	}
	if opts.newShell != "" {
		records[idx].shell = opts.newShell
	}
	if opts.newHome != "" {
		records[idx].home = opts.newHome
	}
	if opts.hasComment {
		records[idx].gecos = opts.newComment
	}
	if opts.newLogin != "" && validAccountName(opts.newLogin) {
		renameMemberInGroups(&groups, target, opts.newLogin)
		records[idx].name = opts.newLogin
		target = opts.newLogin
	}
	if opts.setGrps {
		if !opts.appendGrps {
			removeMemberFromAllGroups(&groups, target)
		}
		for _, g := range opts.extraGrps {
			if !addMemberToGroup(&groups, g, target) {
				proc.Errorf("%s: group '%s' does not exist", cmdName, g)
				return 6
			}
		}
	}
	if opts.hasPass && cfg.Style == UserDBClassicPasswd {
		records[idx].pw = formatDESHash(target, opts.newPass)
	}

	if err := writePasswdRecords(fsys, records); err != nil {
		proc.Errorf("%s: %v", cmdName, err)
		return 1
	}
	if err := writeGroupLines(fsys, groups); err != nil {
		proc.Errorf("%s: %v", cmdName, err)
		return 1
	}
	if opts.hasPass || opts.lockMode != "" {
		if err := syncAuthDBMod(fsys, cfg, target, opts.newPass, opts.hasPass, opts.lockMode); err != nil {
			proc.Errorf("%s: %v", cmdName, err)
			return 1
		}
	}
	return 0
}

func runUserDel(p *Proc, cfg UserAdmConfig, cmdName string, args []string) int {
	var target string
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}
	if target == "" {
		p.Errorf("Usage: %s [options] LOGIN", cmdName)
		return 2
	}
	fsys := p.Sh.FS
	records := readPasswdRecords(fsys)
	idx := findPasswdRecord(records, target)
	if idx < 0 {
		p.Errorf("%s: user '%s' does not exist", cmdName, target)
		return 6
	}
	records = slices.Delete(records, idx, idx+1)
	groups := readGroupLines(fsys)
	removeMemberFromAllGroups(&groups, target)
	if err := writePasswdRecords(fsys, records); err != nil {
		p.Errorf("%s: %v", cmdName, err)
		return 1
	}
	if err := writeGroupLines(fsys, groups); err != nil {
		p.Errorf("%s: %v", cmdName, err)
		return 1
	}
	if err := syncAuthDBDel(fsys, cfg, target); err != nil {
		p.Errorf("%s: %v", cmdName, err)
		return 1
	}
	return 0
}

func runGroupAdd(p *Proc, cfg UserAdmConfig, cmdName string, args []string) int {
	var (
		gid    int
		hasGID bool
		name   string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-g" || arg == "--gid":
			if i+1 >= len(args) {
				p.Errorf("%s: option requires an argument -- '%s'", cmdName, arg)
				return 2
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v < 0 {
				p.Errorf("%s: invalid group ID '%s'", cmdName, args[i])
				return 3
			}
			gid = v
			hasGID = true
		case strings.HasPrefix(arg, "-"):
			// Ignore -r/-f/-o.
		default:
			name = arg
		}
	}
	if !validAccountName(name) {
		p.Errorf("%s: invalid group name '%s'", cmdName, name)
		return 3
	}
	groups := readGroupLines(p.Sh.FS)
	if _, exists := findGroupGID(groups, name); exists {
		p.Errorf("%s: group '%s' already exists", cmdName, name)
		return 9
	}
	if !hasGID {
		gid = allocateGID(groups, max(cfg.MinUID, 1000))
	}
	groups = append(groups, groupRecord{name: name, pw: groupPasswd(cfg), gid: gid})
	if err := writeGroupLines(p.Sh.FS, groups); err != nil {
		p.Errorf("%s: %v", cmdName, err)
		return 1
	}
	return 0
}

func runGroupDel(p *Proc, cmdName string, args []string) int {
	var name string
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			name = arg
		}
	}
	if name == "" {
		p.Errorf("Usage: %s GROUP", cmdName)
		return 2
	}
	groups := readGroupLines(p.Sh.FS)
	idx := -1
	for i, g := range groups {
		if g.name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		p.Errorf("%s: group '%s' does not exist", cmdName, name)
		return 6
	}
	groups = slices.Delete(groups, idx, idx+1)
	if err := writeGroupLines(p.Sh.FS, groups); err != nil {
		p.Errorf("%s: %v", cmdName, err)
		return 1
	}
	return 0
}

func runGpasswd(p *Proc, args []string) int {
	var mode, user, grp string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-a", "--add":
			if i+1 < len(args) {
				mode = "add"
				i++
				user = args[i]
			}
		case "-d", "--delete":
			if i+1 < len(args) {
				mode = "del"
				i++
				user = args[i]
			}
		default:
			if !strings.HasPrefix(args[i], "-") {
				grp = args[i]
			}
		}
	}
	if mode == "" || user == "" || grp == "" {
		p.Errorf("Usage: gpasswd [-a user | -d user] group")
		return 2
	}
	groups := readGroupLines(p.Sh.FS)
	if mode == "add" {
		if !addMemberToGroup(&groups, grp, user) {
			p.Errorf("gpasswd: group '%s' does not exist in /etc/group", grp)
			return 3
		}
		if err := writeGroupLines(p.Sh.FS, groups); err != nil {
			p.Errorf("gpasswd: %v", err)
			return 1
		}
		p.Printf("Adding user %s to group %s\n", user, grp)
		return 0
	}
	removeMemberFromGroup(&groups, grp, user)
	if err := writeGroupLines(p.Sh.FS, groups); err != nil {
		p.Errorf("gpasswd: %v", err)
		return 1
	}
	p.Printf("Removing user %s from group %s\n", user, grp)
	return 0
}

func dispatchBSDGroup(p *Proc, cfg UserAdmConfig, sub string, rest []string) int {
	switch sub {
	case "add":
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("groupadd: Permission denied.")
			return 1
		}
		return runGroupAdd(p, cfg, "groupadd", rest)
	case "del":
		if !isUserAdminAllowed(p, cfg) {
			p.Errorf("groupdel: Permission denied.")
			return 1
		}
		return runGroupDel(p, "groupdel", rest)
	case "info":
		if len(rest) == 0 {
			p.Errorf("usage: groupinfo group")
			return 1
		}
		groups := readGroupLines(p.Sh.FS)
		for _, g := range groups {
			if g.name == rest[0] {
				p.Printf("name\t%s\npasswd\t%s\ngid\t%d\nmembers\t%s\n",
					g.name, g.pw, g.gid, strings.Join(g.members, " "))
				return 0
			}
		}
		p.Errorf("groupinfo: can't find group `%s'", rest[0])
		return 1
	default:
		p.Errorf("group: unknown subcommand %q", sub)
		return 1
	}
}

func runBSDUserInfo(p *Proc, args []string) int {
	if len(args) == 0 {
		p.Errorf("usage: userinfo user")
		return 1
	}
	records := readPasswdRecords(p.Sh.FS)
	idx := findPasswdRecord(records, args[0])
	if idx < 0 {
		p.Errorf("userinfo: can't find user `%s'", args[0])
		return 1
	}
	r := records[idx]
	grps, _ := UserGroupsFromFS(p.Sh.FS, r.name)
	p.Printf("login\t%s\npasswd\t%s\nuid\t%d\ngroups\t%s\ndir\t%s\nshell\t%s\n",
		r.name, r.pw, r.uid, strings.Join(grps, " "), r.home, r.shell)
	return 0
}

// FreeBSD pw(8) helpers.

func normalizePwAction(args []string) (action string, rest []string) {
	first := args[0]
	if (first == "user" || first == "group") && len(args) >= 2 {
		return first + args[1], args[2:]
	}
	return first, args[1:]
}

func parsePwUserArgs(p *Proc, args []string, isAdd bool) (opts userAddOpts, exitCode int) {
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		nextVal := func() (string, bool) {
			if i+1 >= len(args) {
				p.Errorf("pw: option %s requires an argument", arg)
				return "", false
			}
			i++
			return args[i], true
		}
		switch arg {
		case "-n":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.user = v
		case "-m":
			opts.createHome = true
		case "-d":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.home = v
		case "-s":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.shell = v
		case "-c":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.comment = v
		case "-g":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.primaryGrp = v
		case "-G":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			opts.extraGrps = append(opts.extraGrps, splitCSV(v)...)
		case "-u":
			v, ok := nextVal()
			if !ok {
				return opts, 1
			}
			if uid, err := strconv.Atoi(v); err == nil && uid >= 0 {
				opts.uid = uid
				opts.hasUID = true
			}
		case "-w", "-h", "-L":
			if _, ok := nextVal(); !ok {
				return opts, 1
			}
		default:
			if !strings.HasPrefix(arg, "-") {
				positional = append(positional, arg)
			}
		}
	}
	if opts.user == "" && len(positional) > 0 {
		opts.user = positional[0]
	}
	if opts.user == "" && isAdd {
		p.Errorf("pw: missing username (-n name)")
		return opts, 1
	}
	return opts, 0
}

func runPwUserMod(p *Proc, cfg UserAdmConfig, args []string) int {
	var translated []string
	var user string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			i++
			user = args[i]
			continue
		}
		translated = append(translated, args[i])
	}
	if user != "" {
		translated = append(translated, user)
	}
	return runUserMod(p, cfg, "pw", translated)
}

func runPwUserDel(p *Proc, cfg UserAdmConfig, args []string) int {
	return runUserDel(p, cfg, "pw", stripPwNameFlag(args))
}

func runPwUserShow(p *Proc, args []string) int {
	names := stripPwNameFlag(args)
	records := readPasswdRecords(p.Sh.FS)
	if len(names) == 0 || slices.Contains(args, "-a") {
		for _, r := range records {
			p.Printf("%s:%s:%d:%d::0:0:%s:%s:%s\n", r.name, r.pw, r.uid, r.gid, r.gecos, r.home, r.shell)
		}
		return 0
	}
	idx := findPasswdRecord(records, names[0])
	if idx < 0 {
		p.Errorf("pw: no such user `%s'", names[0])
		return 67
	}
	r := records[idx]
	p.Printf("%s:%s:%d:%d::0:0:%s:%s:%s\n", r.name, r.pw, r.uid, r.gid, r.gecos, r.home, r.shell)
	return 0
}

func runPwGroupAdd(p *Proc, cfg UserAdmConfig, args []string) int {
	var translated []string
	var name string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			i++
			name = args[i]
			continue
		}
		translated = append(translated, args[i])
	}
	if name != "" {
		translated = append(translated, name)
	}
	return runGroupAdd(p, cfg, "pw", translated)
}

func runPwGroupMod(p *Proc, args []string) int {
	var grp string
	var addMembers, delMembers []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-n":
			if i+1 < len(args) {
				i++
				grp = args[i]
			}
		case "-m":
			if i+1 < len(args) {
				i++
				addMembers = append(addMembers, splitCSV(args[i])...)
			}
		case "-d":
			if i+1 < len(args) {
				i++
				delMembers = append(delMembers, splitCSV(args[i])...)
			}
		default:
			if !strings.HasPrefix(args[i], "-") && grp == "" {
				grp = args[i]
			}
		}
	}
	if grp == "" {
		p.Errorf("pw: missing group name")
		return 1
	}
	groups := readGroupLines(p.Sh.FS)
	for _, m := range addMembers {
		if !addMemberToGroup(&groups, grp, m) {
			p.Errorf("pw: unknown group `%s'", grp)
			return 65
		}
	}
	for _, m := range delMembers {
		removeMemberFromGroup(&groups, grp, m)
	}
	if err := writeGroupLines(p.Sh.FS, groups); err != nil {
		p.Errorf("pw: %v", err)
		return 1
	}
	return 0
}

func runPwGroupShow(p *Proc, args []string) int {
	names := stripPwNameFlag(args)
	groups := readGroupLines(p.Sh.FS)
	if len(names) == 0 || slices.Contains(args, "-a") {
		for _, g := range groups {
			p.Printf("%s:%s:%d:%s\n", g.name, g.pw, g.gid, strings.Join(g.members, ","))
		}
		return 0
	}
	for _, g := range groups {
		if g.name == names[0] {
			p.Printf("%s:%s:%d:%s\n", g.name, g.pw, g.gid, strings.Join(g.members, ","))
			return 0
		}
	}
	p.Errorf("pw: unknown group `%s'", names[0])
	return 65
}

func stripPwNameFlag(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			i++
			out = append(out, args[i])
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			out = append(out, args[i])
		}
	}
	return out
}

// AIX mkuser / chuser / mkgroup / lsuser helpers.

func runAIXMkuser(p *Proc, cfg UserAdmConfig, args []string) int {
	opts := userAddOpts{createHome: true}
	for _, arg := range args {
		if k, v, hasEq := strings.Cut(arg, "="); hasEq {
			switch k {
			case "pgrp":
				opts.primaryGrp = v
			case "groups":
				opts.extraGrps = append(opts.extraGrps, splitCSV(v)...)
			case "home":
				opts.home = v
			case "shell":
				opts.shell = v
			case "gecos":
				opts.comment = v
			case "id":
				if uid, err := strconv.Atoi(v); err == nil && uid >= 0 {
					opts.uid = uid
					opts.hasUID = true
				}
			default:
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			opts.user = arg
		}
	}
	if opts.user == "" {
		p.Errorf("Usage: mkuser [attr=value ...] name")
		return 1
	}
	return applyUserAdd(p, cfg, "mkuser", opts)
}

func runAIXChuser(p *Proc, cfg UserAdmConfig, args []string) int {
	var modArgs []string
	var target string
	for _, arg := range args {
		if k, v, hasEq := strings.Cut(arg, "="); hasEq {
			switch k {
			case "pgrp":
				modArgs = append(modArgs, "-g", v)
			case "groups":
				modArgs = append(modArgs, "-G", v)
			case "home":
				modArgs = append(modArgs, "-d", v)
			case "shell":
				modArgs = append(modArgs, "-s", v)
			case "gecos":
				modArgs = append(modArgs, "-c", v)
			default:
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}
	if target == "" {
		p.Errorf("Usage: chuser attr=value ... name")
		return 1
	}
	modArgs = append(modArgs, target)
	return runUserMod(p, cfg, "chuser", modArgs)
}

func runAIXMkgroup(p *Proc, cfg UserAdmConfig, args []string) int {
	var addArgs []string
	for _, arg := range args {
		if k, v, hasEq := strings.Cut(arg, "="); hasEq {
			if k == "id" {
				addArgs = append(addArgs, "-g", v)
			}
			continue
		}
		addArgs = append(addArgs, arg)
	}
	return runGroupAdd(p, cfg, "mkgroup", addArgs)
}

func runAIXLsuser(p *Proc, args []string) int {
	target := "ALL"
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}
	records := readPasswdRecords(p.Sh.FS)
	found := false
	for _, r := range records {
		if target != "ALL" && r.name != target {
			continue
		}
		found = true
		grps, _ := UserGroupsFromFS(p.Sh.FS, r.name)
		pgrp := "staff"
		if len(grps) > 0 {
			pgrp = grps[0]
		}
		admin := "false"
		if r.uid == 0 {
			admin = "true"
		}
		p.Printf("%s id=%d pgrp=%s groups=%s home=%s shell=%s admin=%s\n",
			r.name, r.uid, pgrp, strings.Join(grps, ","), r.home, r.shell, admin)
	}
	if !found {
		p.Errorf("3004-687 User %q does not exist.", target)
		return 1
	}
	return 0
}

// Low-level VFS /etc/passwd, /etc/group, and shadow database helpers.

type groupRecord struct {
	name    string
	pw      string
	members []string
	gid     int
}

func readPasswdRecords(fsys *vfs.FS) []passwdRecord {
	raw, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return nil
	}
	var out []passwdRecord
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdRecord{
			name:   f[0],
			pw:     f[1],
			uid:    uid,
			gid:    gid,
			gecos:  f[4],
			home:   f[5],
			shell:  f[6],
			exists: true,
		})
	}
	return out
}

func writePasswdRecords(fsys *vfs.FS, records []passwdRecord) error {
	var sb strings.Builder
	for _, r := range records {
		fmt.Fprintf(&sb, "%s:%s:%d:%d:%s:%s:%s\n", r.name, r.pw, r.uid, r.gid, r.gecos, r.home, r.shell)
	}
	return fsys.WriteFile("/etc/passwd", []byte(sb.String()), 0o644, false)
}

func readGroupLines(fsys *vfs.FS) []groupRecord {
	raw, err := fsys.ReadFile("/etc/group")
	if err != nil {
		return nil
	}
	var out []groupRecord
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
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
		var members []string
		if len(f) >= 4 && f[3] != "" {
			members = splitCSV(f[3])
		}
		out = append(out, groupRecord{name: f[0], pw: f[1], gid: gid, members: members})
	}
	return out
}

func writeGroupLines(fsys *vfs.FS, groups []groupRecord) error {
	var sb strings.Builder
	for _, g := range groups {
		fmt.Fprintf(&sb, "%s:%s:%d:%s\n", g.name, g.pw, g.gid, strings.Join(g.members, ","))
	}
	return fsys.WriteFile("/etc/group", []byte(sb.String()), 0o644, false)
}

func findPasswdRecord(records []passwdRecord, name string) int {
	for i, r := range records {
		if r.name == name {
			return i
		}
	}
	return -1
}

func hasUID(records []passwdRecord, uid int) bool {
	for _, r := range records {
		if r.uid == uid {
			return true
		}
	}
	return false
}

func allocateUID(records []passwdRecord, cfg UserAdmConfig, opts userAddOpts) int {
	if opts.hasUID {
		return opts.uid
	}
	if opts.systemAcct {
		for uid := 999; uid >= 100; uid-- {
			if !hasUID(records, uid) {
				return uid
			}
		}
	}
	minUID := cfg.MinUID
	if minUID <= 0 {
		minUID = 1000
	}
	next := minUID
	for _, r := range records {
		if r.uid >= minUID && r.uid < 30000 && r.uid >= next {
			next = r.uid + 1
		}
	}
	return next
}

func allocateGID(groups []groupRecord, minGID int) int {
	next := minGID
	for _, g := range groups {
		if g.gid >= minGID && g.gid < 30000 && g.gid >= next {
			next = g.gid + 1
		}
	}
	return next
}

func findGroupGID(groups []groupRecord, nameOrGID string) (int, bool) {
	if gid, err := strconv.Atoi(nameOrGID); err == nil {
		for _, g := range groups {
			if g.gid == gid {
				return gid, true
			}
		}
		return gid, true
	}
	for _, g := range groups {
		if g.name == nameOrGID {
			return g.gid, true
		}
	}
	return 0, false
}

func resolveOrCreatePrimaryGroup(groups *[]groupRecord, cfg UserAdmConfig, opts userAddOpts, uid int) (gid int, errMsg string) {
	if opts.primaryGrp != "" {
		foundGID, ok := findGroupGID(*groups, opts.primaryGrp)
		if !ok {
			return 0, fmt.Sprintf("group '%s' does not exist", opts.primaryGrp)
		}
		return foundGID, ""
	}
	if cfg.DefaultGroup != "" {
		if foundGID, ok := findGroupGID(*groups, cfg.DefaultGroup); ok {
			addMemberToGroup(groups, cfg.DefaultGroup, opts.user)
			return foundGID, ""
		}
	}
	if foundGID, ok := findGroupGID(*groups, opts.user); ok {
		return foundGID, ""
	}
	gid = uid
	if gid < 100 || hasGID(*groups, gid) {
		gid = allocateGID(*groups, max(cfg.MinUID, 1000))
	}
	*groups = append(*groups, groupRecord{name: opts.user, pw: groupPasswd(cfg), gid: gid})
	return gid, ""
}

func hasGID(groups []groupRecord, gid int) bool {
	for _, g := range groups {
		if g.gid == gid {
			return true
		}
	}
	return false
}

func groupPasswd(cfg UserAdmConfig) string {
	if cfg.GroupPasswd != "" {
		return cfg.GroupPasswd
	}
	switch cfg.Style {
	case UserDBMasterPasswd, UserDBClassicPasswd:
		return "*"
	case UserDBAIX:
		return "!"
	default:
		return "x"
	}
}

func addMemberToGroup(groups *[]groupRecord, grpName, user string) bool {
	for i := range *groups {
		if (*groups)[i].name == grpName {
			if !slices.Contains((*groups)[i].members, user) {
				(*groups)[i].members = append((*groups)[i].members, user)
			}
			return true
		}
	}
	return false
}

func removeMemberFromGroup(groups *[]groupRecord, grpName, user string) {
	for i := range *groups {
		if (*groups)[i].name != grpName {
			continue
		}
		(*groups)[i].members = slices.DeleteFunc((*groups)[i].members, func(m string) bool { return m == user })
	}
}

func removeMemberFromAllGroups(groups *[]groupRecord, user string) {
	for i := range *groups {
		(*groups)[i].members = slices.DeleteFunc((*groups)[i].members, func(m string) bool { return m == user })
	}
}

func renameMemberInGroups(groups *[]groupRecord, oldName, newName string) {
	for i := range *groups {
		for j, m := range (*groups)[i].members {
			if m == oldName {
				(*groups)[i].members[j] = newName
			}
		}
	}
}

func passwdFieldForStyle(cfg UserAdmConfig, user, pass string) string {
	switch cfg.Style {
	case UserDBMasterPasswd:
		return "*"
	case UserDBAIX:
		return "!"
	case UserDBClassicPasswd:
		if pass == "" {
			return "*"
		}
		return formatDESHash(user, pass)
	default:
		return "x"
	}
}

func formatHash(cfg UserAdmConfig, user, pass string) string {
	if pass == "" {
		if cfg.Style == UserDBMasterPasswd {
			return "*"
		}
		return "!"
	}
	if strings.HasPrefix(pass, "$") || strings.HasPrefix(pass, "{ssha") {
		return pass
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
	sum := sha256.Sum256([]byte(user + ":" + pass))
	var tail strings.Builder
	for i := range 32 {
		tail.WriteByte(alpha[int(sum[i])%len(alpha)])
	}
	prefix := cfg.HashPrefix
	if prefix == "" {
		prefix = "$y$j9T$"
	}
	return prefix + tail.String()[:12] + "$" + tail.String()
}

func formatDESHash(user, pass string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
	sum := sha256.Sum256([]byte("des:" + user + ":" + pass))
	var b strings.Builder
	for i := range 13 {
		b.WriteByte(alpha[int(sum[i])%len(alpha)])
	}
	return b.String()
}

func syncAuthDBAdd(fsys *vfs.FS, cfg UserAdmConfig, rec passwdRecord, pass string) error {
	switch cfg.Style {
	case UserDBShadow:
		raw, readErr := fsys.ReadFile("/etc/shadow")
		if readErr != nil {
			raw = nil
		}
		day := int(time.Now().UTC().Unix() / 86400)
		line := fmt.Sprintf("%s:%s:%d:0:99999:7:::\n", rec.name, formatHash(cfg, rec.name, pass), day)
		return fsys.WriteFile("/etc/shadow", appendLineBytes(raw, line), 0o640, false)
	case UserDBMasterPasswd:
		raw, readErr := fsys.ReadFile("/etc/master.passwd")
		if readErr != nil {
			raw = nil
		}
		line := fmt.Sprintf("%s:%s:%d:%d:staff:0:0:%s:%s:%s\n",
			rec.name, formatHash(cfg, rec.name, pass), rec.uid, rec.gid, rec.gecos, rec.home, rec.shell)
		return fsys.WriteFile("/etc/master.passwd", appendLineBytes(raw, line), 0o600, false)
	case UserDBAIX:
		raw, readErr := fsys.ReadFile("/etc/security/passwd")
		if readErr != nil {
			raw = nil
		}
		stanza := fmt.Sprintf("\n%s:\n\tpassword = %s\n\tlastupdate = %d\n",
			rec.name, formatHash(cfg, rec.name, pass), time.Now().UTC().Unix())
		return fsys.WriteFile("/etc/security/passwd", appendLineBytes(raw, stanza), 0o600, false)
	default:
		return nil
	}
}

func authDBPathForStyle(style UserDBStyle) string {
	switch style {
	case UserDBShadow:
		return "/etc/shadow"
	case UserDBMasterPasswd:
		return "/etc/master.passwd"
	default:
		return ""
	}
}

func syncAuthDBMod(fsys *vfs.FS, cfg UserAdmConfig, user, newPass string, hasPass bool, lockMode string) error {
	dbPath := authDBPathForStyle(cfg.Style)
	if dbPath == "" {
		return nil
	}
	raw, err := fsys.ReadFile(dbPath)
	if err != nil {
		return err
	}
	var out []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) >= 2 && f[0] == user {
			if hasPass {
				f[1] = formatHash(cfg, user, newPass)
			}
			switch lockMode {
			case "lock":
				if !strings.HasPrefix(f[1], "!") {
					f[1] = "!" + f[1]
				}
			case "unlock":
				f[1] = strings.TrimPrefix(f[1], "!")
			default:
			}
			trimmed = strings.Join(f, ":")
		}
		out = append(out, trimmed)
	}
	return fsys.WriteFile(dbPath, []byte(strings.Join(out, "\n")+"\n"), 0o600, false)
}

func syncAuthDBDel(fsys *vfs.FS, cfg UserAdmConfig, user string) error {
	dbPath := authDBPathForStyle(cfg.Style)
	if dbPath == "" {
		return nil
	}
	raw, err := fsys.ReadFile(dbPath)
	if err != nil {
		return err
	}
	var out []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok && name == user {
			continue
		}
		out = append(out, trimmed)
	}
	return fsys.WriteFile(dbPath, []byte(strings.Join(out, "\n")+"\n"), 0o600, false)
}

func ensureHomeDir(fsys *vfs.FS, dir string) {
	cleaned := path.Clean(dir)
	var parts []string
	for cur := cleaned; cur != "/" && cur != "."; cur = path.Dir(cur) {
		if _, err := fsys.Stat(cur); err == nil {
			break
		}
		parts = append(parts, cur)
	}
	for _, d := range slices.Backward(parts) {
		if err := fsys.Mkdir(d, 0o755); err != nil {
			break
		}
	}
}

func appendLineBytes(orig []byte, line string) []byte {
	var sb strings.Builder
	sb.Write(orig)
	if len(orig) > 0 && orig[len(orig)-1] != '\n' {
		sb.WriteByte('\n')
	}
	sb.WriteString(line)
	return []byte(sb.String())
}

func splitCSV(s string) []string {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
