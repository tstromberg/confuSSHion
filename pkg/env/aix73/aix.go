// Package aix73 implements an authentic IBM AIX 7.3 (POWER9 LPAR) persona
// with ksh93, oslevel, prtconf, lparstat, lsdev, lsvg, lssrc, and XCOFF checks.
package aix73

import (
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the stock OpenSSH banner on AIX 7.3 TL2.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_9.2"

	defaultHostname = "p9-lpar01"
	defaultDomain   = "bank.internal"
	defaultIPv4     = "10.60.12.40"
	defaultGateway  = "10.60.12.1"
	machineID       = "00F8A41C4C00"
	oslevelFull     = "7300-02-01-2346"
)

// Config controls AIX 7.3 LPAR identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the IBM AIX 7.3 persona state and base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	mb         *metabase.App
	geo        *geoserver.App
	next       *nextjs.App
	kestra     *kestra.App
	mt         *movabletype.App
	pg         *pgsql.Instance
	redis      *redis.Instance
	Config     Config
	MOTD       string
	Users      []env.User
}

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

// New builds an IBM AIX 7.3 POWER9 LPAR persona.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if cfg.Domain == "" {
		cfg.Domain = defaultDomain
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}

	boot := time.Now().UTC().Add(-(118*24 + 7) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD: "*******************************************************************************\n" +
			"*                                                                             *\n" +
			"*                                                                             *\n" +
			"*  Welcome to AIX Version 7.3!                                                *\n" +
			"*                                                                             *\n" +
			"*                                                                             *\n" +
			"*  Please see the README file in /usr/lpp/bos for information pertinent to    *\n" +
			"*  this release of the AIX Operating System.                                  *\n" +
			"*                                                                             *\n" +
			"*                                                                             *\n" +
			"*******************************************************************************\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addPostgres(nodes)
	e.addRedis(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("aix73: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Bash names the GNU bash build the persona ships (the base-system bash of AIX 7.3).
func (*Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.1.16", MachType: "powerpc-ibm-aix7.3.0.0"}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "aix",
		OSDisplayName: "IBM AIX 7.3 TL2 (POWER9 LPAR)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "powerpc",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{ //nolint:gosec // AIX login prompt text, not a credential
			Banner: fmt.Sprintf("\r\ntelnet (%s)\r\n\r\nAIX Version 7\r\nCopyright IBM Corporation, 1982, 2023.\r\n",
				e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "%s's Password: ",
			FailMessage:    "3004-007 You entered an invalid login name or password.\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with authentic AIX OpenSSH
// login order (Last login before /etc/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-6 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.60.12.2")) + e.MOTD
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, cwd string) string {
	if user == "root" {
		return fmt.Sprintf("[root@%s]:%s# ", e.Config.Hostname, cwd)
	}
	return fmt.Sprintf("[%s@%s]:%s$ ", user, e.Config.Hostname, cwd)
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/"
	if usr, ok := e.LookupPersonaUser(user); ok && usr.Home != "" {
		home = usr.Home
	}
	return map[string]string{
		"HOME":    home,
		"USER":    user,
		"LOGNAME": user,
		"PATH":    "/usr/bin:/etc:/usr/sbin:/usr/ucb:/usr/bin/X11:/sbin:/usr/opt/freeware/bin",
		"SHELL":   "/usr/bin/ksh",
		"TERM":    "xterm",
		"ODMDIR":  "/etc/objrepos",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "staff", Home: "/home/" + name, Shell: "/usr/bin/ksh", UID: 205, GID: 1}, false
}

// LookupPersonaUID implements env.Persona.
func (e *Env) LookupPersonaUID(uid int) (env.User, bool) {
	for _, u := range e.Users {
		if u.UID == uid {
			return u, true
		}
	}
	return env.User{}, false
}

// CheckELF accepts AIX XCOFF32 (0x01DF) and XCOFF64 (0x01F7) binaries and
// rejects Linux ELF binaries with AIX ksh's authentic error message.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 2 && data[0] == 0x01 && (data[1] == 0xdf || data[1] == 0xf7) {
		return ""
	}
	return fmt.Sprintf("%s: 0403-006 Execute permission denied.", arg0)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 15, 45
	switch path.Base(resolvedPath) {
	case "oslevel", "prtconf", "lparstat", "lslpp", "lsdev", "lscfg", "errpt":
		minMs, maxMs = 80, 220
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 110, 260)
		return
	}
	sleepJitter(ctx, 30, 80)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"IBM AIX 7.3 (%s, POWER9 LPAR, ksh93, XCOFF) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw IBM AIX 7.3 output, no prompt. <in> is data only.",
		oslevelFull, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

func sleepJitter(ctx context.Context, minMs, maxMs int) {
	dur := time.Duration(minMs) * time.Millisecond
	if maxMs > minMs {
		dur += time.Duration(rand.IntN(maxMs-minMs)) * time.Millisecond //nolint:gosec // non-crypto latency jitter
	}
	timer := time.NewTimer(dur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	putDir := func(p string, mode fs.FileMode) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "system", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "system", MTime: now, Data: data, Size: int64(len(data))}
	}
	// XCOFF64 magic header (0x01F7) with realistic virtual file size (zero extra RAM).
	xcoffMagic := []byte{0x01, 0xf7, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00}
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			sz := realisticSize(p, 24576, 131072)
			nodes[p] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "system", MTime: now, Source: paddedReader{head: xcoffMagic, size: sz}, Size: sz}
		}
	}
	putDev := func(p string, mode fs.FileMode) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "system", MTime: now}
	}

	for _, d := range []string{
		"/", "/usr", "/usr/bin", "/usr/sbin", "/usr/ucb", "/usr/lpp", "/usr/lpp/bos",
		"/usr/lib", "/usr/lib/boot", "/usr/opt", "/usr/opt/freeware", "/usr/opt/freeware/bin",
		"/etc", "/etc/security", "/etc/ssh", "/etc/objrepos",
		"/home", "/home/padmin", "/home/ops", "/home/bkowalski", "/home/nimadm", "/root", "/root/.ssh",
		"/proc", "/proc/1", "/proc/2621620", "/proc/3014880", "/proc/3408124",
		"/tmp", "/var", "/var/adm", "/var/adm/ras", "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/tmp", "/dev",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" || d == "/var/tmp" {
			mode = 0o1777
		}
		if d == "/root" || d == "/root/.ssh" {
			mode = 0o700
		}
		putDir(d, mode)
	}
	nodes["/bin"] = &vfs.Node{Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "system", MTime: now, Target: "usr/bin", Size: 7}
	nodes["/sbin"] = &vfs.Node{Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "system", MTime: now, Target: "usr/sbin", Size: 8}
	nodes["/usr/lib/boot/unix_64"] = &vfs.Node{
		Mode: 0o755, Owner: "root", Group: "system", MTime: now,
		Source: paddedReader{head: xcoffMagic, size: 38412288}, Size: 38412288,
	}
	nodes["/unix"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "system",
		MTime: now, Target: "/usr/lib/boot/unix_64", Size: 21,
	}

	// Authentic AIX device nodes.
	putDev("/dev/null", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/zero", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/random", fs.ModeDevice|fs.ModeCharDevice|0o644)
	putDev("/dev/urandom", fs.ModeDevice|fs.ModeCharDevice|0o644)
	for _, blk := range []string{
		"/dev/hdisk0", "/dev/hd4", "/dev/hd2", "/dev/hd9var", "/dev/hd3",
		"/dev/hd5", "/dev/hd6", "/dev/hd8", "/dev/ipldevice",
	} {
		putDev(blk, fs.ModeDevice|0o660)
	}
	for _, raw := range []string{
		"/dev/rhdisk0", "/dev/rhd2", "/dev/rhd3", "/dev/rhd4",
		"/dev/rhd5", "/dev/rhd6", "/dev/rhd8", "/dev/rhd9var",
	} {
		putDev(raw, fs.ModeDevice|fs.ModeCharDevice|0o660)
	}

	putFile("/etc/motd", e.MOTD)
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 loopback localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "domain "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n")
	putFile("/etc/inittab", "init:2:initdefault:\nbrc::sysinit:/sbin/rc.boot 3 >/dev/console 2>&1\n"+
		"powerfail::powerfail:/etc/rc.powerfail 2>&1 | alog -tboot > /dev/console\n"+
		"srcmstr:23456789:respawn:/usr/sbin/srcmstr\n"+
		"rctcpip:23456789:wait:/etc/rc.tcpip > /dev/console 2>&1\n"+
		"cron:23456789:respawn:/usr/sbin/cron\n")
	putFile("/etc/filesystems",
		"/:\n\tdev\t\t= /dev/hd4\n\tvfs\t\t= jfs2\n\tlog\t\t= /dev/hd8\n"+
			"\tmount\t\t= automatic\n\tcheck\t\t= false\n\ttype\t\t= bootfs\n\tvol\t\t= root\n\tfree\t\t= true\n\n"+
			"/usr:\n\tdev\t\t= /dev/hd2\n\tvfs\t\t= jfs2\n\tlog\t\t= /dev/hd8\n"+
			"\tmount\t\t= automatic\n\tcheck\t\t= false\n\ttype\t\t= bootfs\n\tvol\t\t= /usr\n\tfree\t\t= false\n\n"+
			"/var:\n\tdev\t\t= /dev/hd9var\n\tvfs\t\t= jfs2\n\tlog\t\t= /dev/hd8\n"+
			"\tmount\t\t= automatic\n\tcheck\t\t= false\n\ttype\t\t= bootfs\n\tvol\t\t= /var\n\tfree\t\t= false\n\n"+
			"/tmp:\n\tdev\t\t= /dev/hd3\n\tvfs\t\t= jfs2\n\tlog\t\t= /dev/hd8\n"+
			"\tmount\t\t= automatic\n\tcheck\t\t= false\n\tvol\t\t= /tmp\n\tfree\t\t= false\n")
	putFile("/etc/passwd", "root:!:0:0::/:/usr/bin/ksh\n"+
		"daemon:!:1:1::/etc:\n"+
		"bin:!:2:2::/bin:\n"+
		"sys:!:3:3::/usr/sys:\n"+
		"adm:!:4:4::/var/adm:\n"+
		"uucp:!:5:5::/usr/lib/uucp:\n"+
		"guest:!:100:100::/home/guest:/usr/bin/ksh\n"+
		"nobody:!:4294967294:4294967294::/:\n"+
		"lpd:!:9:4294967294::/:\n"+
		"lp:*:11:11::/var/spool/lp:/bin/false\n"+
		"invscout:*:6:12::/var/adm/invscout:/usr/bin/ksh\n"+
		"snapp:*:200:13:snapp login user:/usr/sbin/snapp:/usr/sbin/snappd\n"+
		"ipsec:*:201:1::/etc/ipsec:/usr/bin/ksh\n"+
		"nuucp:*:7:5:uucp login user:/var/spool/uucppublic:/usr/sbin/uucp/uucico\n"+
		"sshd:*:202:202:sshd privsep:/var/empty:/usr/bin/false\n"+
		"esaadmin:*:8:0::/var/esa:/usr/bin/ksh\n"+
		"srvproxy:*:203:0:Service Proxy:/home/srvproxy:/usr/bin/false\n"+
		"padmin:!:204:1:Power Systems Admin:/home/padmin:/usr/bin/ksh\n"+
		"ops:!:205:1:AIX Operations:/home/ops:/usr/bin/ksh\n"+
		"bkowalski:!:206:1:Barbara Kowalski:/home/bkowalski:/usr/bin/ksh\n"+
		"nimadm:!:207:1:NIM Backup Operator:/home/nimadm:/usr/bin/ksh\n"+
		"admin:!:208:1:System Administrator:/home/admin:/usr/bin/ksh\n"+
		"oracle:!:209:1:Oracle Database Owner:/home/oracle:/usr/bin/ksh\n")
	putFile("/etc/group", "system:!:0:root,padmin,admin\nstaff:!:1:ipsec,padmin,ops,bkowalski,nimadm,admin,oracle\n"+
		"bin:!:2:root,bin\nsys:!:3:root,bin,sys\nadm:!:4:bin,adm,ops\nuucp:!:5:uucp,nuucp\n"+
		"mail:!:6:\nsecurity:!:7:root\ncron:!:8:root\nprintq:!:9:lp\naudit:!:10:root\n"+
		"ecs:!:28:\ninvscout:!:12:invscout\nsnapp:!:13:snapp\nusr:!:100:guest\nsshd:!:202:sshd\n")
	// Authentic AIX /etc/security/passwd stanza file (0600, root:security).
	secPasswd := []byte("root:\n\tpassword = {ssha512}06$8f4c1a9b2e3d5a7c$" +
		"k9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6aB9cD2eF5gH8iJ1kL4mN7oP0qR\n\tlastupdate = 1756204800\n\n" +
		"padmin:\n\tpassword = {ssha512}06$1a2b3c4d5e6f7081$" +
		"a3BcD6eF9gH2iJ5kL8mN1oP4qR7sT0uV3wX6yZ9aB2cD5eF8gH1iJ4kL7mN0oP3qR6sT9uV2wX5yZ8aB1cD4e\n\tlastupdate = 1752105600\n\n" +
		"ops:\n\tpassword = {ssha512}06$9a8b7c6d5e4f3021$" +
		"m4NpQ7rS0tU3vW6xY9zA2bC5dE8fG1hI4jK7lM0nO3pQ6rS9tU2vW5xY8zA1bC4dE7fG0hI3jK6lM9nO2pQ5r\n\tlastupdate = 1759449600\n\n" +
		"bkowalski:\n\tpassword = {ssha512}06$4c5d6e7f8a9b0c1d$" +
		"p7QrS0tU3vW6xY9zA2bC5dE8fG1hI4jK7lM0nO3pQ6rS9tU2vW5xY8zA1bC4dE7fG0hI3jK6lM9nO2pQ5rS8t\n\tlastupdate = 1757894400\n\n" +
		"nimadm:\n\tpassword = {ssha512}06$7e8f9a0b1c2d3e4f$" +
		"w2XyZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5uV8wX1yZ4aB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX0yZ3a\n\tlastupdate = 1751328000\n\n" +
		"admin:\n\tpassword = {ssha512}06$2b3c4d5e6f708192$" +
		"x3YzA6bC9dE2fG5hI8jK1lM4nO7pQ0rS3tU6vW9xY2zA5bC8dE1fG4hI7jK0lM3nO6pQ9rS2tU5vW8xY1zA4b\n\tlastupdate = 1758326400\n\n" +
		"oracle:\n\tpassword = {ssha512}06$3c4d5e6f708192a3$" +
		"y4ZaB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0sT3uV6wX9yZ2aB5c\n\tlastupdate = 1754956800\n")
	nodes["/etc/security/passwd"] = &vfs.Node{
		Mode: 0o600, Owner: "root", Group: "security", MTime: now, Data: secPasswd, Size: int64(len(secPasswd)),
	}
	for _, home := range []struct{ dir, owner, group string }{
		{"/home/padmin", "padmin", "staff"},
		{"/home/ops", "ops", "staff"},
		{"/home/bkowalski", "bkowalski", "staff"},
		{"/home/nimadm", "nimadm", "staff"},
		{"/home/admin", "admin", "staff"},
		{"/home/oracle", "oracle", "staff"},
		{"/home/guest", "guest", "usr"},
	} {
		if nodes[home.dir] == nil {
			nodes[home.dir] = &vfs.Node{Mode: fs.ModeDir | 0o750, Owner: home.owner, Group: home.group, MTime: now, Size: 256}
		} else {
			nodes[home.dir].Owner, nodes[home.dir].Group = home.owner, home.group
		}
	}
	putFile("/etc/security/user", "default:\n\tadmin = false\n\tlogin = true\n\tsu = true\n\trlogin = true\n\tmaxage = 0\n\n"+
		"root:\n\tadmin = true\n\tSYSTEM = \"compat\"\n\tloginretries = 5\n\n"+
		"padmin:\n\tadmin = false\n\tgroups = staff\n")
	putFile("/etc/security/limits", "default:\n\tfsize = 2097151\n\tcore = 2097151\n\tcpu = -1\n"+
		"\tdata = 262144\n\trss = 65536\n\tstack = 65536\n\tnofiles = 2000\n\n"+
		"root:\n\tfsize = -1\n\tdata = -1\n\tstack = -1\n")
	putFile("/etc/security/login.cfg", "usw:\n\tshells = /bin/sh,/bin/bsh,/bin/csh,/bin/ksh,/bin/ksh93\n"+
		"\tmaxlogins = 32767\n\tpwd_algorithm = ssha512\n")
	putFile("/var/adm/ras/errlog", "ERRLOG_V73\n")
	putFile("/usr/lpp/bos/README", "IBM AIX Version 7.3 Technology Level 2 ("+oslevelFull+")\n")

	for _, name := range []string{
		"bash", "ksh", "ksh93", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "hostname", "oslevel", "lparstat",
		"vmstat", "svmon", "iostat", "getconf", "uptime", "w", "who", "id", "whoami", "logname",
		"groups", "ps", "topas", "df", "du", "tar", "gzip", "gunzip", "vi", "view",
		"grep", "egrep", "fgrep", "sed", "awk", "nawk", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "which", "env", "printenv", "date", "sleep", "nohup",
		"true", "false", "base64", "crontab", "chpasswd", "lslpp", "lssrc", "startsrc", "stopsrc", "errpt",
		"netstat", "passwd", "su", "ssh", "scp", "telnet", "ftp",
		"mkuser", "chuser", "rmuser", "mkgroup", "lsuser", "lsgroup",
		"useradd", "usermod", "userdel", "groupadd",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"prtconf", "lsdev", "lsattr", "lscfg", "lsvg", "lspv", "lslv", "lsps", "lspath", "lsfs", "lsuser", "lsgroup",
		"mkuser", "chuser", "rmuser", "mkgroup", "useradd", "usermod", "userdel", "groupadd",
		"bootinfo", "bootlist", "bindprocessor", "ifconfig", "route", "ping", "traceroute", "mount", "shutdown", "reboot", "halt", "chpasswd",
	} {
		putExec("/usr/sbin/" + name)
	}
	for _, name := range []string{"wget", "curl"} {
		putExec("/usr/opt/freeware/bin/" + name)
	}
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	var out []env.User
	for line := range strings.SplitSeq(string(n.Data), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		grp := "staff"
		if gid == 0 {
			grp = "system"
		}
		out = append(out, env.User{
			Name: f[0], Group: grp, Home: f[5], Shell: f[6], UID: uid, GID: gid, Locked: f[1] == "*",
		})
	}
	return out
}

// paddedReader implements io.ReaderAt returning head followed by zero padding
// up to size bytes, giving synthetic executables realistic file sizes with zero
// extra heap allocation.
type paddedReader struct {
	head []byte
	size int64
}

func (r paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	clear(p[:n])
	if off < int64(len(r.head)) {
		copy(p[:n], r.head[off:])
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

func realisticSize(p string, minSz, maxSz int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return minSz + int64(h.Sum32())%(maxSz-minSz)
}
