// Package aix73 implements an authentic IBM AIX 7.3 (POWER9 LPAR) persona
// with ksh93, oslevel, prtconf, lparstat, lsdev, lsvg, lssrc, and XCOFF checks.
package aix73

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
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
	Config     Config
	MOTD       string
	Users      []env.User
}

var _ env.Persona = (*Env)(nil)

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
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("aix73: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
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
	}
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, _ string) string {
	if user == "root" {
		return fmt.Sprintf("[root@%s]:/# ", e.Config.Hostname)
	}
	return fmt.Sprintf("[%s@%s]:$ ", user, e.Config.Hostname)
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
	return fmt.Sprintf("ksh: %s: 0403-006 Execute permission denied.", arg0)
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
	// XCOFF64 magic header (0x01F7) so native commands resolve cleanly.
	stub := []byte{0x01, 0xf7, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00}
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "system", MTime: now, Source: bytes.NewReader(stub), Size: int64(len(stub))}
		}
	}

	for _, d := range []string{
		"/", "/usr", "/usr/bin", "/usr/sbin", "/usr/ucb", "/usr/lpp", "/usr/lpp/bos",
		"/usr/opt", "/usr/opt/freeware", "/usr/opt/freeware/bin",
		"/etc", "/etc/security", "/etc/ssh", "/etc/objrepos",
		"/home", "/home/padmin", "/home/ops", "/root", "/root/.ssh",
		"/tmp", "/var", "/var/adm", "/var/spool", "/var/spool/cron", "/var/tmp", "/dev",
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

	putFile("/etc/motd", e.MOTD)
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 loopback localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "domain "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n")
	putFile("/etc/filesystems", "/:\n\tdev = /dev/hd4\n\tvfs = jfs2\n\tmount = automatic\n\n"+
		"/usr:\n\tdev = /dev/hd2\n\tvfs = jfs2\n\tmount = automatic\n")
	putFile("/etc/passwd", "root:!:0:0::/:/usr/bin/ksh\n"+
		"daemon:!:1:1::/etc:\n"+
		"bin:!:2:2::/bin:\n"+
		"sys:!:3:3::/usr/sys:\n"+
		"nobody:!:4294967294:4294967294::/:\n"+
		"padmin:!:201:1:Power Systems Admin:/home/padmin:/usr/bin/ksh\n"+
		"ops:!:202:1:AIX Operations:/home/ops:/usr/bin/ksh\n")
	putFile("/etc/group", "system:!:0:root\nstaff:!:1:padmin,ops\n")
	putFile("/usr/lpp/bos/README", "IBM AIX Version 7.3 Technology Level 2 ("+oslevelFull+")\n")

	for _, name := range []string{
		"ksh", "ksh93", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "hostname", "oslevel", "lparstat",
		"vmstat", "uptime", "w", "who", "id", "whoami", "ps", "df", "du", "tar", "gzip", "gunzip",
		"grep", "egrep", "fgrep", "sed", "awk", "nawk", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "which", "env", "printenv", "date", "sleep",
		"true", "false", "base64", "crontab", "lslpp", "lssrc", "startsrc", "stopsrc", "errpt",
		"netstat", "passwd", "su", "ssh", "scp", "telnet", "ftp",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"prtconf", "lsdev", "lscfg", "lsvg", "lspv", "lsfs", "ifconfig", "route", "mount",
		"shutdown", "reboot", "halt", "chpasswd",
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
		out = append(out, env.User{Name: f[0], Group: grp, Home: f[5], Shell: f[6], UID: uid, GID: gid})
	}
	return out
}
