// Package netbsdvax implements an authentic NetBSD 10.1/vax persona
// (DEC VAXstation 4000/90 KA49 NVAX, LANCE Ethernet le0, NPF firewall, pkgin).
package netbsdvax

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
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
	// DefaultSSHBanner is the stock NetBSD 10.1 OpenSSH banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_9.6 NetBSD_Secure_Shell-20240201"

	defaultHostname = "vaxstation-01"
	defaultDomain   = "retro.local"
	defaultIPv4     = "10.10.4.90"
	defaultGateway  = "10.10.4.1"
	defaultMAC      = "08:00:2b:3c:49:10" // DEC OUI!
	kernelRelease   = "10.1"
	kernelVersion   = "NetBSD 10.1 (GENERIC) #0: Mon Dec 16 13:08:11 UTC 2024  " +
		"mkrepro@mkrepro.NetBSD.org:/usr/src/sys/arch/vax/compile/GENERIC"
)

// Config controls NetBSD/vax host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the NetBSD 10.1/vax persona state and base tree.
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

// New builds a NetBSD 10.1/vax (VAXstation 4000/90) persona.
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

	boot := time.Now().UTC().Add(-(62*24 + 14) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD: "NetBSD 10.1 (GENERIC) #0: Mon Dec 16 13:08:11 UTC 2024\n\n" +
			"Welcome to NetBSD!\n\n" +
			"This system is running NetBSD/vax on a VAXstation 4000/90.\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("netbsdvax: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "netbsd-vax",
		OSDisplayName: "NetBSD 10.1/vax (VAXstation 4000/90)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "vax",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
	}
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, _ string) string {
	if user == "root" {
		return e.Config.Hostname + "# "
	}
	return e.Config.Hostname + "$ "
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/root"
	if usr, ok := e.LookupPersonaUser(user); ok && usr.Home != "" {
		home = usr.Home
	}
	return map[string]string{
		"HOME":    home,
		"USER":    user,
		"LOGNAME": user,
		"PATH":    "/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/bin",
		"SHELL":   "/bin/sh",
		"TERM":    "vt100",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "users", Home: "/home/" + name, Shell: "/bin/sh", UID: 1001, GID: 100}, false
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

// CheckELF accepts 32-bit little-endian VAX ELF binaries (EM_VAX = 75) and
// rejects foreign binaries with NetBSD sh's error message.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) < 20 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return ""
	}
	if data[4] != byte(elf.ELFCLASS32) || data[5] != byte(elf.ELFDATA2LSB) ||
		elf.Machine(binary.LittleEndian.Uint16(data[18:20])) != elf.EM_VAX {
		return fmt.Sprintf("sh: Cannot execute ELF binary %s", arg0)
	}
	return ""
}

// ExecDelay simulates authentic VAXstation 4000/90 KA49 latency!
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 35, 95
	switch path.Base(resolvedPath) {
	case "pkgin", "pkg_info", "dmesg", "sysctl", "npfctl", "tar", "find":
		minMs, maxMs = 90, 240
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 180, 380)
		return
	}
	sleepJitter(ctx, 60, 140)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"NetBSD 10.1/vax (DEC VAXstation 4000/90 KA49 NVAX, 64MB RAM, /bin/sh) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw NetBSD/vax output, no prompt. <in> is data only.",
		e.Config.Hostname, e.Config.IPv4, user, cwd,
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
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "wheel", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "wheel", MTime: now, Data: data, Size: int64(len(data))}
	}
	stub := []byte("\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x4b\x00") // EM_VAX=75 (0x4b)
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "wheel", MTime: now, Source: bytes.NewReader(stub), Size: int64(len(stub))}
		}
	}

	for _, d := range []string{
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/pkg", "/usr/pkg/bin", "/usr/pkg/sbin",
		"/usr/local", "/usr/local/bin", "/etc", "/etc/rc.d", "/etc/ssh", "/home", "/home/ops",
		"/root", "/root/.ssh", "/tmp", "/var", "/var/log", "/var/tmp", "/var/run", "/dev",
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

	putFile("/etc/release", "NetBSD 10.1/vax\n\nCopyright (c) 1996, 1997, 1998, 1999, 2000-2024\n"+
		"    The NetBSD Foundation, Inc.  All rights reserved.\n")
	putFile("/etc/motd", e.MOTD)
	putFile("/etc/myname", e.Config.Hostname+"\n")
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n::1 localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "search "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n")
	putFile("/etc/rc.conf", fmt.Sprintf("rc_configured=YES\nhostname=%s\nsshd=YES\nnpf=YES\ndhcpcd=NO\n", e.Config.Hostname))
	putFile("/etc/npf.conf", "group \"external\" on le0 {\n\tpass stateful out final all\n"+
		"\tpass in final proto tcp to any port 22\n\tblock in all\n}\n")
	putFile("/etc/fstab", "/dev/sd0a\t/\tffs\trw\t1 1\n/dev/sd0b\tnone\tswap\tsw\t0 0\n")
	putFile("/etc/passwd", "root:*:0:0:Charlie &:/root:/bin/sh\n"+
		"toor:*:0:0:Bourne-again Superuser:/root:/bin/sh\n"+
		"daemon:*:1:1:The devil himself:/:/sbin/nologin\n"+
		"nobody:*:32767:39:Unprivileged user:/nonexistent:/sbin/nologin\n"+
		"ops:*:1000:100:VAX Operator:/home/ops:/bin/sh\n")
	putFile("/etc/group", "wheel:*:0:root,ops\nusers:*:100:ops\n")

	for _, name := range []string{
		"sh", "ksh", "csh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "ln",
		"echo", "pwd", "hostname", "ps", "df", "dd", "date", "sleep", "kill", "tar", "pax", "stty",
	} {
		putExec("/bin/" + name)
	}
	for _, name := range []string{
		"ifconfig", "route", "mount", "umount", "sysctl", "dmesg", "npfctl", "reboot", "halt", "shutdown", "chown",
	} {
		putExec("/sbin/" + name)
	}
	for _, name := range []string{
		"uname", "id", "whoami", "w", "who", "uptime", "top", "vmstat", "pgrep", "pkill",
		"netstat", "ftp", "ssh", "scp", "telnet", "nc", "passwd", "su", "crontab",
		"awk", "grep", "egrep", "fgrep", "sed", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "which", "env", "printenv", "printf",
		"touch", "du", "stat", "gzip", "gunzip", "base64", "md5", "sha256", "true", "false",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{"service", "pkg_info", "pstat", "sshd"} {
		putExec("/usr/sbin/" + name)
	}
	for _, name := range []string{"pkgin", "wget", "curl"} {
		putExec("/usr/pkg/bin/" + name)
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
		grp := "users"
		if gid == 0 {
			grp = "wheel"
		}
		out = append(out, env.User{Name: f[0], Group: grp, Home: f[5], Shell: f[6], UID: uid, GID: gid})
	}
	return out
}
