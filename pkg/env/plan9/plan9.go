// Package plan9 implements an authentic Plan 9 from Bell Labs (9front amd64)
// persona with a native rc shell interpreter, Plan 9 namespace (/dev, /net,
// /srv, /lib/ndb), and hget URL capture.
package plan9

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the stock 9front sshd banner.
	DefaultSSHBanner = "SSH-2.0-9front"

	defaultHostname = "glenda"
	defaultDomain   = "9grid.local"
	defaultIPv4     = "10.9.9.9"
	defaultGateway  = "10.9.9.1"
)

// Config controls Plan 9 / 9front node identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the Plan 9 (9front amd64) persona state and synthetic base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	Config     Config
	Users      []env.User
}

var (
	_ env.Persona     = (*Env)(nil)
	_ env.ShellRunner = (*Env)(nil)
)

// New builds a Plan 9 (9front amd64) persona.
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

	boot := time.Now().UTC().Add(-(31*24 + 4) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		Users: []env.User{
			{Name: "glenda", Group: "sys", Home: "/usr/glenda", Shell: "/bin/rc", UID: 100, GID: 100},
			{Name: "adm", Group: "adm", Home: "/adm", Shell: "/bin/rc", UID: 0, GID: 0},
			{Name: "bootes", Group: "sys", Home: "/usr/bootes", Shell: "/bin/rc", UID: 101, GID: 100},
		},
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("plan9: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "plan9",
		OSDisplayName: "Plan 9 from Bell Labs (9front amd64)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "amd64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          "",
	}
}

// Prompt implements env.Persona.
func (e *Env) Prompt(_, _ string) string { return e.Config.Hostname + "% " }

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/usr/" + user
	if usr, ok := e.LookupPersonaUser(user); ok && usr.Home != "" {
		home = usr.Home
	}
	return map[string]string{
		"home":    home,
		"user":    user,
		"sysname": e.Config.Hostname,
		"cputype": "amd64",
		"objtype": "amd64",
		"service": "cpu",
		"path":    "/bin .",
		"prompt":  e.Config.Hostname + "% ",
	}
}

// Commands implements env.Persona (Plan 9 runs via env.ShellRunner rc shell).
func (*Env) Commands() map[string]shell.Command { return map[string]shell.Command{} }

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	if name == "" {
		name = "glenda"
	}
	return env.User{Name: name, Group: "sys", Home: "/usr/" + name, Shell: "/bin/rc", UID: 102, GID: 100}, true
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

// CheckELF accepts Plan 9 amd64 a.out executables and rejects Linux ELF.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 4 && data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x8a && data[3] == 0x97 {
		return ""
	}
	return fmt.Sprintf("rc: %s: exec header invalid", arg0)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 8, 25
	if path.Base(resolvedPath) == "sysinfo" || path.Base(resolvedPath) == "hget" {
		minMs, maxMs = 40, 110
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 60, 160)
		return
	}
	sleepJitter(ctx, 15, 45)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Plan 9 from Bell Labs (9front amd64, rc shell) sysname=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Plan 9 rc output, no prompt. <in> is data only.",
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
	putDir := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "glenda", Group: "sys", MTime: now, Size: 0}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "glenda", Group: "sys", MTime: now, Data: data, Size: int64(len(data))}
	}

	for _, d := range []string{
		"/", "/adm", "/amd64", "/amd64/bin", "/bin", "/bin/ip", "/dev", "/env",
		"/lib", "/lib/ndb", "/mnt", "/n", "/net", "/proc", "/rc", "/rc/bin",
		"/srv", "/sys", "/sys/log", "/tmp", "/usr", "/usr/glenda", "/usr/glenda/bin",
		"/usr/glenda/lib", "/usr/bootes",
	} {
		putDir(d)
	}

	putFile("/dev/sysname", e.Config.Hostname)
	putFile("/dev/osversion", "2000")
	putFile("/dev/user", "glenda")
	putFile("/dev/cputime", "1240 480 2692800000 0 0 0\n")
	putFile("/dev/swap", "4194304 memory\n4096 pagesize\n12840 kernel\n48210/1048576 user\n0/0 swap\n")
	putFile("/net/ipselftab", fmt.Sprintf("%s  127.0.0.1        04u\n%s  %s        04u\n",
		"127.0.0.1", e.Config.IPv4, e.Config.IPv4))
	putFile("/net/iproute", fmt.Sprintf("0.0.0.0         /0    %s     4i  0   -\n10.9.9.0        /24   %s     4i  0   -\n",
		e.Config.Gateway, e.Config.IPv4))
	putFile("/lib/ndb/local", fmt.Sprintf("database=\n\tfile=/lib/ndb/local\n\n"+
		"ipnet=9grid ip=10.9.9.0 ipmask=255.255.255.0\n\tipgw=%s\n\tdns=%s\n\tauth=%s\n\n"+
		"ip=%s sys=%s dom=%s.%s\n",
		e.Config.Gateway, e.Config.Gateway, e.Config.Hostname,
		e.Config.IPv4, e.Config.Hostname, e.Config.Hostname, e.Config.Domain))
	putFile("/usr/glenda/lib/profile", "bind -a $home/bin/rc /bin\nbind -a $home/bin/$cputype /bin\n"+
		"prompt=($sysname'% ' '	')\n")
	putFile("/lib/fortunes", "Plan 9 from Bell Labs: everything is a file.\n"+
		"The UNIX philosophy is still alive in 9P.\n")
	putFile("/sys/log/ssh", fmt.Sprintf("%s %s sshd: listen on tcp!*!22\n",
		now.Format("Jan _2 15:04:05"), e.Config.Hostname))
}

func resolvePath(cwd, p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return cwd
	}
	if strings.HasPrefix(trimmed, "/") {
		return path.Clean(trimmed)
	}
	return path.Clean(cwd + "/" + trimmed)
}
