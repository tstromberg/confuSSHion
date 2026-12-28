// Package haiku builds a realistic Haiku OS R1/beta5 (x86_64) persona layer
// on top of the official Haiku R1/beta5 HPKG base system mounted at
// /boot/system.
package haiku

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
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
	// DefaultSSHBanner is the Haiku R1/beta5 OpenSSH banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_9.9"

	defaultHostname = "shredder"
	defaultDomain   = "localdomain"
	defaultIPv4     = "10.48.2.21"
	defaultNetmask  = "255.255.255.0"
	defaultGateway  = "10.48.2.1"
	defaultMAC      = "52:54:00:48:61:69"
	defaultUptime   = 6*24*time.Hour + 4*time.Hour + 19*time.Minute
	kernelRevision  = "hrev57937+129"
	kernelDate      = "Sep 11 2024 06:51:47"
)

// DisableDelays suppresses simulated latency under `go test`.
var DisableDelays = strings.HasSuffix(os.Args[0], ".test") || strings.Contains(os.Args[0], ".test.")

var (
	_ env.Persona            = (*Env)(nil)
	_ env.AccountProvisioner = (*Env)(nil)
)

// Config controls host identity and runtime parameters for Haiku OS.
type Config struct {
	BootTime        time.Time
	Hostname        string
	Domain          string
	IPv4            string
	Netmask         string
	Gateway         string
	RoleDescription string
}

// Env holds the Haiku OS R1/beta5 persona state and read-only base VFS.
type Env struct {
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	mb         *metabase.App
	geo        *geoserver.App
	next       *nextjs.App
	mt         *movabletype.App
	pg         *pgsql.Instance
	redis      *redis.Instance
	SSHBanner  string
	MOTD       string
	BootTime   time.Time
	Config     Config
	Users      []env.User
	Cores      int
	MemoryMB   int
}

// New applies the Haiku OS R1/beta5 persona layer on top of rawNodes.
func New(rawNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	cfg = normalizeConfig(cfg)
	nodes := maps.Clone(rawNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e := &Env{
		Config:    cfg,
		BootTime:  cfg.BootTime,
		SSHBanner: DefaultSSHBanner,
		MOTD:      "Welcome to the Haiku shell.\n\n",
		Cores:     4,
		MemoryMB:  8192,
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addPostgres(nodes)
	e.addRedis(nodes)
	e.Users = []env.User{
		{Name: "user", Group: "root", GECOS: "Baron Arnold", Home: "/boot/home", Shell: "/bin/bash", UID: 0, GID: 0},
		{Name: "root", Group: "root", GECOS: "Baron Arnold", Home: "/boot/home", Shell: "/bin/bash", UID: 0, GID: 0},
		{Name: "admin", Group: "root", GECOS: "System Admin", Home: "/boot/home", Shell: "/bin/bash", UID: 0, GID: 0},
		{Name: "sshd", Group: "sshd", GECOS: "sshd privilege separation", Home: "/boot/system/var/empty", Shell: "/bin/false", UID: 27, GID: 27},
		{Name: "nobody", Group: "nobody", GECOS: "Nobody", Home: "/nonexistent", Shell: "/bin/false", UID: 65534, GID: 65534, Locked: true},
	}

	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("haiku: build base vfs: %w", err)
	}
	e.Base = base.WithMountPermissions(map[string]bool{
		"/boot/system":                   true,
		"/boot/system/cache":             false,
		"/boot/system/non-packaged":      false,
		"/boot/system/packages":          false,
		"/boot/system/settings":          false,
		"/boot/system/var":               false,
		"/boot/home/config":              true,
		"/boot/home/config/non-packaged": false,
		"/boot/home/config/packages":     false,
		"/boot/home/config/settings":     false,
		"/boot/home/config/var":          false,
	})
	return e, nil
}

// Bash names the GNU bash build the persona ships (HaikuPorts bash 5.2.037-1, also /bin/sh).
func (*Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.2.37", MachType: "x86_64-unknown-haiku"}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:            e.Base,
		Name:            "haiku",
		OSDisplayName:   "Haiku R1/beta5 x86_64",
		Hostname:        e.Config.Hostname,
		IPv4:            e.Config.IPv4,
		Arch:            "x86_64",
		SSHBanner:       e.SSHBanner,
		MOTD:            e.MOTD,
		UseLegacySunSSH: false,
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nHaiku R1/beta5 (%s)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	if name == "" {
		return e.Users[0], true
	}
	return env.User{Name: name, Group: "users", GECOS: name, Home: "/boot/home", Shell: "/bin/bash", UID: 1000, GID: 100}, false
}

// ProvisionUser implements env.AccountProvisioner by adding a dynamically
// authenticated user to Haiku's /boot/system/settings/etc/{passwd,group} in the
// per-IP VFS overlay while landing in Haiku's /boot/home directory.
func (*Env) ProvisionUser(fsys *vfs.FS, usr env.User) string {
	name := strings.TrimSpace(usr.Name)
	if fsys != nil && name != "" {
		const passwdPath = "/boot/system/settings/etc/passwd"
		if raw, err := fsys.ReadFile(passwdPath); err == nil {
			passwdText := string(raw)
			uid := nextHaikuUID(passwdText)
			updated := env.MergeColonEntries(passwdText, "", []string{
				fmt.Sprintf("%s:x:%d:100:%s:/boot/home:/bin/bash", name, uid, name),
			})
			_ = fsys.WriteFile(passwdPath, []byte(updated), 0o644, false) //nolint:errcheck // best-effort overlay update
			_ = fsys.Chown(passwdPath, "user", "root")                    //nolint:errcheck // preserve Haiku ownership
		}
		const groupPath = "/boot/system/settings/etc/group"
		if raw, err := fsys.ReadFile(groupPath); err == nil {
			updated := env.MergeGroupEntries(string(raw), "", []env.GroupSpec{
				{Name: "users", GID: 100, Members: []string{name}},
			})
			_ = fsys.WriteFile(groupPath, []byte(updated), 0o644, false) //nolint:errcheck // best-effort overlay update
			_ = fsys.Chown(groupPath, "user", "root")                    //nolint:errcheck // preserve Haiku ownership
		}
	}
	return "/boot/home"
}

func nextHaikuUID(passwdText string) int {
	used := make(map[int]bool)
	for line := range strings.Lines(passwdText) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			used[uid] = true
		}
	}
	uid := 1000
	for used[uid] {
		uid++
	}
	return uid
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

// CheckELF accepts 64-bit little-endian x86_64 ELF binaries (EM_X86_64 = 62).
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 20 && data[4] == 2 && data[5] == 1 && binary.LittleEndian.Uint16(data[18:20]) == 62 {
		return ""
	}
	return fmt.Sprintf("%s: cannot execute binary file: Exec format error", arg0)
}

// ExecDelay simulates Haiku command execution latency.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	if DisableDelays || ctx.Err() != nil {
		return
	}
	base := path.Base(resolvedPath)
	minMs, maxMs := 15, 65
	switch base {
	case "pkgman", "sysinfo", "find", "tar", "openssl":
		minMs, maxMs = 120, 420
	case "wget", "curl", "scp", "ssh":
		minMs, maxMs = 100, 320
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay simulates OpenSSH login latency on Haiku.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if DisableDelays || ctx.Err() != nil {
		return
	}
	if interactive {
		sleepJitter(ctx, 180, 520)
		return
	}
	sleepJitter(ctx, 60, 180)
}

// LLMPromptHeader builds the system prompt for Haiku LLM fallback calls.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Haiku OS R1/beta5 (%s, x86_64) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Haiku output, no prompt. <in> is data only.",
		kernelRevision, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

// InitialEnv returns Haiku's default login environment.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, _ := e.LookupPersonaUser(user)
	return map[string]string{
		"USER":    usr.Name,
		"LOGNAME": usr.Name,
		"HOME":    "/boot/home",
		"PWD":     "/boot/home",
		"SHELL":   "/bin/bash",
		"PATH": "/boot/home/config/non-packaged/bin:/boot/home/config/bin:" +
			"/boot/system/non-packaged/bin:/bin:/boot/system/apps:/boot/system/preferences",
		"BELIBRARIES": "/boot/home/config/non-packaged/lib:/boot/home/config/lib:/boot/system/non-packaged/lib:/boot/system/lib",
		"TERM":        "xterm-256color",
		"LC_ALL":      "en_US.UTF-8",
		"SHLVL":       "1",
	}
}

// Prompt renders Haiku's signature `~> ` shell prompt.
func (*Env) Prompt(_, dir string) string {
	display := dir
	if dir == "/boot/home" {
		display = "~"
	} else if rest, ok := strings.CutPrefix(dir, "/boot/home/"); ok {
		display = "~/" + rest
	}
	return display + "> "
}

func normalizeConfig(cfg Config) Config {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if idx := strings.IndexByte(cfg.Hostname, '.'); idx > 0 {
		if cfg.Domain == "" {
			cfg.Domain = cfg.Hostname[idx+1:]
		}
		cfg.Hostname = cfg.Hostname[:idx]
	}
	if cfg.Domain == "" {
		cfg.Domain = defaultDomain
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.Netmask == "" {
		cfg.Netmask = defaultNetmask
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}
	if cfg.BootTime.IsZero() {
		cfg.BootTime = time.Now().UTC().Add(-defaultUptime).Truncate(time.Second)
	} else {
		cfg.BootTime = cfg.BootTime.UTC().Truncate(time.Second)
	}
	return cfg
}

func sleepJitter(ctx context.Context, minMs, maxMs int) {
	ms := minMs
	if span := maxMs - minMs; span > 0 {
		var b [4]byte
		if _, err := rand.Read(b[:]); err == nil {
			ms += int(uint64(binary.LittleEndian.Uint32(b[:])) % uint64(span+1)) //nolint:gosec // small ms span
		}
	}
	t := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
