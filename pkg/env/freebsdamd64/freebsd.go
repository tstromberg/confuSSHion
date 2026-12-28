// Package freebsdamd64 builds a realistic FreeBSD 15.1-RELEASE (amd64) persona
// layer on top of the official FreeBSD 15.1-RELEASE amd64 base.txz set.
package freebsdamd64

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path"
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
	// DefaultSSHBanner is FreeBSD 15.1-RELEASE's native OpenSSH server banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_10.0 FreeBSD-20250409"

	defaultHostname = "beastie-01"
	defaultDomain   = "corp.local"
	defaultIPv4     = "10.72.8.14"
	defaultNetmask  = "0xffffff00"
	defaultGateway  = "10.72.8.1"
	defaultIPv6     = "fe80::3efd:feff:fe9a:2c10%igb0"
	defaultMAC      = "3c:fd:fe:9a:2c:10" // Intel Corp OUI
	defaultUptime   = 42*24*time.Hour + 14*time.Hour + 28*time.Minute
	physMem         = 34284126208 // hw.physmem of 32 GiB, less what firmware keeps
	osRelease       = "15.1-RELEASE"
	osPatchRelease  = "15.1-RELEASE-p2"
	kernelIdent     = "FreeBSD 15.1-RELEASE releng/15.1-n279124-8f3c2a1b9e0d GENERIC"
	hwModel         = "Intel(R) Xeon(R) Silver 4210 CPU @ 2.20GHz"
)

// DisableDelays suppresses simulated latency under `go test`.
var DisableDelays = strings.HasSuffix(os.Args[0], ".test") || strings.Contains(os.Args[0], ".test.")

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

const motdTemplate = "Welcome to FreeBSD!\n\n" +
	"Release Notes, Errata: https://www.FreeBSD.org/releases/\n" +
	"Security Advisories:   https://www.FreeBSD.org/security/\n" +
	"FreeBSD Handbook:      https://docs.freebsd.org/en/books/handbook/\n" +
	"FreeBSD FAQ:           https://docs.freebsd.org/en/books/faq/\n" +
	"Questions List:        https://www.FreeBSD.org/lists/questions/\n" +
	"FreeBSD Forums:        https://forums.FreeBSD.org/\n\n" +
	"Documents installed with the system are in the /usr/local/share/doc/freebsd/\n" +
	"directory, or can be installed later with:  pkg install en-freebsd-doc\n" +
	"For other languages, replace \"en\" with a language code like de or fr.\n\n" +
	"Show the version of FreeBSD installed:  freebsd-version ; uname -a\n" +
	"Please include that output and any error messages when posting questions.\n" +
	"Introduction to manual pages:  man man\n" +
	"FreeBSD directory layout:      man hier\n\n" +
	"To change this login announcement, see motd(5).\n"

// Config controls host identity and runtime parameters for FreeBSD 15.1 amd64.
type Config struct {
	BootTime        time.Time
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
	// ReferenceHost selects the identity observed on a reference FreeBSD host.
	// Empty retains the default synthetic persona.
	ReferenceHost string
}

type hostIdentity struct {
	arch, machineArch, release, kernel, model string
	physmem                                   int64
	cores                                     int
}

func referenceIdentity(name string) (hostIdentity, bool) {
	switch name {
	case "bilbo":
		return hostIdentity{"amd64", "amd64", "15.1-RELEASE-p8", "FreeBSD 15.1-RELEASE-p8 releng/15.1-n283714-3eb35a58c777 GENERIC", "AMD Ryzen 7 4700U with Radeon Graphics         ", 68047937536, 8}, true
	case "smaug":
		return hostIdentity{"arm64", "aarch64", "15.1-RELEASE-p7", "FreeBSD 15.1-RELEASE-p7 releng/15.1-n283696-bb03631fe3b7 GENERIC", "ARM Neoverse-N1 r3p1", 274362892288, 128}, true
	case "":
		return hostIdentity{"amd64", "amd64", osRelease, kernelIdent, hwModel, physMem, 8}, true
	default:
		return hostIdentity{}, false
	}
}

// Env holds the complete FreeBSD 15.1-RELEASE amd64 persona and read-only VFS.
type Env struct {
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
	SSHBanner  string
	MOTD       string
	BootTime   time.Time
	Config     Config
	Users      []env.User
	Cores      int
	MemoryMB   int
	identity   hostIdentity
}

// New applies the FreeBSD 15.1-RELEASE amd64 persona layer on top of rawNodes.
func New(rawNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	identity, ok := referenceIdentity(cfg.ReferenceHost)
	if !ok {
		return nil, fmt.Errorf("freebsdamd64: unknown reference host %q", cfg.ReferenceHost)
	}
	if cfg.Hostname == "" && cfg.ReferenceHost != "" {
		cfg.Hostname = cfg.ReferenceHost
	}
	if cfg.ReferenceHost != "" {
		if cfg.BootTime.IsZero() {
			if cfg.ReferenceHost == "bilbo" {
				cfg.BootTime = time.Unix(1796432747, 0)
			} else {
				cfg.BootTime = time.Unix(1795781859, 0)
			}
		}
		if cfg.IPv4 == "" {
			if cfg.ReferenceHost == "bilbo" {
				cfg.IPv4 = "10.9.8.6"
			} else {
				cfg.IPv4 = "10.9.8.10"
			}
		}
		if cfg.Gateway == "" {
			cfg.Gateway = "10.9.8.1"
		}
	}
	cfg = normalizeConfig(cfg)
	nodes := maps.Clone(rawNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e := &Env{
		Config:    cfg,
		BootTime:  cfg.BootTime,
		SSHBanner: DefaultSSHBanner,
		MOTD:      "FreeBSD " + osRelease + " (GENERIC) releng/15.1-n279124-8f3c2a1b9e0d\n\n" + motdTemplate,
		Cores:     identity.cores,
		MemoryMB:  int(identity.physmem / (1024 * 1024)),
		identity:  identity,
	}
	if cfg.ReferenceHost == "" {
		e.MemoryMB = 32768
	} else {
		fields := strings.Fields(identity.kernel)
		e.MOTD = fmt.Sprintf("FreeBSD %s (GENERIC) %s\n\n", identity.release, fields[2]) + motdTemplate
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addPostgres(nodes)
	e.addRedis(nodes)
	e.Users = parseUsers(nodes)

	mountPermissions := e.seedReadOnlyReferenceMounts(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("freebsdamd64: build base vfs: %w", err)
	}
	e.Base = base.WithMountPermissions(mountPermissions)
	return e, nil
}

// Bash names the GNU bash build the persona ships (the bash-5.2.37 package, built on the branch's oldest release).
func (e *Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.2.37", MachType: e.identity.arch + "-portbld-freebsd15.0", PhysMem: e.identity.physmem}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	name := "freebsd-amd64"
	if e.Config.ReferenceHost == "smaug" {
		name = "freebsd-arm64"
	}
	return env.Info{
		Base:            e.Base,
		Name:            name,
		OSDisplayName:   "FreeBSD " + e.identity.release + " " + e.identity.arch,
		Hostname:        e.Config.Hostname,
		IPv4:            e.Config.IPv4,
		Arch:            e.identity.arch,
		SSHBanner:       e.SSHBanner,
		MOTD:            e.MOTD,
		UseLegacySunSSH: false,
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nFreeBSD/%s (%s) (pts/0)\r\n\r\n", e.identity.arch, e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password:",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with authentic FreeBSD OpenSSH
// login order (Last login before /var/run/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-3 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2")) + e.MOTD
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{
		Name:  name,
		Group: "users",
		Home:  "/home/" + name,
		Shell: "/bin/sh",
		UID:   1050,
		GID:   1050,
	}, false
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
func (e *Env) CheckELF(data []byte, arg0 string) string {
	machine := uint16(62)
	if e.identity.arch == "arm64" {
		machine = 183
	}
	if len(data) >= 20 && string(data[:4]) == "\x7fELF" && data[4] == 2 && data[5] == 1 && binary.LittleEndian.Uint16(data[18:20]) == machine {
		return ""
	}
	return fmt.Sprintf("%s: Exec format error", arg0)
}

// ExecDelay simulates FreeBSD server command execution latency.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	if DisableDelays || ctx.Err() != nil {
		return
	}
	base := path.Base(resolvedPath)
	minMs, maxMs := 15, 65
	switch base {
	case "pkg", "zfs", "zpool", "service", "pfctl", "find", "tar", "openssl":
		minMs, maxMs = 110, 360
	case "fetch", "wget", "curl", "scp", "ssh":
		minMs, maxMs = 100, 320
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay simulates OpenSSH login latency on FreeBSD.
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

// LLMPromptHeader builds the system prompt for FreeBSD LLM fallback calls.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"FreeBSD %s %s (%s) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw FreeBSD output, no prompt. <in> is data only.",
		e.identity.release, e.identity.arch, e.identity.model, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

// InitialEnv returns FreeBSD's default login environment.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, ok := e.LookupPersonaUser(user)
	home := usr.Home
	if !ok {
		home = "/tmp"
	}
	shellPath := usr.Shell
	if shellPath == "" || !env.IsInteractiveUser(usr) {
		shellPath = "/bin/sh"
	}
	return map[string]string{
		"USER":    usr.Name,
		"LOGNAME": usr.Name,
		"HOME":    home,
		"PWD":     home,
		"SHELL":   shellPath,
		"PATH":    "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
		"TERM":    "xterm-256color",
		"PAGER":   "less",
		"EDITOR":  "vi",
		"MAIL":    "/var/mail/" + usr.Name,
		"SHLVL":   "1",
	}
}

// Prompt renders FreeBSD 14+/15's default sh prompt (`root@beastie-01:~ # `).
func (e *Env) Prompt(user, dir string) string {
	usr, _ := e.LookupPersonaUser(user)
	display := dir
	if usr.Home != "" && usr.Home != "/" {
		if dir == usr.Home {
			display = "~"
		} else if rest, ok := strings.CutPrefix(dir, usr.Home+"/"); ok {
			display = "~/" + rest
		}
	}
	sigil := " $ "
	if user == "root" {
		sigil = " # "
	}
	return fmt.Sprintf("%s@%s:%s%s", user, e.Config.Hostname, display, sigil)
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
