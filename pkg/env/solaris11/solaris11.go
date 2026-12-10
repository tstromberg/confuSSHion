// Package solaris11 builds the Oracle Solaris 11.2 SPARC T-series persona
// layer on top of a mounted base filesystem tree.
//
// It turns the installer media into a believable running server: removing
// installer accounts and artifacts, materializing /devices nodes for /dev
// symlinks, configuring host identity, adding signs of use, and synthesizing
// consistent runtime state (processes, ZFS pools/datasets, zones, SMF
// services, and network interfaces).
package solaris11

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the SunSSH banner observed in Solaris 11.2's
	// /usr/lib/ssh/sshd binary.
	DefaultSSHBanner = "SSH-2.0-Sun_SSH_2.2"

	defaultHostname = "sparky-t4"
	defaultDomain   = "corp.local"
	defaultIPv4     = "10.42.8.14"
	defaultNetmask  = "255.255.255.0"
	defaultGateway  = "10.42.8.1"
	defaultIPv6     = "fe80::214:4fff:fe8a:3c12/10"
	defaultMAC      = "0:14:4f:8a:3c:12"
	defaultUptime   = 47*24*time.Hour + 6*time.Hour + 23*time.Minute
	defaultMOTD     = "Oracle Corporation\tSunOS 5.11\t11.2\tJune 2014\n"
)

// Config controls host identity and runtime parameters for the Solaris 11.2
// persona. Zero fields receive realistic defaults.
type Config struct {
	BootTime        time.Time
	Hostname        string
	Domain          string
	IPv4            string
	Netmask         string
	Gateway         string
	IPv6            string
	RoleDescription string
}

// HardwareInfo describes the emulated SPARC T-series server hardware.
// Architecture-dependent strings are based on published SPARC T4-1 captures
// and should be treated as unverified until checked against real hardware.
type HardwareInfo struct {
	Model        string
	Platform     string
	Arch         string
	ISA          string
	CPUModel     string
	HostID       string
	ClockMHz     int
	Sockets      int
	Cores        int
	Strands      int
	MemoryMB     int
	PageSizeByte int
}

// User describes a local account parsed from /etc/passwd.
type User struct {
	Name  string
	Group string
	GECOS string
	Home  string
	Shell string
	UID   int
	GID   int
}

// Interface describes a Solaris 11 vanity network interface.
type Interface struct {
	Name    string
	Link    string
	IPv4    string
	Netmask string
	IPv6    string
	MAC     string
	Flags   string
	MTU     int
}

// Process describes one entry in the host's static process table.
type Process struct {
	Start   time.Time
	User    string
	TTY     string
	State   string
	Zone    string
	Cmd     string
	Args    string
	PID     int
	PPID    int
	UID     int
	CPU     int
	RSSKB   int
	VSZKB   int
	CPUTime time.Duration
}

// ZPool describes a ZFS storage pool.
type ZPool struct {
	ScrubTime time.Time
	Name      string
	State     string
	Device    string
	Scan      string
	SizeBytes uint64
	UsedBytes uint64
	FreeBytes uint64
	Dedup     float64
	CapPct    int
}

// Dataset describes a ZFS filesystem or volume dataset.
type Dataset struct {
	Name       string
	Mountpoint string
	Type       string // "filesystem" or "volume"
	UsedBytes  uint64
	AvailBytes uint64
	ReferBytes uint64
}

// Zone describes a Solaris zone.
type Zone struct {
	Name   string
	Status string
	Path   string
	UUID   string
	Brand  string
	IPType string
	ID     int
}

// Service describes an SMF service instance.
type Service struct {
	Since time.Time
	State string
	FMRI  string
}

// Env holds the complete Solaris 11.2 persona: the transformed read-only base
// filesystem and consistent runtime metadata for native commands and prompts.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	mb         *metabase.App
	geo        *geoserver.App
	mt         *movabletype.App
	pg         *pgsql.Instance
	redis      *redis.Instance
	SSHBanner  string
	MOTD       string
	Users      []User
	Interfaces []Interface
	Processes  []Process
	ZPools     []ZPool
	Datasets   []Dataset
	Zones      []Zone
	Services   []Service
	Config     Config
	Hardware   HardwareInfo
}

// New applies the Solaris 11.2 persona layer over a shallow copy of baseNodes
// and builds an immutable vfs.Base together with consistent server state.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	cfg = normalizeConfig(cfg)
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		return nil, errors.New("solaris11: nil base node map")
	}

	e := &Env{
		Config:    cfg,
		BootTime:  cfg.BootTime,
		SSHBanner: DefaultSSHBanner,
		MOTD:      defaultMOTD,
		Hardware:  defaultHardware(),
	}
	e.Interfaces = buildInterfaces(cfg)
	e.Zones = buildZones()
	e.ZPools = buildZPools(e.BootTime)
	e.Datasets = buildDatasets()
	e.Processes = buildProcesses(e.BootTime, cfg.Hostname)
	e.Services = buildServices(e.BootTime)

	if err := e.applyPersona(nodes); err != nil {
		return nil, fmt.Errorf("solaris11: apply persona: %w", err)
	}
	e.addWebApps(nodes)

	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("solaris11: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// LoginBanner implements env.LoginBannerProvider with authentic Sun_SSH_2.2
// login order (Last login before /etc/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-5 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.42.8.5")) + e.MOTD
}

// FQDN returns the fully qualified domain name of the server.
func (e *Env) FQDN() string {
	if e.Config.Domain == "" {
		return e.Config.Hostname
	}
	return e.Config.Hostname + "." + e.Config.Domain
}

// LookupUser finds a local user by name. If the attacker logged in with a
// username that is not in /etc/passwd, ok is false and a plausible fallback
// record is returned so the session can still start.
func (e *Env) LookupUser(name string) (User, bool) {
	for _, usr := range e.Users {
		if usr.Name == name {
			return usr, true
		}
	}
	return User{
		Name:  name,
		Group: "staff",
		Home:  "/export/home/" + name,
		Shell: "/usr/bin/bash",
		UID:   1050,
		GID:   10,
	}, false
}

// InitialEnv returns the initial login environment for user.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, ok := e.LookupUser(user)
	home := usr.Home
	if !ok {
		home = "/tmp"
	}
	pathVal := "/usr/bin:/usr/sbin"
	if usr.Name != "root" {
		pathVal = "/usr/bin:/usr/sbin:/usr/gnu/bin"
	}
	return map[string]string{
		"USER":    usr.Name,
		"LOGNAME": usr.Name,
		"HOME":    home,
		"PWD":     home,
		"SHELL":   usr.Shell,
		"PATH":    pathVal,
		"TERM":    "xterm-256color",
		"TZ":      "UTC",
		"LANG":    "en_US.UTF-8",
		"PAGER":   "/usr/bin/less -ins",
		"MAIL":    "/var/mail/" + usr.Name,
		"SHLVL":   "1",
	}
}

// Prompt renders Solaris 11.2's default bash prompt (PS1="\u@\h:\w\$ ") for
// user and working directory dir.
func (e *Env) Prompt(user, dir string) string {
	usr, _ := e.LookupUser(user)
	display := dir
	if usr.Home != "" && usr.Home != "/" {
		if dir == usr.Home {
			display = "~"
		} else if rest, ok := strings.CutPrefix(dir, usr.Home+"/"); ok {
			display = "~/" + rest
		}
	}
	sigil := "$"
	if user == "root" {
		sigil = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", user, e.Config.Hostname, display, sigil)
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
	if cfg.IPv6 == "" {
		cfg.IPv6 = defaultIPv6
	}
	if cfg.BootTime.IsZero() {
		cfg.BootTime = time.Now().UTC().Add(-defaultUptime).Truncate(time.Second)
	} else {
		cfg.BootTime = cfg.BootTime.UTC().Truncate(time.Second)
	}
	return cfg
}
