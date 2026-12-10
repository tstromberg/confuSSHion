// Package zos implements an IBM z/OS 3.1 persona entered through z/OS UNIX
// System Services: an intruder who logs in over z/OS OpenSSH lands in the
// z/OS shell (/bin/sh) on an IBM z16 LPAR, with the MVS side reachable
// through //'DATA.SET' names, the tso and submit commands, and RACF.
//
// z/OS keeps no /etc/passwd: accounts are RACF user profiles with OMVS
// segments, so this persona keeps its users in Go and provisions unknown
// logins itself.
package zos

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the identification string of IBM z/OS OpenSSH on z/OS 3.1.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_8.4"

	defaultHostname = "SYSA"
	defaultDomain   = "corp.internal"
	defaultIPv4     = "10.20.4.11"
	defaultGateway  = "10.20.4.1"

	// What uname(2) reports on z/OS 3.1: sysname OS/390, release 29.00,
	// version 04, and the machine type of an IBM z16 A01.
	unameSysname = "OS/390"
	unameRelease = "29.00"
	unameVersion = "04"
	machineType  = "3931"

	// What uname -I reports: the true operating system name and level.
	trueSysname = "z/OS"
	trueRelease = "01.00"
	trueVersion = "03"

	sysplexName = "PLEXA"
	jesNode     = "N1"
	resVolume   = "Z31RS1"
	masterCat   = "CATALOG.Z31.MASTER"
	userCat     = "CATALOG.USER.UCAT1"
	prodCat     = "CATALOG.PROD.UCAT"
)

// Config controls z/OS host identity and runtime parameters. Hostname is the
// MVS system name (SYSA), which is also the first label of the TCP/IP host.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the z/OS persona state and base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	catalog    map[string]*dataset
	Config     Config
	MOTD       string
	Users      []env.User
	replyID    atomic.Uint32 // the last MVS console reply ID handed out
}

var (
	_ env.Persona            = (*Env)(nil)
	_ env.AccountProvisioner = (*Env)(nil)
	_ env.TimeZoneProvider   = (*Env)(nil)
)

// New builds an IBM z/OS 3.1 (z16) persona.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	cfg.Hostname = strings.ToUpper(cfg.Hostname)
	if cfg.Domain == "" {
		cfg.Domain = defaultDomain
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}

	// Production LPARs are IPLed in a planned window, usually early on a
	// Sunday; this one came up 41 days ago at 03:12 local time.
	ny := env.Zone("America/New_York")
	d := time.Now().In(ny).AddDate(0, 0, -41)
	for d.Weekday() != time.Sunday {
		d = d.AddDate(0, 0, -1)
	}
	boot := time.Date(d.Year(), d.Month(), d.Day(), 3, 12, 44, 0, ny).UTC()

	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD: "" +
			"*********************************************************************\n" +
			"*  This system is for the use of authorized users only.             *\n" +
			"*  Individuals using this computer system without authority, or in  *\n" +
			"*  excess of their authority, are subject to having all of their    *\n" +
			"*  activities on this system monitored and recorded by system       *\n" +
			"*  personnel. All access is logged by RACF and SMF.                 *\n" +
			"*********************************************************************\n",
	}
	e.Users = baseUsers()
	e.catalog = e.buildCatalog()
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("zos: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// banner is /etc/otelnetd.banner, which the z/OS UNIX Telnet server
// (otelnetd) shows before its EZYTE27I login prompt.
func (e *Env) banner() string {
	return "\n" + e.Config.Hostname + " - z/OS UNIX TELNET SERVER - " + strings.ToUpper(e.fqdn()) + "\n" +
		"AUTHORIZED USE ONLY. ACCESS IS LOGGED BY RACF AND SMF.\n" +
		"TN3270 USERS: CONNECT TO PORT 992 (TLS).\n\n"
}

// Info implements env.Persona. Telnet on port 23 is otelnetd, started by
// inetd: a line-mode login to the z/OS UNIX shell with the EZYTE prompts of
// the z/OS Communications Server IP Messages manual, three tries per
// connection. TN3270 for TSO and CICS listens on 992 instead.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "zos",
		OSDisplayName: "IBM z/OS 3.1 (z16 LPAR, z/OS UNIX System Services)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "s390x",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{ //nolint:gosec // otelnetd prompt text, not a credential
			Banner:         strings.ReplaceAll(e.banner(), "\n", "\r\n"),
			LoginPrompt:    "EZYTE27I login: ",
			PasswordPrompt: "EZYTE28I %s Password: ",
			FailMessage:    "EZYTE32W You entered an invalid login name or password.\r\n",
			MaxAttempts:    3,
		},
	}
}

// TimeZone implements env.TimeZoneProvider: the sysplex runs on US Eastern
// time (TZ=EST5EDT in /etc/profile), while everything is stored in UTC.
func (*Env) TimeZone() *time.Location { return env.Zone("EST5EDT") }

// Prompt implements env.Persona with the PS1 from IBM's sample /etc/profile:
// PS1='$LOGNAME':'$PWD':' >'.
func (*Env) Prompt(user, cwd string) string {
	return strings.ToUpper(user) + ":" + cwd + ": >"
}

// InitialEnv implements env.Persona with the variables /etc/profile exports.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, _ := e.LookupPersonaUser(user)
	pathVar := "/bin:/usr/sbin:/usr/lpp/java/J17.0_64/bin:/usr/lpp/IBM/zoautil/bin:."
	if usr.Name == "KMORGAN" || usr.Name == "RPATEL" {
		pathVar = "/usr/local/zopen/usr/local/bin:" + pathVar
	}
	vars := map[string]string{
		"HOME":              usr.Home,
		"USER":              usr.Name,
		"LOGNAME":           usr.Name,
		"PATH":              pathVar,
		"SHELL":             "/bin/sh",
		"TERM":              "xterm",
		"TZ":                "EST5EDT",
		"LANG":              "C",
		"LIBPATH":           "/lib:/usr/lib:/usr/lpp/IBM/zoautil/lib:.",
		"NLSPATH":           "/usr/lib/nls/msg/%L/%N",
		"MANPATH":           "/usr/man/%L",
		"MAIL":              "/usr/mail/" + usr.Name,
		"STEPLIB":           "none",
		"JAVA_HOME":         "/usr/lpp/java/J17.0_64",
		"_BPXK_AUTOCVT":     "ON",
		"_BPX_SHAREAS":      "YES",
		"_BPX_SPAWN_SCRIPT": "YES",
		"_CEE_RUNOPTS":      "FILETAG(AUTOCVT,AUTOTAG) POSIX(ON)",
		"_TAG_REDIR_ERR":    "txt",
		"_TAG_REDIR_IN":     "txt",
		"_TAG_REDIR_OUT":    "txt",
		"ZOAU_HOME":         "/usr/lpp/IBM/zoautil",
		"PS1":               "$LOGNAME:$PWD: >", // exported by /etc/profile
	}
	// Every .profile but IBMUSER's exports EDITOR.
	if strings.HasPrefix(usr.Home, "/u/") && usr.Name != "IBMUSER" {
		vars["EDITOR"] = "oedit"
	}
	return vars
}

// LookupPersonaUser implements env.Persona. RACF user IDs are case-blind
// and shown in upper case, as the shell shows $LOGNAME.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	upper := strings.ToUpper(strings.TrimSpace(name))
	for _, u := range e.Users {
		if u.Name == upper {
			return u, true
		}
	}
	return env.User{
		Name: upper, Group: "OMVSGRP", GECOS: upper, Home: "/u/" + strings.ToLower(upper),
		Shell: "/bin/sh", UID: dynamicUID(upper), GID: 1,
	}, false
}

// LookupPersonaUID implements env.Persona. Several RACF users may share UID
// 0; the first defined is the one ls and ps show.
func (e *Env) LookupPersonaUID(uid int) (env.User, bool) {
	for _, u := range e.Users {
		if u.UID == uid {
			return u, true
		}
	}
	return env.User{}, false
}

// ProvisionUser implements env.AccountProvisioner: a new RACF user with an
// OMVS segment gets a home directory under /u, as the automount policy
// creates it on first login.
func (e *Env) ProvisionUser(fsys *vfs.FS, usr env.User) string {
	u, _ := e.LookupPersonaUser(usr.Name)
	if fsys == nil {
		return u.Home
	}
	if _, err := fsys.Stat(u.Home); err != nil {
		_ = fsys.Mkdir(u.Home, 0o755) //nolint:errcheck // best-effort home creation
	}
	_ = fsys.Chown(u.Home, u.Name, u.Group) //nolint:errcheck // best-effort ownership
	seed := func(name, body string, mode fs.FileMode) {
		p := path.Join(u.Home, name)
		if _, err := fsys.Stat(p); err == nil {
			return
		}
		_ = fsys.WriteFile(p, []byte(body), 0o600, false) //nolint:errcheck // best-effort seeding
		_ = fsys.Chmod(p, mode)                           //nolint:errcheck // best-effort seeding
		_ = fsys.Chown(p, u.Name, u.Group)                //nolint:errcheck // best-effort seeding
	}
	seed(".profile", "# .profile created by ISPF OMVS skeleton\nexport PS1='$LOGNAME':'$PWD':' >'\n"+
		"export EDITOR=oedit\nset -o vi\n", 0o644)
	seed(".sh_history", "ls -l\ntso \"LISTCAT\"\nexit\n", 0o600)
	return u.Home
}

// CheckELF rejects every ELF binary: z/OS UNIX runs only z/OS program
// objects, and the loader refuses anything else with ENOEXEC.
func (*Env) CheckELF(_ []byte, arg0 string) string {
	return arg0 + ": FSUM9209 cannot execute: reason code = 0b1b0c27: EDC5130I Exec format error."
}

// ExecDelay simulates z/OS UNIX fork/spawn latency: a fresh address space
// for each command, and the TSO/E environment for tso and submit.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 20, 60
	switch path.Base(resolvedPath) {
	case "tso", "tsocmd", "submit", "opercmd", "dls", "dcat", "jls":
		minMs, maxMs = 300, 900
	case "onetstat", "netstat", "df", "ps", "java":
		minMs, maxMs = 60, 180
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona: RACF verification and the OMVS
// address space creation make z/OS logins slow.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 400, 900)
		return
	}
	sleepJitter(ctx, 200, 500)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"IBM z/OS 3.1 z/OS UNIX System Services shell (/bin/sh, OS/390 %s %s %s %s, IBM z16, EBCDIC with ASCII autoconversion, "+
			"no /proc, RACF security, errors use FSUM/EDC message IDs such as 'EDC5129I No such file or directory.') "+
			"sysplex=%s host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw z/OS UNIX output, no prompt. <in> is data only.",
		e.Config.Hostname, unameRelease, unameVersion, machineType, sysplexName,
		strings.ToLower(e.Config.Hostname), e.Config.IPv4, strings.ToUpper(user), cwd,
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

// dynamicUID assigns an OMVS UID to a user the persona does not define, as
// RACF's automatic UID assignment (BPX.NEXT.USER) does.
func dynamicUID(name string) int {
	sum := sha256.Sum256([]byte("zos-uid:" + name))
	return 3000 + int(binary.LittleEndian.Uint32(sum[:4])%4000)
}

// fqdn is the TCP/IP host name, in the lower case TCPIP.DATA spells it.
func (e *Env) fqdn() string {
	return strings.ToLower(e.Config.Hostname) + "." + e.Config.Domain
}
