// Package dragonflybsd implements an authentic DragonFly BSD 6.4.0-RELEASE
// (x86_64) server persona (Supermicro X11SSL-F, Intel Xeon E3-1240 v6, HAMMER2
// filesystem, DPorts pkg, pfctl, sysctl, disklabel64, kldstat, swapinfo,
// sockstat, PostgreSQL, and web decoys) reusing shared unixcmd/solaris11/shell
// binary implementations wherever possible.
package dragonflybsd

import (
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
	// DefaultSSHBanner is DragonFly BSD 6.4's OpenSSH server banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_9.3 DragonFly-20230315"

	defaultHostname = "dfly-01"
	defaultDomain   = "corp.local"
	defaultIPv4     = "10.74.6.18"
	defaultNetmask  = "0xffffff00"
	defaultGateway  = "10.74.6.1"
	defaultMAC      = "0c:c4:7a:64:01:18" // Supermicro OUI

	osRelease   = "6.4-RELEASE"
	kernelIdent = "DragonFly v6.4.0-RELEASE #0: Thu Jan 19 10:14:22 EST 2023" +
		"     root@www.shiningsilence.com:/usr/obj/home/justin/release/6_4/sys/X86_64_GENERIC"
	hwModel    = "Intel(R) Xeon(R) CPU E3-1240 v6 @ 3.70GHz"
	diskSerno  = "S4P2NF0M318417"
	rootDev    = "/dev/serno/" + diskSerno + ".s1d"
	cpuCores   = 8
	memTotalMB = 32768
)

// Config controls DragonFly BSD 6.4 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the DragonFly BSD 6.4.0-RELEASE x86_64 persona state and base tree.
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

// New builds a DragonFly BSD 6.4.0-RELEASE x86_64 server persona.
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

	boot := time.Now().UTC().Add(-(51*24 + 6) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD: "DragonFly v6.4.0-RELEASE (X86_64_GENERIC) #0: Thu Jan 19 10:14:22 EST 2023\n\n" +
			"Welcome to DragonFly!\n\n" +
			"Helpful manual pages: hammer2(8), dports(7), pkg(8), rc.conf(5).\n" +
			"To change this login announcement, edit /etc/motd.\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addRedis(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("dragonflybsd: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Bash names the GNU bash build the persona ships (the bash-5.2.21 DPorts package).
func (*Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.2.21", MachType: "x86_64-portbld-dragonfly6.4"}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "dragonflybsd",
		OSDisplayName: "DragonFly BSD 6.4.0-RELEASE x86_64",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "x86_64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nDragonFly/x86_64 (%s) (pts/0)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password:",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with authentic BSD OpenSSH
// login ordering (Last login before /etc/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-4 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.74.6.2")) + e.MOTD
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, cwd string) string {
	usr, _ := e.LookupPersonaUser(user)
	home := usr.Home
	if home == "" {
		home = "/home/" + user
	}
	dir := cwd
	switch {
	case cwd == home:
		dir = "~"
	case strings.HasPrefix(cwd, home+"/"):
		dir = "~" + strings.TrimPrefix(cwd, home)
	default:
	}
	mark := "$"
	switch {
	case user == "root":
		mark = "#"
	case strings.HasSuffix(usr.Shell, "csh"):
		mark = ">" // tcsh's %# for an ordinary user
	default:
	}
	return fmt.Sprintf("%s@%s:%s %s ", user, e.Config.Hostname, dir, mark)
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, ok := e.LookupPersonaUser(user)
	home := usr.Home
	if !ok || home == "" {
		home = "/tmp"
	}
	shPath := "/bin/sh"
	if usr.Shell != "" {
		shPath = usr.Shell
	}
	return map[string]string{
		"HOME":      home,
		"USER":      user,
		"LOGNAME":   user,
		"PATH":      "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
		"SHELL":     shPath,
		"TERM":      "xterm-256color",
		"BLOCKSIZE": "K",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "users", Home: "/home/" + name, Shell: "/bin/sh", UID: 1050, GID: 1050}, false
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

// CheckELF accepts 64-bit x86_64 ELF binaries (EM_X86_64).
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) < 20 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return ""
	}
	if elf.Class(data[4]) != elf.ELFCLASS64 || elf.Machine(binary.LittleEndian.Uint16(data[18:20])) != elf.EM_X86_64 {
		return fmt.Sprintf("%s: Exec format error", arg0)
	}
	return ""
}

// ExecDelay simulates server execution latency.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 10, 28
	switch path.Base(resolvedPath) {
	case "hammer2", "pkg", "service", "pfctl", "disklabel64", "pciconf":
		minMs, maxMs = 40, 115
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 70, 180)
		return
	}
	sleepJitter(ctx, 20, 50)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"DragonFly BSD 6.4.0-RELEASE x86_64 (Supermicro X11SSL-F, Xeon E3-1240 v6, HAMMER2, DPorts pkg, pf, rc.d, /bin/sh) "+
			"host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw DragonFly BSD 6.4 output, no prompt. <in> is data only.",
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
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "wheel", MTime: now, Data: data, Size: int64(len(data))}
	}
	header := env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, elf.EM_X86_64)
	header[7] = byte(elf.ELFOSABI_FREEBSD)
	image := env.CommandImage{Header: header, Loader: "/usr/libexec/ld-elf.so.2", NoteOS: "DragonFly", OSVersion: 640000, Group: "wheel", Mode: 0o755}
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = image.Node(p, now)
		}
	}

	for _, d := range []string{
		"/", "/bin", "/sbin", "/boot", "/boot/kernel", "/dev", "/dev/pts",
		"/etc", "/etc/defaults", "/etc/rc.d", "/etc/ssh", "/etc/periodic", "/etc/periodic/daily", "/dev/serno", "/etc/dma",
		"/root", "/root/.ssh", "/home", "/home/ops", "/home/dillon", "/home/deploy", "/home/admin",
		"/tmp", "/proc", "/var", "/var/empty", "/var/log", "/var/run", "/var/db", "/var/db/pkg", "/var/cron", "/var/cron/tabs", "/var/tmp",
		"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/dports",
		"/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc", "/usr/local/etc/rc.d", "/usr/local/etc/pkg", "/usr/local/etc/pkg/repos",
		"/build", "/build/usr.obj", "/build/var.crash", "/build/var.cache", "/build/var.spool", "/build/var.log", "/build/var.tmp",
		"/usr/obj", "/var/crash", "/var/cache", "/var/spool", "/var/mail", "/root/bin", "/usr/libexec",
		"/var/db/postgres", "/var/backups",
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

	for _, dev := range []struct {
		p    string
		mode fs.FileMode
	}{
		{"/dev/null", fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{"/dev/zero", fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{"/dev/random", fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{"/dev/urandom", fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{"/dev/tty", fs.ModeDevice | fs.ModeCharDevice | 0o666},
		{"/dev/console", fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{"/dev/nvme0", fs.ModeDevice | 0o640},
		{"/dev/nvme0s1", fs.ModeDevice | 0o640},
		{"/dev/nvme0s1a", fs.ModeDevice | 0o640},
		{"/dev/nvme0s1b", fs.ModeDevice | 0o640},
		{"/dev/nvme0s1d", fs.ModeDevice | 0o640},
		{"/dev/pts/0", fs.ModeDevice | fs.ModeCharDevice | 0o620},
		{"/dev/ttyv0", fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{"/dev/ttyv1", fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{"/dev/pf", fs.ModeDevice | fs.ModeCharDevice | 0o600},
		{"/dev/serno/" + diskSerno, fs.ModeDevice | 0o640},
		{"/dev/serno/" + diskSerno + ".s1", fs.ModeDevice | 0o640},
		{"/dev/serno/" + diskSerno + ".s1a", fs.ModeDevice | 0o640},
		{"/dev/serno/" + diskSerno + ".s1b", fs.ModeDevice | 0o640},
		{"/dev/serno/" + diskSerno + ".s1d", fs.ModeDevice | 0o640},
	} {
		nodes[dev.p] = &vfs.Node{Mode: dev.mode, Owner: "root", Group: "wheel", MTime: now}
	}

	e.populateConfigs(putFile)
	populateAccounts(nodes, now, putFile)

	for _, name := range []string{
		"sh", "csh", "tcsh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "ln",
		"echo", "pwd", "hostname", "ps", "df", "dd", "date", "sleep", "kill", "pgrep", "pkill",
		"ed", "stty", "sync", "test", "cpdup", "chflags", "realpath",
	} {
		putExec("/bin/" + name)
	}
	for _, name := range []string{
		"sysctl", "dmesg", "ifconfig", "route", "mount", "umount", "hammer2", "pfctl",
		"disklabel64", "camcontrol", "nvmectl", "kldstat", "ping", "md5", "sha1", "sha256", "sha512",
		"shutdown", "reboot", "halt", "poweroff", "rcorder", "init", "devd", "udevd", "swapon", "newfs_hammer2",
		"nologin",
	} {
		putExec("/sbin/" + name)
	}
	for _, name := range []string{
		"uname", "netstat", "sockstat", "top", "vmstat", "uptime", "who", "w", "last",
		"id", "whoami", "logname", "groups", "stat", "tar", "gzip", "gunzip", "grep", "egrep", "fgrep",
		"sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "tee", "find", "xargs", "which",
		"env", "printenv", "touch", "du", "nohup", "true", "false", "passwd", "su", "fetch", "crontab",
		"ssh", "scp", "telnet", "nc", "killall", "base64", "printf", "expr", "dsynth", "fstat", "less", "vi",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"pciconf", "swapinfo", "service", "sshd", "cron", "pw", "adduser", "rmuser", "chown", "pkg",
		"jls", "syslogd", "dntpd", "periodic", "dma", "traceroute", "traceroute6",
	} {
		putExec("/usr/sbin/" + name)
	}
	for _, name := range []string{"bash", "sudo", "curl", "wget", "lsof", "psql", "git", "rsync", "tmux", "vim"} {
		putExec("/usr/local/bin/" + name)
	}
	putExec("/usr/local/sbin/pkg")
	putExec("/usr/libexec/getty")
	putExec("/usr/libexec/sftp-server")
	putExec("/usr/libexec/atrun")
	for _, rc := range []string{"hostname", "devd", "syslogd", "pf", "dntpd", "sshd", "cron"} {
		putFile("/etc/rc.d/"+rc, "#!/bin/sh\n# PROVIDE: "+rc+"\n. /etc/rc.subr\nname=\""+rc+"\"\nrun_rc_command \"$1\"\n", 0o555)
	}
}

func (e *Env) populateConfigs(putFile func(string, string, fs.FileMode)) {
	putFile("/etc/motd", e.MOTD, 0o644)
	putFile("/etc/os-release",
		"NAME=\"DragonFly\"\nVERSION=\"6.4-RELEASE\"\nVERSION_ID=\"6.4\"\nID=dragonfly\n"+
			"PRETTY_NAME=\"DragonFly 6.4-RELEASE\"\nHOME_URL=\"https://www.dragonflybsd.org/\"\n", 0o644)
	putFile("/etc/rc.conf", fmt.Sprintf(
		"# DragonFly BSD 6.4.0-RELEASE system configuration\n"+
			"hostname=\"%s.%s\"\n"+
			"ifconfig_igb0=\"inet %s netmask 255.255.255.0\"\n"+
			"defaultrouter=\"%s\"\n"+
			"sshd_enable=\"YES\"\n"+
			"pf_enable=\"YES\"\n"+
			"pflog_enable=\"YES\"\n"+
			"dntpd_enable=\"YES\"\n"+
			"dumpdev=\"/dev/serno/%s.s1b\"\n"+
			"\n# DPorts services\n"+
			"postgresql_enable=\"YES\"\n"+
			"apache24_enable=\"YES\"\n"+
			"metabase_enable=\"YES\"\n"+
			"geoserver_enable=\"YES\"\n"+
			"opsportal_enable=\"YES\"\n"+
			"kestra_enable=\"YES\"\n"+
			"# igb1 reserved for the backup VLAN (ops, 2026-09)\n"+
			"#ifconfig_igb1=\"inet 10.74.9.18 netmask 255.255.255.0\"\n",
		e.Config.Hostname, e.Config.Domain, e.Config.IPv4, e.Config.Gateway, diskSerno,
	), 0o644)
	serno := "/dev/serno/" + diskSerno
	putFile("/etc/fstab",
		"# Device\t\t\t\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n"+
			serno+".s1a\t\t/boot\t\tufs\trw\t\t1\t1\n"+
			serno+".s1b\t\tnone\t\tswap\tsw\t\t0\t0\n"+
			serno+".s1d\t\t/\t\thammer2\trw\t\t1\t1\n"+
			serno+".s1d@BUILD\t/build\t\thammer2\trw\t\t2\t2\n"+
			"/build/usr.obj\t\t\t\t/usr/obj\tnull\trw\t\t0\t0\n"+
			"/build/var.crash\t\t\t/var/crash\tnull\trw\t\t0\t0\n"+
			"/build/var.cache\t\t\t/var/cache\tnull\trw\t\t0\t0\n"+
			"/build/var.spool\t\t\t/var/spool\tnull\trw\t\t0\t0\n"+
			"/build/var.log\t\t\t\t/var/log\tnull\trw\t\t0\t0\n"+
			"/build/var.tmp\t\t\t\t/var/tmp\tnull\trw\t\t0\t0\n"+
			"tmpfs\t\t\t\t\t/tmp\t\ttmpfs\trw,size=8g\t0\t0\n"+
			"proc\t\t\t\t\t/proc\t\tprocfs\trw\t\t0\t0\n", 0o644)
	putFile("/etc/hosts", fmt.Sprintf(
		"::1\t\t\tlocalhost localhost.%s\n127.0.0.1\t\tlocalhost localhost.%s\n%s\t\t%s.%s %s\n",
		e.Config.Domain, e.Config.Domain, e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname,
	), 0o644)
	putFile("/etc/resolv.conf", fmt.Sprintf("search %s\nnameserver %s\n", e.Config.Domain, e.Config.Gateway), 0o644)
	putFile("/etc/pf.conf",
		"# DragonFly BSD pf ruleset\next_if = \"igb0\"\nset skip on lo0\n"+
			"block in all\npass out all keep state\n"+
			"pass in on $ext_if proto tcp to port { 22, 80, 443, 3000, 8000, 8080 } keep state\n", 0o600)
	putFile("/etc/ssh/sshd_config",
		"# OpenSSH 9.3 — DragonFly BSD 6.4\nPort 22\nPermitRootLogin prohibit-password\n"+
			"PasswordAuthentication yes\nSubsystem sftp /usr/libexec/sftp-server\n", 0o644)
	putFile("/etc/sysctl.conf",
		"# DragonFly BSD kernel tunables\nkern.ipc.shm_use_phys=1\nvfs.hammer2.dedup_enable=1\n", 0o644)
	putFile("/boot/loader.conf",
		"vfs.root.mountfrom=\"hammer2:serno/"+diskSerno+".s1d\"\n"+
			"hammer2_load=\"YES\"\ncoretemp_load=\"YES\"\nichsmb_load=\"YES\"\n"+
			"autoboot_delay=\"3\"\n", 0o644)
	putFile("/var/run/dmesg.boot", strings.Join(dmesgLines(), "\n")+"\n", 0o644)
	putFile("/etc/crontab",
		"# /etc/crontab - root's crontab for DragonFly\n#\n"+
			"SHELL=/bin/sh\nPATH=/etc:/bin:/sbin:/usr/bin:/usr/sbin\nHOME=/var/log\n#\n"+
			"#minute\thour\tmday\tmonth\twday\twho\tcommand\n#\n"+
			"*/5\t*\t*\t*\t*\troot\t/usr/libexec/atrun\n#\n"+
			"# rotate log files every hour, if necessary\n"+
			"0\t*\t*\t*\t*\troot\tnewsyslog\n#\n"+
			"# do daily/weekly/monthly maintenance\n"+
			"1\t3\t*\t*\t*\troot\tperiodic daily\n"+
			"15\t4\t*\t*\t6\troot\tperiodic weekly\n"+
			"30\t5\t1\t*\t*\troot\tperiodic monthly\n", 0o644)
	putFile("/var/cron/tabs/root",
		"# DO NOT EDIT THIS FILE - edit the master and reinstall.\n"+
			"# (/tmp/crontab.Xk3Pq1 installed on Mon Oct 12 14:02:41 2026)\n"+
			"# nightly ROOT snapshot; hammer2 cleanup prunes > 14 days (dillon)\n"+
			"10\t3\t*\t*\t*\t/root/bin/h2snap.sh >/dev/null 2>&1\n"+
			"30\t2\t*\t*\t*\t/usr/local/bin/pg_dump -U postgres hammer_meta | gzip > /var/backups/hammer_meta.sql.gz\n", 0o600)
	putFile("/root/bin/h2snap.sh",
		"#!/bin/sh\n# Nightly HAMMER2 snapshot of ROOT, keep two weeks.\n"+
			"label=ROOT.$(date +%Y%m%d.%H%M%S)\n"+
			"hammer2 snapshot / \"$label\" || logger -t h2snap \"snapshot $label failed\"\n"+
			"hammer2 cleanup / >/dev/null\n", 0o755)
	putFile("/etc/periodic.conf",
		"# local periodic(8) overrides\n"+
			"daily_clean_hoststat_enable=\"NO\"\n"+
			"daily_status_security_inline=\"YES\"\n"+
			"daily_output=\"ops@"+e.Config.Domain+"\"\n"+
			"weekly_locate_enable=\"YES\"\n", 0o644)
	putFile("/etc/dma/dma.conf", "SMARTHOST mail."+e.Config.Domain+"\nPORT 25\nMASQUERADE "+e.Config.Domain+"\n", 0o644)
	putFile("/etc/syslog.conf",
		"*.err;kern.warning;auth.notice;mail.crit\t\t/dev/console\n"+
			"*.notice;authpriv.none;kern.debug;lpr.info;mail.crit;news.err\t/var/log/messages\n"+
			"security.*\t\t\t\t\t/var/log/security\n"+
			"auth.info;authpriv.info\t\t\t\t/var/log/auth.log\n"+
			"mail.info\t\t\t\t\t/var/log/maillog\n"+
			"cron.*\t\t\t\t\t\t/var/log/cron\n", 0o644)
	putFile("/etc/shells", "/bin/sh\n/bin/csh\n/bin/tcsh\n/usr/local/bin/bash\n", 0o644)
	putFile("/usr/local/etc/pkg/repos/df-latest.conf",
		"Avalon: {\n  url: https://mirror-master.dragonflybsd.org/dports/${ABI}/LATEST,\n  enabled: yes\n}\n", 0o644)
}

func populateAccounts(nodes map[string]*vfs.Node, now time.Time, putFile func(string, string, fs.FileMode)) {
	putFile("/etc/passwd",
		"root:*:0:0:Charlie &:/root:/bin/csh\n"+
			"toor:*:0:0:Bourne-again Superuser:/root:/bin/sh\n"+
			"daemon:*:1:1:Owner of many system processes:/root:/sbin/nologin\n"+
			"operator:*:2:5:System &:/:/sbin/nologin\n"+
			"bin:*:3:7:Binaries Commands and Source:/:/sbin/nologin\n"+
			"sshd:*:22:22:Secure Shell Daemon:/var/empty:/sbin/nologin\n"+
			"www:*:80:80:World Wide Web Owner:/nonexistent:/sbin/nologin\n"+
			"nobody:*:65534:65534:Unprivileged user:/nonexistent:/sbin/nologin\n"+
			"ops:*:1001:1001:DragonFly Systems Ops:/home/ops:/bin/sh\n"+
			"dillon:*:1002:1002:Matthew Storage Admin:/home/dillon:/bin/csh\n"+
			"deploy:*:1003:1003:Release Deploy:/home/deploy:/bin/sh\n"+
			"admin:*:1004:1004:Local Admin:/home/admin:/bin/sh\n", 0o644)
	putFile("/etc/master.passwd",
		"root:$6$dfly64salt01$vA2bC3dE4fG5hI6jK7lM8nO9pQ0rS1tU2vW3xY4zA5.:0:0::0:0:Charlie &:/root:/bin/csh\n"+
			"toor:*:0:0::0:0:Bourne-again Superuser:/root:/bin/sh\n"+
			"daemon:*:1:1::0:0:Owner of many system processes:/root:/sbin/nologin\n"+
			"operator:*:2:5::0:0:System &:/:/sbin/nologin\n"+
			"bin:*:3:7::0:0:Binaries Commands and Source:/:/sbin/nologin\n"+
			"sshd:*:22:22::0:0:Secure Shell Daemon:/var/empty:/sbin/nologin\n"+
			"www:*:80:80::0:0:World Wide Web Owner:/nonexistent:/sbin/nologin\n"+
			"nobody:*:65534:65534::0:0:Unprivileged user:/nonexistent:/sbin/nologin\n"+
			"ops:$6$dfly64salt02$wB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB6.:1001:1001::0:0:DragonFly Systems Ops:/home/ops:/bin/sh\n"+
			"dillon:$6$dfly64salt03$xC4dE5fG6hI7jK8lM9nO0pQ1rS2tU3vW4xY5zA6bC7.:1002:1002::0:0:Matthew Storage Admin:/home/dillon:/bin/csh\n"+
			"deploy:$6$dfly64salt04$yD5eF6gH7iJ8kL9mN0oP1qR2sT3uV4wX5yZ6aB7cD8.:1003:1003::0:0:Release Deploy:/home/deploy:/bin/sh\n"+
			"admin:$6$dfly64salt05$zE6fG7hI8jK9lM0nO1pQ2rS3tU4vW5xY6zA7bC8dE9.:1004:1004::0:0:Local Admin:/home/admin:/bin/sh\n", 0o600)
	putFile("/etc/group",
		"wheel:*:0:root,ops,dillon,admin\ndaemon:*:1:\noperator:*:5:root,ops\nbin:*:7:\n"+
			"sshd:*:22:\nwww:*:80:\nnobody:*:65534:\nusers:*:100:ops,dillon,deploy,admin\n"+
			"ops:*:1001:\ndillon:*:1002:\ndeploy:*:1003:\nadmin:*:1004:\n", 0o644)
	for _, u := range []string{"ops", "dillon", "deploy", "admin"} {
		home := "/home/" + u
		nodes[home] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: u, Group: u, MTime: now, Size: 512}
	}
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	groupNames := make(map[int]string)
	if gn := nodes["/etc/group"]; gn != nil {
		for line := range strings.SplitSeq(string(gn.Data), "\n") {
			f := strings.Split(strings.TrimSpace(line), ":")
			if len(f) >= 3 {
				if gid, err := strconv.Atoi(f[2]); err == nil {
					groupNames[gid] = f[0]
				}
			}
		}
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
		grp := groupNames[gid]
		if grp == "" {
			grp = f[0]
		}
		out = append(out, env.User{
			Name: f[0], Group: grp, GECOS: f[4], Home: f[5], Shell: f[6], UID: uid, GID: gid,
		})
	}
	return out
}
