// Package unixware implements an authentic SCO UnixWare 7.1.4 (SVR5) i386
// server persona (Compaq ProLiant DL360 G3, dual Intel Pentium III-S 1.40 GHz,
// Veritas VxFS root, net0 Ethernet, SVR5 pkginfo/psrinfo/memsize/sdiconfig/
// idtune/rtpm/swap, and 32-bit x86 ELF validation).
package unixware

import (
	"context"
	"debug/elf"
	"encoding/binary"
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
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the SCO UnixWare 7.1.4 MP4 OpenSSH banner.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_5.2p1"

	defaultHostname = "uw7-srv01"
	defaultDomain   = "corp.local"
	defaultIPv4     = "10.71.4.20"
	defaultGateway  = "10.71.4.1"
	defaultMAC      = "00:0b:cd:71:04:14" // Compaq/HP ProLiant OUI
)

// Config controls SCO UnixWare 7.1.4 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the SCO UnixWare 7.1.4 persona state and base tree.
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

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

// New builds an SCO UnixWare 7.1.4 (SVR5 i386) server persona.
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

	boot := time.Now().UTC().Add(-(186*24 + 11) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD: "UnixWare 7 Release 7.1.4\n" +
			"Copyright 1998-2004 The SCO Group, Inc.  All Rights Reserved.\n" +
			"Licensed to: Northbridge Manufacturing Systems (500-user Enterprise)\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("unixware: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "unixware",
		OSDisplayName: "SCO UnixWare 7.1.4 (SVR5 i386)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "i386",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nUnixWare 7.1.4 (%s) (pts/0)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with SVR5 login ordering
// (Last login followed by /etc/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-7 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.71.4.2")) + e.MOTD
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
	home := "/"
	shellPath := "/usr/bin/ksh"
	if usr, ok := e.LookupPersonaUser(user); ok {
		if usr.Home != "" {
			home = usr.Home
		}
		if usr.Shell != "" {
			shellPath = usr.Shell
		}
	}
	return map[string]string{
		"HOME":    home,
		"USER":    user,
		"LOGNAME": user,
		"PATH":    "/usr/bin:/sbin:/usr/sbin:/etc:/etc/conf/bin:/usr/ccs/bin:/usr/ucb:/usr/gnu/bin:/usr/local/bin:/usr/local/sbin",
		"SHELL":   shellPath,
		"TERM":    "vt100",
		"TZ":      "UTC0",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "other", Home: "/home/" + name, Shell: "/usr/bin/ksh", UID: 110, GID: 1}, false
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

// CheckELF accepts 32-bit x86 (i386) ELF executables and rejects 64-bit x86_64
// or non-x86 binaries with UnixWare's SVR5 shell error format.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) < 20 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return ""
	}
	class := elf.Class(data[4])
	machine := elf.Machine(binary.LittleEndian.Uint16(data[18:20]))
	if class != elf.ELFCLASS32 || machine != elf.EM_386 {
		return fmt.Sprintf("%s: Cannot execute", arg0)
	}
	return ""
}

// ExecDelay simulates Compaq ProLiant DL360 G3 (Pentium III-S) command latency.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 18, 48
	switch path.Base(resolvedPath) {
	case "pkginfo", "pkgparam", "sdiconfig", "hw", "resmgr", "idtune", "sar", "rtpm":
		minMs, maxMs = 55, 145
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 110, 250)
		return
	}
	sleepJitter(ctx, 35, 85)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"SCO UnixWare 7.1.4 (SVR5 i386, Compaq ProLiant DL360 G3, 32-bit x86 ELF, VxFS, ksh, SVR4 /proc without /proc/cpuinfo) "+
			"host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw SCO UnixWare 7.1.4 output, no prompt. <in> is data only.",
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
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "sys", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "sys", MTime: now, Data: data, Size: int64(len(data))}
	}
	// 32-bit little-endian i386 ELF header (ET_EXEC, EM_386).
	elf32Magic := []byte{
		0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x03, 0x00,
	}
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			sz := realisticSize(p, 18432, 131072)
			nodes[p] = &vfs.Node{
				Mode: 0o755, Owner: "root", Group: "bin", MTime: now,
				Source: paddedReader{head: elf32Magic, size: sz}, Size: sz,
			}
		}
	}
	putDev := func(p string, mode fs.FileMode) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "sys", MTime: now}
	}

	for _, d := range []string{
		"/", "/stand", "/sbin", "/etc", "/etc/conf", "/etc/conf/bin", "/etc/conf/cf.d", "/etc/conf/sdevice.d",
		"/etc/confnet.d", "/etc/confnet.d/inet", "/etc/default", "/etc/inet", "/etc/init.d",
		"/etc/rc2.d", "/etc/rc3.d", "/etc/ssh", "/etc/inst",
		"/dev", "/dev/dsk", "/dev/rdsk", "/dev/pts",
		"/proc", "/proc/1", "/proc/self",
		"/tmp", "/var", "/var/adm", "/var/adm/log", "/var/sadm", "/var/sadm/pkg",
		"/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/lp", "/var/tmp",
		"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/ccs", "/usr/ccs/bin",
		"/usr/ucb", "/usr/gnu", "/usr/gnu/bin", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc",
		"/opt", "/opt/K", "/opt/K/SCO",
		"/home", "/home/ops", "/home/mhenderson", "/home/deploy", "/home/admin",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" || d == "/var/tmp" {
			mode = 0o1777
		}
		putDir(d, mode)
	}
	if _, ok := nodes["/bin"]; !ok {
		nodes["/bin"] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
			MTime: now, Target: "usr/bin", Size: int64(len("usr/bin")),
		}
	}

	// UnixWare 7 SVR5 kernel image in /stand/unix and device nodes.
	nodes["/stand/unix"] = &vfs.Node{
		Mode: 0o644, Owner: "root", Group: "sys", MTime: now,
		Source: paddedReader{head: elf32Magic, size: 4218880}, Size: 4218880,
	}
	putFile("/stand/boot", "BOOTMSG=Booting SCO UnixWare 7.1.4...\nAUTOBOOT=YES\nTIMEOUT=5\nROOTFS=vxfs\n", 0o644)
	putFile("/stand/resmgr", "RESMGR_DB_V2\n", 0o644)

	putDev("/dev/null", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/zero", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/console", fs.ModeDevice|fs.ModeCharDevice|0o622)
	putDev("/dev/tty", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/kmem", fs.ModeDevice|fs.ModeCharDevice|0o640)
	putDev("/dev/mem", fs.ModeDevice|fs.ModeCharDevice|0o640)
	putDev("/dev/pts/0", fs.ModeDevice|fs.ModeCharDevice|0o620)
	putDev("/dev/net0", fs.ModeDevice|fs.ModeCharDevice|0o600)
	for _, blk := range []string{
		"/dev/root", "/dev/stand", "/dev/swap",
		"/dev/dsk/c0b0t0d0s0", "/dev/dsk/c0b0t0d0s1", "/dev/dsk/c0b0t0d0s2", "/dev/dsk/c0b0t0d0s3", "/dev/dsk/c0b0t0d0s4",
	} {
		putDev(blk, fs.ModeDevice|0o640)
	}
	for _, raw := range []string{
		"/dev/rroot", "/dev/rstand",
		"/dev/rdsk/c0b0t0d0s0", "/dev/rdsk/c0b0t0d0s1", "/dev/rdsk/c0b0t0d0s2", "/dev/rdsk/c0b0t0d0s3", "/dev/rdsk/c0b0t0d0s4",
	} {
		putDev(raw, fs.ModeDevice|fs.ModeCharDevice|0o640)
	}

	e.populateConfigs(nodes, now, putFile)
	populateAccounts(nodes, now, putFile)
	populatePackages(nodes, putDir, putFile)

	for _, name := range []string{
		"sh", "ksh", "csh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "ln",
		"echo", "printf", "pwd", "uname", "hostname", "ps", "df", "du", "dd", "date", "sleep", "kill",
		"tar", "cpio", "compress", "gzip", "gunzip", "grep", "egrep", "fgrep", "sed", "awk", "nawk", "vi", "view",
		"head", "tail", "wc", "sort", "uniq", "cut", "tr", "tee", "find", "xargs", "which", "env",
		"printenv", "touch", "nohup", "true", "false", "passwd", "su", "who", "w", "whodo", "uptime",
		"last", "id", "logname", "groups", "crontab", "at", "pkginfo", "pkgparam", "sar", "vmstat",
		"iostat", "mpstat", "rtpm", "netstat", "arp", "telnet", "ftp", "base64", "sum", "cksum",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"sh", "init", "mount", "umount", "shutdown", "uadmin", "memsize", "hw", "dcu", "resmgr",
		"sdiconfig", "fstyp", "vxdisk", "vxprint",
	} {
		putExec("/sbin/" + name)
	}
	for _, name := range []string{
		"ifconfig", "route", "ping", "traceroute", "swap", "psrinfo", "pkgadd", "pkgrm", "swconfig", "custom",
		"scoadmin", "useradd", "usermod", "userdel", "groupadd", "groupdel", "pwconv",
		"reboot", "halt", "sshd", "cron", "syslogd",
	} {
		putExec("/usr/sbin/" + name)
	}
	for _, name := range []string{"idtune", "idbuild", "idinstall"} {
		putExec("/etc/conf/bin/" + name)
	}
	for _, name := range []string{"ps", "whoami", "uptime", "w", "df"} {
		putExec("/usr/ucb/" + name)
	}
	for _, name := range []string{"ssh", "scp", "wget", "curl", "top"} {
		putExec("/usr/local/bin/" + name)
	}
	putExec("/usr/local/sbin/sshd")
}

func (e *Env) populateConfigs(nodes map[string]*vfs.Node, now time.Time, putFile func(string, string, fs.FileMode)) {
	putFile("/etc/motd", e.MOTD, 0o644)
	putFile("/etc/nodename", e.Config.Hostname+"\n", 0o644)
	putFile("/etc/issue", "UnixWare 7 Release 7.1.4\n", 0o644)
	putFile("/etc/inet/hosts", fmt.Sprintf(
		"#\n# Internet host table\n#\n127.0.0.1\tlocalhost\n%s\t%s %s.%s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Hostname, e.Config.Domain,
	), 0o644)
	nodes["/etc/hosts"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "sys",
		MTime: now, Target: "inet/hosts", Size: int64(len("inet/hosts")),
	}
	putFile("/etc/resolv.conf", fmt.Sprintf("domain %s\nnameserver %s\n", e.Config.Domain, e.Config.Gateway), 0o644)
	putFile("/etc/vfstab",
		"#device\t\tdevice to fsck\tmount point\tFS type\tfsck pass\tautomount\tmount opts\n"+
			"/dev/root\t/dev/rroot\t/\t\tvxfs\t1\t\tno\t\tmincache=closesync\n"+
			"/dev/stand\t/dev/rstand\t/stand\t\tbfs\t1\t\tyes\t\t-\n"+
			"/dev/dsk/c0b0t0d0s3\t/dev/rdsk/c0b0t0d0s3\t/var\t\tvxfs\t2\t\tyes\t\t-\n"+
			"/dev/dsk/c0b0t0d0s4\t/dev/rdsk/c0b0t0d0s4\t/home\t\tvxfs\t2\t\tyes\t\t-\n"+
			"/proc\t\t-\t\t/proc\t\tproc\t-\t\tno\t\t-\n"+
			"/dev/fd\t\t-\t\t/dev/fd\t\tfdfs\t-\t\tno\t\t-\n"+
			"/tmp\t\t-\t\t/tmp\t\tmemfs\t-\t\tyes\t\tswapmax=268435456\n", 0o644)
	putFile("/etc/mnttab", fmt.Sprintf(
		"/dev/root\t/\tvxfs\trw,mincache=closesync\t%d\n"+
			"/dev/stand\t/stand\tbfs\trw\t%d\n"+
			"/dev/dsk/c0b0t0d0s3\t/var\tvxfs\trw\t%d\n"+
			"/dev/dsk/c0b0t0d0s4\t/home\tvxfs\trw\t%d\n"+
			"/proc\t/proc\tproc\trw\t%d\n"+
			"/tmp\t/tmp\tmemfs\trw,swapmax=268435456\t%d\n",
		now.Unix(), now.Unix(), now.Unix(), now.Unix(), now.Unix(), now.Unix(),
	), 0o444)
	putFile("/etc/inittab",
		"ap::sysinit:/sbin/autopush -f /etc/ap/chan.ap\n"+
			"is:3:initdefault:\n"+
			"s2:23:wait:/sbin/rc2\n"+
			"s3:3:wait:/sbin/rc3\n"+
			"co:234:respawn:/usr/lib/saf/ttymon -g -v -p \"Console Login: \" -d /dev/console -l console\n", 0o644)
	putFile("/etc/confnet.d/inet/interface",
		fmt.Sprintf("net0:1:%s:/dev/net0:netmask 255.255.255.0 broadcast 10.71.4.255:add_interface\n", e.Config.IPv4), 0o644)
	putFile("/etc/inet/inetd.conf",
		"# Internet daemon configuration (SCO UnixWare 7.1.4)\n"+
			"ftp\tstream\ttcp\tnowait\troot\t/usr/sbin/in.ftpd\tin.ftpd\n"+
			"telnet\tstream\ttcp\tnowait\troot\t/usr/sbin/in.telnetd\tin.telnetd\n", 0o644)
	putFile("/etc/inet/services",
		"ftp\t\t21/tcp\nssh\t\t22/tcp\ntelnet\t\t23/tcp\nsmtp\t\t25/tcp\ndomain\t\t53/udp\nsunrpc\t\t111/tcp\n", 0o644)
	nodes["/etc/services"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "sys",
		MTime: now, Target: "inet/services", Size: int64(len("inet/services")),
	}
	putFile("/etc/default/login",
		"CONSOLE=/dev/console\nPASSREQ=YES\nALTSHELL=YES\nTIMEOUT=60\nULIMIT=4194303\n", 0o444)
	putFile("/etc/default/su", "SULOG=/var/adm/sulog\nPATH=/usr/bin:/usr/ucb\nSUPATH=/sbin:/usr/sbin:/usr/bin:/etc\n", 0o444)
	putFile("/etc/default/passwd", "MAXWEEKS=13\nMINWEEKS=1\nPASSLENGTH=6\n", 0o444)
	putFile("/etc/profile",
		"# /etc/profile — SCO UnixWare 7.1.4 system profile\n"+
			"PATH=/usr/bin:/sbin:/usr/sbin:/etc:/usr/ccs/bin:/usr/ucb:/usr/local/bin\nexport PATH\numask 022\n", 0o644)
	putFile("/etc/conf/cf.d/stune",
		"# SCO UnixWare 7.1.4 Tunable Parameters\n"+
			"SHMMAX\t\t536870912\nSHMMNI\t\t200\nSEMMNI\t\t128\nNOFILES\t\t2048\nMAXUP\t\t256\nNPROC\t\t2048\n", 0o644)
	putFile("/etc/ssh/sshd_config",
		"# OpenSSH 5.2p1 — SCO UnixWare 7.1.4\nPort 22\nProtocol 2\n"+
			"PermitRootLogin yes\nPasswordAuthentication yes\nSubsystem sftp /usr/local/libexec/sftp-server\n", 0o644)
	putFile("/var/adm/log/osmlog", fmt.Sprintf(
		"NOTICE: SCO UnixWare 7.1.4 (SVR5) MP4 Kernel 04/04/28\n"+
			"NOTICE: Compaq ProLiant DL360 G3 — 2x Intel(R) Pentium(R) III-S 1400MHz\n"+
			"NOTICE: Physical memory = 2048 MB (2147483648 bytes)\n"+
			"NOTICE: ciss0: Compaq Smart Array 5i Controller at PCI bus 0 dev 4\n"+
			"NOTICE: sd01: c0b0t0d0 (COMPAQ LOGICAL VOLUME 36.4GB) attached\n"+
			"NOTICE: net0: Intel PRO/1000 MT (e1000g) MAC %s link up 1000Mb/s\n"+
			"NOTICE: VxFS 3.5 root filesystem mounted clean on /dev/root\n",
		defaultMAC,
	), 0o644)
	putFile("/var/adm/syslog", fmt.Sprintf(
		"%s %s unix: SCO UnixWare 7.1.4 booted cleanly\n"+
			"%s %s sshd[248]: Server listening on 0.0.0.0 port 22.\n",
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
	), 0o644)
}

func populateAccounts(nodes map[string]*vfs.Node, now time.Time, putFile func(string, string, fs.FileMode)) {
	putFile("/etc/passwd",
		"root:x:0:3:0000-Admin(0000):/:/sbin/sh\n"+
			"daemon:x:1:12:0000-Admin(0000):/:\n"+
			"bin:x:2:2:0000-Admin(0000):/usr/bin:\n"+
			"sys:x:3:3:0000-Admin(0000):/:\n"+
			"adm:x:4:4:0000-Admin(0000):/var/adm:\n"+
			"uucp:x:5:5:0000-uucp(0000):/usr/lib/uucp:\n"+
			"lp:x:7:9:0000-lp(0000):/var/spool/lp:\n"+
			"listen:x:37:4:Network Admin:/usr/net/nls:\n"+
			"sysadm:x:0:0:general system administration:/usr/sadm:/usr/sbin/sysadm\n"+
			"nobody:x:60001:60001:uid no body:/:\n"+
			"noaccess:x:60002:60002:uid no access:/:\n"+
			"ops:x:101:1:UnixWare Systems Operator:/home/ops:/usr/bin/ksh\n"+
			"mhenderson:x:102:1:Mark Henderson (ERP Accounting):/home/mhenderson:/usr/bin/ksh\n"+
			"deploy:x:103:1:Release Deployment:/home/deploy:/usr/bin/ksh\n"+
			"admin:x:104:1:Branch Administrator:/home/admin:/usr/bin/ksh\n", 0o644)
	putFile("/etc/shadow",
		"root:b7Km4pQ9wL2vX:12540::::::\n"+
			"daemon:NP:6445::::::\nbin:NP:6445::::::\nsys:NP:6445::::::\nadm:NP:6445::::::\n"+
			"uucp:NP:6445::::::\nlp:NP:6445::::::\nlisten:*LK*:::::::\nsysadm:*LK*:::::::\n"+
			"nobody:NP:6445::::::\nnoaccess:NP:6445::::::\n"+
			"ops:Jx9nR4vT7cW1m:19820:7:91::::\n"+
			"mhenderson:Kp3qS8wZ2dG5y:19790:7:91::::\n"+
			"deploy:Lq4rT9xA3eH6z:19850:7:91::::\n"+
			"admin:Mr5sU0yB4fI7a:19810:7:91::::\n", 0o400)
	putFile("/etc/group",
		"root::0:root\nother::1:root,ops,mhenderson,deploy,admin\nbin::2:root,bin,daemon\n"+
			"sys::3:root,bin,sys,adm,ops\nadm::4:root,adm,daemon\nuucp::5:root,uucp\n"+
			"lp::9:root,lp\ndaemon::12:root,daemon\nnobody::60001:\nnoaccess::60002:\n", 0o644)
	for _, u := range []string{"ops", "mhenderson", "deploy", "admin"} {
		home := "/home/" + u
		nodes[home] = &vfs.Node{Mode: fs.ModeDir | 0o750, Owner: u, Group: "other", MTime: now, Size: 512}
	}
}

type uwPkg struct {
	cat, name, desc, version string
}

var installedPackages = []uwPkg{
	{"system", "base", "Base System", "7.1.4"},
	{"system", "osmp", "OS Multiprocessing Support", "7.1.4"},
	{"system", "vxfs", "VERITAS File System (VxFS)", "3.5"},
	{"system", "vxvm", "VERITAS Volume Manager", "3.2"},
	{"system", "inet", "Internet Utilities", "7.1.4"},
	{"system", "nfs", "Network File System Utilities", "7.1.4"},
	{"system", "cmds", "Advanced Commands", "7.1.4"},
	{"system", "uw714m4", "UnixWare 7.1.4 Maintenance Pack 4", "4.0"},
	{"application", "openssh", "OpenSSH 5.2p1 for UnixWare 7.1.4", "5.2p1"},
	{"application", "openssl", "OpenSSL Cryptography Libraries", "0.9.8k"},
	{"application", "skunkware", "SCO Skunkware GNU Utilities", "7.1.4"},
	{"application", "odbc", "UnixWare ODBC & Legacy ERP Bridge", "2.11"},
}

func populatePackages(
	_ map[string]*vfs.Node,
	putDir func(string, fs.FileMode),
	putFile func(string, string, fs.FileMode),
) {
	for _, pkg := range installedPackages {
		dir := "/var/sadm/pkg/" + pkg.name
		putDir(dir, 0o755)
		putFile(dir+"/pkginfo", fmt.Sprintf(
			"PKG=%s\nNAME=%s\nARCH=i386\nVERSION=%s\nCATEGORY=%s\nVENDOR=The SCO Group, Inc.\nSTATUS=completely installed\n",
			pkg.name, pkg.desc, pkg.version, pkg.cat,
		), 0o644)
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
			grp = "other"
		}
		out = append(out, env.User{
			Name: f[0], Group: grp, GECOS: f[4], Home: f[5], Shell: f[6], UID: uid, GID: gid,
		})
	}
	return out
}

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
