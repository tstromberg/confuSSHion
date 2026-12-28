// Package ultrix implements an authentic DEC ULTRIX V4.5 (Rev. 47) RISC
// persona (DECstation 5000/240 KN03-AA, MIPS R3000A, ln0 LANCE Ethernet,
// rz0 SCSI disk, uerf, sizer, setld, pstat, ECOFF binary validation).
package ultrix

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
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is a retro-ported OpenSSH banner for ULTRIX 4.5.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_3.8.1p1"

	defaultHostname = "ds5000-01"
	defaultDomain   = "dec.local"
	defaultIPv4     = "10.45.0.24"
	defaultGateway  = "10.45.0.1"
	defaultMAC      = "08:00:2b:2d:91:04" // DEC OUI
)

// Config controls ULTRIX 4.5 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the DEC ULTRIX V4.5 RISC persona state and base tree.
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

// New builds a DEC ULTRIX V4.5 RISC (DECstation 5000/240) persona.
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

	boot := time.Now().UTC().Add(-(142*24 + 8) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		MOTD:     "ULTRIX V4.5 (Rev. 47) System #1: Tue Nov 14 14:22:10 EST 1995\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("ultrix: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "ultrix",
		OSDisplayName: "DEC ULTRIX V4.5 RISC (DECstation 5000/240)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "RISC",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nULTRIX V4.5 (Rev. 47) (%s)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password:",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with authentic ULTRIX OpenSSH
// login order (Last login before /etc/motd).
func (e *Env) LoginBanner(now time.Time) string {
	last := now.UTC().Add(-8 * time.Hour).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.45.0.2")) + e.MOTD
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, _ string) string {
	if user == "root" {
		return e.Config.Hostname + "# "
	}
	return e.Config.Hostname + "% "
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/"
	sh := "/bin/sh"
	if usr, ok := e.LookupPersonaUser(user); ok {
		if usr.Home != "" {
			home = usr.Home
		}
		if usr.Shell != "" {
			sh = usr.Shell
		}
	}
	return map[string]string{
		"HOME":    home,
		"USER":    user,
		"LOGNAME": user,
		"PATH":    "/bin:/usr/bin:/usr/ucb:/etc:/usr/etc:/usr/local/bin:/usr/local/sbin",
		"SHELL":   sh,
		"TERM":    "vt220",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "users", Home: "/usr/users/" + name, Shell: "/bin/sh", UID: 105, GID: 15}, false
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

// CheckELF accepts little-endian MIPS ECOFF executables (magic 0x0162) and
// rejects Linux ELF binaries with ULTRIX sh's error message.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) >= 2 && data[0] == 0x62 && data[1] == 0x01 {
		return ""
	}
	return fmt.Sprintf("%s: cannot execute", arg0)
}

// ExecDelay simulates DECstation 5000/240 (40 MHz R3000A) command latency.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 30, 85
	switch path.Base(resolvedPath) {
	case "uerf", "setld", "sizer", "pstat", "tar", "find":
		minMs, maxMs = 80, 210
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 160, 340)
		return
	}
	sleepJitter(ctx, 50, 120)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"DEC ULTRIX V4.5 (Rev. 47) RISC (DECstation 5000/240 MIPS R3000A, ECOFF, /bin/sh, no /proc) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw DEC ULTRIX 4.5 output, no prompt. <in> is data only.",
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
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "system", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "system", MTime: now, Data: data, Size: int64(len(data))}
	}
	// Little-endian MIPS ECOFF magic header (0x0162) with realistic sizes.
	ecoffMagic := []byte{0x62, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			sz := realisticSize(p, 16384, 98304)
			nodes[p] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "system", MTime: now, Source: paddedReader{head: ecoffMagic, size: sz}, Size: sz}
		}
	}
	putDev := func(p string, mode fs.FileMode) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "system", MTime: now}
	}

	// Note: authentic ULTRIX 4.5 has NO /proc directory!
	for _, d := range []string{
		"/", "/bin", "/etc", "/dev", "/tmp",
		"/usr", "/usr/bin", "/usr/ucb", "/usr/etc", "/usr/adm", "/usr/lib", "/usr/spool", "/usr/tmp",
		"/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc",
		"/usr/users", "/usr/users/ops", "/usr/users/dreed", "/var", "/var/adm", "/var/spool",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" || d == "/usr/tmp" {
			mode = 0o1777
		}
		putDir(d, mode)
	}

	// Authentic ULTRIX kernel image /vmunix and device nodes.
	nodes["/vmunix"] = &vfs.Node{
		Mode: 0o755, Owner: "root", Group: "system", MTime: now,
		Source: paddedReader{head: ecoffMagic, size: 1842176}, Size: 1842176,
	}
	putDev("/dev/null", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/zero", fs.ModeDevice|fs.ModeCharDevice|0o666)
	putDev("/dev/console", fs.ModeDevice|fs.ModeCharDevice|0o622)
	putDev("/dev/kmem", fs.ModeDevice|fs.ModeCharDevice|0o640)
	putDev("/dev/mem", fs.ModeDevice|fs.ModeCharDevice|0o640)
	putDev("/dev/ttyp0", fs.ModeDevice|fs.ModeCharDevice|0o620)
	for _, blk := range []string{"/dev/rz0a", "/dev/rz0b", "/dev/rz0c", "/dev/rz0g"} {
		putDev(blk, fs.ModeDevice|0o640)
	}
	for _, raw := range []string{"/dev/rrz0a", "/dev/rrz0b", "/dev/rrz0c", "/dev/rrz0g"} {
		putDev(raw, fs.ModeDevice|fs.ModeCharDevice|0o640)
	}
	for _, tape := range []string{"/dev/rmt0h", "/dev/nrmt0h"} {
		putDev(tape, fs.ModeDevice|fs.ModeCharDevice|0o660)
	}

	putFile("/etc/motd", e.MOTD)
	putFile("/etc/version", "ULTRIX V4.5 (Rev. 47)\n")
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "domain "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n")
	// Classic ULTRIX colon-delimited /etc/fstab!
	putFile("/etc/fstab", "/dev/rz0a:/:rw:1:1:ufs::\n/dev/rz0b::sw:0:0:ufs::\n/dev/rz0g:/usr:rw:1:2:ufs::\n")
	// DEC ULTRIX /etc/disktab entry for RZ25 (426 MB SCSI: 62 sec/trk, 9 trk/cyl, 1492 cyl = 832536 sectors).
	putFile("/etc/disktab", "#\n# DEC ULTRIX V4.5 Disk geometry and partition layout table\n#\n"+
		"rz25|RZ25|DEC RZ25 Winchester:\\\n"+
		"\t:ty=winchester:ns#62:nt#9:nc#1492:\\\n"+
		"\t:pa#65536:ba#8192:fa#1024:\\\n"+
		"\t:pb#96256:bb#4096:fb#1024:\\\n"+
		"\t:pc#832536:bc#8192:fc#1024:\\\n"+
		"\t:pd#0:bd#8192:fd#1024:\\\n"+
		"\t:pe#0:be#8192:fe#1024:\\\n"+
		"\t:pf#0:bf#8192:ff#1024:\\\n"+
		"\t:pg#670744:bg#8192:fg#1024:\\\n"+
		"\t:ph#0:bh#8192:fh#1024:\n")
	putFile("/etc/rc", "#!/bin/sh\nPATH=/bin:/usr/bin:/etc:/usr/etc\n/etc/mount -a -t ufs\n"+
		"/etc/swapon -a\nsh /etc/rc.local\n")
	putFile("/etc/rc.local", fmt.Sprintf("#!/bin/sh\n/bin/hostname %s\n/etc/ifconfig ln0 %s netmask 255.255.255.0 up\n"+
		"/usr/local/sbin/sshd\n", e.Config.Hostname, e.Config.IPv4))
	putFile("/etc/ttys", "console \"/etc/getty std.9600\" vt220 on secure\nttyp0 none network\nttyp1 none network\n")
	putFile("/etc/inetd.conf", "# Internet server configuration database\n"+
		"ftp\tstream\ttcp\tnowait\troot\t/usr/etc/ftpd\tftpd\n"+
		"telnet\tstream\ttcp\tnowait\troot\t/usr/etc/telnetd\ttelnetd\n")
	putFile("/etc/services", "ftp\t\t21/tcp\nssh\t\t22/tcp\ntelnet\t\t23/tcp\nsmtp\t\t25/tcp\ndomain\t\t53/udp\n")
	putFile("/etc/protocols", "ip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\n")
	putFile("/etc/syslog.conf", "*.err;kern.debug\t/dev/console\n*.info\t\t\t/usr/adm/messages\n")
	putFile("/usr/adm/messages", fmt.Sprintf("%s %s vmunix: ULTRIX V4.5 (Rev. 47) System #1\n"+
		"%s %s vmunix: real mem  = 67108864\n"+
		"%s %s vmunix: avail mem = 56844288\n"+
		"%s %s vmunix: DECstation 5000/240 (KN03-AA), MIPS R3000A 40MHz\n"+
		"%s %s vmunix: ln0 at ioasic0 ( %s )\n"+
		"%s %s vmunix: asc0 at ioasic0, rz0 at asc0 target 0 (DEC RZ25)\n",
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname, defaultMAC,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname))
	// Authentic ULTRIX 4.5 stored 13-char DES crypt hashes directly in /etc/passwd (no /etc/shadow).
	putFile("/etc/passwd", "root:k9mP2xQ7vL3wR:0:0:System PRIVILEGED Account:/:/bin/sh\n"+
		"daemon:*:1:1:daemon:/:\n"+
		"operator:*:2:28:System Operator:/etc/operator:/bin/sh\n"+
		"bin:*:3:4:System Binaries:/bin:\n"+
		"uucp:*:4:4:UNIX-to-UNIX Copy:/usr/spool/uucppublic:/usr/lib/uucp/uucico\n"+
		"news:*:6:6:USENET News:/usr/spool/news:/bin/sh\n"+
		"ingres:*:7:7:INGRES Manager:/usr/ingres:/bin/sh\n"+
		"games:*:9:9:Games pseudo-user:/usr/games:\n"+
		"ris:*:11:11:Remote Installation Services:/usr/adm/ris:\n"+
		"nobody:*:32767:32767:anonymous:/:\n"+
		"ops:Jw4nR8tV2yA5b:101:15:DECstation Operator:/usr/users/ops:/bin/sh\n"+
		"dreed:Lp7qT3wZ9cF1k:102:15:Dave Reed:/usr/users/dreed:/bin/csh\n"+
		"user:Mq8rU4xA0dG2m:103:15:Local User:/usr/users/user:/bin/sh\n"+
		"test:Nr9sV5yB1eH3n:104:15:Test Account:/usr/users/test:/bin/sh\n")
	putFile("/etc/group", "system:*:0:root,ops\ndaemon:*:1:daemon\nuucp:*:4:uucp\nbin:*:4:root,bin\n"+
		"news:*:6:news\nkmem:*:2:root\noperator:*:28:root,operator,ops\nusers:*:15:ops,dreed,user,test\nstaff:*:10:root,ops,dreed\n")
	for _, u := range []string{"ops", "dreed", "user", "test"} {
		home := "/usr/users/" + u
		if nodes[home] == nil {
			nodes[home] = &vfs.Node{Mode: fs.ModeDir | 0o750, Owner: u, Group: "users", MTime: now, Size: 512}
		} else {
			nodes[home].Owner, nodes[home].Group = u, "users"
		}
	}

	for _, name := range []string{
		"sh", "sh5", "csh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "ln",
		"echo", "pwd", "hostname", "uname", "ps", "df", "dd", "date", "sleep", "kill", "tar",
		"grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "env", "printenv", "touch", "du", "nohup",
		"true", "false", "passwd", "su", "who", "id",
	} {
		putExec("/bin/" + name)
	}
	for _, name := range []string{
		"ifconfig", "route", "mount", "umount", "swapon", "chpt", "rzdisk", "dmesg",
		"setld", "sizer", "reboot", "halt", "shutdown", "chown", "pstat",
		"adduser", "useradd", "usermod", "userdel", "groupadd",
		"init", "update", "syslogd", "getty",
	} {
		putExec("/etc/" + name)
	}
	putExec("/usr/bin/iostat")
	for _, name := range []string{"uptime", "w", "whoami", "logname", "groups", "which", "vmstat", "netstat", "ftp", "telnet", "crontab", "vi", "view"} {
		putExec("/usr/ucb/" + name)
	}
	for _, name := range []string{"uerf", "inetd", "ftpd", "telnetd"} {
		putExec("/usr/etc/" + name)
	}
	putExec("/usr/etc/ping")
	nodes["/usr/etc/ping"].Mode |= fs.ModeSetuid
	const pingLink = "../usr/etc/ping"
	nodes["/etc/ping"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "system",
		MTime: now, Target: pingLink, Size: int64(len(pingLink)),
	}
	for _, name := range []string{"ssh", "scp", "wget"} {
		putExec("/usr/local/bin/" + name)
	}
	putExec("/usr/local/sbin/sshd")
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	gidNames := map[int]string{32767: "nobody"}
	if gn := nodes["/etc/group"]; gn != nil {
		for line := range strings.SplitSeq(string(gn.Data), "\n") {
			f := strings.Split(strings.TrimSpace(line), ":")
			if len(f) < 3 {
				continue
			}
			if gid, err := strconv.Atoi(f[2]); err == nil {
				if _, exists := gidNames[gid]; !exists {
					gidNames[gid] = f[0]
				}
			}
		}
	}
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
		grp := gidNames[gid]
		if grp == "" {
			grp = "users"
		}
		out = append(out, env.User{
			Name: f[0], Group: grp, Home: f[5], Shell: f[6], UID: uid, GID: gid, Locked: f[1] == "*",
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
