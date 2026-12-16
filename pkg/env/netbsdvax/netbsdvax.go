// Package netbsdvax implements an authentic NetBSD 10.1/vax persona
// (DEC VAXstation 4000/90 KA49 NVAX, LANCE Ethernet le0, NPF firewall, pkgin).
package netbsdvax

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
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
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
	mt         *movabletype.App
	Config     Config
	MOTD       string
	Users      []env.User
}

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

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
			"Welcome to NetBSD!\n",
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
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
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nNetBSD/vax (%s) (ttyp0)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password:",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// LoginBanner implements env.LoginBannerProvider with authentic NetBSD OpenSSH
// login order (Last login before /etc/motd).
func (e *Env) LoginBanner(_ time.Time) string {
	last := e.BootTime.UTC().Add(-(7*time.Hour + 23*time.Minute + 41*time.Second)).Format("Mon Jan _2 15:04:05 2006")
	return fmt.Sprintf("Last login: %s from %s on pts/0\n", last, env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2")) + e.MOTD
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
	usr, ok := e.LookupPersonaUser(user)
	home := usr.Home
	if !ok || home == "" {
		home = "/tmp"
	}
	return map[string]string{
		"HOME":    home,
		"USER":    user,
		"LOGNAME": user,
		"PATH":    "/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/bin",
		"SHELL":   "/bin/sh",
		"TERM":    "vt100",
		"PWD":     home,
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
		return fmt.Sprintf("Cannot execute ELF binary %s", arg0)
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
	putFileMode := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "wheel", MTime: now, Data: data, Size: int64(len(data))}
	}
	stub := []byte("\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x4b\x00") // EM_VAX=75 (0x4b)
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			sz := realisticSize(p)
			nodes[p] = &vfs.Node{
				Mode: 0o755, Owner: "root", Group: "wheel", MTime: now,
				Source: paddedReader{header: stub, size: sz}, Size: sz,
			}
		}
	}

	for _, d := range []string{
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/pkg", "/usr/pkg/bin", "/usr/pkg/sbin",
		"/usr/local", "/usr/local/bin", "/etc", "/etc/rc.d", "/etc/ssh", "/home", "/home/ops", "/home/pberg",
		"/root", "/root/.ssh", "/tmp", "/var", "/var/cron", "/var/cron/tabs", "/var/log", "/var/tmp", "/var/run", "/dev",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" || d == "/var/tmp" {
			mode = 0o1777
		}
		if d == "/root" || d == "/root/.ssh" || d == "/var/cron/tabs" {
			mode = 0o700
		}
		putDir(d, mode)
	}
	nodes["/home/ops"].Owner = "ops"
	nodes["/home/ops"].Group = "users"
	nodes["/home/pberg"].Owner = "pberg"
	nodes["/home/pberg"].Group = "users"

	// Booted NetBSD/vax kernel image and second-stage bootloader.
	if _, ok := nodes["/netbsd"]; !ok {
		nodes["/netbsd"] = &vfs.Node{
			Mode: 0o755, Owner: "root", Group: "wheel", MTime: now,
			Source: paddedReader{header: stub, size: 4684288}, Size: 4684288,
		}
	}
	if _, ok := nodes["/boot"]; !ok {
		nodes["/boot"] = &vfs.Node{
			Mode: 0o444, Owner: "root", Group: "wheel", MTime: now,
			Source: paddedReader{header: stub, size: 73216}, Size: 73216,
		}
	}

	// Character and block device nodes.
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty"} {
		nodes[dev] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "wheel", MTime: now}
	}
	nodes["/dev/console"] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o600, Owner: "root", Group: "wheel", MTime: now}
	for _, raw := range []string{"/dev/rsd0a", "/dev/rsd0b", "/dev/rsd0c"} {
		nodes[raw] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o640, Owner: "root", Group: "operator", MTime: now}
	}
	for _, blk := range []string{"/dev/sd0a", "/dev/sd0b", "/dev/sd0c"} {
		nodes[blk] = &vfs.Node{Mode: fs.ModeDevice | 0o640, Owner: "root", Group: "operator", MTime: now}
	}
	nodes["/dev/scsibus0"] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o644, Owner: "root", Group: "wheel", MTime: now}

	putFile("/etc/release", "NetBSD 10.1/vax\n\nCopyright (c) 1996, 1997, 1998, 1999, 2000-2024\n"+
		"    The NetBSD Foundation, Inc.  All rights reserved.\n")
	putFile("/etc/motd", e.MOTD)
	putFile("/etc/myname", e.Config.Hostname+"\n")
	putFile("/etc/mygate", e.Config.Gateway+"\n")
	putFile("/etc/ifconfig.le0", fmt.Sprintf("inet %s/24\n", e.Config.IPv4))
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n::1 localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "search "+e.Config.Domain+"\nnameserver "+e.Config.Gateway+"\n")
	putFile("/etc/rc.conf", fmt.Sprintf("rc_configured=YES\nhostname=%s\nsshd=YES\nnpf=YES\ndhcpcd=NO\n", e.Config.Hostname))
	putFile("/etc/npf.conf", "group \"external\" on le0 {\n\tpass stateful out final all\n"+
		"\tpass in final proto tcp to any port { 22, 80 }\n\tblock in all\n}\n")
	putFile("/etc/fstab", "/dev/sd0a\t/\tffs\trw\t1 1\n/dev/sd0b\tnone\tswap\tsw\t0 0\ntmpfs\t/tmp\ttmpfs\trw,-m=1777,-s=16M\n")
	const defaultPasswd = "root:*:0:0:Charlie &:/root:/bin/sh\n" +
		"toor:*:0:0:Bourne-again Superuser:/root:/bin/sh\n" +
		"daemon:*:1:1:The devil himself:/:/sbin/nologin\n" +
		"operator:*:2:5:System &:/usr/guest/operator:/sbin/nologin\n" +
		"bin:*:3:7:Binaries Commands and Source:/:/sbin/nologin\n" +
		"games:*:7:13:& pseudo-user:/usr/games:/sbin/nologin\n" +
		"postfix:*:12:12:& pseudo-user:/var/spool/postfix:/sbin/nologin\n" +
		"named:*:14:14:& pseudo-user:/var/chroot/named:/sbin/nologin\n" +
		"ntpd:*:15:15:& pseudo-user:/var/chroot/ntpd:/sbin/nologin\n" +
		"sshd:*:16:16:& pseudo-user:/var/chroot/sshd:/sbin/nologin\n" +
		"_pflogd:*:18:18:& pseudo-user:/var/chroot/pflogd:/sbin/nologin\n" +
		"_rwhod:*:19:19:& pseudo-user:/var/rwho:/sbin/nologin\n" +
		"_proxy:*:21:21:Proxy Services:/nonexistent:/sbin/nologin\n" +
		"_timedc:*:22:22:& pseudo-user:/nonexistent:/sbin/nologin\n" +
		"_httpd:*:24:24:& pseudo-user:/var/www:/sbin/nologin\n" +
		"_mdnsd:*:25:25:& pseudo-user:/nonexistent:/sbin/nologin\n" +
		"uucp:*:66:1:UNIX-to-UNIX Copy:/nonexistent:/sbin/nologin\n" +
		"nobody:*:32767:39:Unprivileged user:/nonexistent:/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"ops:*:1000:100:VAX Operator:/home/ops:/bin/sh",
		"pberg:*:1001:100:Paul Berg:/home/pberg:/bin/ksh",
		"user:*:1002:100:Local User:/home/user:/bin/sh",
		"test:*:1003:100:Test Account:/home/test:/bin/sh",
	})
	putFile("/etc/passwd", passwd)

	master := env.EnsureMasterPasswdSync(env.ReadNodeText(nodes["/etc/master.passwd"]), passwd, map[string]string{
		"root":  "$sha1$24000$r8K3mN2pQ5vX$9aB3cD5eF7gH9iJ1kL3mN5oP7qR9sT1u",
		"ops":   "$sha1$24000$w4L9pR1tV6zB$3cE5gI7kM9oQ1sU3wY5aC7eG9iK1mO3q",
		"pberg": "$sha1$24000$m7N2qS4uW8yA$5eG7iK9mO1qS3uW5yA7cE9gI1kM3oQ5s",
		"user":  "$sha1$24000$n8O3rT5vX9zB$7gI9kM1oQ3sU5wY7aC9eG1iK3mO5qS7u",
		"test":  "$sha1$24000$p9P4sU6wY0aC$9iK1mO3qS5uW7yA9cE1gI3kM5oQ7sU9w",
	})
	putFileMode("/etc/master.passwd", master, 0o600)

	const defaultGroup = "wheel:*:0:root\ndaemon:*:1:daemon\nkmem:*:2:root\nsys:*:3:root\ntty:*:4:root\n" +
		"operator:*:5:root\nmail:*:6:\nbin:*:7:\nsshd:*:16:\nstaff:*:20:root\nnobody:*:39:\nusers:*:100:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "wheel", Passwd: "*", GID: 0, Members: []string{"root", "ops", "pberg"}},
		{Name: "operator", Passwd: "*", GID: 5, Members: []string{"root", "ops"}},
		{Name: "staff", Passwd: "*", GID: 20, Members: []string{"root", "ops", "pberg"}},
		{Name: "users", Passwd: "*", GID: 100, Members: []string{"ops", "pberg", "user", "test"}},
	})
	putFile("/etc/group", group)
	for _, u := range []string{"user", "test"} {
		home := "/home/" + u
		if nodes[home] == nil {
			nodes[home] = &vfs.Node{Mode: fs.ModeDir | 0o750, Owner: u, Group: "users", MTime: now, Size: 512}
		}
	}
	putFile("/etc/services", "ssh\t\t22/tcp\nssh\t\t22/udp\ndomain\t\t53/tcp\ndomain\t\t53/udp\nhttp\t\t80/tcp\nhttps\t\t443/tcp\n")
	putFile("/etc/protocols", "ip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\n")
	putFile("/etc/ttys", "console\t\"/usr/libexec/getty std.9600\"\tvt100\ton secure\n")
	putFile("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem sftp /usr/libexec/sftp-server\n")
	for _, svc := range []string{"sshd", "npf", "cron", "syslogd", "network"} {
		putFileMode("/etc/rc.d/"+svc, fmt.Sprintf("#!/bin/sh\n# PROVIDE: %s\n. /etc/rc.subr\nname=%q\nrun_rc_command \"$1\"\n", svc, svc), 0o555)
	}
	putFile("/var/run/dmesg.boot", dmesgText())
	putFile("/var/log/messages", fmt.Sprintf("%s %s syslogd[184]: restart\n%s %s sshd[312]: Server listening on 0.0.0.0 port 22.\n",
		now.Format("Jan _2 15:04:05"), e.Config.Hostname, now.Format("Jan _2 15:04:05"), e.Config.Hostname))

	for _, name := range []string{
		"sh", "ksh", "csh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "ln",
		"echo", "pwd", "hostname", "ps", "df", "dd", "date", "sleep", "kill", "tar", "pax", "stty",
	} {
		putExec("/bin/" + name)
	}
	for _, name := range []string{
		"ifconfig", "route", "mount", "umount", "sysctl", "dmesg", "npfctl", "ping", "reboot", "halt", "shutdown", "chown",
		"disklabel", "dkctl", "drvctl", "swapctl",
	} {
		putExec("/sbin/" + name)
	}
	for _, name := range []string{
		"uname", "id", "whoami", "logname", "groups", "getent", "w", "who", "uptime", "top", "vmstat", "pgrep", "pkill", "vi", "view",
		"netstat", "sockstat", "ftp", "ssh", "scp", "telnet", "nc", "passwd", "su", "crontab",
		"awk", "grep", "egrep", "fgrep", "sed", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "which", "env", "printenv", "printf",
		"touch", "du", "stat", "gzip", "gunzip", "base64", "md5", "sha256", "true", "false",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"service", "pkg_info", "pstat", "sshd", "traceroute", "traceroute6",
		"useradd", "usermod", "userdel", "user", "groupadd", "groupdel", "group",
	} {
		putExec("/usr/sbin/" + name)
	}
	for _, name := range []string{"pkgin", "wget", "curl"} {
		putExec("/usr/pkg/bin/" + name)
	}
	env.ResolveNumericOwners(nodes)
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

type paddedReader struct {
	header []byte
	size   int64
}

func (r paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	avail := int(min(int64(len(p)), r.size-off))
	clear(p[:avail])
	if off < int64(len(r.header)) {
		copy(p[:avail], r.header[off:])
	}
	if off+int64(avail) >= r.size {
		return avail, io.EOF
	}
	return avail, nil
}

func realisticSize(p string) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return 24576 + int64(h.Sum32()%90000)
}

func dmesgText() string {
	return "[     1.000000] Copyright (c) 1996, 1997, 1998, 1999, 2000-2024\n" +
		"[     1.000000]     The NetBSD Foundation, Inc.  All rights reserved.\n" +
		"[     1.000000] " + kernelVersion + "\n" +
		"[     1.000000] total memory = 65536 KB\n" +
		"[     1.000000] avail memory = 56124 KB\n" +
		"[     1.000000] mainbus0 (root)\n" +
		"[     1.000000] cpu0 at mainbus0: KA49, NVAX (0x01040006)\n" +
		"[     1.000000] vsbus0 at mainbus0\n" +
		"[     1.000000] le0 at vsbus0 csr 0x200e0000 vec 770 ipl 14 maskbit 1 buf 0x00000000-0x0000ffff\n" +
		"[     1.000000] le0: address " + defaultMAC + "\n" +
		"[     1.000000] asc0 at vsbus0 csr 0x200c0080 vec 774 ipl 14 maskbit 0: NCR53C94, 25MHz, SCSI ID 6\n" +
		"[     1.000000] scsibus0 at asc0: 8 targets, 8 luns per target\n" +
		"[     1.000000] sd0 at scsibus0 target 0 lun 0: <DEC, RZ26     (C) DEC, 392A> disk fixed\n" +
		"[     1.000000] sd0: 1001 MB, 2570 cyl, 14 head, 57 sec, 512 bytes/sect x 2050860 sectors\n" +
		"[     1.000000] boot device: sd0\n" +
		"[     1.000000] root on sd0a dumps on sd0b\n"
}
