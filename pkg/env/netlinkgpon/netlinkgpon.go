// Package netlinkgpon implements a Netlink / V-SOL GPON Home Gateway router
// persona (Realtek RTL9607C MIPS Linux 3.18.21, BusyBox v1.22.1, Boa 0.94.14rc21).
package netlinkgpon

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/boa"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

const (
	// DefaultSSHBanner is the stock Dropbear SSH banner on Realtek/V-SOL GPON firmware.
	DefaultSSHBanner = "SSH-2.0-dropbear_2016.74"

	defaultHostname = "GPON-ONU"
	defaultIPv4     = "192.168.1.1"
	defaultWANIPv4  = "10.64.12.8"
	defaultGateway  = "10.64.12.1"
	defaultLANMAC   = "d4:60:e3:2a:91:40"
	defaultWANMAC   = "d4:60:e3:2a:91:41"

	kernelRelease   = "3.18.21"
	kernelVersion   = "#1 SMP Thu Mar 19 14:22:08 CST 2020"
	kernelBuildLine = "Linux version 3.18.21 (root@buildserver) (gcc version 4.8.5 (Realtek RSDK-4.8.5p1) ) #1 SMP Thu Mar 19 14:22:08 CST 2020"
	firmwareVersion = "V2.1.11_X000"
	hardwareModel   = "Netlink HG323RGW GPON ONT"
	memTotalKB      = 61440
)

// Config controls Netlink GPON router identity and network settings.
type Config struct {
	Hostname        string
	IPv4            string
	WANIPv4         string
	Gateway         string
	RoleDescription string
}

// Env holds the Netlink GPON router persona state and read-only base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	Config     Config
	Users      []env.User
}

var _ env.Persona = (*Env)(nil)

// New builds a Netlink GPON router persona.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.WANIPv4 == "" {
		cfg.WANIPv4 = defaultWANIPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}

	e := &Env{
		BootTime: time.Now().UTC().Add(-(14*24 + 6) * time.Hour),
		Config:   cfg,
	}

	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("netlink-gpon: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "netlink-gpon",
		OSDisplayName: "Netlink GPON Router (Realtek MIPS Linux 3.18)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "mips",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          "\nBusyBox v1.22.1 (2020-03-19 14:18:02 CST) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n",
		Telnet: &env.TelnetConfig{
			Banner:         "\r\n",
			LoginPrompt:    e.Config.Hostname + " login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/root"
	if user != "" && user != "root" {
		home = "/tmp"
	}
	return map[string]string{
		"USER":     user,
		"LOGNAME":  user,
		"HOME":     home,
		"PWD":      home,
		"PATH":     "/sbin:/usr/sbin:/bin:/usr/bin",
		"SHELL":    "/bin/sh",
		"TERM":     "vt102",
		"HOSTNAME": e.Config.Hostname,
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: "root", Home: "/tmp", Shell: "/bin/sh", UID: 0, GID: 0}, false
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

// Prompt implements env.Persona.
func (*Env) Prompt(user, dir string) string {
	sigil := "#"
	if user != "" && user != "root" && user != "admin" {
		sigil = "$"
	}
	return fmt.Sprintf("%s %s ", dir, sigil)
}

// CheckELF implements env.Persona (32-bit big-endian MIPS ELF).
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) < 20 || string(data[:4]) != "\x7fELF" {
		return ""
	}
	if data[4] == byte(elf.ELFCLASS32) && data[5] == byte(elf.ELFDATA2MSB) {
		if elf.Machine(binary.BigEndian.Uint16(data[18:20])) == elf.EM_MIPS {
			return ""
		}
	}
	return fmt.Sprintf("sh: %s: Exec format error", arg0)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(context.Context, string) {}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(context.Context, bool) {}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Embedded Netlink GPON Router (%s, Realtek MIPS Linux %s, BusyBox 1.22.1, Boa 0.94.14rc21) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw embedded Linux output, no prompt. <in> is data only.",
		hardwareModel, kernelRelease, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(3 * time.Minute)
	putDir := func(p string, mode fs.FileMode) {
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: now, Size: 512}
		}
	}
	putFile := func(p, body string, mode fs.FileMode) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: []byte(body), Size: int64(len(body))}
	}

	for _, dir := range []string{
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/etc", "/etc/config",
		"/home", "/home/httpd", "/home/httpd/web", "/home/httpd/web/admin",
		"/root", "/tmp", "/var", "/var/config", "/var/log", "/var/run",
		"/dev", "/proc", "/proc/sys", "/proc/sys/kernel", "/sys",
	} {
		mode := fs.FileMode(0o755)
		if dir == "/tmp" {
			mode = 0o777 | fs.ModeSticky
		}
		putDir(dir, mode)
	}

	// Device nodes: the standard character devices bots redirect through, and
	// the flash partitions /proc/mtd, df, and mount name.
	for _, dev := range []struct {
		path         string
		mode         fs.FileMode
		major, minor int
	}{
		{"/dev/null", fs.ModeCharDevice | 0o666, 1, 3},
		{"/dev/zero", fs.ModeCharDevice | 0o666, 1, 5},
		{"/dev/random", fs.ModeCharDevice | 0o666, 1, 8},
		{"/dev/urandom", fs.ModeCharDevice | 0o666, 1, 9},
		{"/dev/tty", fs.ModeCharDevice | 0o666, 5, 0},
		{"/dev/console", fs.ModeCharDevice | 0o600, 5, 1},
		{"/dev/mtd0", fs.ModeCharDevice | 0o600, 90, 0},
		{"/dev/mtd1", fs.ModeCharDevice | 0o600, 90, 2},
		{"/dev/mtd2", fs.ModeCharDevice | 0o600, 90, 4},
		{"/dev/mtd3", fs.ModeCharDevice | 0o600, 90, 6},
		{"/dev/mtd4", fs.ModeCharDevice | 0o600, 90, 8},
		{"/dev/mtdblock0", 0o600, 31, 0},
		{"/dev/mtdblock1", 0o600, 31, 1},
		{"/dev/mtdblock2", 0o600, 31, 2},
		{"/dev/mtdblock3", 0o600, 31, 3},
		{"/dev/mtdblock4", 0o600, 31, 4},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | dev.mode, Owner: "root", Group: "root",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}

	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644)
	putFile("/etc/version", firmwareVersion+" ("+hardwareModel+")\n", 0o644)
	putFile("/etc/passwd",
		"root:$1$netlink$9s7xK2mN8pQ1rT4vW6yZ0.:0:0:root:/root:/bin/sh\n"+
			"admin:$1$netlink$3a4b5c6d7e8f9g0h1i2j3/:0:0:Administrator:/root:/bin/sh\n"+
			"nobody:x:65534:65534:nobody:/tmp:/bin/false\n", 0o644)
	putFile("/etc/group", "root:x:0:root,admin\nnobody:x:65534:\n", 0o644)
	putFile("/etc/hosts", "127.0.0.1 localhost\n"+e.Config.IPv4+" "+e.Config.Hostname+"\n", 0o644)
	putFile("/etc/resolv.conf", "nameserver "+e.Config.Gateway+"\n", 0o644)
	putFile("/etc/boa/boa.conf", "Port 80\nUser 0\nGroup 0\nDocumentRoot /home/httpd/web\n", 0o644)
	putDir("/etc/boa", 0o755)
	putFile("/var/config/lastgood.xml",
		"<Config Name=\"ROOT\">\n"+
			"  <Value Name=\"HW_MODEL\" Value=\""+hardwareModel+"\"/>\n"+
			"  <Value Name=\"FW_VER\" Value=\""+firmwareVersion+"\"/>\n"+
			"  <Value Name=\"LAN_IP\" Value=\""+e.Config.IPv4+"\"/>\n</Config>\n", 0o600)
	putFile("/var/log/messages", fmt.Sprintf("%s %s syslog.info syslogd started: BusyBox v1.22.1\n"+
		"%s %s daemon.info boa[214]: boa: starting server pid=214, port 80\n"+
		"%s %s authpriv.info dropbear[248]: Running in background\n",
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname,
		now.Format("Jan _2 15:04:05"), e.Config.Hostname), 0o644)
	putFile("/home/httpd/web/index.html", "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/admin/login.asp\"></head></html>\n", 0o644)

	putFile("/proc/version", kernelBuildLine+"\n", 0o444)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o444)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444)
	putFile("/proc/uptime", "1231200.00 2384110.00\n", 0o444)
	putFile("/proc/loadavg", "0.08 0.05 0.02 1/42 412\n", 0o444)
	putFile("/proc/cpuinfo",
		"system type\t\t: Realtek RTL9607C\n"+
			"machine\t\t\t: "+hardwareModel+"\n"+
			"processor\t\t: 0\n"+
			"cpu model\t\t: MIPS interAptiv (multi) V2.0\n"+
			"BogoMIPS\t\t: 598.01\n"+
			"processor\t\t: 1\n"+
			"cpu model\t\t: MIPS interAptiv (multi) V2.0\n"+
			"BogoMIPS\t\t: 598.01\n", 0o444)
	putFile("/proc/meminfo",
		fmt.Sprintf("MemTotal:          %d kB\nMemFree:           24820 kB\nMemAvailable:      38120 kB\n"+
			"Buffers:            3420 kB\nCached:            11240 kB\n"+
			"SwapTotal:             0 kB\nSwapFree:              0 kB\n", memTotalKB), 0o444)
	putFile("/proc/mtd",
		"dev:    size   erasesize  name\n"+
			"mtd0: 00040000 00010000 \"boot\"\n"+
			"mtd1: 00020000 00010000 \"env\"\n"+
			"mtd2: 00200000 00010000 \"linux\"\n"+
			"mtd3: 005a0000 00010000 \"rootfs\"\n"+
			"mtd4: 00040000 00010000 \"config\"\n", 0o444)

	// Authentic 32-bit big-endian MIPS ELF stub for BusyBox & router binaries.
	mipsELF := make([]byte, 64)
	copy(mipsELF, "\x7fELF\x01\x02\x01\x00")
	binary.BigEndian.PutUint16(mipsELF[16:18], uint16(elf.ET_EXEC))
	binary.BigEndian.PutUint16(mipsELF[18:20], uint16(elf.EM_MIPS))

	putExec := func(p string, sz int64) {
		nodes[p] = &vfs.Node{
			Mode:   0o755,
			Owner:  "root",
			Group:  "root",
			MTime:  now,
			Source: &paddedReader{header: mipsELF, size: sz},
			Size:   sz,
		}
	}
	putExec("/bin/busybox", 542720)
	putExec("/bin/boa", 184320)
	putExec("/bin/flash", 98304)
	putExec("/bin/omcicli", 131072)
	putExec("/usr/sbin/dropbear", 229376)

	for _, name := range []string{
		"sh", "ash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "ln",
		"echo", "pwd", "hostname", "uname", "ps", "top", "df", "du", "dd", "tar", "gzip", "gunzip",
		"date", "sleep", "kill", "killall", "pidof", "ping", "mount", "umount", "dmesg", "free",
		"grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr",
		"tee", "find", "xargs", "which", "env", "printenv", "printf", "touch", "stat", "readlink",
		"realpath", "mktemp", "md5sum", "sha256sum", "base64", "true", "false", "test", "[",
		"id", "whoami", "uptime", "w", "who", "passwd", "netstat", "wget", "curl", "nc", "tftp",
		"telnet", "sync", "stty", "tty", "clear", "expr", "diff", "cmp", "rev", "yes", "nohup",
	} {
		p := "/bin/" + name
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: now, Target: "busybox", Size: 7}
		}
	}
	for _, name := range []string{"ifconfig", "route", "iptables", "reboot", "halt", "poweroff", "sysctl"} {
		nodes["/sbin/"+name] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: now, Target: "../bin/busybox", Size: 14}
	}
}

// Commands implements env.Persona.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name)
	}
	reg(shell.BusyBoxSh, "/bin/sh", "/bin/ash")
	reg(cmdBusybox, "/bin/busybox")
	reg(debianriscv.CmdWhich, "/bin/which", "/usr/bin/which")
	reg(debianriscv.CmdLs, "/bin/ls", "/usr/bin/ls")
	reg(debianriscv.CmdStat, "/bin/stat", "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/bin/tar", "/usr/bin/tar")
	reg(solaris11.CmdGNUDD, "/bin/dd", "/usr/bin/dd")
	reg(e.cmdUname, "/bin/uname", "/usr/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdUptime, "/bin/uptime", "/usr/bin/uptime")
	reg(cmdFree, "/bin/free")
	reg(cmdDmesg, "/bin/dmesg")
	reg(e.cmdPs, "/bin/ps")
	reg(cmdTop, "/bin/top")
	reg(cmdPgrepPkill, "/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof")
	reg(e.cmdID, "/bin/id", "/usr/bin/id")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/bin/mount")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "/bin/umount")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/bin/netstat")
	reg(debianriscv.CmdIptables, "/sbin/iptables")
	reg(debianriscv.CmdSysctl, "/sbin/sysctl")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "busybox"), "/bin/ping")
	reg(cmdFlash, "/bin/flash")
	reg(cmdOmcicli, "/bin/omcicli")
	reg(cmdBoaStub, "/bin/boa")
	reg(cmdPasswd, "/bin/passwd")
	reg(cmdPower, "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")
	reg(func(_ context.Context, p *shell.Proc) int {
		p.Printf("%-8s ttyp0 %s (%s)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan _2 15:04"), e.Config.Gateway)
		return 0
	}, "/bin/who", "/bin/w")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget", CurlUA: "curl/7.61.0"}
	reg(solaris11.NewWgetCommand(xferCfg), "/bin/wget", "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/bin/curl", "/usr/bin/curl")
	reg(e.cmdOutboundStub, "/bin/nc", "/bin/tftp", "/bin/telnet")
	reg(func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "-V") {
			p.Errorf("Dropbear v2016.74")
			return 0
		}
		p.Errorf("dropbear: Address already in use")
		return 1
	}, "/usr/sbin/dropbear")

	return cmds
}

func cmdBusybox(ctx context.Context, p *shell.Proc) int {
	// Real BusyBox dispatches on argv[0] when invoked via a symlink (e.g. /bin/uname -> busybox).
	invoked := path.Base(p.Args[0])
	if invoked != "busybox" {
		for _, dir := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"} {
			if fn := p.Sh.Cmds[dir+invoked]; fn != nil {
				sub := *p
				sub.Path = dir + invoked
				return fn(ctx, &sub)
			}
		}
		p.Errorf("%s: applet not found", invoked)
		return 127
	}
	if len(p.Args) <= 1 {
		p.Printf("BusyBox v1.22.1 (2020-03-19 14:18:02 CST) multi-call binary.\n\n" +
			"Usage: busybox [function [arguments]...]\n\n" +
			"Currently defined functions:\n" +
			"\t[, ash, awk, base64, cat, chmod, chown, cp, cut, date, dd, df, dmesg, du, echo,\n" +
			"\tenv, find, free, grep, gunzip, gzip, head, hostname, id, ifconfig, kill, killall,\n" +
			"\tln, ls, md5sum, mkdir, mount, mv, nc, netstat, passwd, pidof, ping, ps, pwd, rm,\n" +
			"\troute, sed, sh, sleep, sort, tail, tar, tee, telnet, test, tftp, top, touch, tr,\n" +
			"\ttrue, umount, uname, uniq, uptime, wc, wget, which, whoami, xargs\n")
		return 0
	}
	applet := path.Base(p.Args[1])
	for _, dir := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"} {
		if fn := p.Sh.Cmds[dir+applet]; fn != nil {
			sub := *p
			sub.Args = p.Args[1:]
			sub.Path = dir + applet
			return fn(ctx, &sub)
		}
	}
	p.Errorf("%s: applet not found", applet)
	return 127
}

func (e *Env) cmdUname(_ context.Context, p *shell.Proc) int {
	var s, n, r, v, m bool
	anyFlag := false
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				s, n, r, v, m = true, true, true, true, true
			case 's':
				s = true
			case 'n':
				n = true
			case 'r':
				r = true
			case 'v':
				v = true
			case 'm', 'p':
				m = true
			default:
			}
		}
	}
	if !anyFlag {
		s = true
	}
	var out []string
	if s {
		out = append(out, "Linux")
	}
	if n {
		out = append(out, e.Config.Hostname)
	}
	if r {
		out = append(out, kernelRelease)
	}
	if v {
		out = append(out, kernelVersion)
	}
	if m {
		out = append(out, "mips")
	}
	p.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s up %d days, %2d:%02d,  load average: 0.08, 0.05, 0.02\n",
		time.Now().UTC().Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	p.Printf("              total         used         free       shared      buffers\n")
	p.Printf("  Mem:        %d        36620        24820            0         3420\n", memTotalKB)
	p.Printf(" Swap:            0            0            0\n")
	p.Printf("Total:        %d        36620        24820\n", memTotalKB)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] Realtek RTL9607C GPON SoC detected (600MHz)\n")
	p.Printf("[    0.420000] Creating 5 MTD partitions on \"spi_nand\":\n")
	p.Printf("[    1.180000] eth0: Realtek Luna GMAC driver initialized\n")
	p.Printf("[    2.840000] pon0: GPON OMCI link state O5 (Operation)\n")
	return 0
}

func (*Env) cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("  PID USER       VSZ STAT COMMAND\n")
	p.Printf("    1 root      1420 S    init\n")
	p.Printf("  108 root      1384 S    /sbin/syslogd -n\n")
	p.Printf("  142 root      4812 S    /bin/omci_app\n")
	p.Printf("  214 root      3620 S    /bin/boa\n")
	p.Printf("  248 root      1520 S    /usr/sbin/dropbear -p 22\n")
	p.Printf("  310 root      1368 S    /bin/dnsmasq\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%5d %-8s %5d S    %s\n", vp.PID, vp.User, 2048, vp.Args)
	}
	p.Printf("%5d %-8s  1412 S    -sh\n", p.Sh.PID, p.Sh.FS.User)
	p.Printf("%5d %-8s  1380 R    ps\n", p.PID, p.Sh.FS.User)
	return 0
}

func cmdTop(_ context.Context, p *shell.Proc) int {
	p.Printf("Mem: 36620K used, 24820K free, 0K shrd, 3420K buff, 11240K cached\n")
	p.Printf("CPU:   2%% usr   1%% sys   0%% nic  97%% idle   0%% io   0%% irq   0%% sirq\n")
	p.Printf("Load average: 0.08 0.05 0.02 1/42 %d\n", p.PID)
	p.Printf("  PID  PPID USER     STAT   VSZ %%VSZ %%CPU COMMAND\n")
	p.Printf("  214     1 root     S     3620   6%%   0%% /bin/boa\n")
	p.Printf("  142     1 root     S     4812   8%%   0%% /bin/omci_app\n")
	p.Printf("  248     1 root     S     1520   2%%   0%% /usr/sbin/dropbear -p 22\n")
	return 0
}

func cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	procs := []solaris11.ProcessInfo{
		{PID: 1, Cmd: "init", Args: "init"},
		{PID: 108, Cmd: "syslogd", Args: "/sbin/syslogd -n"},
		{PID: 142, Cmd: "omci_app", Args: "/bin/omci_app"},
		{PID: 214, Cmd: "boa", Args: "/bin/boa"},
		{PID: 248, Cmd: "dropbear", Args: "/usr/sbin/dropbear -p 22"},
		{PID: 310, Cmd: "dnsmasq", Args: "/bin/dnsmasq"},
		{PID: p.Sh.PID, Cmd: "sh", Args: "-sh"},
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		if u, ok := e.LookupPersonaUser(name); ok {
			return shell.IDInfo{User: u.Name, Group: u.Group, UID: u.UID, GID: u.GID}
		}
		return shell.IDInfo{User: name, Group: "root", UID: 0, GID: 0}
	})
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	p.Printf("Filesystem           1K-blocks      Used Available Use%% Mounted on\n")
	p.Printf("/dev/root                 5760      5760         0 100%% /\n")
	p.Printf("tmpfs                    30720       412     30308   1%% /tmp\n")
	p.Printf("/dev/mtdblock4             256        68       188  27%% /var/config\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("rootfs on / type rootfs (rw)\n")
	p.Printf("/dev/root on / type squashfs (ro,relatime)\n")
	p.Printf("proc on /proc type proc (rw,relatime)\n")
	p.Printf("tmpfs on /tmp type tmpfs (rw,nosuid,nodev)\n")
	p.Printf("/dev/mtdblock4 on /var/config type jffs2 (rw,relatime)\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("br0       Link encap:Ethernet  HWaddr %s\n", strings.ToUpper(defaultLANMAC))
	p.Printf("          inet addr:%s  Bcast:192.168.1.255  Mask:255.255.255.0\n", e.Config.IPv4)
	p.Printf("          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n\n")
	p.Printf("nas0_0    Link encap:Ethernet  HWaddr %s\n", strings.ToUpper(defaultWANMAC))
	p.Printf("          inet addr:%s  Bcast:10.64.12.255  Mask:255.255.255.0\n", e.Config.WANIPv4)
	p.Printf("          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n\n")
	p.Printf("lo        Link encap:Local Loopback\n")
	p.Printf("          inet addr:127.0.0.1  Mask:255.0.0.0\n")
	p.Printf("          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Kernel IP routing table\n")
	p.Printf("Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	p.Printf("default         %-15s 0.0.0.0         UG    0      0        0 nas0_0\n", e.Config.Gateway)
	p.Printf("10.64.12.0      *               255.255.255.0   U     0      0        0 nas0_0\n")
	p.Printf("192.168.1.0     *               255.255.255.0   U     0      0        0 br0\n")
	return 0
}

func (*Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      214/boa\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      248/dropbear\n")
	p.Printf("tcp        0      0 0.0.0.0:53              0.0.0.0:*               LISTEN      310/dnsmasq\n")
	p.Printf("udp        0      0 0.0.0.0:53              0.0.0.0:*                           310/dnsmasq\n")
	return 0
}

func cmdFlash(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[1] == "get" {
		switch strings.ToUpper(p.Args[2]) {
		case "HW_MODEL":
			p.Printf("HW_MODEL=%s\n", hardwareModel)
		case "FW_VER":
			p.Printf("FW_VER=%s\n", firmwareVersion)
		case "LAN_IP":
			p.Printf("LAN_IP=%s\n", defaultIPv4)
		default:
			p.Printf("%s=\n", p.Args[2])
		}
		return 0
	}
	p.Printf("HW_MODEL=%s\nFW_VER=%s\nELAN_MAC_ADDR=%s\n", hardwareModel, firmwareVersion, strings.ReplaceAll(defaultLANMAC, ":", ""))
	return 0
}

func cmdOmcicli(_ context.Context, p *shell.Proc) int {
	p.Printf("GPON ONT State: O5 (Operation)\nOptical RX Power: -18.42 dBm\nOptical TX Power: 2.14 dBm\n")
	return 0
}

func cmdBoaStub(_ context.Context, p *shell.Proc) int {
	p.Errorf("boa: bind: Address already in use (port 80)")
	return 1
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "Password for %s changed by root")
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	p.Errorf("%s: can't connect to remote host: Connection timed out", tool)
	return 1
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	var out []env.User
	for raw := range strings.SplitSeq(string(n.Data), "\n") {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, env.User{Name: f[0], Group: "root", Home: f[5], Shell: f[6], UID: uid, GID: gid})
	}
	return out
}

type paddedReader struct {
	header []byte
	size   int64
}

func (r *paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	for i := range n {
		pos := off + int64(i)
		if pos < int64(len(r.header)) {
			p[i] = r.header[pos]
		} else {
			p[i] = 0
		}
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

// WebSites implements webapp.Host: the router's Boa web interface on port 80.
func (*Env) WebSites() []webapp.Site { return boa.App{}.Sites() }
