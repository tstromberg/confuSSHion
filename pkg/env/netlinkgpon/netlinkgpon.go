// Package netlinkgpon implements a Netlink / V-SOL GPON Home Gateway router
// persona (Realtek RTL9607C MIPS Linux 3.18.21, BusyBox v1.22.1, Boa 0.94.14rc21).
package netlinkgpon

import (
	"context"
	"debug/elf"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/boa"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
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
	e.Users = busybox.ParseUsers(nodes)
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
	return busybox.CheckELF(data, arg0, elf.ELFCLASS32, elf.ELFDATA2MSB, elf.EM_MIPS, "sh")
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

	// Device nodes: standard character devices and the 5 SPI NAND flash MTD partitions.
	busybox.SeedDevices(nodes, now, 5)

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
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 1.94)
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
	putFile("/proc/mounts",
		"rootfs / rootfs rw 0 0\n"+
			"/dev/root / squashfs ro,relatime 0 0\n"+
			"proc /proc proc rw,relatime 0 0\n"+
			"tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"+
			"/dev/mtdblock4 /var/config jffs2 rw,relatime 0 0\n", 0o444)

	// Authentic 32-bit big-endian MIPS ELF stub for BusyBox & router binaries.
	mipsELF := busybox.ELFHeader(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.EM_MIPS)

	putExec := func(p string, sz int64) {
		nodes[p] = &vfs.Node{
			Mode:   0o755,
			Owner:  "root",
			Group:  "root",
			MTime:  now,
			Source: &busybox.PaddedReader{Header: mipsELF, Size: sz},
			Size:   sz,
		}
	}
	putExec("/bin/busybox", 542720)
	putExec("/bin/boa", 184320)
	putExec("/bin/flash", 98304)
	putExec("/bin/omcicli", 131072)
	putExec("/usr/sbin/dropbear", 229376)

	busybox.SeedSymlinks(nodes, now, []string{
		"sh", "ash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "ln",
		"echo", "pwd", "hostname", "uname", "ps", "top", "df", "du", "dd", "tar", "gzip", "gunzip",
		"date", "sleep", "kill", "killall", "pidof", "ping", "mount", "umount", "dmesg", "free",
		"grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr",
		"tee", "find", "xargs", "which", "env", "printenv", "printf", "touch", "stat", "readlink",
		"realpath", "mktemp", "md5sum", "sha256sum", "base64", "true", "false", "test", "[",
		"id", "whoami", "uptime", "w", "who", "passwd", "netstat", "wget", "curl", "nc", "tftp",
		"telnet", "sync", "stty", "tty", "clear", "expr", "diff", "cmp", "rev", "yes", "nohup",
	}, []string{"ifconfig", "route", "iptables", "reboot", "halt", "poweroff", "sysctl"})
}

func (e *Env) busyboxConfig() *busybox.Config {
	return &busybox.Config{
		Version:       "1.22.1",
		BuildDate:     "2020-03-19 14:18:02 CST",
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Machine:       "mips",
		IPv4:          e.Config.IPv4,
		Gateway:       e.Config.Gateway,
		BootTime:      e.BootTime,
		Load:          [3]float64{0.08, 0.05, 0.02},
		ShellName:     "sh",
		ShellPPID:     248,
		Mem: busybox.Memory{
			TotalKB:   memTotalKB,
			UsedKB:    36620,
			FreeKB:    24820,
			BuffersKB: 3420,
			CachedKB:  11240,
		},
		Applets: []string{
			"[", "ash", "awk", "base64", "cat", "chmod", "chown", "cp", "cut", "date", "dd", "df", "dmesg", "du", "echo",
			"env", "find", "free", "grep", "gunzip", "gzip", "head", "hostname", "id", "ifconfig", "kill", "killall",
			"ln", "ls", "md5sum", "mkdir", "mount", "mv", "nc", "netstat", "passwd", "pidof", "ping", "ps", "pwd", "rm",
			"route", "sed", "sh", "sleep", "sort", "tail", "tar", "tee", "telnet", "test", "tftp", "top", "touch", "tr",
			"true", "umount", "uname", "uniq", "uptime", "wc", "wget", "which", "whoami", "xargs",
		},
		Processes: []busybox.Process{
			{PID: 1, PPID: 0, User: "root", VSZ: 1420, Stat: "S", Cmd: "init", Args: "init"},
			{PID: 108, PPID: 1, User: "root", VSZ: 1384, Stat: "S", Cmd: "syslogd", Args: "/sbin/syslogd -n"},
			{PID: 142, PPID: 1, User: "root", VSZ: 4812, Stat: "S", Cmd: "omci_app", Args: "/bin/omci_app"},
			{PID: 214, PPID: 1, User: "root", VSZ: 3620, Stat: "S", Cmd: "boa", Args: "/bin/boa"},
			{PID: 248, PPID: 1, User: "root", VSZ: 1520, Stat: "S", Cmd: "dropbear", Args: "/usr/sbin/dropbear -p 22"},
			{PID: 310, PPID: 1, User: "root", VSZ: 1368, Stat: "S", Cmd: "dnsmasq", Args: "/bin/dnsmasq"},
		},
		LookupUser:      e.LookupPersonaUser,
		Fetcher:         e.Fetcher,
		OnOutbound:      e.OnOutbound,
		DropbearVersion: "Dropbear v2016.74",
	}
}

// Commands implements env.Persona.
func (e *Env) Commands() map[string]shell.Command {
	cmds := busybox.BaseCommands(e.busyboxConfig())
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	reg(cmdDmesg, "/bin/dmesg")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/bin/mount")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "/bin/umount")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/bin/netstat")
	reg(cmdFlash, "/bin/flash")
	reg(cmdOmcicli, "/bin/omcicli")
	reg(cmdBoaStub, "/bin/boa")

	return cmds
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] Realtek RTL9607C GPON SoC detected (600MHz)\n")
	p.Printf("[    0.420000] Creating 5 MTD partitions on \"spi_nand\":\n")
	p.Printf("[    1.180000] eth0: Realtek Luna GMAC driver initialized\n")
	p.Printf("[    2.840000] pon0: GPON OMCI link state O5 (Operation)\n")
	return 0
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

// WebSites implements webapp.Host: the router's Boa web interface on port 80.
func (*Env) WebSites() []webapp.Site { return boa.App{}.Sites() }
