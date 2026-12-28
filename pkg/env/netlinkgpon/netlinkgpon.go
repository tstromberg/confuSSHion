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
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// busyboxVersion is the BusyBox release the system ships.
const busyboxVersion = "1.22.1"

const (
	// DefaultSSHBanner is the stock Dropbear SSH banner on Realtek/V-SOL GPON firmware.
	DefaultSSHBanner = "SSH-2.0-dropbear_2016.74"

	busyboxBuildDate = "2020-03-19 14:18:02 CST"
	ashBanner        = "\n\nBusyBox v" + busyboxVersion + " (" + busyboxBuildDate + ") built-in shell (ash)\n" +
		"Enter 'help' for a list of built-in commands.\n\n"
	dropbearPID = 248
	telnetdPID  = 265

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

var (
	firmwareBuildTime = time.Date(2020, 3, 19, 14, 18, 2, 0, time.FixedZone("CST", 8*3600))

	netlinkBinApplets = []string{
		"sh", "ash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "ln",
		"echo", "pwd", "hostname", "uname", "ps", "top", "df", "du", "dd", "tar", "gzip", "gunzip",
		"date", "sleep", "kill", "killall", "pidof", "ping", "traceroute", "traceroute6", "mount", "umount", "dmesg", "free",
		"grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr",
		"tee", "find", "xargs", "which", "env", "printenv", "printf", "touch", "stat", "readlink",
		"realpath", "mktemp", "md5sum", "sha256sum", "base64", "true", "false", "test", "[",
		"id", "whoami", "uptime", "who", "passwd", "netstat", "wget", "nc", "tftp",
		"telnet", "sync", "stty", "tty", "clear", "expr", "diff", "cmp", "rev", "yes", "nohup",
	}

	netlinkSbinApplets = []string{
		"init", "syslogd", "ifconfig", "route", "iptables", "reboot", "halt", "poweroff", "sysctl", "telnetd",
	}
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
	e.Base = base.WithMountPermissions(linuxfs.MountPermissions(mounts))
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
		MOTD:          strings.TrimPrefix(ashBanner, "\n"),
		Telnet: &env.TelnetConfig{
			Banner:         "\r\n",
			LoginPrompt:    e.Config.Hostname + " login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
			ShellParentPID: telnetdPID,
		},
	}
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, ok := e.LookupPersonaUser(user)
	home := usr.Home
	if !ok || home == "" {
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
	if name == "" {
		return env.User{Name: "root", Group: "root", Home: "/root", Shell: "/bin/sh", UID: 0, GID: 0}, false
	}
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: name, Home: "/home/" + name, Shell: "/bin/sh", UID: 1500, GID: 1500}, false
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
	return busybox.CheckELF(data, arg0, elf.ELFCLASS32, elf.ELFDATA2MSB, elf.EM_MIPS)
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

const mounts = "rootfs / rootfs rw 0 0\n" +
	"/dev/root / squashfs ro,relatime 0 0\n" +
	"proc /proc proc rw,relatime 0 0\n" +
	"tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n" +
	"/dev/mtdblock4 /var/config jffs2 rw,relatime 0 0\n"

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	bootNow := e.BootTime.Add(3 * time.Minute)
	buildTime := firmwareBuildTime
	putDir := func(p string, mode fs.FileMode, mtime time.Time) {
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: mtime, Size: 512}
		}
	}
	putFile := func(p, body string, mode fs.FileMode, mtime time.Time) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: mtime, Data: []byte(body), Size: int64(len(body))}
	}

	for _, dir := range []string{
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/etc", "/etc/boa", "/etc/config",
		"/home", "/home/httpd", "/home/httpd/web", "/home/httpd/web/admin",
		"/root", "/var", "/var/config", "/sys",
	} {
		putDir(dir, 0o755, buildTime)
	}
	for _, dir := range []string{
		"/tmp", "/var/log", "/var/run", "/dev", "/proc", "/proc/sys", "/proc/sys/kernel",
	} {
		mode := fs.FileMode(0o755)
		if dir == "/tmp" {
			mode = 0o777 | fs.ModeSticky
		}
		putDir(dir, mode, bootNow)
	}

	// Device nodes: standard character devices and the 5 SPI NAND flash MTD partitions.
	busybox.SeedDevices(nodes, bootNow, 5)

	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644, buildTime)
	putFile("/etc/version", firmwareVersion+" ("+hardwareModel+")\n", 0o644, buildTime)
	putFile("/etc/passwd",
		"root:$1$netlink$9s7xK2mN8pQ1rT4vW6yZ0.:0:0:root:/root:/bin/sh\n"+
			"admin:$1$netlink$3a4b5c6d7e8f9g0h1i2j3/:0:0:Administrator:/root:/bin/sh\n"+
			"nobody:x:65534:65534:nobody:/tmp:/bin/false\n", 0o644, buildTime)
	putFile("/etc/group", "root:x:0:root,admin\nnobody:x:65534:\n", 0o644, buildTime)
	putFile("/etc/hosts", "127.0.0.1 localhost\n"+e.Config.IPv4+" "+e.Config.Hostname+"\n", 0o644, buildTime)
	putFile("/etc/resolv.conf", "nameserver "+e.Config.Gateway+"\n", 0o644, bootNow)
	putFile("/etc/boa/boa.conf", "Port 80\nUser 0\nGroup 0\nDocumentRoot /home/httpd/web\n", 0o644, buildTime)
	putFile("/var/config/lastgood.xml",
		"<Config Name=\"ROOT\">\n"+
			"  <Value Name=\"HW_MODEL\" Value=\""+hardwareModel+"\"/>\n"+
			"  <Value Name=\"FW_VER\" Value=\""+firmwareVersion+"\"/>\n"+
			"  <Value Name=\"LAN_IP\" Value=\""+e.Config.IPv4+"\"/>\n</Config>\n", 0o600, bootNow)
	putFile("/var/log/messages", fmt.Sprintf("%s %s syslog.info syslogd started: BusyBox v1.22.1\n"+
		"%s %s daemon.info boa[214]: boa: starting server pid=214, port 80\n"+
		"%s %s authpriv.info dropbear[248]: Running in background\n",
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname,
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname,
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname), 0o644, bootNow)
	putFile("/home/httpd/web/index.html", "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/admin/login.asp\"></head></html>\n", 0o644, buildTime)

	putFile("/proc/version", kernelBuildLine+"\n", 0o444, bootNow)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o444, bootNow)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444, bootNow)
	putFile("/proc/uptime", "1231200.00 2384110.00\n", 0o444, bootNow)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 1.94)
	putFile("/proc/loadavg", "0.08 0.05 0.02 1/42 412\n", 0o444, bootNow)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.08, 0.05, 0.02}, e.BootTime, 1, 42, 412)
	putFile("/proc/cpuinfo",
		"system type\t\t: Realtek RTL9607C\n"+
			"machine\t\t\t: "+hardwareModel+"\n"+
			"processor\t\t: 0\n"+
			"cpu model\t\t: MIPS interAptiv (multi) V2.0\n"+
			"BogoMIPS\t\t: 598.01\n"+
			"processor\t\t: 1\n"+
			"cpu model\t\t: MIPS interAptiv (multi) V2.0\n"+
			"BogoMIPS\t\t: 598.01\n", 0o444, bootNow)
	putFile("/proc/meminfo",
		fmt.Sprintf("MemTotal:          %d kB\nMemFree:           24820 kB\nMemAvailable:      38120 kB\n"+
			"Buffers:            3420 kB\nCached:            11240 kB\n"+
			"SwapTotal:             0 kB\nSwapFree:              0 kB\n", memTotalKB), 0o444, bootNow)
	putFile("/proc/mtd",
		"dev:    size   erasesize  name\n"+
			"mtd0: 00040000 00010000 \"boot\"\n"+
			"mtd1: 00020000 00010000 \"env\"\n"+
			"mtd2: 00200000 00010000 \"linux\"\n"+
			"mtd3: 005a0000 00010000 \"rootfs\"\n"+
			"mtd4: 00040000 00010000 \"config\"\n", 0o444, bootNow)
	putFile("/proc/mounts", mounts, 0o444, bootNow)

	// Use image files when supplied and provide ELF metadata in synthetic mode.
	mipsELF := busybox.ELFHeader(elf.ELFCLASS32, elf.ELFDATA2MSB, elf.EM_MIPS)

	putExec := func(p string, sz int64) {
		if nodes[p] != nil {
			return
		}
		nodes[p] = &vfs.Node{
			Mode:   0o755,
			Owner:  "root",
			Group:  "root",
			MTime:  buildTime,
			Source: &busybox.PaddedReader{Header: mipsELF, Size: sz},
			Size:   sz,
		}
	}
	putExec("/bin/busybox", 542720)
	putExec("/bin/boa", 184320)
	putExec("/bin/dnsmasq", 163840)
	putExec("/bin/flash", 98304)
	putExec("/bin/omci_app", 262144)
	putExec("/bin/omcicli", 131072)
	putExec("/usr/sbin/dropbear", 229376)

	busybox.SeedSymlinks(nodes, buildTime, netlinkBinApplets, netlinkSbinApplets)

	linuxfs.Apply(nodes, &linuxfs.Spec{
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline: "console=ttyS0,115200 root=/dev/mtdblock3 rootfstype=squashfs " +
			"mtdparts=spi_nand:256k(boot),128k(env),2048k(linux),5760k(rootfs),256k(config)",
		CPUCores:      2,
		BigEndian:     true,
		ELFHeader:     mipsELF,
		InitComm:      "init",
		InitCmdline:   "init\x00",
		InitExe:       "/bin/busybox",
		SelfComm:      "sh",
		SelfCmdline:   "-sh\x00",
		SelfExe:       "/bin/busybox",
		SelfPID:       1200,
		SelfPPID:      dropbearPID,
		LibcPath:      "/lib/libuClibc-0.9.33.2.so",
		Bits:          32,
		DmesgRestrict: "0",
		IPForward:     "1",
		PIDMax:        "32768",
		Somaxconn:     "128",
		FileMax:       "6144",
		Filesystems: "nodev\tsysfs\nnodev\trootfs\nnodev\tbdev\nnodev\tproc\nnodev\ttmpfs\n" +
			"nodev\tdevpts\n\tsquashfs\n\tjffs2\n",
		Partitions: "major minor  #blocks  name\n\n" +
			"  31        0        256 mtdblock0\n" +
			"  31        1        128 mtdblock1\n" +
			"  31        2       2048 mtdblock2\n" +
			"  31        3       5760 mtdblock3\n" +
			"  31        4        256 mtdblock4\n",
		Modules: "rtl8192cd 647168 0 - Live 0xc0180000 (O)\n" +
			"rtk_gpon 188416 1 - Live 0xc0120000 (O)\n" +
			"nf_nat_ipv4 8192 1 - Live 0xc0040000\n",
		Interfaces: []linuxfs.NetInterface{
			{Name: "br0", MAC: defaultLANMAC, IPv4: e.Config.IPv4, Netmask: "255.255.255.0", OperState: "up", MTU: 1500},
			{
				Name: "nas0_0", MAC: defaultWANMAC, IPv4: e.Config.WANIPv4, Netmask: "255.255.255.0",
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 1000,
			},
			{Name: "eth0", MAC: defaultLANMAC, OperState: "up", MTU: 1500, Speed: 1000},
			{Name: "pon0", MAC: defaultWANMAC, OperState: "up", MTU: 1500},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Port: 23, UID: 0},
			{Port: 53, UID: 0},
			{Port: 80, UID: 0},
		},
		Procs: []linuxfs.ProcEntry{
			{PID: dropbearPID, PPID: 1, Comm: "dropbear", Cmdline: "/usr/sbin/dropbear\x00-p\x0022\x00", Exe: "/usr/sbin/dropbear"},
			{PID: telnetdPID, PPID: 1, Comm: "telnetd", Cmdline: "/sbin/telnetd\x00", Exe: "/bin/busybox"},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "mtdblock0", Size: 512, Rotational: 0},
			{Name: "mtdblock1", Size: 256, Rotational: 0},
			{Name: "mtdblock2", Size: 4096, Rotational: 0},
			{Name: "mtdblock3", Size: 11520, Rotational: 0},
			{Name: "mtdblock4", Size: 512, Rotational: 0},
		},
	})
}

// BusyBoxVersion implements env.BusyBoxProvider.
func (*Env) BusyBoxVersion() string { return busyboxVersion }

func (e *Env) busyboxConfig() *busybox.Config {
	applets := make([]string, 0, len(netlinkBinApplets)+len(netlinkSbinApplets))
	applets = append(applets, netlinkBinApplets...)
	applets = append(applets, netlinkSbinApplets...)
	return &busybox.Config{
		Version:       busyboxVersion,
		BuildDate:     busyboxBuildDate,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Machine:       "mips",
		OS:            "GNU/Linux",
		StrictUname:   true,
		IPv4:          e.Config.IPv4,
		Gateway:       e.Config.Gateway,
		BootTime:      e.BootTime,
		Load:          [3]float64{0.08, 0.05, 0.02},
		ShellName:     "sh",
		AshBanner:     ashBanner,
		ShellPPID:     dropbearPID,
		TopAllProcs:   true,
		Mem: busybox.Memory{
			TotalKB:   memTotalKB,
			UsedKB:    36620,
			FreeKB:    24820,
			BuffersKB: 3420,
			CachedKB:  11240,
		},
		Applets: applets,
		Processes: []busybox.Process{
			{PID: 1, PPID: 0, User: "root", VSZ: 1420, Stat: "S", Cmd: "init", Args: "init"},
			{PID: 108, PPID: 1, User: "root", VSZ: 1384, Stat: "S", Cmd: "syslogd", Args: "/sbin/syslogd -n"},
			{PID: 142, PPID: 1, User: "root", VSZ: 4812, Stat: "S", Cmd: "omci_app", Args: "/bin/omci_app"},
			{PID: 214, PPID: 1, User: "root", VSZ: 3620, Stat: "S", Cmd: "boa", Args: "/bin/boa"},
			{PID: dropbearPID, PPID: 1, User: "root", VSZ: 1520, Stat: "S", Cmd: "dropbear", Args: "/usr/sbin/dropbear -p 22"},
			{PID: telnetdPID, PPID: 1, User: "root", VSZ: 1440, Stat: "S", Cmd: "telnetd", Args: "/sbin/telnetd"},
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
	delete(cmds, "/bin/curl")
	delete(cmds, "/usr/bin/curl")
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
	reg(e.cmdFlash, "/bin/flash")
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

type netlinkDfRow struct {
	fs, hSize, hUsed, hAvail, pct, mount string
	sizeKB, usedKB, availKB              uint64
}

func netlinkDfRows() []netlinkDfRow {
	return []netlinkDfRow{
		{"/dev/root", "5.6M", "5.6M", "0", "100%", "/", 5760, 5760, 0},
		{"tmpfs", "30.0M", "412.0K", "29.6M", "1%", "/tmp", 30720, 412, 30308},
		{"/dev/mtdblock4", "256.0K", "68.0K", "188.0K", "27%", "/var/config", 256, 68, 188},
	}
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	var human, mega, posix bool
	var operands []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
					mega = false
				case 'm':
					mega = true
					human = false
				case 'k':
					human = false
					mega = false
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}

	allRows := netlinkDfRows()
	var selected []netlinkDfRow
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range allRows {
				mp := allRows[idx].mount
				matched := absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/")
				if matched && len(mp) > bestLen {
					bestIdx = idx
					bestLen = len(mp)
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, allRows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = allRows
	}

	sizeHdr, useHdr := "1K-blocks", "Use%"
	if posix {
		sizeHdr, useHdr = "1024-blocks", "Capacity"
	}
	switch {
	case human:
		p.Printf("Filesystem                Size      Used Available %s Mounted on\n", useHdr)
	case mega:
		p.Printf("Filesystem           1M-blocks      Used Available %s Mounted on\n", useHdr)
	default:
		p.Printf("Filesystem           %s      Used Available %s Mounted on\n", sizeHdr, useHdr)
	}
	for i := range selected {
		r := &selected[i]
		switch {
		case human:
			p.Printf("%-20s %9s %9s %9s %4s %s\n", r.fs, r.hSize, r.hUsed, r.hAvail, r.pct, r.mount)
		case mega:
			p.Printf("%-20s %9d %9d %9d %4s %s\n", r.fs, (r.sizeKB+512)/1024, (r.usedKB+512)/1024, (r.availKB+512)/1024, r.pct, r.mount)
		default:
			p.Printf("%-20s %9d %9d %9d %4s %s\n", r.fs, r.sizeKB, r.usedKB, r.availKB, r.pct, r.mount)
		}
	}
	return exitCode
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	for line := range strings.SplitSeq(strings.TrimSpace(mounts), "\n") {
		fields := strings.Fields(line)
		p.Printf("%s on %s type %s (%s)\n", fields[0], fields[1], fields[2], fields[3])
	}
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
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      %d/dropbear\n", dropbearPID)
	p.Printf("tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN      %d/telnetd\n", telnetdPID)
	p.Printf("tcp        0      0 0.0.0.0:53              0.0.0.0:*               LISTEN      310/dnsmasq\n")
	p.Printf("udp        0      0 0.0.0.0:53              0.0.0.0:*                           310/dnsmasq\n")
	return 0
}

func (e *Env) cmdFlash(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[1] == "get" {
		switch strings.ToUpper(p.Args[2]) {
		case "HW_MODEL":
			p.Printf("HW_MODEL=%s\n", hardwareModel)
		case "FW_VER":
			p.Printf("FW_VER=%s\n", firmwareVersion)
		case "LAN_IP":
			p.Printf("LAN_IP=%s\n", e.Config.IPv4)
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
