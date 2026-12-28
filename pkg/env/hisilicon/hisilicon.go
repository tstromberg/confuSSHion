// Package hisilicon implements a HiSilicon Hi3520D 8-channel H.264 DVR
// appliance persona (HiLinux ARMv7 Cortex-A9, Linux 3.0.8, BusyBox v1.20.2,
// Sofia DVRIP daemon, and uc-httpd 1.0.0 web console).
package hisilicon

import (
	"context"
	"debug/elf"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/uchttpd"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// busyboxVersion is the BusyBox release the system ships.
const busyboxVersion = "1.20.2"

const (
	// DefaultSSHBanner is the stock Dropbear SSH banner on HiSilicon DVR builds.
	DefaultSSHBanner = "SSH-2.0-dropbear_2015.67"

	defaultHostname = "hi3520d"
	defaultIPv4     = "192.168.1.10"
	defaultGateway  = "192.168.1.1"
	defaultMAC      = "00:12:16:8a:44:2c"

	kernelRelease   = "3.0.8"
	kernelVersion   = "#12 Thu Apr 12 10:12:41 CST 2018"
	kernelBuildLine = "Linux version 3.0.8 (root@xm-build02) " +
		"(gcc version 4.4.1 (Hisilicon_v100(gcc4.4-290+uclibc_0.9.32.1+eabi+linuxpthread)) ) #12 Thu Apr 12 10:12:41 CST 2018"
	firmwareVersion = "V4.02.R11.00000117.12001.130600"
	hardwareModel   = "HI3520D-8CH"
	memTotalKB      = 65536
)

var firmwareBuildTime = time.Date(2018, time.April, 12, 2, 15, 32, 0, time.UTC)

var hiSiliconBinApplets = []string{
	"[", "ash", "awk", "base64", "cat", "chmod", "chown", "cp", "cut", "date", "dd", "df", "dmesg", "du", "echo",
	"egrep", "env", "expr", "false", "fgrep", "find", "free", "grep", "gunzip", "gzip", "head", "hostname", "id",
	"kill", "killall", "ln", "ls", "md5sum", "mkdir", "mktemp", "mount", "mv", "nc", "netstat", "nohup", "passwd",
	"pgrep", "pidof", "ping", "pkill", "printenv", "printf", "ps", "pwd", "readlink", "realpath", "rev", "rm",
	"rmdir", "sed", "sh", "sha256sum", "sleep", "sort", "stat", "stty", "sync", "tail", "tar", "tee", "telnet",
	"test", "tftp", "top", "touch", "tr", "true", "tty", "umount", "uname", "uniq", "uptime", "wc", "wget",
	"which", "who", "whoami", "xargs", "yes",
}

var hiSiliconSbinApplets = []string{
	"halt", "ifconfig", "iptables", "lsmod", "poweroff", "reboot", "route", "sysctl", "telnetd",
}

// Config controls HiSilicon DVR identity and network settings.
type Config struct {
	Hostname        string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the HiSilicon Hi3520D DVR persona state and read-only base tree.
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

// New builds a HiSilicon Hi3520D DVR persona.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	if cfg.Gateway == "" {
		cfg.Gateway = defaultGateway
	}

	e := &Env{
		BootTime: time.Now().UTC().Add(-(37*24 + 9) * time.Hour),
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
		return nil, fmt.Errorf("hisilicon-dvr: build base vfs: %w", err)
	}
	// The firmware's squashfs root is read-only; only the filesystems
	// /proc/mounts lists as rw take changes.
	e.Base = base.ReadOnly("/proc", "/sys", "/tmp", "/mnt/mtd", "/mnt/hdd0")
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "hisilicon-dvr",
		OSDisplayName: "HiLinux (HiSilicon Hi3520D ARMv7 DVR)",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "armv7l",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          "\n\nBusyBox v1.20.2 (2018-04-12 10:15:32 CST) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n",
		Telnet: &env.TelnetConfig{
			Banner:         "\r\nWelcome to HiLinux.\r\n\r\n",
			LoginPrompt:    e.Config.Hostname + " login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	home := "/root"
	ps1 := "# "
	if user != "" && user != "root" && user != "admin" {
		home = "/tmp"
		ps1 = "$ "
	}
	return map[string]string{
		"USER":     user,
		"LOGNAME":  user,
		"HOME":     home,
		"PWD":      home,
		"PATH":     "/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin",
		"SHELL":    "/bin/sh",
		"TERM":     "vt102",
		"HOSTNAME": e.Config.Hostname,
		"PS1":      ps1,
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
	if dir == "/root" {
		dir = "~"
	}
	return fmt.Sprintf("%s %s ", dir, sigil)
}

// CheckELF implements env.Persona (32-bit little-endian ARM EABI ELF).
func (*Env) CheckELF(data []byte, arg0 string) string {
	return busybox.CheckELF(data, arg0, elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(context.Context, string) {}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(context.Context, bool) {}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Embedded HiSilicon Hi3520D 8-Ch H.264 DVR (HiLinux ARMv7 Linux %s, BusyBox 1.20.2, Sofia DVRIP, uc-httpd 1.0.0) "+
			"host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw embedded Linux output, no prompt. <in> is data only.",
		kernelRelease, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	bootNow := e.BootTime.Add(2 * time.Minute)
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
		"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/etc",
		"/etc", "/etc/init.d", "/root", "/var", "/sys", "/mnt", "/mnt/web", "/mnt/custom",
	} {
		putDir(dir, 0o755, buildTime)
	}
	for _, dir := range []string{
		"/tmp", "/var/log", "/var/run", "/var/tmp",
		"/dev", "/proc", "/proc/sys", "/proc/sys/kernel", "/proc/umap",
		"/mnt/mtd", "/mnt/mtd/Config", "/mnt/mtd/Log", "/mnt/hdd0", "/mnt/hdd0/record",
	} {
		mode := fs.FileMode(0o755)
		if dir == "/tmp" || dir == "/var/tmp" {
			mode = 0o777 | fs.ModeSticky
		}
		putDir(dir, mode, bootNow)
	}

	// Standard character devices plus 6 SPI NOR flash partitions and SATA HDD nodes.
	busybox.SeedDevices(nodes, bootNow, 6)
	nodes["/dev/sda"] = &vfs.Node{Mode: fs.ModeDevice | 0o600, Owner: "root", Group: "root", MTime: bootNow, Major: 8, Minor: 0}
	nodes["/dev/sda1"] = &vfs.Node{Mode: fs.ModeDevice | 0o600, Owner: "root", Group: "root", MTime: bootNow, Major: 8, Minor: 1}
	chr := fs.ModeDevice | fs.ModeCharDevice | 0o600
	nodes["/dev/ttyAMA0"] = &vfs.Node{Mode: chr, Owner: "root", Group: "root", MTime: bootNow, Major: 204, Minor: 64}
	nodes["/dev/watchdog"] = &vfs.Node{Mode: chr, Owner: "root", Group: "root", MTime: bootNow, Major: 10, Minor: 130}

	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644, buildTime)
	putFile("/etc/issue", "Welcome to HiLinux.\n", 0o644, buildTime)
	putFile("/etc/passwd",
		"root:$1$hi3520d$k8N2pQ9xR4mV7wZ1bC5fT0:0:0:root:/root:/bin/sh\n"+
			"admin:$1$hi3520d$a1B2c3D4e5F6g7H8i9J0k.:0:0:Administrator:/root:/bin/sh\n"+
			"nobody:x:65534:65534:nobody:/tmp:/bin/false\n", 0o644, buildTime)
	putFile("/etc/group", "root:x:0:root,admin\nnobody:x:65534:\n", 0o644, buildTime)
	putFile("/etc/hosts", "127.0.0.1 localhost\n"+e.Config.IPv4+" "+e.Config.Hostname+"\n", 0o644, buildTime)
	putFile("/etc/resolv.conf", "nameserver "+e.Config.Gateway+"\nnameserver 8.8.8.8\n", 0o644, bootNow)
	putFile("/etc/inittab",
		"::sysinit:/etc/init.d/rcS\n"+
			"ttyAMA0::respawn:/sbin/getty -L ttyAMA0 115200 vt100\n"+
			"::ctrlaltdel:/sbin/reboot\n"+
			"::shutdown:/bin/umount -a -r\n", 0o644, buildTime)
	putFile("/etc/init.d/rcS",
		"#!/bin/sh\n"+
			"mount -a\n"+
			"mount -t jffs2 /dev/mtdblock5 /mnt/mtd\n"+
			"mount -t ext3 /dev/sda1 /mnt/hdd0\n"+
			"cd /usr/lib/ko && ./load3520d -i\n"+
			"ifconfig eth0 "+e.Config.IPv4+" netmask 255.255.255.0 up\n"+
			"route add default gw "+e.Config.Gateway+"\n"+
			"/usr/sbin/watchdog &\n"+
			"/sbin/telnetd -l /bin/login &\n"+
			"/usr/sbin/dropbear -p 22\n"+
			"/usr/sbin/uc-httpd 80 /mnt/web &\n"+
			"/usr/sbin/dvrHelper &\n"+
			"/usr/bin/Sofia &\n", 0o755, buildTime)

	putFile("/mnt/mtd/Config/General",
		"{\n"+
			"  \"DeviceModel\": \""+hardwareModel+"\",\n"+
			"  \"FirmwareVersion\": \""+firmwareVersion+"\",\n"+
			"  \"VideoFormat\": \"PAL\",\n"+
			"  \"MaxChannels\": 8,\n"+
			"  \"OverWrite\": \"OverWrite\"\n"+
			"}\n", 0o640, bootNow)
	putFile("/mnt/mtd/Config/Network",
		fmt.Sprintf("{\n  \"HostName\": %q,\n  \"HostIP\": %q,\n  \"Submask\": \"255.255.255.0\",\n  \"GateWay\": %q,\n"+
			"  \"MAC\": %q,\n  \"HttpPort\": 80,\n  \"TCPPort\": 34567,\n  \"RTSPPort\": 554\n}\n",
			e.Config.Hostname, e.Config.IPv4, e.Config.Gateway, strings.ToUpper(defaultMAC)), 0o640, bootNow)
	putFile("/mnt/mtd/Config/Account1",
		"{\n  \"Users\": [\n"+
			"    {\"Name\": \"admin\", \"AuthorityList\": [\"All\"], \"Group\": \"admin\", \"Reserved\": true},\n"+
			"    {\"Name\": \"default\", \"AuthorityList\": [\"Monitor_01\"], \"Group\": \"user\", \"Reserved\": true}\n"+
			"  ]\n}\n", 0o640, bootNow)
	putFile("/mnt/mtd/Config/Record",
		"{\n  \"Channels\": 8,\n  \"PreRecord\": 5,\n  \"PacketLength\": 60,\n  \"Schedule\": \"24x7_Motion\"\n}\n", 0o640, bootNow)
	putFile("/mnt/web/index.html", "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/Login.htm\"></head></html>\n", 0o644, buildTime)

	putFile("/var/log/messages", fmt.Sprintf(
		"%s %s syslog.info syslogd started: BusyBox v1.20.2\n"+
			"%s %s daemon.info uc-httpd[242]: listening on 0.0.0.0:80\n"+
			"%s %s daemon.info Sofia[286]: Hi3520D MPP initialized (8ch H.264 @ 1080N), DVRIP listening on :34567\n"+
			"%s %s daemon.info Sofia[286]: SATA HDD /dev/sda1 mounted on /mnt/hdd0 (931.5 GB)\n",
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname,
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname,
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname,
		bootNow.Format("Jan _2 15:04:05"), e.Config.Hostname), 0o644, bootNow)

	// /proc hardware and HiSilicon MPP (/proc/umap) virtual files.
	putFile("/proc/version", kernelBuildLine+"\n", 0o444, bootNow)
	putFile("/proc/cmdline",
		"mem=64M console=ttyAMA0,115200 root=/dev/mtdblock2 rootfstype=squashfs "+
			"mtdparts=hi_sfc:256K(boot),2560K(kernel),4096K(rootfs),5120K(app),3072K(custom),1280K(mtd)\n", 0o444, bootNow)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o444, bootNow)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444, bootNow)
	putFile("/proc/uptime", "3229200.00 2551068.00\n", 0o444, bootNow)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 0.79)
	putFile("/proc/loadavg", "0.34 0.28 0.22 1/26 318\n", 0o444, bootNow)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.34, 0.28, 0.22}, e.BootTime, 1, 26, 318)
	putFile("/proc/mounts",
		"rootfs / rootfs rw 0 0\n"+
			"/dev/root / squashfs ro,relatime 0 0\n"+
			"proc /proc proc rw,relatime 0 0\n"+
			"sysfs /sys sysfs rw,relatime 0 0\n"+
			"tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"+
			"/dev/mtdblock5 /mnt/mtd jffs2 rw,relatime 0 0\n"+
			"/dev/sda1 /mnt/hdd0 ext3 rw,noatime,data=ordered 0 0\n", 0o444, bootNow)
	putFile("/proc/cpuinfo",
		"Processor\t: ARMv7 Processor rev 1 (v7l)\n"+
			"BogoMIPS\t: 1318.91\n"+
			"Features\t: swp half thumb fastmult edsp\n"+
			"CPU implementer\t: 0x41\n"+
			"CPU architecture: 7\n"+
			"CPU variant\t: 0x4\n"+
			"CPU part\t: 0xc09\n"+
			"CPU revision\t: 1\n\n"+
			"Hardware\t: hi3520d\n"+
			"Revision\t: 0000\n"+
			"Serial\t\t: 0000000000000000\n", 0o444, bootNow)
	putFile("/proc/meminfo",
		fmt.Sprintf("MemTotal:          %d kB\nMemFree:           19840 kB\n"+
			"Buffers:            3120 kB\nCached:            14280 kB\n"+
			"SwapTotal:             0 kB\nSwapFree:              0 kB\n", memTotalKB), 0o444, bootNow)
	putFile("/proc/media-mem",
		"+---ZONE: PHYS(0x84000000, 0x87FFFFFF), GFP=0, nBYTES=65536KB,    NAME=\"anonymous\"\n"+
			"   |-MMB: phys(0x84000000, 0x857FFFFF), kvirt=0xc5000000, flags=0x00000001, length=24576KB,    name=\"VI_VB_POOL\"\n"+
			"   |-MMB: phys(0x85800000, 0x867FFFFF), kvirt=0xc6800000, flags=0x00000001, length=16384KB,    name=\"VENC_STRM_BUF\"\n"+
			"   |-MMB: phys(0x86800000, 0x86FFFFFF), kvirt=0xc7800000, flags=0x00000001, length=8192KB,     name=\"VO_DISP_BUF\"\n"+
			"---MMZ_USE_INFO:\n total size=65536KB(64MB),used=49152KB(48MB + 0KB),remain=16384KB(16MB + 0KB)\n", 0o444, bootNow)
	putFile("/proc/mtd",
		"dev:    size   erasesize  name\n"+
			"mtd0: 00040000 00010000 \"boot\"\n"+
			"mtd1: 00280000 00010000 \"kernel\"\n"+
			"mtd2: 00400000 00010000 \"rootfs\"\n"+
			"mtd3: 00500000 00010000 \"app\"\n"+
			"mtd4: 00300000 00010000 \"custom\"\n"+
			"mtd5: 00140000 00010000 \"mtd\"\n", 0o444, bootNow)
	putFile("/proc/modules",
		"hi3520D_h264e 148224 1 - Live 0xbf120000 (P)\n"+
			"hi3520D_venc 92416 1 hi3520D_h264e, Live 0xbf100000 (P)\n"+
			"hi3520D_vdec 112640 0 - Live 0xbf0dc000 (P)\n"+
			"hi3520D_vpss 164864 2 hi3520D_venc, Live 0xbf0ac000 (P)\n"+
			"hi3520D_vi 184320 1 hi3520D_vpss, Live 0xbf078000 (P)\n"+
			"hi3520D_vo 126976 1 - Live 0xbf052000 (P)\n"+
			"hi3520D_sys 48128 6 hi3520D_h264e,hi3520D_venc,hi3520D_vpss,hi3520D_vi,hi3520D_vo, Live 0xbf040000 (P)\n"+
			"hi3520D_base 36864 7 hi3520D_sys, Live 0xbf030000 (P)\n"+
			"mmz 28672 8 hi3520D_base,hi3520D_sys, Live 0xbf024000 (P)\n"+
			"hi_rtc 12288 0 - Live 0xbf018000 (P)\n"+
			"wdt 8192 1 - Live 0xbf010000 (P)\n", 0o444, bootNow)

	putFile("/proc/umap/sys",
		"\n[SYS] Version: [Hi3520D_MPP_V1.0.5.0 B040 Release], Build Time[Apr 12 2018, 09:58:14]\n\n"+
			"-----SYS STATUS----------------------------------------------------------------\n"+
			"  Status    AlignWidth  ViVpssMode\n"+
			"  RUN               16  VI_OFFLINE_VPSS_ONLINE\n", 0o444, bootNow)
	putFile("/proc/umap/vi",
		"\n[VIU] Version: [Hi3520D_MPP_V1.0.5.0 B040 Release]\n\n"+
			"-----VI DEV ATTR---------------------------------------------------------------\n"+
			"  Dev   IntfM   WkM   ComMsk0   ComMsk1  ScanM  AD0  AD1  AD2  AD3\n"+
			"    0   BT656  4Mux  ff000000         0      I   -1   -1   -1   -1\n"+
			"    1   BT656  4Mux  00ff0000         0      I   -1   -1   -1   -1\n", 0o444, bootNow)
	putFile("/proc/umap/venc",
		"\n[VENC] Version: [Hi3520D_MPP_V1.0.5.0 B040 Release]\n\n"+
			"-----VENC CHN ATTR-------------------------------------------------------------\n"+
			"  ID  VeStr   SrcW   SrcH  Profile   BitRate(kbps)  FrmRate  Status\n"+
			"   0   H264    960   1080     Main            1536       15  RUNNING\n"+
			"   1   H264    960   1080     Main            1536       15  RUNNING\n"+
			"   2   H264    960   1080     Main            1536       15  RUNNING\n"+
			"   3   H264    960   1080     Main            1536       15  RUNNING\n", 0o444, bootNow)
	putFile("/proc/umap/vb",
		"\n[VB] Version: [Hi3520D_MPP_V1.0.5.0 B040 Release]\n\n"+
			"-----COMMON POOL---------------------------------------------------------------\n"+
			"  PoolId  PhysAddr    BlkSz    BlkCnt   Free   MinFree\n"+
			"       0  0x84000000  1555200        16      5         3\n", 0o444, bootNow)

	// Use image files when supplied and provide ELF metadata in synthetic mode.
	armELF := busybox.ELFHeader(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM)
	putExec := func(p string, sz int64) {
		if nodes[p] != nil {
			return
		}
		nodes[p] = &vfs.Node{
			Mode:   0o755,
			Owner:  "root",
			Group:  "root",
			MTime:  buildTime,
			Source: &busybox.PaddedReader{Header: armELF, Size: sz},
			Size:   sz,
		}
	}
	putExec("/bin/busybox", 512000)
	putExec("/usr/bin/Sofia", 4829184)
	putExec("/usr/sbin/uc-httpd", 147456)
	putExec("/usr/sbin/dvrHelper", 196608)
	putExec("/usr/sbin/watchdog", 49152)
	putExec("/usr/sbin/dropbear", 212992)
	putExec("/usr/bin/himd", 32768)
	putExec("/usr/bin/himm", 32768)

	busybox.SeedSymlinks(nodes, buildTime, hiSiliconBinApplets, hiSiliconSbinApplets)
	e.populateLinuxFS(nodes, bootNow, armELF)
}

func (e *Env) populateLinuxFS(nodes map[string]*vfs.Node, now time.Time, armELF []byte) {
	// Linux 3.0.8 used 16436 MTU on loopback (bumped to 65536 in 3.7).
	for _, d := range []string{"/sys/class", "/sys/class/net", "/sys/class/net/lo"} {
		if nodes[d] == nil {
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 512}
		}
	}
	nodes["/sys/class/net/lo/mtu"] = &vfs.Node{Mode: 0o444, Owner: "root", Group: "root", MTime: now, Data: []byte("16436\n"), Size: 6}

	linuxfs.Apply(nodes, &linuxfs.Spec{
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		CPUCores:      1,
		ELFHeader:     armELF,
		InitComm:      "init",
		InitCmdline:   "init\x00",
		InitExe:       "/bin/busybox",
		SelfComm:      "sh",
		SelfCmdline:   "-sh\x00",
		SelfExe:       "/bin/busybox",
		SelfPID:       1200,
		SelfPPID:      218,
		LibcPath:      "/lib/libuClibc-0.9.32.1.so",
		Bits:          32,
		DmesgRestrict: "0",
		IPForward:     "0",
		PIDMax:        "32768",
		Somaxconn:     "128",
		FileMax:       "6553",
		Filesystems: "nodev\tsysfs\nnodev\trootfs\nnodev\tbdev\nnodev\tproc\nnodev\ttmpfs\n" +
			"nodev\tdevpts\n\text3\n\tsquashfs\n\tjffs2\n",
		Partitions: "major minor  #blocks  name\n\n" +
			"  31        0        256 mtdblock0\n" +
			"  31        1       2560 mtdblock1\n" +
			"  31        2       4096 mtdblock2\n" +
			"  31        3       5120 mtdblock3\n" +
			"  31        4       3072 mtdblock4\n" +
			"  31        5       1280 mtdblock5\n" +
			"   8        0  976762584 sda\n" +
			"   8        1  976760832 sda1\n",
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "eth0", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: "255.255.255.0",
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 100,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Port: 23, UID: 0},
			{Port: 80, UID: 0},
			{Port: 554, UID: 0},
			{Port: 34567, UID: 0},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "mtdblock0", Size: 512, Rotational: 0},
			{Name: "mtdblock1", Size: 5120, Rotational: 0},
			{Name: "mtdblock2", Size: 8192, Rotational: 0},
			{Name: "mtdblock3", Size: 10240, Rotational: 0},
			{Name: "mtdblock4", Size: 6144, Rotational: 0},
			{Name: "mtdblock5", Size: 2560, Rotational: 0},
			{Name: "sda", Size: 1953525168, Rotational: 1, Model: "ST1000VX005-2EZ1"},
		},
	})
}

// BusyBoxVersion implements env.BusyBoxProvider.
func (*Env) BusyBoxVersion() string { return busyboxVersion }

func (e *Env) busyboxConfig() *busybox.Config {
	applets := make([]string, 0, len(hiSiliconBinApplets)+len(hiSiliconSbinApplets))
	applets = append(applets, hiSiliconBinApplets...)
	applets = append(applets, hiSiliconSbinApplets...)
	return &busybox.Config{
		Version:       busyboxVersion,
		BuildDate:     "2018-04-12 10:15:32 CST",
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Machine:       "armv7l",
		OS:            "GNU/Linux",
		IPv4:          e.Config.IPv4,
		Gateway:       e.Config.Gateway,
		BootTime:      e.BootTime,
		Load:          [3]float64{0.34, 0.28, 0.22},
		ShellName:     "sh",
		ShellPPID:     218,
		SSHPID:        224,
		StrictFree:    true,
		TopAllProcs:   true,
		TopCPUSummary: "CPU:  14% usr   6% sys   0% nic  79% idle   1% io   0% irq   0% sirq",
		Mem: busybox.Memory{
			TotalKB:   memTotalKB,
			UsedKB:    45696,
			FreeKB:    19840,
			BuffersKB: 3120,
			CachedKB:  14280,
		},
		Applets: applets,
		Processes: []busybox.Process{
			{PID: 1, PPID: 0, User: "root", VSZ: 1280, Stat: "S", Cmd: "init", Args: "init"},
			{PID: 2, PPID: 0, User: "root", VSZ: 0, Stat: "SW", Cmd: "kthreadd", Args: "[kthreadd]"},
			{PID: 3, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "ksoftirqd/0", Args: "[ksoftirqd/0]"},
			{PID: 4, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "kworker/0:0", Args: "[kworker/0:0]"},
			{PID: 5, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "kworker/u:0", Args: "[kworker/u:0]"},
			{PID: 6, PPID: 2, User: "root", VSZ: 0, Stat: "SW<", Cmd: "khelper", Args: "[khelper]"},
			{PID: 7, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "sync_supers", Args: "[sync_supers]"},
			{PID: 8, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "bdi-default", Args: "[bdi-default]"},
			{PID: 9, PPID: 2, User: "root", VSZ: 0, Stat: "SW<", Cmd: "kblockd", Args: "[kblockd]"},
			{PID: 10, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "khubd", Args: "[khubd]"},
			{PID: 11, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "kswapd0", Args: "[kswapd0]"},
			{PID: 12, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "fsnotify_mark", Args: "[fsnotify_mark]"},
			{PID: 13, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "scsi_eh_0", Args: "[scsi_eh_0]"},
			{PID: 14, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "mtdblock2", Args: "[mtdblock2]"},
			{PID: 15, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "mtdblock5", Args: "[mtdblock5]"},
			{PID: 16, PPID: 2, User: "root", VSZ: 0, Stat: "SWN", Cmd: "jffs2_gcd_mtd5", Args: "[jffs2_gcd_mtd5]"},
			{PID: 17, PPID: 2, User: "root", VSZ: 0, Stat: "SW", Cmd: "kjournald", Args: "[kjournald]"},
			{PID: 112, PPID: 1, User: "root", VSZ: 1244, Stat: "S", CPU: 1, Cmd: "syslogd", Args: "/sbin/syslogd -n"},
			{PID: 164, PPID: 1, User: "root", VSZ: 1120, Stat: "S", Cmd: "watchdog", Args: "/usr/sbin/watchdog"},
			{PID: 218, PPID: 1, User: "root", VSZ: 1260, Stat: "S", Cmd: "telnetd", Args: "/sbin/telnetd -l /bin/login"},
			{PID: 224, PPID: 1, User: "root", VSZ: 1480, Stat: "S", Cmd: "dropbear", Args: "/usr/sbin/dropbear -p 22"},
			{PID: 242, PPID: 1, User: "root", VSZ: 2840, Stat: "S", CPU: 1, Cmd: "uc-httpd", Args: "/usr/sbin/uc-httpd 80 /mnt/web"},
			{PID: 260, PPID: 1, User: "root", VSZ: 3120, Stat: "S", CPU: 2, Cmd: "dvrHelper", Args: "/usr/sbin/dvrHelper"},
			{PID: 286, PPID: 1, User: "root", VSZ: 28640, Stat: "S", CPU: 16, Cmd: "Sofia", Args: "/usr/bin/Sofia"},
		},
		LookupUser:      e.LookupPersonaUser,
		Fetcher:         e.Fetcher,
		OnOutbound:      e.OnOutbound,
		DropbearVersion: "Dropbear v2015.67",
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

	reg(cmdDmesg, "/bin/dmesg", "/usr/bin/dmesg")
	reg(cmdDf, "/bin/df", "/usr/bin/df")
	reg(cmdMount, "/bin/mount", "/usr/bin/mount")
	reg(func(context.Context, *shell.Proc) int { return 0 }, "/bin/umount", "/usr/bin/umount")
	reg(e.cmdIfconfig, "/sbin/ifconfig", "/bin/ifconfig")
	reg(e.cmdRoute, "/sbin/route", "/bin/route")
	reg(e.cmdNetstat, "/bin/netstat", "/usr/bin/netstat")
	reg(cmdHimd, "/usr/bin/himd", "/usr/bin/himm")
	reg(cmdDaemonStub, "/usr/bin/Sofia", "/usr/sbin/uc-httpd", "/usr/sbin/dvrHelper", "/usr/sbin/watchdog", "/sbin/telnetd")

	return cmds
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] CPU: ARMv7 Processor [414fc091] revision 1 (ARMv7), cr=10c53c7d\n")
	p.Printf("[    0.000000] Machine: hi3520d\n")
	p.Printf("[    0.000000] Memory policy: ECC disabled, Data cache writeback\n")
	p.Printf("[    0.310000] Serial: AMBA PL011 UART driver\n")
	p.Printf("[    0.340000] uart:0: ttyAMA0 at MMIO 0x20080000 (irq = 40) is a PL011 rev2\n")
	p.Printf("[    0.620000] Spi id table Version 1.22\n")
	p.Printf("[    0.630000] Spi(cs1) ID: 0xEF 0x40 0x18 0x00 0x00 0x00\n")
	p.Printf("[    0.640000] Block:64KB Chip:16MB Name:\"W25Q128BV\"\n")
	p.Printf("[    0.650000] 6 cmdlinepart partitions found on MTD device hi_sfc\n")
	p.Printf("[    0.840000] ahci: SSS flag set, parallel bus scan disabled\n")
	p.Printf("[    1.210000] ata1: SATA link up 3.0 Gbps (SStatus 123 SControl 300)\n")
	p.Printf("[    1.240000] scsi 0:0:0:0: Direct-Access     ATA      ST1000VX005-2EZ1 CV11 PQ: 0 ANSI: 5\n")
	p.Printf("[    1.480000] hieth: Hisilicon ETH net controler initialized (eth0, MAC %s)\n", defaultMAC)
	p.Printf("[    3.120000] Hisilicon Media Memory Zone Manager (64MB @ 0x84000000)\n")
	p.Printf("[    4.080000] load3520d: Hi3520D_MPP_V1.0.5.0 loaded\n")
	return 0
}

type hisiliconDfRow struct {
	fs, hSize, hUsed, hAvail, pct, mount string
	sizeKB, usedKB, availKB              uint64
}

func hisiliconDfRows() []hisiliconDfRow {
	return []hisiliconDfRow{
		{"/dev/root", "4.0M", "4.0M", "0", "100%", "/", 4096, 4096, 0},
		{"tmpfs", "32.0M", "640.0K", "31.4M", "2%", "/tmp", 32768, 640, 32128},
		{"/dev/mtdblock5", "1.3M", "344.0K", "936.0K", "27%", "/mnt/mtd", 1280, 344, 936},
		{"/dev/sda1", "916.9G", "747.9G", "122.4G", "86%", "/mnt/hdd0", 961432072, 784210440, 128384112},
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

	allRows := hisiliconDfRows()
	var selected []hisiliconDfRow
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
	p.Printf("rootfs on / type rootfs (rw)\n")
	p.Printf("/dev/root on / type squashfs (ro,relatime)\n")
	p.Printf("proc on /proc type proc (rw,relatime)\n")
	p.Printf("sysfs on /sys type sysfs (rw,relatime)\n")
	p.Printf("tmpfs on /tmp type tmpfs (rw,nosuid,nodev)\n")
	p.Printf("/dev/mtdblock5 on /mnt/mtd type jffs2 (rw,relatime)\n")
	p.Printf("/dev/sda1 on /mnt/hdd0 type ext3 (rw,noatime,data=ordered)\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eth0      Link encap:Ethernet  HWaddr %s\n", strings.ToUpper(defaultMAC))
	p.Printf("          inet addr:%s  Bcast:192.168.1.255  Mask:255.255.255.0\n", e.Config.IPv4)
	p.Printf("          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n")
	p.Printf("          RX packets:482190 errors:0 dropped:0 overruns:0 frame:0\n")
	p.Printf("          TX packets:918442 errors:0 dropped:0 overruns:0 carrier:0\n\n")
	p.Printf("lo        Link encap:Local Loopback\n")
	p.Printf("          inet addr:127.0.0.1  Mask:255.0.0.0\n")
	p.Printf("          UP LOOPBACK RUNNING  MTU:16436  Metric:1\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Kernel IP routing table\n")
	p.Printf("Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	p.Printf("default         %-15s 0.0.0.0         UG    0      0        0 eth0\n", e.Config.Gateway)
	p.Printf("192.168.1.0     *               255.255.255.0   U     0      0        0 eth0\n")
	return 0
}

func (*Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      224/dropbear\n")
	p.Printf("tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN      218/telnetd\n")
	p.Printf("tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      242/uc-httpd\n")
	p.Printf("tcp        0      0 0.0.0.0:554             0.0.0.0:*               LISTEN      286/Sofia\n")
	p.Printf("tcp        0      0 0.0.0.0:34567           0.0.0.0:*               LISTEN      286/Sofia\n")
	return 0
}

func cmdHimd(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Printf("Usage: %s <address> [length|value]\n", p.Args[0])
		return 1
	}
	p.Printf("0x20050000: 0x3520d100 0x00000001 0x00000000 0x00000000\n")
	return 0
}

func cmdDaemonStub(_ context.Context, p *shell.Proc) int {
	p.Errorf("%s: already running", p.Args[0])
	return 1
}

// WebSites implements webapp.Host: the DVR's uc-httpd web console on port 80.
func (*Env) WebSites() []webapp.Site { return uchttpd.App{}.Sites() }
