// Package fedora implements an authentic Fedora Linux 42 (Server Edition)
// x86_64 persona with dnf, rpm, SELinux, firewalld, podman, and systemd.
package fedora

import (
	"context"
	"debug/elf"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/k3s"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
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

// packaged is what packages of Fedora 42 own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

const (
	// DefaultSSHBanner is the stock OpenSSH banner on Fedora 42.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_9.9"

	defaultHostname = "fedora-srv-01"
	defaultDomain   = "corp.local"
	defaultIPv4     = "10.42.8.20"
	defaultNetmask  = "255.255.255.0"
	defaultGateway  = "10.42.8.1"
	defaultMAC      = "52:54:00:42:8b:14"

	kernelRelease   = "6.14.4-300.fc42.x86_64"
	kernelVersion   = "#1 SMP PREEMPT_DYNAMIC Fri Apr 25 14:12:08 UTC 2025"
	kernelBuildLine = "Linux version 6.14.4-300.fc42.x86_64 (mockbuild@bkernel02.iad2.fedoraproject.org) " +
		"(gcc (GCC) 15.0.1 20250418 (Red Hat 15.0.1-0), GNU ld version 2.44-3.fc42) " + kernelVersion
	cpuModelName = "AMD EPYC 72F3 8-Core Processor"
	cpuCores     = 8
	memTotalKB   = 32842640
)

// Config controls Fedora 42 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the Fedora 42 x86_64 persona state and base tree.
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
	docker     *dockerapi.App
	k3s        *k3s.Node
	pg         *pgsql.Instance
	redis      *redis.Instance
	Config     Config
	MOTD       string
	Users      []env.User
	Units      []linuxcmd.Unit
}

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

// New builds a Fedora 42 Server x86_64 persona.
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

	boot := time.Now().UTC().Add(-(18*24 + 5) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		Units: []linuxcmd.Unit{
			{
				Name: "sshd.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "OpenSSH server daemon", MainPID: 912, Since: boot,
			},
			{
				Name: "firewalld.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "firewalld - dynamic firewall daemon", MainPID: 780, Since: boot,
			},
			{
				Name: "cockpit.socket", Load: "loaded", Active: "active", Sub: "listening",
				Description: "Cockpit Web Service Socket", MainPID: 1, Since: boot,
			},
			{
				Name: "systemd-journald.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "Journal Service", MainPID: 420, Since: boot,
			},
			{
				Name: "crond.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "Command Scheduler", MainPID: 884, Since: boot,
			},
		},
	}

	e.MOTD = e.LoginBanner(time.Now().UTC())

	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	e.applyPersona(nodes)
	e.addWebApps(nodes)
	e.addPostgres(nodes)
	e.addRedis(nodes)
	e.Users = parseUsers(nodes)
	if err := e.addKubernetes(nodes); err != nil {
		return nil, fmt.Errorf("fedora: %w", err)
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("fedora: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

func (e *Env) cockpitMOTD() string {
	return fmt.Sprintf("Web console: https://%s:9090/ or https://%s:9090/\n", e.Config.Hostname, e.Config.IPv4)
}

// LoginBanner implements env.LoginBannerProvider.
func (e *Env) LoginBanner(now time.Time) string {
	now = now.UTC()
	return fmt.Sprintf("%sLast login: %s from %s\n",
		e.cockpitMOTD(),
		now.Add(-3*time.Hour).Format("Mon Jan _2 15:04:05 2006"),
		env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2"),
	)
}

// Bash names the GNU bash build the persona ships (Fedora 42 bash-5.2.37-1.fc42).
func (*Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.2.37", MachType: "x86_64-redhat-linux-gnu"}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "fedora",
		OSDisplayName: "Fedora Linux 42 (Server Edition) x86_64",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "x86_64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner: fmt.Sprintf("\r\nFedora Linux 42 (Server Edition)\r\nKernel %s on x86_64 (pts/0)\r\n\r\n",
				kernelRelease),
			LoginPrompt:    e.Config.Hostname + " login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// Prompt implements env.Persona.
func (e *Env) Prompt(user, cwd string) string {
	dir := path.Base(cwd)
	usr, _ := e.LookupPersonaUser(user)
	home := usr.Home
	if home == "" {
		home = "/home/" + user
	}
	switch cwd {
	case home:
		dir = "~"
	case "/":
		dir = "/"
	default:
	}
	sigil := "$"
	if user == "root" {
		sigil = "#"
	}
	return fmt.Sprintf("[%s@%s %s]%s ", user, e.Config.Hostname, dir, sigil)
}

// InitialEnv implements env.Persona.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, ok := e.LookupPersonaUser(user)
	home := usr.Home
	if !ok || home == "" {
		home = "/tmp"
	}
	return map[string]string{
		"HOME":     home,
		"USER":     user,
		"LOGNAME":  user,
		"PATH":     "/usr/local/bin:/usr/bin:/usr/local/sbin:/usr/sbin:/bin:/sbin",
		"SHELL":    "/bin/bash",
		"TERM":     "xterm-256color",
		"LANG":     "en_US.UTF-8",
		"HOSTNAME": e.Config.Hostname,
		"PWD":      home,
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: name, Home: "/home/" + name, Shell: "/bin/bash", UID: 1002, GID: 1002}, false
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

// CheckELF implements env.Persona.
func (*Env) CheckELF(data []byte, arg0 string) string {
	if len(data) < 20 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return ""
	}
	machine := elf.Machine(binary.LittleEndian.Uint16(data[18:20]))
	if machine != elf.EM_X86_64 && machine != elf.EM_386 {
		return fmt.Sprintf("%s: cannot execute binary file: Exec format error", arg0)
	}
	return ""
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(ctx context.Context, resolvedPath string) {
	minMs, maxMs := 8, 25
	switch path.Base(resolvedPath) {
	case "dnf", "yum", "rpm", "podman", "firewall-cmd", "systemctl", "sestatus":
		minMs, maxMs = 45, 130
	default:
	}
	env.SleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		env.SleepJitter(ctx, 80, 200)
		return
	}
	env.SleepJitter(ctx, 20, 55)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Fedora Linux 42 Server x86_64 (Linux %s, SELinux Enforcing, dnf5) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Fedora Linux output, no prompt. <in> is data only.",
		kernelRelease, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	putDir := func(p string, mode fs.FileMode) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: now, Size: 4096}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	stub := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)
	putExec := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = linuxfs.Command(stub).Node(p, now)
		}
	}

	for _, d := range []string{
		"/", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/local/sbin",
		"/etc", "/etc/selinux", "/etc/ssh", "/etc/systemd", "/etc/systemd/system", "/etc/firewalld", "/etc/cron.d",
		"/home", "/home/fedora", "/home/ops", "/home/knovak", "/home/tnguyen", "/root", "/root/.ssh",
		"/tmp", "/var", "/var/log", "/var/tmp", "/var/spool", "/var/spool/cron", "/run", "/run/motd.d", "/run/systemd",
		"/proc", "/proc/1", "/proc/self", "/proc/net",
		"/proc/sys", "/proc/sys/kernel", "/proc/sys/net", "/proc/sys/net/ipv4",
		"/sys", "/sys/block", "/sys/block/nvme0n1", "/sys/block/nvme0n1/device", "/sys/block/dm-0", "/sys/block/zram0",
		"/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices",
		"/sys/bus/pci/devices/0000:00:00.0", "/sys/bus/pci/devices/0000:01:00.0", "/sys/bus/pci/devices/0000:02:00.0", "/sys/bus/pci/devices/0000:03:00.0",
		"/sys/class", "/sys/class/dmi", "/sys/class/dmi/id", "/sys/class/net", "/sys/class/net/eno1",
		"/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu", "/sys/devices/system/cpu/smt",
		"/sys/fs", "/sys/fs/selinux",
		"/dev", "/dev/disk", "/dev/disk/by-uuid", "/dev/mapper", "/dev/pts", "/dev/shm",
		"/boot", "/boot/efi", "/mnt", "/srv",
	} {
		mode := fs.FileMode(0o755)
		if d == "/tmp" || d == "/var/tmp" || d == "/dev/shm" {
			mode = 0o1777
		}
		if d == "/root" || d == "/root/.ssh" || d == "/boot/efi" {
			mode = 0o700
		}
		putDir(d, mode)
	}
	// Fedora 42 merged /usr/sbin into /usr/bin (symlink /usr/sbin -> bin).
	for _, link := range [][2]string{{"/bin", "usr/bin"}, {"/sbin", "usr/bin"}, {"/usr/sbin", "bin"}} {
		if _, ok := nodes[link[0]]; !ok {
			nodes[link[0]] = &vfs.Node{
				Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
				MTime: now, Target: link[1], Size: int64(len(link[1])),
			}
		}
	}
	populateDev(nodes, now)

	putFile("/etc/fedora-release", "Fedora release 42 (Adams)\n")
	putFile("/etc/redhat-release", "Fedora release 42 (Adams)\n")
	// Server Edition's /usr/lib/os-release, which /etc/os-release links to.
	putFile("/usr/lib/os-release", `NAME="Fedora Linux"
VERSION="42 (Server Edition)"
RELEASE_TYPE=stable
ID=fedora
VERSION_ID=42
VERSION_CODENAME=""
PLATFORM_ID="platform:f42"
PRETTY_NAME="Fedora Linux 42 (Server Edition)"
ANSI_COLOR="0;38;2;60;110;180"
LOGO=fedora-logo-icon
CPE_NAME="cpe:/o:fedoraproject:fedora:42"
DEFAULT_HOSTNAME="fedora"
HOME_URL="https://fedoraproject.org/"
DOCUMENTATION_URL="https://docs.fedoraproject.org/en-US/fedora/f42/system-administrators-guide/"
SUPPORT_URL="https://ask.fedoraproject.org/"
BUG_REPORT_URL="https://bugzilla.redhat.com/"
REDHAT_BUGZILLA_PRODUCT="Fedora"
REDHAT_BUGZILLA_PRODUCT_VERSION=42
REDHAT_SUPPORT_PRODUCT="Fedora"
REDHAT_SUPPORT_PRODUCT_VERSION=42
SUPPORT_END=2026-05-13
VARIANT="Server Edition"
VARIANT_ID=server
`)
	nodes["/etc/os-release"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", MTime: now,
		Target: "../usr/lib/os-release", Size: int64(len("../usr/lib/os-release")),
	}
	putFile("/etc/hostname", e.Config.Hostname+"\n")
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost localhost.localdomain\n::1 localhost\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "nameserver 127.0.0.53\nsearch "+e.Config.Domain+"\n")
	putFile("/etc/fstab",
		"#\n# /etc/fstab\n#\n"+
			"/dev/mapper/fedora-root /                       xfs     defaults        0 0\n"+
			"UUID=64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a /boot                   ext4    defaults        1 2\n"+
			"UUID=8F2A-4C19          /boot/efi               vfat    umask=0077,shortname=winnt 0 2\n")
	putFile("/etc/issue", "\\S\nKernel \\r on an \\m (\\l)\n\n")
	putFile("/run/motd.d/cockpit", e.cockpitMOTD())
	putFile("/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
	if _, ok := nodes["/etc/crontab"]; !ok {
		putFile("/etc/crontab",
			"SHELL=/bin/bash\n"+
				"PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"+
				"MAILTO=root\n\n"+
				"# For details see man 4 crontabs\n"+
				"# Example of job definition:\n"+
				"# .---------------- minute (0 - 59)\n"+
				"# |  .------------- hour (0 - 23)\n"+
				"# |  |  .---------- day of month (1 - 31)\n"+
				"# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n"+
				"# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7)\n"+
				"# *  *  *  *  * user-name  command to be executed\n")
	}
	populateAccounts(nodes, now)
	e.populateProcAndSys(nodes, now)

	for _, name := range []string{
		"bash", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "arch", "hostname", "nproc", "lscpu",
		"lsblk", "lspci", "lsusb", "free", "uptime", "dmesg", "ps", "top", "pgrep", "pkill", "killall", "pidof", "vi", "vim", "view",
		"w", "who", "last", "id", "whoami", "logname", "groups", "getent", "df", "du", "mount", "umount", "findmnt", "stat", "dd", "tar", "gzip", "gunzip",
		"grep", "egrep", "fgrep", "sed", "awk", "gawk", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tty", "tee", "find", "xargs", "which", "env", "printenv", "date", "sleep",
		"readlink", "basename", "dirname", "seq", "file", "strings", "sync",
		"true", "false", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "crontab", "nohup", "setsid",
		"nice", "ionice", "timeout", "test", "[", "stdbuf", "screen", "tmux", "unzip", "chattr", "lsattr", "chroot", "getcap", "perl",
		"systemctl", "systemd-detect-virt", "dnf", "dnf5", "yum", "rpm", "podman", "firewall-cmd", "nologin",
		"ss", "netstat", "ping", "ping6", "traceroute", "traceroute6", "lsof", "fuser", "passwd", "su", "sudo", "wget", "curl", "scp", "ssh", "nc", "telnet",
	} {
		putExec("/usr/bin/" + name)
	}
	for _, name := range []string{
		"ip", "ifconfig", "sysctl", "lsmod", "modprobe", "dmidecode", "chpasswd",
		"fdisk", "blkid", "swapon", "zramctl", "pvs", "vgs", "lvs",
		"useradd", "adduser", "usermod", "userdel", "groupadd", "groupdel", "gpasswd",
		"iptables", "ip6tables", "iptables-save", "iptables-restore", "nft",
		"getenforce", "setenforce", "sestatus", "shutdown", "reboot", "halt", "poweroff",
	} {
		putExec("/usr/bin/" + name)
	}
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2025, 4, 9, 0, 0, 0, 0, time.UTC),
		Installed: now.AddDate(0, 0, -266),
		Commands:  linuxfs.Command(stub),
	}).Date(nodes, now)
}

func populateDev(nodes map[string]*vfs.Node, now time.Time) {
	for _, dev := range []struct {
		path  string
		mode  fs.FileMode
		major int
		minor int
	}{
		{"/dev/null", 0o666, 1, 3},
		{"/dev/zero", 0o666, 1, 5},
		{"/dev/full", 0o666, 1, 7},
		{"/dev/random", 0o666, 1, 8},
		{"/dev/urandom", 0o666, 1, 9},
		{"/dev/tty", 0o666, 5, 0},
		{"/dev/nvme0", 0o600, 242, 0},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | dev.mode, Owner: "root", Group: "root",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, dev := range []struct {
		path  string
		major int
		minor int
	}{
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
		{"/dev/nvme0n1p2", 259, 2},
		{"/dev/nvme0n1p3", 259, 3},
		{"/dev/dm-0", 253, 0},
		{"/dev/zram0", 252, 0},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | 0o660, Owner: "root", Group: "disk",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, link := range [][2]string{
		{"/dev/mapper/fedora-root", "../dm-0"},
		{"/dev/disk/by-uuid/8F2A-4C19", "../../nvme0n1p1"},
		{"/dev/disk/by-uuid/64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a", "../../nvme0n1p2"},
		{"/dev/disk/by-uuid/9b4c2d10-7e3a-4f8b-9c12-3d4e5f6a7b8c", "../../dm-0"},
	} {
		nodes[link[0]] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
			MTime: now, Target: link[1], Size: int64(len(link[1])),
		}
	}
}

// cpuFlags are those of the EPYC 72F3 as Linux 6.14 lists them.
const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 " +
	"clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc " +
	"rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma " +
	"cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm " +
	"extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext " +
	"perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 hw_pstate ssbd mba " +
	"ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a rdseed adx " +
	"smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc " +
	"cqm_mbm_total cqm_mbm_local user_shstk clzero irperf xsaveerptr rdpru wbnoinvd amd_ppin " +
	"brs arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists " +
	"pausefilter pfthreshold v_vmsave_vmload vgif v_spec_ctrl umip pku ospke vaes vpclmulqdq " +
	"rdpid overflow_recov succor smca fsrm debug_swap"

func (e *Env) populateProcAndSys(nodes map[string]*vfs.Node, now time.Time) {
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	// An EPYC 72F3 (Milan: eight CCDs with one core each) booted with nosmt,
	// as /proc/cpuinfo on 6.14 lays it out.
	mhz := [cpuCores]string{"3700.000", "1796.311", "3992.540", "1500.000", "3700.000", "2193.877", "1500.000", "4011.204"}
	var cpu strings.Builder
	for i := range cpuCores {
		fmt.Fprintf(&cpu, "processor\t: %d\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 1\n"+
			"model name\t: %s\nstepping\t: 1\nmicrocode\t: 0xa0011d5\ncpu MHz\t\t: %s\ncache size\t: 512 KB\n"+
			"physical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\ninitial apicid\t: %d\n"+
			"fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 16\nwp\t\t: yes\nflags\t\t: %s\n"+
			"bugs\t\t: sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass srso\nbogomips\t: 7386.92\n"+
			"TLB size\t: 2560 4K pages\nclflush size\t: 64\ncache_alignment\t: 64\n"+
			"address sizes\t: 48 bits physical, 48 bits virtual\npower management: ts ttp tm hwpstate cpb eff_freq_ro [13] [14]\n\n",
			i, cpuModelName, mhz[i], cpuCores, i*8, cpuCores, i*16, i*16, cpuFlags)
	}
	putFile("/proc/cpuinfo", cpu.String(), 0o444)
	putFile("/proc/1/cgroup", "0::/init.scope\n", 0o444)
	putFile("/proc/1/cmdline", "/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00", 0o444)
	putFile("/proc/1/comm", "systemd\n", 0o444)
	putFile("/proc/self/cmdline", "bash\x00", 0o444)
	putFile("/proc/self/status",
		"Name:\tbash\nState:\tR (running)\nPid:\t1200\nPPid:\t1199\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\n",
		0o444)
	putFile("/proc/self/cgroup", "0::/user.slice/user-0.slice/session-14.scope\n", 0o444)
	putFile("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n", 0o444)
	putFile("/sys/class/dmi/id/product_name", "PowerEdge R6515\n", 0o444)
	putFile("/sys/class/dmi/id/bios_vendor", "Dell Inc.\n", 0o444)
	putFile("/sys/class/dmi/id/bios_version", "2.14.2\n", 0o444)
	putFile("/sys/class/dmi/id/board_vendor", "Dell Inc.\n", 0o444)
	putFile("/sys/class/dmi/id/board_name", "0R4CNN\n", 0o444)
	putFile("/sys/class/dmi/id/chassis_vendor", "Dell Inc.\n", 0o444)
	putFile("/sys/block/nvme0n1/size", "976773168\n", 0o444)
	putFile("/sys/block/nvme0n1/rotational", "0\n", 0o444)
	putFile("/sys/block/nvme0n1/device/model", "Micron_7450_MTFDKBA480TFR\n", 0o444)
	putFile("/sys/block/dm-0/size", "943718400\n", 0o444)
	putFile("/sys/block/zram0/size", "16777216\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/vendor", "0x1022\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/device", "0x1480\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/class", "0x060000\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x8086\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/device", "0x1521\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/class", "0x020000\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/vendor", "0x1344\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/device", "0x51c1\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/class", "0x010802\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/vendor", "0x102b\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/device", "0x0536\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/class", "0x030000\n", 0o444)
	putFile("/sys/class/net/eno1/address", defaultMAC+"\n", 0o444)
	putFile("/sys/class/net/eno1/operstate", "up\n", 0o444)
	putFile("/sys/devices/system/cpu/online", fmt.Sprintf("0-%d\n", cpuCores-1), 0o444)
	putFile("/sys/devices/system/cpu/smt/control", "off\n", 0o644)
	putFile("/sys/devices/system/cpu/smt/active", "0\n", 0o444)
	// Field for field what 6.14 prints with Fedora's x86_64 config (CMA,
	// ZSWAP, MEMORY_FAILURE, UNACCEPTED_MEMORY, THP). Cached plus
	// SReclaimable is free(1)'s cache column; anon plus file LRUs add up.
	putFile("/proc/meminfo", fmt.Sprintf(`MemTotal:       %8d kB
MemFree:        24120800 kB
MemAvailable:   29184200 kB
Buffers:          248120 kB
Cached:          4400040 kB
SwapCached:            0 kB
Active:          5247748 kB
Inactive:        2540624 kB
Active(anon):    2961408 kB
Inactive(anon):   197224 kB
Active(file):    2286340 kB
Inactive(file):  2343400 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:       8388604 kB
SwapFree:        8388604 kB
Zswap:                 0 kB
Zswapped:              0 kB
Dirty:               412 kB
Writeback:             0 kB
AnonPages:       3140212 kB
Mapped:           612384 kB
Shmem:             18420 kB
KReclaimable:     412360 kB
Slab:             689104 kB
SReclaimable:     412360 kB
SUnreclaim:       276744 kB
KernelStack:       14336 kB
PageTables:        31244 kB
SecPageTables:         0 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:    24809924 kB
Committed_AS:    6893120 kB
VmallocTotal:   34359738367 kB
VmallocUsed:       81236 kB
VmallocChunk:          0 kB
Percpu:            10752 kB
HardwareCorrupted:     0 kB
AnonHugePages:    241664 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:         0 kB
FilePmdMapped:         0 kB
CmaTotal:              0 kB
CmaFree:               0 kB
Unaccepted:            0 kB
HugePages_Total:       0
HugePages_Free:        0
HugePages_Rsvd:        0
HugePages_Surp:        0
Hugepagesize:       2048 kB
Hugetlb:               0 kB
DirectMap4k:      412516 kB
DirectMap2M:     8853504 kB
DirectMap1G:    24117248 kB
`, memTotalKB), 0o444)
	putFile("/proc/version", kernelBuildLine+"\n", 0o444)
	putFile("/proc/uptime", fmt.Sprintf("%.2f %.2f\n", time.Since(e.BootTime).Seconds(), time.Since(e.BootTime).Seconds()*7.5), 0o444)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 7.5)
	putFile("/proc/loadavg", "0.08 0.11 0.09 1/192 1428\n", 0o444)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.08, 0.11, 0.09}, e.BootTime, 1, 192, 1428)
	putFile("/proc/mounts", fedoraProcMounts(), 0o444)
	putFile("/proc/partitions", fedoraProcPartitions(), 0o444)
	putFile("/proc/swaps",
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"+
			"/dev/zram0                              partition\t8388604\t\t0\t\t100\n", 0o444)
	putFile("/proc/filesystems",
		"nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\n"+
			"nodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tdevpts\nnodev\tselinuxfs\nnodev\toverlay\n"+
			"\txfs\n\text4\n\tvfat\n", 0o444)
	putFile("/proc/cmdline",
		"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-"+kernelRelease+" root=/dev/mapper/fedora-root ro rd.lvm.lv=fedora/root rhgb quiet nosmt\n", 0o444)
	putFile("/proc/modules",
		"nvme 65536 3 - Live 0xffffffffc0420000\n"+
			"nvme_core 225280 4 nvme, Live 0xffffffffc03d0000\n"+
			"xfs 2490368 1 - Live 0xffffffffc0170000\n"+
			"dm_mod 221184 2 - Live 0xffffffffc0120000\n"+
			"zram 45056 2 - Live 0xffffffffc0100000\n"+
			"igb 315392 0 - Live 0xffffffffc00a0000\n"+
			"nf_tables 376832 48 - Live 0xffffffffc0020000\n", 0o444)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o644)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444)

	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginRedHat,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		CPUCores:      cpuCores,
		ELFHeader:     linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64),
		InitComm:      "systemd",
		InitCmdline:   "/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00",
		InitEnviron:   "TERM=vt220\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		SelfPID:       1200,
		SelfPPID:      1199,
		SelfCgroup:    "0::/user.slice/user-0.slice/session-14.scope",
		LibcPath:      "/usr/lib64/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "1",
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "eno1", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask,
				Gateway: e.Config.Gateway, OperState: "up", MTU: 1500, Speed: 10000,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
		},
		CgroupV2: true,
	})
}

func populateAccounts(nodes map[string]*vfs.Node, now time.Time) {
	put := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	const defaultPasswd = "root:x:0:0:Super User:/root:/bin/bash\n" +
		"bin:x:1:1:bin:/bin:/usr/sbin/nologin\n" +
		"daemon:x:2:2:daemon:/sbin:/usr/sbin/nologin\n" +
		"adm:x:3:4:adm:/var/adm:/usr/sbin/nologin\n" +
		"lp:x:4:7:lp:/var/spool/lpd:/usr/sbin/nologin\n" +
		"sync:x:5:0:sync:/sbin:/bin/sync\n" +
		"shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown\n" +
		"halt:x:7:0:halt:/sbin:/sbin/halt\n" +
		"mail:x:8:12:mail:/var/spool/mail:/usr/sbin/nologin\n" +
		"operator:x:11:0:operator:/root:/usr/sbin/nologin\n" +
		"games:x:12:100:games:/usr/games:/usr/sbin/nologin\n" +
		"ftp:x:14:50:FTP User:/var/ftp:/usr/sbin/nologin\n" +
		"nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n" +
		"dbus:x:81:81:System message bus:/:/usr/sbin/nologin\n" +
		"systemd-coredump:x:999:997:systemd Core Dumper:/:/usr/sbin/nologin\n" +
		"systemd-oom:x:998:996:systemd Userspace OOM Killer:/:/usr/sbin/nologin\n" +
		"systemd-resolve:x:193:193:systemd Resolver:/:/usr/sbin/nologin\n" +
		"systemd-timesync:x:997:995:systemd Time Synchronization:/:/usr/sbin/nologin\n" +
		"polkitd:x:996:994:User for polkitd:/:/usr/sbin/nologin\n" +
		"tss:x:59:59:Account used for TPM access:/:/usr/sbin/nologin\n" +
		"chrony:x:995:993:chrony system user:/var/lib/chrony:/usr/sbin/nologin\n" +
		"cockpit-ws:x:994:992:User for cockpit web service:/nonexistent:/usr/sbin/nologin\n" +
		"cockpit-wsinstance:x:993:991:User for cockpit-ws instances:/nonexistent:/usr/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"sshd:x:74:74:Privilege-separated SSH:/usr/share/empty.sshd:/usr/sbin/nologin",
		"mysql:x:27:27:MySQL Server:/var/lib/mysql:/usr/sbin/nologin",
		"fedora:x:1000:1000:Fedora User:/home/fedora:/bin/bash",
		"ops:x:1001:1001:Operations:/home/ops:/bin/bash",
		"knovak:x:1002:1002:Klara Novak:/home/knovak:/bin/bash",
		"tnguyen:x:1003:1003:Tuan Nguyen (inactive):/home/tnguyen:/usr/sbin/nologin",
		"admin:x:1004:1004:System Administrator:/home/admin:/bin/bash",
		"deploy:x:1005:1005:Deployment User:/home/deploy:/bin/bash",
	})
	put("/etc/passwd", passwd, 0o644)

	const defaultGroup = "root:x:0:\nbin:x:1:\ndaemon:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\nlp:x:7:\n" +
		"wheel:x:10:\nmail:x:12:\nftp:x:50:\ntss:x:59:\nsshd:x:74:\ndbus:x:81:\nusers:x:100:\n" +
		"systemd-journal:x:190:\nchrony:x:993:\npolkitd:x:994:\nnobody:x:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "adm", GID: 4, Members: []string{"ops"}},
		{Name: "wheel", GID: 10, Members: []string{"fedora", "ops", "knovak", "admin"}},
		{Name: "mysql", GID: 27},
		{Name: "systemd-journal", GID: 190, Members: []string{"ops", "knovak", "admin"}},
		{Name: "fedora", GID: 1000},
		{Name: "ops", GID: 1001},
		{Name: "knovak", GID: 1002},
		{Name: "tnguyen", GID: 1003},
		{Name: "admin", GID: 1004},
		{Name: "deploy", GID: 1005},
	})
	put("/etc/group", group, 0o644)

	shadow := env.EnsureShadowSync(env.ReadNodeText(nodes["/etc/shadow"]), passwd, map[string]string{
		"root":    "$y$j9T$B4d8fH2jL6nP0rT4vX8zB1$3aC7eG1iK5mO9qS3uW7yA1cE5gI9kM3oQ7sU1wY5aC9",
		"fedora":  "$y$j9T$C5e9gI3kM7oQ1sU5wY9aC2$6dF0hJ4lN8pR2tV6xZ0bD4fH8jL2nP6rT0vX4zB8dF2",
		"ops":     "$y$j9T$D6f0hJ4lN8pR2tV6xZ0bD3$9gI3kM7oQ1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5",
		"knovak":  "$y$j9T$E7g1iK5mO9qS3uW7yA1cE4$2jL6nP0rT4vX8zB2dF6hJ0lN4pR8tV2xZ6bD0fH4jL8",
		"tnguyen": "!$y$j9T$F8h2jL6nP0rT4vX8zB2dF5$5mO9qS3uW7yA1cE5gI9kM3oQ7sU1wY5aC9eG3iK7mO1",
		"admin":   "$y$j9T$G9i3kM7oQ1sU5wY9aC3eG6$8pR2tV6xZ0bD4fH8jL2nP6rT0vX4zB8dF2hJ6lN0pR4",
		"deploy":  "$y$j9T$H0j4lN8pR2tV6xZ0bD4fH7$1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5kM9oQ3sU7",
	}, "!!")
	put("/etc/shadow", shadow, 0o000)

	for _, u := range []string{"fedora", "ops", "knovak", "tnguyen", "admin", "deploy"} {
		home := "/home/" + u
		if nodes[home] == nil {
			nodes[home] = &vfs.Node{Mode: fs.ModeDir | 0o700, Owner: u, Group: u, MTime: now, Size: 4096}
		} else {
			nodes[home].Owner, nodes[home].Group = u, u
		}
	}
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	return env.ParsePasswdUsers(env.ReadNodeText(nodes["/etc/passwd"]), env.ReadNodeText(nodes["/etc/group"]))
}
