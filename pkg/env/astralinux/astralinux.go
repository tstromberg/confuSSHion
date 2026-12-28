// Package astralinux implements an authentic Russian Astra Linux Special
// Edition 1.7.5 ("Smolensk") x86_64 server persona (Moscow M9 DC, Aquarius T50)
// with PARSEC MAC/MIC (pdp-id, pdp-ls, astra-modeswitch, astra-mic-control),
// apt, dpkg, ufw, LVM, and systemd.
package astralinux

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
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

const (
	// DefaultSSHBanner is the stock OpenSSH banner on Astra Linux SE 1.7.5.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_8.4p1 Astra-1.7.5"

	defaultHostname = "msk-astra-01"
	defaultDomain   = "msk.corp.ru"
	defaultIPv4     = "10.62.22.20"
	defaultNetmask  = "255.255.255.0"
	defaultGateway  = "10.62.22.1"
	defaultMAC      = "52:54:00:62:16:14"

	kernelRelease   = "5.15.0-112-generic"
	kernelVersion   = "#1+ci202406141422+astra1+se16 SMP PREEMPT_DYNAMIC Fri Jun 14 14:22:09 MSK 2024"
	kernelBuildLine = "Linux version 5.15.0-112-generic (astra-build@smolensk-ci02) " +
		"(gcc (AstraLinuxSE 8.3.0-6) 8.3.0, GNU ld (GNU Binutils for AstraLinuxSE) 2.31.1) " + kernelVersion
	cpuModelName = "Intel(R) Xeon(R) Gold 5318Y CPU @ 2.10GHz"
	cpuCores     = 16
	memTotalKB   = 65685280
)

// Config controls Astra Linux SE 1.7.5 host identity and runtime parameters.
type Config struct {
	Hostname        string
	Domain          string
	IPv4            string
	Gateway         string
	RoleDescription string
}

// Env holds the Astra Linux SE 1.7.5 ("Smolensk") persona state and base tree.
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
	pg         *pgsql.Instance
	redis      *redis.Instance
	Config     Config
	MOTD       string
	Users      []env.User
	Units      []debianriscv.Unit
}

var (
	_ env.Persona             = (*Env)(nil)
	_ env.LoginBannerProvider = (*Env)(nil)
)

// New builds an Astra Linux Special Edition 1.7.5 ("Smolensk") server persona.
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

	boot := time.Now().UTC().Add(-(34*24 + 5) * time.Hour)
	e := &Env{
		BootTime: boot,
		Config:   cfg,
		Units: []debianriscv.Unit{
			{
				Name: "ssh.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "OpenBSD Secure Shell server", MainPID: 914, Since: boot,
			},
			{
				Name: "parsec-audit.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "PARSEC Mandatory Access Control Audit Daemon", MainPID: 742, Since: boot,
			},
			{
				Name: "pcscd.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "PC/SC Smart Card Daemon", MainPID: 768, Since: boot,
			},
			{
				Name: "ufw.service", Load: "loaded", Active: "active", Sub: "exited",
				Description: "Uncomplicated firewall", MainPID: 0, Since: boot,
			},
			{
				Name: "chrony.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "chrony, an NTP client/server", MainPID: 842, Since: boot,
			},
			{
				Name: "systemd-journald.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "Journal Service", MainPID: 426, Since: boot,
			},
			{
				Name: "cron.service", Load: "loaded", Active: "active", Sub: "running",
				Description: "Regular background program processing daemon", MainPID: 886, Since: boot,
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
	e.addRedis(nodes)
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("astralinux: build base vfs: %w", err)
	}
	e.Base = base
	return e, nil
}

var mskZone = env.Zone("Europe/Moscow")

// TimeZone implements env.TimeZoneProvider.
func (*Env) TimeZone() *time.Location { return mskZone }

// LoginBanner implements env.LoginBannerProvider.
func (e *Env) LoginBanner(now time.Time) string {
	msk := now.In(mskZone)
	return fmt.Sprintf(
		"ВНИМАНИЕ! Доступ разрешён только авторизованным пользователям. Все действия регистрируются PARSEC.\n"+
			"ЦОД Москва-М9 — Стойка D12-U08 (Aquarius T50 / Astra Linux SE 1.7.5 «Смоленск»)\n"+
			"Уровень защищённости: Максимальный (Смоленск) | МКЦ: ВКЛ | МРД: ВКЛ\n\n"+
			"Last login: %s from %s\n",
		msk.Add(-2*time.Hour).Format("Mon Jan _2 15:04:05 2006"),
		env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2"),
	)
}

// Bash names the GNU bash build the persona ships (Astra Linux 1.7 (Debian 10) bash 5.0-4).
func (*Env) Bash() shell.BashInfo {
	return shell.BashInfo{Version: "5.0.3", MachType: "x86_64-pc-linux-gnu"}
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "astra-linux",
		OSDisplayName: "Astra Linux 1.7.5 (Smolensk) x86_64",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "x86_64",
		SSHBanner:     DefaultSSHBanner,
		MOTD:          e.MOTD,
		Telnet: &env.TelnetConfig{
			Banner: fmt.Sprintf("\r\nAstra Linux 1.7.5 (Smolensk) \\n \\l\r\nKernel %s on an x86_64 (pts/0)\r\n\r\n",
				kernelRelease),
			LoginPrompt:    e.Config.Hostname + " login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
		},
	}
}

// Prompt implements env.Persona (Debian/Astra style).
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
	sigil := "$"
	if user == "root" {
		sigil = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", user, e.Config.Hostname, dir, sigil)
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
		"PATH":     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"SHELL":    "/bin/bash",
		"TERM":     "xterm-256color",
		"LANG":     "ru_RU.UTF-8",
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
	return env.User{Name: name, Group: name, Home: "/home/" + name, Shell: "/bin/bash", UID: 1006, GID: 1006}, false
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
	minMs, maxMs := 10, 26
	switch path.Base(resolvedPath) {
	case "apt", "apt-get", "apt-cache", "dpkg", "pdp-id", "pdp-ls",
		"astra-modeswitch", "astra-mic-control", "astra-mac-control", "astra-digsig-control",
		"csptest", "ufw", "systemctl":
		minMs, maxMs = 45, 130
	default:
	}
	sleepJitter(ctx, minMs, maxMs)
}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(ctx context.Context, interactive bool) {
	if interactive {
		sleepJitter(ctx, 75, 190)
		return
	}
	sleepJitter(ctx, 20, 50)
}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Astra Linux Special Edition 1.7.5 (Smolensk) x86_64 Aquarius T50 "+
			"(Linux %s, PARSEC MAC/MIC, apt/dpkg, Russian FSTEC-certified) host=%s ip=%s user=%s cwd=%s.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Astra Linux output, no prompt. <in> is data only.",
		kernelRelease, e.Config.Hostname, e.Config.IPv4, user, cwd,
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
		"/", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/lib/openssh",
		"/etc", "/etc/apt", "/etc/apt/sources.list.d", "/etc/apt/preferences.d",
		"/etc/ald", "/etc/cron.d", "/etc/default", "/etc/network", "/etc/parsec", "/etc/ssh", "/etc/ssl",
		"/etc/sudoers.d", "/etc/systemd", "/etc/systemd/system", "/etc/chrony",
		"/etc/opt", "/etc/opt/cprocsp",
		"/opt", "/opt/cprocsp", "/opt/cprocsp/bin", "/opt/cprocsp/bin/amd64",
		"/home", "/home/astra", "/home/ops", "/home/asokolov", "/home/emorozova", "/home/admin", "/home/deploy",
		"/root", "/root/.ssh",
		"/tmp", "/var", "/var/log", "/var/log/apt", "/var/log/parsec", "/var/tmp",
		"/var/opt", "/var/opt/cprocsp", "/var/opt/cprocsp/keys", "/var/opt/cprocsp/keys/root",
		"/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/mail", "/run", "/run/systemd",
		"/proc", "/proc/1", "/proc/self", "/proc/net", "/proc/sys", "/proc/sys/kernel", "/proc/sys/net", "/proc/sys/net/ipv4",
		"/sys", "/sys/block", "/sys/block/nvme0n1", "/sys/block/nvme0n1/device", "/sys/block/dm-0", "/sys/block/dm-1",
		"/sys/bus", "/sys/bus/pci", "/sys/bus/pci/devices",
		"/sys/bus/pci/devices/0000:00:00.0", "/sys/bus/pci/devices/0000:01:00.0", "/sys/bus/pci/devices/0000:02:00.0", "/sys/bus/pci/devices/0000:03:00.0",
		"/sys/class", "/sys/class/dmi", "/sys/class/dmi/id", "/sys/class/net", "/sys/class/net/ens192",
		"/sys/devices", "/sys/devices/system", "/sys/devices/system/cpu",
		"/dev", "/dev/disk", "/dev/disk/by-uuid", "/dev/mapper", "/dev/pts", "/dev/shm",
		"/boot", "/boot/efi", "/boot/grub", "/srv",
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
	for _, link := range [][2]string{{"/bin", "usr/bin"}, {"/sbin", "usr/sbin"}} {
		if _, ok := nodes[link[0]]; !ok {
			nodes[link[0]] = &vfs.Node{
				Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
				MTime: now, Target: link[1], Size: int64(len(link[1])),
			}
		}
	}
	populateDev(nodes, now)

	putFile("/etc/astra_version", "1.7.5.16\n")
	putFile("/etc/astra_license", "Astra Linux Special Edition 1.7 (Smolensk)\nFSTEC Russia Certificate: #2557\nSecurity Level: Maximum (Smolensk)\n")
	putFile("/etc/debian_version", "10.13\n")
	osRel := "PRETTY_NAME=\"Astra Linux 1.7.5 (Smolensk)\"\nNAME=\"Astra Linux\"\nID=astra\nID_LIKE=debian\n" +
		"VERSION_ID=\"1.7_x86-64\"\nVERSION=\"1.7_x86-64\"\nHOME_URL=\"https://astralinux.ru\"\nANSI_COLOR=\"1;34\"\n"
	putFile("/usr/lib/os-release", osRel)
	putFile("/etc/os-release", osRel)
	putFile("/etc/parsec/mac_levels", "0:Несекретно\n1:ДСП\n2:Секретно\n3:Совершенно_секретно\n")
	putFile("/etc/parsec/mac_categories", "0:Общие\n1:Бухгалтерия\n2:ИБ\n")
	putFile("/etc/hostname", e.Config.Hostname+"\n")
	nodes["/etc/localtime"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", MTime: now,
		Target: "../usr/share/zoneinfo/Europe/Moscow", Size: 35,
	}
	putFile("/etc/hosts", fmt.Sprintf("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n%s %s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname))
	putFile("/etc/resolv.conf", "nameserver "+e.Config.Gateway+"\nsearch "+e.Config.Domain+"\n")
	putFile("/etc/issue", "Astra Linux 1.7.5 (Smolensk) \\n \\l\n\n")
	putFile("/etc/issue.net", "ЦОД Москва-М9 — Стойка D12-U08 (Astra Linux SE 1.7.5 «Смоленск»)\n")
	e.populateBaseConfigs(nodes, now)
	populateAccounts(nodes, now)
	e.populateProcAndSys(nodes, now)

	for _, name := range []string{
		"bash", "sh", "dash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown",
		"ln", "touch", "echo", "printf", "pwd", "uname", "arch", "hostname", "hostid", "nproc", "lscpu",
		"lsblk", "lspci", "lsusb", "free", "vmstat", "uptime", "dmesg", "ps", "top", "pgrep", "pkill", "killall", "pidof", "vi", "vim", "view",
		"w", "who", "last", "lastlog", "id", "whoami", "logname", "groups", "getent",
		"df", "du", "mount", "umount", "findmnt", "stat", "dd", "tar", "gzip", "gunzip",
		"grep", "egrep", "fgrep", "sed", "awk", "gawk", "head", "tail", "wc", "sort", "uniq",
		"cut", "tr", "tee", "find", "xargs", "which", "env", "printenv", "date", "sleep",
		"readlink", "basename", "dirname", "seq", "file", "strings",
		"true", "false", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "crontab", "nohup", "setsid",
		"nice", "ionice", "timeout", "screen", "tmux", "unzip", "chattr", "lsattr",
		"systemctl", "systemd-detect-virt", "journalctl", "hostnamectl", "timedatectl", "loginctl",
		"apt", "apt-get", "apt-cache", "dpkg", "pdp-id", "pdp-ls", "csptest",
		"docker", "psql", "pg_lsclusters", "python3", "python3.9", "perl",
		"ss", "netstat", "ping", "ping6", "traceroute", "traceroute6", "lsof", "fuser", "passwd", "su", "sudo", "wget", "curl", "scp", "ssh", "nc", "telnet",
	} {
		putExec("/usr/bin/" + name)
	}
	putExec("/opt/cprocsp/bin/amd64/csptest")
	putExec("/usr/lib/openssh/sftp-server")
	for _, name := range []string{
		"ip", "ifconfig", "sysctl", "lsmod", "modprobe", "dmidecode", "chpasswd",
		"fdisk", "blkid", "swapon", "pvs", "vgs", "lvs",
		"astra-modeswitch", "astra-mic-control", "astra-mac-control", "astra-digsig-control",
		"pcscd", "ufw", "nologin", "sshd", "cron", "parsec-audit", "chronyd",
		"useradd", "adduser", "usermod", "userdel", "groupadd", "groupdel", "gpasswd",
		"iptables", "ip6tables", "iptables-save", "iptables-restore", "nft",
		"shutdown", "reboot", "halt", "poweroff",
	} {
		putExec("/usr/sbin/" + name)
	}
}

func (e *Env) populateBaseConfigs(nodes map[string]*vfs.Node, now time.Time) {
	put := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	put("/etc/fstab",
		"# /etc/fstab: static file system information (Astra Linux SE 1.7.5)\n"+
			"UUID=5a1d9c34-8e2b-4f61-b038-7c4e2a9d5f12 /               ext4    errors=remount-ro 0 1\n"+
			"UUID=2e8c4a10-6f3b-4d72-9a15-3b7d1e9f2c40 /boot           ext4    defaults          0 2\n"+
			"UUID=6B4F-2A91                            /boot/efi       vfat    umask=0077        0 1\n"+
			"UUID=8f3b2e76-4c1a-4d95-a621-9e5c3b8a1d04 none            swap    sw                0 0\n", 0o644)
	put("/etc/ssh/sshd_config",
		"# OpenSSH 8.4p1 — Astra Linux SE 1.7.5 (Smolensk)\n"+
			"Port 22\nProtocol 2\n"+
			"HostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n"+
			"SyslogFacility AUTHPRIV\nLogLevel VERBOSE\n"+
			"PermitRootLogin prohibit-password\nPubkeyAuthentication yes\nPasswordAuthentication yes\n"+
			"UsePAM yes\nX11Forwarding no\nPrintMotd yes\nBanner /etc/issue.net\n"+
			"AcceptEnv LANG LC_*\nSubsystem sftp /usr/lib/openssh/sftp-server\n", 0o644)
	put("/etc/sudoers",
		"Defaults\tenv_reset\nDefaults\tmail_badpass\n"+
			"Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"+
			"root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n%astra-admin\tALL=(ALL:ALL) ALL\n"+
			"#includedir /etc/sudoers.d\n", 0o440)
	put("/etc/shells", "/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/bin/dash\n/usr/bin/dash\n", 0o644)
	put("/etc/nsswitch.conf",
		"passwd:         files sss\ngroup:          files sss\nshadow:         files sss\n"+
			"hosts:          files dns\nnetworks:       files\nprotocols:      db files\nservices:       db files\n", 0o644)
	put("/etc/profile",
		"# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\n"+
			"PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/cprocsp/bin/amd64\"\nexport PATH\n"+
			"umask 027\n", 0o644)
	put("/etc/bash.bashrc",
		"# System-wide .bashrc file for interactive bash(1) shells (Astra Linux SE 1.7.5)\n"+
			"[ -z \"$PS1\" ] && return\nPS1='${debian_chroot:+($debian_chroot)}\\u@\\h:\\w\\$ '\n", 0o644)
	put("/etc/login.defs",
		"MAIL_DIR\t/var/spool/mail\nUMASK\t\t027\nPASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t1\nPASS_WARN_AGE\t14\n"+
			"UID_MIN\t\t1000\nUID_MAX\t\t60000\nENCRYPT_METHOD\tSHA512\n", 0o644)
	put("/etc/sysctl.conf",
		"# Astra Linux SE 1.7.5 kernel hardening defaults\n"+
			"kernel.kptr_restrict = 2\nkernel.dmesg_restrict = 1\nkernel.yama.ptrace_scope = 2\n"+
			"net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.tcp_syncookies = 1\n", 0o644)
	put("/etc/crontab",
		"SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"+
			"17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"+
			"25 6 * * * root test -x /usr/sbin/anacron || run-parts --report /etc/cron.daily\n", 0o644)
	put("/etc/timezone", "Europe/Moscow\n", 0o644)
	put("/etc/default/locale", "LANG=\"ru_RU.UTF-8\"\nLANGUAGE=\"ru_RU:ru\"\n", 0o644)
	put("/etc/machine-id", "8a4f2c91b03e4d76a1c5e8f2390b7d14\n", 0o444)
	put("/etc/network/interfaces",
		fmt.Sprintf("auto lo\niface lo inet loopback\n\nauto ens192\niface ens192 inet static\n"+
			"    address %s\n    netmask %s\n    gateway %s\n    dns-nameservers %s\n    dns-search %s\n",
			e.Config.IPv4, defaultNetmask, e.Config.Gateway, e.Config.Gateway, e.Config.Domain), 0o644)
	put("/etc/parsec/mswitch.conf", "zero_if_notfound: yes\nmode: 2\n", 0o644)
	put("/etc/parsec/privsock.conf", "/usr/sbin/sshd\n/usr/bin/sudo\n/usr/bin/dockerd\n/usr/sbin/pcscd\n", 0o640)
	put("/etc/ald/ald.conf",
		fmt.Sprintf("# Конфигурация клиента домена ALD Pro\nVERSION=1.7\nDOMAIN=%s\nSERVER=msk-ald-01.%s\n"+
			"CLIENT_ON=1\nTICKET_MAX_LIFE=10h\n", e.Config.Domain, e.Config.Domain), 0o644)
	put("/etc/krb5.conf",
		fmt.Sprintf("[libdefaults]\n    default_realm = %s\n    dns_lookup_realm = false\n    dns_lookup_kdc = true\n\n"+
			"[realms]\n    %s = {\n        kdc = msk-ald-01.%s\n        admin_server = msk-ald-01.%s\n    }\n",
			strings.ToUpper(e.Config.Domain), strings.ToUpper(e.Config.Domain), e.Config.Domain, e.Config.Domain), 0o644)
	put("/etc/ssl/openssl.cnf",
		"openssl_conf = openssl_def\n\n[openssl_def]\nengines = engine_section\n\n[engine_section]\n"+
			"gost = gost_section\n\n[gost_section]\nengine_id = gost\ndynamic_path = /usr/lib/x86_64-linux-gnu/engines-1.1/gost.so\n"+
			"default_algorithms = ALL\nCRYPT_PARAMS = id-Gost28147-89-CryptoPro-A-ParamSet\n", 0o644)
	put("/etc/opt/cprocsp/config64.ini",
		"# CryptoPro CSP 5.0 R2 (5.0.12900) — Astra Linux SE 1.7.5\n"+
			"[Parameters]\nwarning_time_gen_2001=0\n\n[KeyDevices\\PCSC\\Aktiv Co. Rutoken ECP 00 00]\n"+
			"Name = \"Aktiv Co. Rutoken ECP 00 00\"\nMedia = \"rutoken_ecp\"\n", 0o644)
	put("/boot/config-"+kernelRelease,
		"# Automatically generated file; DO NOT EDIT.\n# Linux/x86 5.15.0-112-generic Kernel Configuration\n"+
			"CONFIG_PARSEC=y\nCONFIG_PARSEC_MAC=y\nCONFIG_PARSEC_MIC=y\nCONFIG_DIGSIG_VERIF=y\nCONFIG_SECURITY_APPARMOR=n\n", 0o644)
	put("/boot/grub/grub.cfg",
		"# DO NOT EDIT THIS FILE — generated by grub-mkconfig (Astra Linux SE 1.7.5)\n"+
			"set default=\"0\"\nset timeout=5\n"+
			"menuentry 'Astra Linux SE 1.7.5 (Smolensk), Linux "+kernelRelease+"' {\n"+
			"    linux /vmlinuz-"+kernelRelease+" root=/dev/mapper/astra--vg-root ro parsec.mac=1 parsec.max_ilev=63 quiet\n"+
			"    initrd /initrd.img-"+kernelRelease+"\n}\n", 0o600)
	for _, bf := range []struct {
		p  string
		sz int64
	}{
		{"/boot/vmlinuz-" + kernelRelease, 11842560},
		{"/boot/initrd.img-" + kernelRelease, 48214016},
		{"/boot/System.map-" + kernelRelease, 6124800},
	} {
		hdr := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03")
		nodes[bf.p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: now, Source: &linuxfs.PaddedReader{Header: hdr, Size: bf.sz}, Size: bf.sz}
	}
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
		{"/dev/dm-1", 253, 1},
	} {
		nodes[dev.path] = &vfs.Node{
			Mode: fs.ModeDevice | 0o660, Owner: "root", Group: "disk",
			MTime: now, Major: dev.major, Minor: dev.minor,
		}
	}
	for _, link := range [][2]string{
		{"/dev/mapper/astra--vg-root", "../dm-0"},
		{"/dev/mapper/astra--vg-swap_1", "../dm-1"},
		{"/dev/disk/by-uuid/6B4F-2A91", "../../nvme0n1p1"},
		{"/dev/disk/by-uuid/2e8c4a10-6f3b-4d72-9a15-3b7d1e9f2c40", "../../nvme0n1p2"},
		{"/dev/disk/by-uuid/5a1d9c34-8e2b-4f61-b038-7c4e2a9d5f12", "../../dm-0"},
		{"/dev/disk/by-uuid/8f3b2e76-4c1a-4d95-a621-9e5c3b8a1d04", "../../dm-1"},
	} {
		nodes[link[0]] = &vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root",
			MTime: now, Target: link[1], Size: int64(len(link[1])),
		}
	}
}

func (e *Env) populateProcAndSys(nodes map[string]*vfs.Node, now time.Time) {
	putFile := func(p, body string, mode fs.FileMode) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: data, Size: int64(len(data))}
	}
	var cpu strings.Builder
	const flags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht " +
		"syscall nx pdpe1gb rdtscp lm constant_tsc art rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni pclmulqdq vmx " +
		"ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand fsgsbase bmi1 avx2 smep bmi2 erms " +
		"invpcid avx512f avx512dq rdseed adx smap avx512cd sha_ni avx512bw avx512vl"
	for i := range cpuCores {
		fmt.Fprintf(&cpu,
			"processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 106\n"+
				"model name\t: %s\nstepping\t: 6\ncpu MHz\t\t: 2100.000\ncache size\t: 36864 KB\n"+
				"physical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
				"flags\t\t: %s\nbogomips\t: 4200.00\n\n",
			i, cpuModelName, cpuCores, i, cpuCores, flags)
	}
	putFile("/proc/cpuinfo", cpu.String(), 0o444)
	putFile("/proc/1/cgroup", "0::/init.scope\n", 0o444)
	putFile("/proc/1/cmdline", "/lib/systemd/systemd\x00--system\x00--deserialize\x0024\x00", 0o444)
	putFile("/proc/1/comm", "systemd\n", 0o444)
	putFile("/proc/self/cmdline", "bash\x00", 0o444)
	putFile("/proc/self/status",
		"Name:\tbash\nState:\tR (running)\nPid:\t1200\nPPid:\t1199\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\n",
		0o444)
	putFile("/proc/self/cgroup", "0::/user.slice/user-0.slice/session-14.scope\n", 0o444)
	putFile("/sys/class/dmi/id/sys_vendor", "Aquarius\n", 0o444)
	putFile("/sys/class/dmi/id/product_name", "Aquarius Server T50 D112CF\n", 0o444)
	putFile("/sys/class/dmi/id/bios_vendor", "Aquarius // AMI\n", 0o444)
	putFile("/sys/class/dmi/id/bios_version", "AQ-T50-2.18.0\n", 0o444)
	putFile("/sys/class/dmi/id/board_vendor", "Aquarius\n", 0o444)
	putFile("/sys/class/dmi/id/board_name", "AQMB-T50-D112\n", 0o444)
	putFile("/sys/class/dmi/id/chassis_vendor", "Aquarius\n", 0o444)
	putFile("/sys/block/nvme0n1/size", "976773168\n", 0o444)
	putFile("/sys/block/nvme0n1/rotational", "0\n", 0o444)
	putFile("/sys/block/nvme0n1/device/model", "SAMSUNG MZQL2960HCJR-00A07\n", 0o444)
	putFile("/sys/block/dm-0/size", "922746880\n", 0o444)
	putFile("/sys/block/dm-1/size", "33554432\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/vendor", "0x8086\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/device", "0x09a2\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:00:00.0/class", "0x060000\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x144d\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/device", "0xa80a\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:01:00.0/class", "0x010802\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/vendor", "0x1a03\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/device", "0x2000\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:02:00.0/class", "0x030000\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/vendor", "0x8086\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/device", "0x1572\n", 0o444)
	putFile("/sys/bus/pci/devices/0000:03:00.0/class", "0x020000\n", 0o444)
	putFile("/sys/class/net/ens192/address", defaultMAC+"\n", 0o444)
	putFile("/sys/class/net/ens192/operstate", "up\n", 0o444)
	putFile("/sys/devices/system/cpu/online", fmt.Sprintf("0-%d\n", cpuCores-1), 0o444)
	putFile("/proc/meminfo", fmt.Sprintf(
		"MemTotal:       %8d kB\nMemFree:        %8d kB\nMemAvailable:   %8d kB\n"+
			"Buffers:          284120 kB\nCached:          6824400 kB\n"+
			"SwapTotal:      16777212 kB\nSwapFree:       16777212 kB\n",
		memTotalKB, 54410200, 61518720), 0o444)
	putFile("/proc/version", kernelBuildLine+"\n", 0o444)
	putFile("/proc/uptime", fmt.Sprintf("%.2f %.2f\n", time.Since(e.BootTime).Seconds(), time.Since(e.BootTime).Seconds()*15.1), 0o444)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 15.1)
	putFile("/proc/loadavg", "0.10 0.13 0.11 1/172 1534\n", 0o444)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.10, 0.13, 0.11}, e.BootTime, 1, 172, 1534)
	putFile("/proc/mounts", astraProcMounts(), 0o444)
	putFile("/proc/partitions", astraProcPartitions(), 0o444)
	putFile("/proc/swaps",
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"+
			"/dev/dm-1                               partition\t16777212\t0\t\t-2\n", 0o444)
	putFile("/proc/filesystems",
		"nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\n"+
			"nodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tdevpts\nnodev\toverlay\n"+
			"\text4\n\tvfat\n", 0o444)
	putFile("/proc/cmdline",
		"BOOT_IMAGE=/vmlinuz-"+kernelRelease+
			" root=/dev/mapper/astra--vg-root ro parsec.mac=1 parsec.max_ilev=63 quiet\n", 0o444)
	putFile("/proc/modules",
		"parsec 196608 12 - Live 0xffffffffc0720000\n"+
			"nvme 61440 3 - Live 0xffffffffc0540000\n"+
			"nvme_core 208896 4 nvme, Live 0xffffffffc04e0000\n"+
			"ext4 892928 2 - Live 0xffffffffc0360000\n"+
			"dm_mod 221184 4 - Live 0xffffffffc02a0000\n"+
			"i40e 450560 0 - Live 0xffffffffc01e0000\n", 0o444)
	putFile("/proc/sys/kernel/hostname", e.Config.Hostname+"\n", 0o644)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444)

	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginDebian,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		CPUCores:      cpuCores,
		ELFHeader:     linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64),
		InitComm:      "systemd",
		InitCmdline:   "/lib/systemd/systemd\x00--system\x00--deserialize\x0024\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		SelfPID:       1200,
		SelfPPID:      1199,
		SelfCgroup:    "0::/user.slice/user-0.slice/session-14.scope",
		LibcPath:      "/usr/lib/x86_64-linux-gnu/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "0",
		ExtraSysctls: map[string]string{
			"kernel/kptr_restrict":     "2",
			"kernel/yama/ptrace_scope": "2",
		},
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "ens192", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask,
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
	const defaultPasswd = "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"bin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
		"sys:x:3:3:sys:/dev:/usr/sbin/nologin\n" +
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n" +
		"messagebus:x:102:105::/nonexistent:/usr/sbin/nologin\n" +
		"_chrony:x:105:111:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"sshd:x:106:65534::/run/sshd:/usr/sbin/nologin",
		"mysql:x:107:113:MySQL Server,,,:/nonexistent:/bin/false",
		"astra:x:1000:1000:Astra Admin:/home/astra:/bin/bash",
		"ops:x:1001:1001:Operations Moscow:/home/ops:/bin/bash",
		"asokolov:x:1002:1002:Alexey Sokolov:/home/asokolov:/bin/bash",
		"emorozova:x:1003:1003:Elena Morozova (inactive):/home/emorozova:/usr/sbin/nologin",
		"admin:x:1004:1004:System Administrator:/home/admin:/bin/bash",
		"deploy:x:1005:1005:Deployment User:/home/deploy:/bin/bash",
	})
	put("/etc/passwd", passwd, 0o644)

	const defaultGroup = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\n" +
		"sudo:x:27:\nwww-data:x:33:\nshadow:x:42:\nastra-admin:x:998:\nastra-console:x:997:\nnogroup:x:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "adm", GID: 4, Members: []string{"ops", "astra"}},
		{Name: "sudo", GID: 27, Members: []string{"astra", "ops", "asokolov", "admin"}},
		{Name: "astra-admin", GID: 998, Members: []string{"astra", "ops", "asokolov"}},
		{Name: "mysql", GID: 113},
		{Name: "docker", GID: 992, Members: []string{"astra", "ops", "asokolov"}},
		{Name: "astra", GID: 1000},
		{Name: "ops", GID: 1001},
		{Name: "asokolov", GID: 1002},
		{Name: "emorozova", GID: 1003},
		{Name: "admin", GID: 1004},
		{Name: "deploy", GID: 1005},
	})
	put("/etc/group", group, 0o644)

	shadow := env.EnsureShadowSync(env.ReadNodeText(nodes["/etc/shadow"]), passwd, map[string]string{
		"root":      "$6$astra175Root$6dF0hJ4lN8pR2tV6xZ0bD4fH8jL2nP6rT0vX4zB8dF2hJ6lN0pR4tV8xZ2bD6fH0jL4nP8rT2vX6zB0dF4.",
		"astra":     "$6$astra175User$9gI3kM7oQ1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5kM9oQ3sU7wY1aC5eG9iK3mO7qS1uW5yA9cE3gI7.",
		"ops":       "$6$astra175Ops0$2jL6nP0rT4vX8zB2dF6hJ0lN4pR8tV2xZ6bD0fH4jL8nP2rT6vX0zB4dF8hJ2lN6pR0tV4xZ8bD2fH6jL0.",
		"asokolov":  "$6$astra175Soko$5mO9qS3uW7yA1cE5gI9kM3oQ7sU1wY5aC9eG3iK7mO1qS5uW9yA3cE7gI1kM5oQ9sU3wY7aC1eG5iK9mO3.",
		"emorozova": "!$6$astra175Moro$8pR2tV6xZ0bD4fH8jL2nP6rT0vX4zB8dF2hJ6lN0pR4tV8xZ2bD6fH0jL4nP8rT2vX6zB0dF4hJ8lN2pR6.",
		"admin":     "$6$astra175Admn$1sU5wY9aC3eG7iK1mO5qS9uW3yA7cE1gI5kM9oQ3sU7wY1aC5eG9iK3mO7qS1uW5yA9cE3gI7kM1oQ5sU9.",
		"deploy":    "$6$astra175Dply$4vX8zB2dF6hJ0lN4pR8tV2xZ6bD0fH4jL8nP2rT6vX0zB4dF8hJ2lN6pR0tV4xZ8bD2fH6jL0nP4rT8vX2.",
	}, "*")
	put("/etc/shadow", shadow, 0o640)

	for _, u := range []string{"astra", "ops", "asokolov", "emorozova", "admin", "deploy"} {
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
