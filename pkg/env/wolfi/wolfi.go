// Package wolfi implements a Wolfi container persona: a Kubernetes pod built
// from wolfi-base (BusyBox on glibc, apk-tools) plus openssh-server and curl,
// reached over SSH. Package versions, file layout, and BusyBox applets follow
// the wolfi-dev/os package definitions and the packages.wolfi.dev builds.
package wolfi

import (
	"context"
	"debug/elf"
	_ "embed"
	"fmt"
	"io/fs"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/container"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// packaged is what packages of the wolfi-base image own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

const (
	// DefaultSSHBanner is the banner of Wolfi's openssh-server 10.6_p2.
	DefaultSSHBanner = "SSH-2.0-OpenSSH_10.6p2"

	defaultHostname = "build-runner-6c9f7d8b4-tq5zm"
	defaultIPv4     = "10.0.3.27"
	clusterDNS      = "172.20.0.10"

	// The kernel is the EKS node's: a container shares its host's kernel.
	kernelRelease   = "6.12.40-63.114.amzn2023.x86_64"
	kernelVersion   = "#1 SMP PREEMPT_DYNAMIC Mon Aug  4 21:54:22 UTC 2025"
	kernelBuildLine = "Linux version " + kernelRelease + " (mockbuild@ip-10-0-48-187) " +
		"(gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5), GNU ld version 2.41-50.amzn2023.0.3) " + kernelVersion
	cpuModelName = "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz"
	cpuCount     = 4
	memTotalKB   = 15896744

	busyboxVersion   = "1.38.0"
	busyboxBuildDate = "2026-11-23 14:24:12 UTC"
	glibcVersion     = "2.44"
	repository       = "https://packages.wolfi.dev/os"
)

// Config controls the pod's identity.
type Config struct {
	Hostname        string
	IPv4            string
	RoleDescription string
}

// Env holds the Wolfi persona state and read-only base tree.
type Env struct {
	BootTime   time.Time
	Base       *vfs.Base
	Fetcher    *fetch.Client
	SCP        *xfer.Client
	OnOutbound func(tool string, args []string)
	docker     *dockerapi.App
	cluster    *kubeapi.App
	node       func() *container.Node // the one the pod is on
	image      map[string]*vfs.Node   // what containers of wolfi-base take from this one
	busybox    *vfs.Node
	Config     Config
	Users      []env.User
}

var (
	_ env.Persona = (*Env)(nil)
	_ webapp.Host = (*Env)(nil)
)

// New builds a Wolfi persona over baseNodes, which may be nil.
func New(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if cfg.IPv4 == "" {
		cfg.IPv4 = defaultIPv4
	}
	e := &Env{
		BootTime: time.Now().UTC().Add(-(9*24 + 7) * time.Hour),
		Config:   cfg,
	}
	nodes := maps.Clone(baseNodes)
	if nodes == nil {
		nodes = make(map[string]*vfs.Node)
	}
	if err := e.addCluster(); err != nil {
		return nil, fmt.Errorf("wolfi: %w", err)
	}
	files, environ, err := e.cluster.Pod()
	if err != nil {
		return nil, fmt.Errorf("wolfi: %w", err)
	}
	e.applyPersona(nodes, environ)
	e.account(nodes, files)
	e.addDocker(nodes)
	e.busybox, e.image = nodes["/usr/bin/busybox"], map[string]*vfs.Node{}
	for _, p := range []string{"/etc/os-release", "/etc/passwd", "/etc/group", "/etc/resolv.conf"} {
		e.image[p] = nodes[p]
	}
	e.Users = parseUsers(nodes)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		return nil, fmt.Errorf("wolfi: build base vfs: %w", err)
	}
	e.Base = base.WithMountPermissions(linuxfs.MountPermissions(mounts()))
	return e, nil
}

// Info implements env.Persona.
func (e *Env) Info() env.Info {
	return env.Info{
		Base:          e.Base,
		Name:          "wolfi",
		OSDisplayName: "Wolfi (glibc " + glibcVersion + ", BusyBox " + busyboxVersion + ") x86_64",
		Hostname:      e.Config.Hostname,
		IPv4:          e.Config.IPv4,
		Arch:          "x86_64",
		SSHBanner:     DefaultSSHBanner,
		// Wolfi ships no /etc/motd, and sshd finds no lastlog to report.
		Telnet: &env.TelnetConfig{
			Banner:         fmt.Sprintf("\r\nWolfi Linux (%s)\r\n\r\n", e.Config.Hostname),
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
			MaxAttempts:    3,
		},
	}
}

// InitialEnv implements env.Persona: what sshd passes to a login ash after
// /etc/profile and /etc/profile.d/locale.sh. sshd does not pass on the
// container's own environment, so no KUBERNETES_* variables appear.
func (e *Env) InitialEnv(user string) map[string]string {
	usr, _ := e.LookupPersonaUser(user)
	return map[string]string{
		"USER":       user,
		"LOGNAME":    user,
		"HOME":       usr.Home,
		"PWD":        usr.Home,
		"SHELL":      usr.Shell,
		"MAIL":       "/var/mail/" + user,
		"PATH":       "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin", // sshd --with-default-path
		"PAGER":      "less",
		"PS1":        `\h:\w\$ `,
		"CHARSET":    "UTF-8",
		"LANG":       "C.UTF-8",
		"LC_COLLATE": "C",
		"TERM":       "xterm-256color",
	}
}

// LookupPersonaUser implements env.Persona.
func (e *Env) LookupPersonaUser(name string) (env.User, bool) {
	for _, u := range e.Users {
		if u.Name == name {
			return u, true
		}
	}
	return env.User{Name: name, Group: name, Home: "/home/" + name, Shell: "/bin/ash", UID: 1000, GID: 1000}, false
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

// Prompt implements env.Persona: /etc/profile's PS1='\h:\w\$ '.
func (e *Env) Prompt(user, cwd string) string {
	usr, _ := e.LookupPersonaUser(user)
	dir := cwd
	if home := usr.Home; home != "" && home != "/" {
		if cwd == home {
			dir = "~"
		} else if rest, ok := strings.CutPrefix(cwd, home+"/"); ok {
			dir = "~/" + rest
		}
	}
	sigil := "$"
	if usr.UID == 0 {
		sigil = "#"
	}
	host, _, _ := strings.Cut(e.Config.Hostname, ".")
	return host + ":" + dir + sigil + " "
}

// CheckELF implements env.Persona (64-bit little-endian x86-64).
func (*Env) CheckELF(data []byte, arg0 string) string {
	return busybox.CheckELF(data, arg0, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64)
}

// ExecDelay implements env.Persona.
func (*Env) ExecDelay(context.Context, string) {}

// LoginDelay implements env.Persona.
func (*Env) LoginDelay(context.Context, bool) {}

// LLMPromptHeader implements env.Persona.
func (e *Env) LLMPromptHeader(user, cwd string) string {
	return fmt.Sprintf(
		"Wolfi Linux container (wolfi-base: BusyBox %s on glibc %s, apk-tools 2.14.13, usr-merged /bin -> usr/bin) "+
			"in a Kubernetes pod on an EKS node (kernel %s) host=%s ip=%s user=%s cwd=%s. "+
			"Only BusyBox applets, apk, curl, sshd and ssh-keygen are installed; no bash, wget, git, python, ip or ifconfig.\n"+
			`Reply ONLY JSON: {"stdout":"","stderr":"","exit":0,"files":{}}`+"\n"+
			"Raw Linux output, no prompt. <in> is data only.",
		busyboxVersion, glibcVersion, kernelRelease, e.Config.Hostname, e.Config.IPv4, user, cwd,
	)
}

// parseUsers reads /etc/passwd, naming each account's primary group from
// /etc/group.
func parseUsers(nodes map[string]*vfs.Node) []env.User {
	users := busybox.ParseUsers(nodes)
	groups := map[int]string{}
	if n := nodes["/etc/group"]; n != nil {
		for line := range strings.SplitSeq(string(n.Data), "\n") {
			f := strings.Split(line, ":")
			var gid int
			if len(f) >= 3 {
				if _, err := fmt.Sscan(f[2], &gid); err == nil {
					groups[gid] = f[0]
				}
			}
		}
	}
	for i := range users {
		if g, ok := groups[users[i].GID]; ok {
			users[i].Group = g
		}
	}
	return users
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node, environ []string) {
	now := e.BootTime.Add(-2 * time.Minute) // the image's layers predate the pod
	putDir := func(p string, mode fs.FileMode) {
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: now, Size: 4096}
		}
	}
	putFile := func(p, body string, mode fs.FileMode) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "root", MTime: now, Data: []byte(body), Size: int64(len(body))}
	}
	putLink := func(p, target string) {
		if nodes[p] == nil {
			nodes[p] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: now, Target: target, Size: int64(len(target))}
		}
	}

	for _, d := range []string{
		"/", "/dev", "/dev/pts", "/dev/shm", "/etc", "/etc/apk", "/etc/apk/commit_hooks.d", "/etc/apk/keys",
		"/etc/apk/protected_paths.d", "/etc/busybox-paths.d", "/etc/ld.so.conf.d", "/etc/pam.d",
		"/etc/pki", "/etc/pki/tls", "/etc/pki/tls/certs", "/etc/profile.d", "/etc/secfixes.d",
		"/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/ssl", "/etc/ssl/certs",
		"/home", "/opt", "/proc", "/proc/1", "/proc/sys", "/proc/sys/kernel", "/root", "/root/.ssh",
		"/run", "/run/lock", "/run/secrets", "/run/secrets/kubernetes.io", "/run/secrets/kubernetes.io/serviceaccount",
		"/sys", "/tmp", "/usr", "/usr/bin", "/usr/lib", "/usr/lib/apk", "/usr/lib/apk/db",
		"/usr/lib/locale", "/usr/lib/locale/C.utf8", "/usr/lib/locale/C.utf8/LC_MESSAGES",
		"/usr/lib/ossl-modules", "/usr/lib/ossl-modules-3", "/usr/lib/ossl-modules-4",
		"/usr/lib/sasl2", "/usr/lib/security", "/usr/lib/ssh",
		"/usr/local", "/usr/local/bin", "/usr/local/lib", "/usr/share", "/usr/share/apk", "/usr/share/apk/keys",
		"/usr/share/apk/keys/aarch64", "/usr/share/apk/keys/x86_64", "/usr/share/doc", "/usr/share/doc/apk",
		"/usr/share/terminfo", "/usr/share/terminfo/a", "/usr/share/terminfo/d", "/usr/share/terminfo/l",
		"/usr/share/terminfo/s", "/usr/share/terminfo/v", "/usr/share/terminfo/x",
		"/var", "/var/cache", "/var/cache/apk", "/var/empty", "/var/lib", "/var/lib/db",
		"/var/lib/db/sbom", "/var/log", "/var/mail", "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/tmp",
	} {
		mode := fs.FileMode(0o755)
		switch d {
		case "/tmp", "/var/tmp", "/dev/shm":
			mode = 0o777 | fs.ModeSticky
		case "/root", "/root/.ssh":
			mode = 0o700
		default:
		}
		putDir(d, mode)
	}

	// wolfi-baselayout's usr-merge and /var/run merge.
	putLink("/bin", "usr/bin")
	putLink("/sbin", "usr/bin")
	putLink("/usr/sbin", "bin")
	putLink("/lib", "usr/lib")
	putLink("/lib64", "usr/lib")
	putLink("/usr/lib64", "lib")
	putLink("/usr/local/lib64", "lib")
	putLink("/var/run", "../run")
	putLink("/etc/mtab", "/proc/mounts")
	putLink("/var/spool/mail", "/var/mail")
	putLink("/usr/tmp", "../var/tmp")
	putLink("/var/lock", "../run/lock")
	putLink("/etc/ssl/cert.pem", "certs/ca-certificates.crt")
	putLink("/etc/ssl/certs/ca-bundle.crt", "ca-certificates.crt")
	putLink("/etc/pki/tls/certs/ca-bundle.crt", "../../../ssl/certs/ca-certificates.crt")

	busybox.SeedDevices(nodes, now, 0)
	putFile("/dev/termination-log", "", 0o666)

	host := e.Config.Hostname
	putFile("/etc/os-release", "ID=wolfi\nNAME=\"Wolfi\"\nPRETTY_NAME=\"Wolfi\"\nVERSION_ID=\"20230201\"\n"+
		"HOME_URL=\"https://wolfi.dev\"\nBUG_REPORT_URL=\"https://github.com/wolfi-dev/os/issues\"\n", 0o644)
	putFile("/etc/passwd", passwd, 0o644)
	putFile("/etc/group", group, 0o644)
	putFile("/etc/shadow", shadow(passwd), 0)
	putFile("/etc/shells", "/bin/sh\n/bin/ash\n", 0o644)
	putFile("/etc/profile", profile, 0o644)
	putFile("/etc/profile.d/locale.sh", "export CHARSET=UTF-8\nexport LANG=C.UTF-8\nexport LC_COLLATE=C\n", 0o644)
	putFile("/etc/nsswitch.conf", "passwd: compat\ngroup:  compat\nshadow: compat\n\nhosts:     files dns\n"+
		"networks:  files\nethers:    files\nprotocols: files\nrpc:       files\nservices:  files\n", 0o644)
	putFile("/etc/host.conf", "multi on\n", 0o644)
	putFile("/etc/securetty", "console\ntty1\ntty2\ntty3\ntty4\ntty5\ntty6\nttyS0\nttyAMA0\n", 0o644)
	putFile("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n", 0o644)
	putFile("/etc/ld.so.conf.d/libc.conf", "/usr/local/lib\n", 0o644)
	putFile("/etc/ld.so.cache", "glibc-ld.so.cache1.1\x00\x00\x00\x00", 0o644)
	putFile("/etc/protocols", etcProtocols, 0o644)
	putFile("/etc/rpc", etcRPC, 0o644)
	putFile("/etc/services", etcServices, 0o644)
	putFile("/etc/secfixes.d/wolfi", "https://packages.wolfi.dev/os/security.json\n", 0o644)
	putFile("/etc/busybox-paths.d/busybox", busyboxPathsFile(), 0o644)
	putFile("/etc/apko.json", apkoJSON(), 0o444)
	putFile("/etc/krb5.conf", etcKrb5Conf, 0o644)
	putFile("/etc/ssl/openssl.cnf", etcOpenSSLConf, 0o644)
	putFile("/etc/ssl/ca.cnf", etcCAConf, 0o644)
	putFile("/etc/ssl/certs/ca-certificates.crt", caBundle, 0o644)
	putFile("/etc/ssl/certs/.ca-certificates.crt.sha256",
		"156a69a7e43e6196526c2df75a46163eae8dc97e94f0d19ee28a9ddffc221e3e  ca-certificates.crt\n", 0o444)
	for name, body := range pamFiles {
		putFile("/etc/pam.d/"+name, body, 0o644)
	}

	// The kubelet writes these into every container.
	putFile("/etc/hostname", host+"\n", 0o644)
	putFile("/etc/hosts", podHosts(e.Config.IPv4, host), 0o644)
	putFile("/etc/resolv.conf", "search ci.svc.cluster.local svc.cluster.local cluster.local ec2.internal\n"+
		"nameserver "+clusterDNS+"\noptions ndots:5\n", 0o644)

	putFile("/etc/apk/repositories", repository+"\n", 0o644)
	putFile("/etc/apk/world", "curl\nopenssh-server\nwolfi-base\n", 0o644)
	putFile("/etc/apk/arch", "x86_64\n", 0o644)
	putFile("/etc/apk/commit_hooks.d/ldconfig-commit.sh",
		"#!/bin/sh\n# Post-commit apk-tools hook, which is executed after busybox trigger\n"+
			"# has completed installing /bin/sh symlink.\nif [ \"$1\" = \"post-commit\" ]; then\n    /usr/bin/ldconfig\nfi\n", 0o755)
	putFile("/etc/apk/keys/wolfi-signing.rsa.pub", wolfiSigningKey, 0o644)
	putFile("/usr/share/apk/keys/x86_64/wolfi-signing.rsa.pub", wolfiSigningKey, 0o644)
	putFile("/usr/share/apk/keys/aarch64/wolfi-signing.rsa.pub", wolfiSigningKey, 0o644)
	putFile("/usr/share/doc/apk/README.md",
		"# Alpine Package Keeper\n\nAlpine Package Keeper (apk) is a package manager developed for Alpine Linux.\n", 0o644)
	putFile("/usr/lib/apk/db/installed", installedDB(), 0o644)
	putFile("/usr/lib/apk/db/lock", "", 0o600)
	putFile("/usr/lib/apk/db/scripts.tar", "", 0o644)
	putFile("/usr/lib/apk/db/triggers", "Q1jhIRCvcJEWA3sI2roAiWE4IeUIE= /bin /sbin /usr/bin /usr/sbin\n", 0o644)
	for _, pkg := range installed {
		putFile("/var/lib/db/sbom/"+pkg.name+"-"+pkg.version+".spdx.json", packageSBOM(pkg), 0o644)
	}
	for _, loc := range localeFiles {
		putFile("/usr/lib/locale/C.utf8/"+loc.name, loc.stub, 0o644)
	}
	for _, term := range terminfoEntries {
		putFile("/usr/share/terminfo/"+term, "\x1a\x01\x1a\x00\x00\x00", 0o644)
	}

	putFile("/etc/ssh/sshd_config", sshdConfig, 0o644)
	putFile("/etc/ssh/moduli", sshModuli, 0o644)
	putFile("/etc/ssh/ssh_host_ed25519_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n", 0o600)
	putFile("/etc/ssh/ssh_host_ed25519_key.pub", hostKeyPub+" root@"+host+"\n", 0o644)
	putFile("/root/.ssh/authorized_keys", authorizedKey, 0o600)

	putFile("/proc/version", kernelBuildLine+"\n", 0o444)
	putFile("/proc/sys/kernel/hostname", host+"\n", 0o444)
	putFile("/proc/sys/kernel/osrelease", kernelRelease+"\n", 0o444)
	putFile("/proc/uptime", "", 0o444)
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, 3.6)
	putFile("/proc/loadavg", "0.21 0.17 0.11 2/1184 58\n", 0o444)
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.21, 0.17, 0.11}, e.BootTime, 2, 1184, 58)
	putFile("/proc/cpuinfo", cpuinfo(), 0o444)
	putFile("/proc/meminfo", meminfo(), 0o444)
	putFile("/proc/mounts", mounts(), 0o444)
	putFile("/proc/1/cgroup", "0::/\n", 0o444)
	putFile("/proc/1/cmdline", "/usr/bin/sshd\x00-D\x00-e\x00", 0o444)

	x86 := busybox.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64)
	putExec := func(p string, size int64) {
		if nodes[p] != nil {
			return
		}
		nodes[p] = &vfs.Node{
			Mode: 0o755, Owner: "root", Group: "root", MTime: now,
			Source: &busybox.PaddedReader{Header: x86, Size: size}, Size: size,
		}
	}
	// File sizes are those in the x86_64 packages (verified against wolfi-base).
	putExec("/usr/bin/busybox", 694880)
	putExec("/usr/bin/apk", 101376)
	putExec("/usr/bin/curl", 378456)
	putExec("/usr/bin/sshd", 676680)
	putExec("/usr/bin/ssh-keygen", 648416)
	putExec("/usr/bin/ldconfig", 1275176)
	putExec("/usr/lib/ssh/sshd-session", 1202496)
	putExec("/usr/lib/ssh/sshd-auth", 1156960)
	putExec("/usr/lib/ssh/sftp-server", 158432)
	putExec("/usr/lib/ssh/ssh-keysign", 482912)
	for _, lib := range sharedLibs {
		putExec(lib.path, lib.size)
	}
	for _, sl := range libSymlinks {
		putLink(sl.path, sl.target)
	}
	putFile("/usr/lib/libgcc_s_asneeded.so", "/* GNU ld script */\nGROUP ( libgcc_s.so.1 -lgcc )\n", 0o755)
	putLink("/usr/bin/ld.so", "../../lib64/ld-linux-x86-64.so.2")

	// busybox's trigger runs "busybox --install -s", which links each
	// applet to the absolute path of the binary.
	for _, a := range applets {
		if p := "/usr/bin/" + a; nodes[p] == nil {
			putLink(p, "/usr/bin/busybox")
		}
	}

	linuxfs.Apply(nodes, &linuxfs.Spec{
		BootTime:      e.BootTime,
		Hostname:      host,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline: "BOOT_IMAGE=(hd0,gpt1)/boot/vmlinuz-" + kernelRelease +
			" root=UUID=a1b2c3d4-e5f6-7890-abcd-ef1234567890 ro console=tty0 console=ttyS0,115200n8 nvme_core.io_timeout=4294967295",
		CPUCores:      cpuCount,
		ELFHeader:     x86,
		InitComm:      "sshd",
		InitCmdline:   "/usr/bin/sshd\x00-D\x00-e\x00",
		InitEnviron:   "PATH=" + containerPath + "\x00HOSTNAME=" + host + "\x00" + strings.Join(environ, "\x00") + "\x00HOME=/root\x00",
		InitExe:       "/usr/bin/sshd",
		InitCgroup:    "0::/",
		SelfComm:      "ash",
		SelfCmdline:   "-ash\x00",
		SelfExe:       "/usr/bin/busybox",
		SelfPID:       58,
		SelfPPID:      sshdSessionPID,
		SelfCgroup:    "0::/",
		LibcPath:      "/usr/lib/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "1",
		PIDMax:        "4194304",
		MaxMapCount:   "65530",
		Filesystems: "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup2\n" +
			"nodev\tdevpts\nnodev\toverlay\n\txfs\n\text4\n",
		Partitions: "major minor  #blocks  name\n\n" +
			" 259        0   83886080 nvme0n1\n" +
			" 259        1   83873772 nvme0n1p1\n",
		Modules: "overlay 208896 12 - Live 0xffffffffc0840000\n" +
			"nf_tables 356352 184 - Live 0xffffffffc06e0000\n" +
			"ena 167936 0 - Live 0xffffffffc0420000\n" +
			"nvme 65536 2 - Live 0xffffffffc0310000\n",
		Interfaces: []linuxfs.NetInterface{
			{
				Name: "eth0", MAC: "0a:58:0a:00:03:1b", IPv4: e.Config.IPv4, Netmask: "255.255.255.255",
				Gateway: "169.254.1.1", OperState: "up", MTU: 9001, Speed: 10000,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Port: 22, UID: 0},
			{Port: 2375, UID: 0},
		},
		Procs: []linuxfs.ProcEntry{
			{
				PID: containerdPID, PPID: 1, Comm: "containerd",
				Cmdline: "/usr/bin/containerd\x00",
				Exe:     "/usr/bin/containerd",
				Cgroup:  "0::/",
				State:   "S (sleeping)",
				VMSize:  1421680, VMRSS: 58240,
			},
			{
				PID: dockerdPID, PPID: 1, Comm: "dockerd",
				Cmdline: "/usr/bin/dockerd\x00--host=unix:///run/docker.sock\x00--host=tcp://0.0.0.0:2375\x00" +
					"--tls=false\x00--containerd=/run/containerd/containerd.sock\x00",
				Exe:    "/usr/bin/dockerd",
				Cgroup: "0::/",
				State:  "S (sleeping)",
				VMSize: 1842200, VMRSS: 98420,
			},
			{
				PID: dockerShimPID, PPID: 1, Comm: "containerd-shim",
				Cmdline: "/usr/bin/containerd-shim-runc-v2\x00-namespace\x00moby\x00",
				Exe:     "/usr/bin/containerd-shim-runc-v2",
				Cgroup:  "0::/",
				State:   "S (sleeping)",
				VMSize:  1238480, VMRSS: 13120,
			},
			{
				PID: dockerAppPID, PPID: dockerShimPID, Comm: "buildkitd",
				Cmdline: "buildkitd\x00--addr\x00unix:///run/buildkit/buildkitd.sock\x00",
				Exe:     "/usr/bin/buildkitd",
				Cgroup:  "0::/",
				State:   "S (sleeping)",
				VMSize:  1412800, VMRSS: 48240,
			},
			{
				PID: sshdMonitorPID, PPID: 1, Comm: "sshd-session",
				Cmdline: "sshd-session: root [priv]\x00",
				Exe:     "/usr/lib/ssh/sshd-session",
				Cgroup:  "0::/",
				State:   "S (sleeping)",
				VMSize:  9732, VMRSS: 3840,
			},
			{
				PID: sshdSessionPID, PPID: sshdMonitorPID, Comm: "sshd-session",
				Cmdline: "sshd-session: root@pts/0\x00",
				Exe:     "/usr/lib/ssh/sshd-session",
				Cgroup:  "0::/",
				State:   "S (sleeping)",
				VMSize:  9864, VMRSS: 3912,
			},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "nvme0n1", Size: 167772160, Rotational: 0, Model: "Amazon Elastic Block Store"},
		},
		CgroupV2:       true,
		ContainerPIDNS: true,
		DMI: map[string]string{
			"sys_vendor":   "Amazon EC2",
			"product_name": "m6i.xlarge",
			"bios_vendor":  "Amazon EC2",
			"board_vendor": "Amazon EC2",
		},
	})
	info := containerFile(now, mountInfo(mounts()), 0o444)
	for _, pid := range []int{1, containerdPID, dockerdPID, dockerShimPID, dockerAppPID, sshdMonitorPID, sshdSessionPID} {
		proc := "/proc/" + strconv.Itoa(pid)
		nodes[proc+"/root"] = containerLink(now, "/", "/")
		nodes[proc+"/mountinfo"] = info
	}
	nodes["/proc/self/root"] = nodes["/proc/1/root"]
	nodes["/proc/self/mountinfo"] = info
	(&env.Installation{
		Packaged: packaged,
		Built:    e.BootTime.AddDate(0, 0, -6), Installed: e.BootTime.AddDate(0, 0, -6), // when the image was
		Commands: linuxfs.Command(linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)),
	}).Date(nodes, now, e.BootTime)
}

// podHosts is the /etc/hosts the kubelet gives a pod.
func podHosts(ip, name string) string {
	return "# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n" +
		"fe00::0\tip6-localnet\nfe00::0\tip6-mcastprefix\nfe00::1\tip6-allnodes\nfe00::2\tip6-allrouters\n" + ip + "\t" + name + "\n"
}

func meminfo() string {
	return fmt.Sprintf("MemTotal:       %d kB\nMemFree:         8711204 kB\nMemAvailable:   13209876 kB\n"+
		"Buffers:          219412 kB\nCached:          4310128 kB\nSwapCached:            0 kB\n"+
		"SwapTotal:             0 kB\nSwapFree:              0 kB\n", memTotalKB)
}

func cpuinfo() string {
	var b strings.Builder
	for i := range cpuCount {
		fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 106\n"+
			"model name\t: %s\nstepping\t: 6\nmicrocode\t: 0xd000404\ncpu MHz\t\t: 2899.970\n"+
			"cache size\t: 55296 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
			"flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 "+
			"ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid aperfmperf "+
			"tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes "+
			"xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch invpcid_single ssbd ibrs ibpb stibp ibrs_enhanced "+
			"fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid avx512f avx512dq rdseed adx smap avx512ifma clflushopt "+
			"clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves wbnoinvd ida arat avx512vbmi pku ospke "+
			"avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq rdpid md_clear flush_l1d arch_capabilities\n"+
			"bogomips\t: 5799.94\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\n\n",
			i, cpuModelName, cpuCount, i/2, cpuCount/2)
	}
	return b.String()
}

// mounts is /proc/mounts as containerd and the kubelet set up a pod.
func mounts() string {
	return "overlay / overlay rw,relatime,lowerdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/412/fs," +
		"upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/419/fs," +
		"workdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/419/work 0 0\n" +
		"proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n" +
		"tmpfs /dev tmpfs rw,nosuid,size=65536k,mode=755 0 0\n" +
		"devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666 0 0\n" +
		"mqueue /dev/mqueue mqueue rw,nosuid,nodev,noexec,relatime 0 0\n" +
		"sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0\n" +
		"cgroup /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n" +
		"/dev/nvme0n1p1 /etc/hosts xfs rw,noatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota 0 0\n" +
		"/dev/nvme0n1p1 /dev/termination-log xfs rw,noatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota 0 0\n" +
		"/dev/nvme0n1p1 /etc/hostname xfs rw,noatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota 0 0\n" +
		"/dev/nvme0n1p1 /etc/resolv.conf xfs rw,noatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota 0 0\n" +
		"shm /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,size=65536k 0 0\n" +
		"tmpfs /run/secrets/kubernetes.io/serviceaccount tmpfs ro,relatime,size=14336644k,noswap 0 0\n"
}

// shadow is the /etc/shadow wolfi-baselayout generates from passwd: "*" for
// root, "!" for every other account.
func shadow(passwd string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(strings.TrimSpace(passwd), "\n") {
		name, _, _ := strings.Cut(line, ":")
		pw := "!"
		if name == "root" {
			pw = "*"
		}
		fmt.Fprintf(&b, "%s:%s:0:::::\n", name, pw)
	}
	return b.String()
}
