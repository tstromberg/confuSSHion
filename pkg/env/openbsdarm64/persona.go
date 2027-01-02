package openbsdarm64

import (
	"debug/elf"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// packaged is what packages of OpenBSD 8.0 own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, "root", "wheel", now)
	for _, dir := range []string{
		"/bin", "/dev", "/etc", "/etc/ssh", "/home", "/home/ops", "/home/ops/.ssh", "/home/mellis",
		"/mnt", "/root", "/root/.ssh", "/sbin", "/tmp",
		"/usr", "/usr/bin", "/usr/libexec", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/usr/share",
		"/var", "/var/cron", "/var/cron/tabs", "/var/empty", "/var/log", "/var/mail", "/var/run", "/var/tmp",
	} {
		mode := fs.FileMode(0o755)
		owner, group := "root", "wheel"
		switch dir {
		case "/tmp", "/var/tmp":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh":
			mode = 0o700
		case "/var/cron":
			mode = 0o555
		case "/var/cron/tabs":
			mode, group = fs.ModeSticky|0o730, "crontab"
		case "/home/ops":
			owner, group = "ops", "ops"
		case "/home/ops/.ssh":
			mode = 0o700
			owner, group = "ops", "ops"
		case "/home/mellis":
			owner, group = "mellis", "mellis"
		default:
		}
		ensureDir(nodes, dir, mode, owner, group, now)
	}

	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty"} {
		nodes[dev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o666,
			Owner: "root",
			Group: "wheel",
			MTime: now,
		}
	}
	nodes["/dev/console"] = &vfs.Node{
		Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o600,
		Owner: "root",
		Group: "wheel",
		MTime: now,
	}
	for _, part := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		nodes["/dev/sd0"+part] = &vfs.Node{
			Mode:  fs.ModeDevice | 0o640,
			Owner: "root",
			Group: "operator",
			MTime: now,
		}
		nodes["/dev/rsd0"+part] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o640,
			Owner: "root",
			Group: "operator",
			MTime: now,
		}
	}
	nodes["/dev/pci0"] = &vfs.Node{
		Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o644,
		Owner: "root",
		Group: "wheel",
		MTime: now,
	}
	nodes["/dev/usb0"] = &vfs.Node{
		Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o644,
		Owner: "root",
		Group: "wheel",
		MTime: now,
	}
	nodes["/dev/pf"] = &vfs.Node{
		Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o600,
		Owner: "root",
		Group: "wheel",
		MTime: now,
	}
	setFile(nodes, "/var/run/dmesg.boot", dmesgText(), 0o644, "root", "wheel", now)

	setFile(nodes, "/etc/myname", e.Config.Hostname+"."+e.Config.Domain+"\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/mygate", e.Config.Gateway+"\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/hostname.bse0", fmt.Sprintf("inet %s 255.255.255.0\n", e.Config.IPv4), 0o640, "root", "wheel", now)
	setFile(nodes, "/etc/hosts", fmt.Sprintf(
		"127.0.0.1\tlocalhost\n::1\t\tlocalhost\n%s\t%s.%s %s\n",
		e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname,
	), 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/resolv.conf",
		fmt.Sprintf("search %s\nnameserver %s\nlookup file bind\n", e.Config.Domain, e.Config.Gateway),
		0o644, "root", "wheel", now)
	setFile(nodes, "/etc/fstab",
		"c4b81a92e0d412f1.b none swap sw\n"+
			"c4b81a92e0d412f1.a / ffs rw 1 1\n"+
			"c4b81a92e0d412f1.d /tmp ffs rw,nodev,nosuid 1 2\n"+
			"c4b81a92e0d412f1.e /var ffs rw,nodev,nosuid 1 2\n"+
			"c4b81a92e0d412f1.f /usr ffs rw,nodev 1 2\n"+
			"c4b81a92e0d412f1.g /home ffs rw,nodev,nosuid 1 2\n",
		0o644, "root", "wheel", now)
	setFile(nodes, "/etc/pf.conf",
		"set skip on lo\n"+
			"block return\n"+
			"pass out quick inet\n"+
			"pass in on egress proto tcp to port ssh keep state\n",
		0o600, "root", "wheel", now)
	setFile(nodes, "/etc/doas.conf", "permit persist :wheel\n", 0o600, "root", "wheel", now)
	setFile(nodes, "/etc/rc.conf.local", "sshd_flags=\nntpd_flags=\npf=YES\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/ssh/sshd_config",
		"Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem\tsftp\t/usr/libexec/sftp-server\n",
		0o644, "root", "wheel", now)
	setFile(nodes, "/etc/motd", e.MOTD, 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/sysctl.conf", "#net.inet.ip.forwarding=1\n", 0o644, "root", "wheel", now)
	populateOpenBSDAccounts(nodes, now)

	setFile(nodes, "/root/.profile", "export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/home/ops/.profile", "export PS1='\\h\\$ '\n", 0o644, "ops", "ops", now)
	setFile(nodes, "/home/ops/.ksh_history",
		"uname -a\npfctl -si\nrcctl ls started\nsysctl hw.model hw.ncpu\nifconfig bse0\n",
		0o600, "ops", "ops", now)

	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.64.4.2")
	// Daemons log from boot; only the operator's login is recent.
	at := func(d time.Duration) string { return e.BootTime.Add(d).Format(time.Stamp) }
	login := time.Now().UTC().Add(-90 * time.Minute).Format(time.Stamp)
	setFile(nodes, "/var/log/authlog",
		fmt.Sprintf("%s %s sshd[412]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[1024]: Accepted publickey for ops from %s port 49182 ssh2\n",
			at(17*time.Second), e.Config.Hostname, login, e.Config.Hostname, jumpIP),
		0o640, "root", "wheel", now)
	setFile(nodes, "/var/log/messages",
		fmt.Sprintf("%s %s /bsd: OpenBSD %s (GENERIC.MP) #0\n%s %s ntpd[388]: clock is now synced\n",
			at(9*time.Second), e.Config.Hostname, osRelease, at(14*time.Second), e.Config.Hostname),
		0o640, "root", "wheel", now)

	header := env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_AARCH64)
	image := env.CommandImage{Header: header, Loader: "/usr/libexec/ld.so", NoteOS: "OpenBSD", Group: "wheel", Mode: 0o555}
	binTools := []string{
		"ksh", "sh", "cat", "chmod", "cp", "date", "dd", "df", "echo", "hostname",
		"ln", "ls", "md5", "mkdir", "mv", "ps", "pwd", "rm", "rmdir", "sha1", "sha256", "sha512", "sleep", "tar", "test", "[",
	}
	sbinTools := []string{
		"bioctl", "disklabel", "dmesg", "fdisk", "halt", "ifconfig", "init", "mount", "nologin", "pfctl", "pflogd", "ping",
		"reboot", "route", "shutdown", "swapctl", "sysctl", "umount",
	}
	usrBinTools := []string{
		"awk", "basename", "crontab", "cut", "dirname", "doas", "env", "false", "file", "find",
		"ftp", "grep", "egrep", "fgrep", "gunzip", "gzip", "head", "id", "last", "less", "locate", "machine",
		"man", "apropos", "whatis", "md5sum", "more", "nc", "netstat", "nice", "nohup", "nslookup", "openssl", "passwd", "printf", "pgrep", "pkill",
		"readlink", "renice", "scp", "sed", "seq", "setsid", "sha1sum", "sha256sum", "sha512sum", "sort",
		"ssh", "stat", "strings", "strip", "su", "tail", "telnet", "timeout", "top", "touch", "tr", "true", "tty", "vi", "view",
		"uname", "uniq", "unzip", "uptime", "vmstat", "w", "wc", "which", "who", "whoami", "logname", "groups", "xargs", "arch",
	}
	usrSbinTools := []string{
		"chown", "config", "cron", "ntpd", "pcidump", "pkg_add", "pkg_info", "rcctl", "sshd", "syslogd", "traceroute", "traceroute6", "usbdevs",
		"useradd", "adduser", "usermod", "userdel", "userinfo", "user",
		"groupadd", "groupdel", "groupinfo", "group",
	}
	usrLocalBin := []string{"bash", "curl", "screen", "tmux", "wget"}

	installStubs := func(dir string, names []string) {
		for _, name := range names {
			p := dir + "/" + name
			if nodes[p] == nil {
				n := image.Node(p, now)
				if dir == "/usr/local/bin" {
					n.Mode |= 0o200
				}
				nodes[p] = n
			}
		}
	}
	installStubs("/bin", binTools)
	installStubs("/sbin", sbinTools)
	installStubs("/usr/bin", usrBinTools)
	installStubs("/usr/sbin", usrSbinTools)
	installStubs("/usr/local/bin", usrLocalBin)
	installStubs("/usr/libexec", []string{"sftp-server"})
	if nodes["/bsd"] == nil {
		bsd := image.Node("/bsd", now)
		bsd.Mode = 0o600
		nodes["/bsd"] = bsd
	}
	env.ResolveNumericOwners(nodes)
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2026, 10, 7, 9, 26, 44, 0, time.UTC),
		Installed: now.AddDate(0, 0, -76),
		Commands:  image,
	}).Date(nodes, now, e.BootTime)
}

func ensureDir(nodes map[string]*vfs.Node, dir string, mode fs.FileMode, owner, group string, mtime time.Time) {
	if n := nodes[dir]; n != nil && n.Mode.IsDir() {
		return
	}
	nodes[dir] = &vfs.Node{
		Mode:  fs.ModeDir | mode,
		Owner: owner,
		Group: group,
		MTime: mtime,
		Size:  512,
	}
}

func setFile(nodes map[string]*vfs.Node, filePath, content string, mode fs.FileMode, owner, group string, mtime time.Time) {
	data := []byte(content)
	nodes[filePath] = &vfs.Node{
		Mode:  mode,
		Owner: owner,
		Group: group,
		MTime: mtime,
		Data:  data,
		Size:  int64(len(data)),
	}
}

func readNodeText(n *vfs.Node) string {
	if n == nil {
		return ""
	}
	if len(n.Data) > 0 {
		return string(n.Data)
	}
	if n.Source != nil && n.Size > 0 {
		if raw, err := io.ReadAll(io.NewSectionReader(n.Source, 0, n.Size)); err == nil {
			return string(raw)
		}
	}
	return ""
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	groupNames := make(map[int]string)
	for line := range strings.Lines(readNodeText(nodes["/etc/group"])) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 3 {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				groupNames[gid] = f[0]
			}
		}
	}
	var users []env.User
	for line := range strings.Lines(readNodeText(nodes["/etc/passwd"])) {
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
			grp = strconv.Itoa(gid)
		}
		users = append(users, env.User{
			Name:  f[0],
			UID:   uid,
			GID:   gid,
			Group: grp,
			GECOS: f[4],
			Home:  f[5],
			Shell: f[6],
		})
	}
	return users
}

func populateOpenBSDAccounts(nodes map[string]*vfs.Node, now time.Time) {
	const defaultPasswd = "root:*:0:0:Charlie &:/root:/bin/ksh\n" +
		"daemon:*:1:1:The devil himself:/root:/sbin/nologin\n" +
		"operator:*:2:5:System &:/operator:/sbin/nologin\n" +
		"bin:*:3:7:Binaries Commands and Source:/:/sbin/nologin\n" +
		"build:*:21:21:Build user:/var/empty:/sbin/nologin\n" +
		"_sshd:*:27:27:sshd privsep:/var/empty:/sbin/nologin\n" +
		"_pflogd:*:64:64:pflogd privsep:/var/empty:/sbin/nologin\n" +
		"_bgpd:*:75:75:BGP Daemon:/var/empty:/sbin/nologin\n" +
		"_tcpdump:*:76:76:tcpdump:/var/empty:/sbin/nologin\n" +
		"_dhcp:*:77:77:DHCP programs:/var/empty:/sbin/nologin\n" +
		"_syslogd:*:73:73:Syslog Daemon:/var/empty:/sbin/nologin\n" +
		"_ntp:*:83:83:NTP Daemon:/var/empty:/sbin/nologin\n" +
		"_smtpd:*:95:95:SMTP Daemon:/var/empty:/sbin/nologin\n" +
		"_smtpq:*:103:103:SMTPD Queue:/var/empty:/sbin/nologin\n" +
		"_file:*:104:104:file(1) privsep:/var/empty:/sbin/nologin\n" +
		"_pkgfetch:*:57:57:pkg_add(1) fetch:/var/empty:/sbin/nologin\n" +
		"_syspatch:*:112:112:syspatch unprivileged user:/var/empty:/sbin/nologin\n" +
		"_slaacd:*:115:115:SLAAC Daemon:/var/empty:/sbin/nologin\n" +
		"_unwind:*:48:48:unwind Daemon:/var/empty:/sbin/nologin\n" +
		"_acme:*:110:110:acme-client:/var/empty:/sbin/nologin\n" +
		"nobody:*:32767:32767:Unprivileged user:/nonexistent:/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"ops:*:1000:1000:Operations:/home/ops:/bin/ksh",
		"mellis:*:1001:1001:Mark Ellis:/home/mellis:/bin/ksh",
		"backup:*:1002:1002:Offsite Backup:/var/empty:/sbin/nologin",
		"admin:*:1003:1003:System Administrator:/home/admin:/bin/ksh",
		"user:*:1004:1004:Local User:/home/user:/bin/ksh",
	})
	setFile(nodes, "/etc/passwd", passwd, 0o644, "root", "wheel", now)

	master := env.EnsureMasterPasswdSync(env.ReadNodeText(nodes["/etc/master.passwd"]), passwd, map[string]string{
		"root":   "$2b$10$Qk8nP4rS6tV9wX1yZ3aB5cD7eF9gH1jK3lM5nP7qR9sT1uV3wX5yZ",
		"ops":    "$2b$10$M2oQ4sU6wY8aC0eG2iK4mO6qS8uW0yA2cE4gI6kM8oQ0sU2wY4aC6",
		"mellis": "$2b$10$N4qS6uW8yA0cE2gI4kM6oQ8sU0wY2aC4eG6iK8mO0qS2uW4yA6cE8",
		"admin":  "$2b$10$P6sU8wY0aC2eG4iK6mO8qS0uW2yA4cE6gI8kM0oQ2sU4wY6aC8eG0",
		"user":   "$2b$10$R8uW0yA2cE4gI6kM8oQ0sU2wY4aC6eG8iK0mO2qS4uW6yA8cE0gI2",
	})
	setFile(nodes, "/etc/master.passwd", master, 0o600, "root", "wheel", now)

	const defaultGroup = "wheel:*:0:root\ndaemon:*:1:daemon\nkmem:*:2:root\nsys:*:3:root\ntty:*:4:root\n" +
		"operator:*:5:root\nbin:*:7:\nstaff:*:20:root\n_sshd:*:27:\n_pflogd:*:64:\n_syslogd:*:73:\n" +
		"_ntp:*:83:\n_smtpd:*:95:\n_syspatch:*:112:\nnobody:*:32767:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "wheel", Passwd: "*", GID: 0, Members: []string{"root", "ops", "mellis", "admin"}},
		{Name: "operator", Passwd: "*", GID: 5, Members: []string{"root", "ops", "admin"}},
		{Name: "staff", Passwd: "*", GID: 20, Members: []string{"root", "ops", "mellis", "admin", "user"}},
		{Name: "ops", Passwd: "*", GID: 1000},
		{Name: "mellis", Passwd: "*", GID: 1001},
		{Name: "backup", Passwd: "*", GID: 1002},
		{Name: "admin", Passwd: "*", GID: 1003},
		{Name: "user", Passwd: "*", GID: 1004},
	})
	setFile(nodes, "/etc/group", group, 0o644, "root", "wheel", now)
	ensureDir(nodes, "/home/admin", 0o750, "admin", "admin", now)
	ensureDir(nodes, "/home/user", 0o750, "user", "user", now)
}
