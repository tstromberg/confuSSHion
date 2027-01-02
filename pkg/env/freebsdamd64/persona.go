package freebsdamd64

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

// What the base system of FreeBSD 15.1 and its packages own on a patched
// amd64 host and in the arm64 release; see env.Installation.
var (
	//go:embed packaged_amd64.txt
	packagedAMD64 string
	//go:embed packaged_arm64.txt
	packagedARM64 string
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, "root", "wheel", now)
	for _, dir := range []string{
		"/bin", "/boot", "/data", "/dev", "/etc", "/etc/rc.d", "/etc/ssh", "/home", "/home/ops", "/home/ops/.ssh", "/home/ahansen",
		"/mnt", "/proc", "/root", "/root/.ssh", "/sbin", "/tmp",
		"/usr", "/usr/bin", "/usr/home", "/usr/libexec", "/usr/local", "/usr/local/bin", "/usr/local/etc",
		"/usr/local/sbin", "/usr/sbin", "/usr/share",
		"/var", "/var/cron", "/var/cron/tabs", "/var/empty", "/var/log", "/var/mail", "/var/run", "/var/tmp", "/zroot",
	} {
		if existing := nodes[dir]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			continue
		}
		mode := fs.FileMode(0o755)
		owner, group := "root", "wheel"
		switch dir {
		case "/tmp", "/var/tmp":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh", "/var/cron/tabs":
			mode = 0o700
		case "/var/cron":
			mode = 0o750
		case "/home/ops":
			owner, group = "ops", "ops"
		case "/home/ops/.ssh":
			mode = 0o700
			owner, group = "ops", "ops"
		case "/home/ahansen":
			owner, group = "ahansen", "ahansen"
		default:
		}
		ensureDir(nodes, dir, mode, owner, group, now)
	}

	seedFreeBSDDevices(nodes, now)
	if e.Config.ReferenceHost != "" {
		setFile(nodes, "/etc/timezone", "America/New_York\n", 0o644, "root", "wheel", now)
	}
	if e.Config.ReferenceHost != "" {
		for _, name := range []string{"nvd0", "nvd0p1", "nvd0p2", "nvd0p3", "nvd1", "nvd1p1", "nvd1p2", "nvd1p3", "nvme0", "nvme0ns1", "nvme1", "nvme1ns1"} {
			delete(nodes, "/dev/"+name)
		}
		devices := []string{"nda0", "nda0p1", "nda0p2", "nda0p3", "nda0p4"}
		if e.Config.ReferenceHost == "smaug" {
			devices = []string{"nda0", "nda1", "nda2", "nda3", "da0", "da1", "da2", "da3", "da4", "da5"}
			ensureDir(nodes, "/dev/diskid", 0o755, "root", "wheel", now)
			for _, id := range []string{"DISK-25278B800706", "DISK-25390T801450"} {
				for _, suffix := range []string{"", "p1", "p2", "p3"} {
					devices = append(devices, "diskid/"+id+suffix)
				}
			}
		}
		for _, name := range devices {
			nodes["/dev/"+name] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o640, Owner: "root", Group: "operator", MTime: now}
		}
	}
	setFile(nodes, "/boot/loader.conf",
		"zfs_load=\"YES\"\nhw.nvme.use_nvd=\"1\"\n",
		0o644, "root", "wheel", now)

	if e.Config.ReferenceHost != "" {
		setFile(nodes, "/etc/os-release", fmt.Sprintf("NAME=FreeBSD\nVERSION=\"%s\"\nVERSION_ID=\"15.1\"\nID=freebsd\nANSI_COLOR=\"0;31\"\nPRETTY_NAME=\"FreeBSD %s\"\nCPE_NAME=\"cpe:/o:freebsd:freebsd:15.1\"\nHOME_URL=\"https://FreeBSD.org/\"\nBUG_REPORT_URL=\"https://bugs.FreeBSD.org/\"\n", e.identity.release, e.identity.release), 0o644, "root", "wheel", now)
	} else if nodes["/etc/os-release"] == nil {
		setFile(nodes, "/etc/os-release",
			"NAME=FreeBSD\n"+
				"VERSION=\"15.1-RELEASE-p2\"\n"+
				"VERSION_ID=\"15.1\"\n"+
				"ID=freebsd\n"+
				"ANSI_COLOR=\"0;31\"\n"+
				"PRETTY_NAME=\"FreeBSD 15.1-RELEASE-p2\"\n"+
				"HOME_URL=\"https://FreeBSD.org/\"\n",
			0o644, "root", "wheel", now)
	}

	setFile(nodes, "/etc/rc.conf", fmt.Sprintf(
		"hostname=\"%s.%s\"\n"+
			"ifconfig_igb0=\"inet %s netmask 255.255.255.0\"\n"+
			"defaultrouter=\"%s\"\n"+
			"sshd_enable=\"YES\"\n"+
			"ntpd_enable=\"YES\"\n"+
			"zfs_enable=\"YES\"\n"+
			"pf_enable=\"YES\"\n"+
			"dumpdev=\"AUTO\"\n",
		e.Config.Hostname, e.Config.Domain, e.Config.IPv4, e.Config.Gateway,
	), 0o644, "root", "wheel", now)

	setFile(nodes, "/etc/hosts", fmt.Sprintf(
		"::1\t\t\tlocalhost localhost.%s\n"+
			"127.0.0.1\t\tlocalhost localhost.%s\n"+
			"%s\t\t%s.%s %s\n",
		e.Config.Domain, e.Config.Domain, e.Config.IPv4, e.Config.Hostname, e.Config.Domain, e.Config.Hostname,
	), 0o644, "root", "wheel", now)

	setFile(nodes, "/etc/resolv.conf",
		fmt.Sprintf("search %s\nnameserver %s\n", e.Config.Domain, e.Config.Gateway),
		0o644, "root", "wheel", now)
	if nodes["/etc/crontab"] == nil {
		setFile(nodes, "/etc/crontab",
			"# /etc/crontab - root's crontab for FreeBSD\n"+
				"SHELL=/bin/sh\n"+
				"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n"+
				"*/5\t*\t*\t*\t*\troot\t/usr/libexec/atrun\n"+
				"1\t3\t*\t*\t*\troot\tperiodic daily\n"+
				"15\t4\t*\t*\t6\troot\tperiodic weekly\n"+
				"30\t5\t1\t*\t*\troot\tperiodic monthly\n",
			0o644, "root", "wheel", now)
	}
	setFile(nodes, "/etc/fstab",
		"# Device\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n"+
			"/dev/nvd0p2\t\tnone\t\tswap\tsw\t\t0\t0\n"+
			"/dev/nvd1p2\t\tnone\t\tswap\tsw\t\t0\t0\n",
		0o644, "root", "wheel", now)
	switch e.Config.ReferenceHost {
	case "bilbo":
		setFile(nodes, "/etc/fstab", "# Device\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n/dev/gpt/efiboot0\t\t/boot/efi\tmsdosfs\trw\t\t2\t2\n/dev/nda0p3\t\tnone\tswap\tsw\t\t0\t0\n", 0o644, "root", "wheel", now)
	case "smaug":
		setFile(nodes, "/etc/fstab", "# Device\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n#/dev/gpt/efiboot0\t\t/boot/efi\tmsdosfs\trw\t\t2\t2\n#/dev/nda1p2\t\tnone\tswap\tsw\t\t0\t0\n#/dev/nda2p2\t\tnone\tswap\tsw\t\t0\t0\n/dev/diskid/DISK-25278B800706p1 /boot/efi msdosfs rw,late,failok 2 2\n/dev/diskid/DISK-25278B800706p2 none swap sw 0 0\n/dev/diskid/DISK-25390T801450p2 none swap sw 0 0\n", 0o644, "root", "wheel", now)
	}
	setFile(nodes, "/etc/pf.conf",
		"ext_if=\"igb0\"\n"+
			"set skip on lo0\n"+
			"block in all\n"+
			"pass out all keep state\n"+
			"pass in on $ext_if proto tcp to port 22 keep state\n",
		0o600, "root", "wheel", now)
	setFile(nodes, "/etc/ssh/sshd_config",
		"Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem\tsftp\t/usr/libexec/sftp-server\n",
		0o644, "root", "wheel", now)
	setFile(nodes, "/etc/motd.template", motdTemplate, 0o644, "root", "wheel", now)
	setFile(nodes, "/var/run/motd", e.MOTD, 0o644, "root", "wheel", now)
	if nodes["/etc/motd"] == nil {
		nodes["/etc/motd"] = &vfs.Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  "root",
			Group:  "wheel",
			MTime:  now,
			Target: "/var/run/motd",
			Size:   int64(len("/var/run/motd")),
		}
	}
	setFile(nodes, "/etc/sysctl.conf", "security.bsd.see_other_uids=0\n", 0o644, "root", "wheel", now)
	populateFreeBSDAccounts(nodes, now)

	setFile(nodes, "/root/.shrc", "PS1=\"\\u@\\h:\\w \\$ \"\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/home/ops/.shrc", "PS1=\"\\u@\\h:\\w \\$ \"\n", 0o644, "ops", "ops", now)
	setFile(nodes, "/home/ops/.sh_history",
		"freebsd-version -kru\nzpool status\nsockstat -4l\nservice -e\npkg info\n",
		0o600, "ops", "ops", now)

	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2")
	// Daemons log from boot; only the operator's login is recent.
	at := func(d time.Duration) string { return e.BootTime.Add(d).Format(time.Stamp) }
	login := time.Now().UTC().Add(-75 * time.Minute).Format(time.Stamp)
	setFile(nodes, "/var/log/auth.log",
		fmt.Sprintf("%s %s sshd[812]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[1428]: Accepted publickey for ops from %s port 52418 ssh2\n",
			at(17*time.Second), e.Config.Hostname, login, e.Config.Hostname, jumpIP),
		0o640, "root", "wheel", now)
	setFile(nodes, "/var/log/messages",
		fmt.Sprintf("%s %s kernel: FreeBSD %s (GENERIC)\n%s %s ntpd[614]: leapsecond file loaded\n",
			at(9*time.Second), e.Config.Hostname, osRelease, at(14*time.Second), e.Config.Hostname),
		0o644, "root", "wheel", now)

	machine := elf.EM_X86_64
	if e.identity.arch == "arm64" {
		machine = elf.EM_AARCH64
	}
	header := env.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, machine)
	header[7] = byte(elf.ELFOSABI_FREEBSD)
	image := env.CommandImage{Header: header, Loader: "/libexec/ld-elf.so.1", NoteOS: "FreeBSD", OSVersion: 1501000, Group: "wheel", Mode: 0o555}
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
	installStubs("/bin", []string{
		"sh", "csh", "tcsh", "freebsd-version", "cat", "chmod", "cp", "date", "dd", "df", "echo", "hostname",
		"ln", "ls", "mkdir", "mv", "pgrep", "pkill", "ps", "pwd", "rm", "rmdir", "sleep", "test", "[",
	})
	installStubs("/sbin", []string{
		"camcontrol", "dmesg", "fdisk", "geom", "gpart", "halt", "ifconfig", "init", "ipfw",
		"md5", "mount", "nvmecontrol", "pfctl", "ping", "poweroff", "reboot", "route",
		"sha1", "sha256", "sha512", "shutdown", "sysctl", "umount", "zfs", "zpool",
	})
	installStubs("/usr/bin", []string{
		"awk", "base64", "basename", "crontab", "cut", "dd", "dirname", "env", "false", "fetch", "file", "find",
		"getent", "grep", "egrep", "fgrep", "gunzip", "gzip", "head", "id", "killall", "last", "less", "locate", "man",
		"apropos", "whatis", "md5sum", "more", "nc", "netstat", "nice", "nohup", "nproc", "openssl", "passwd", "pgrep", "pkill",
		"readlink", "renice", "scp", "sed", "seq", "setsid", "sha1sum", "sha256sum", "sha512sum",
		"sockstat", "sort", "ssh", "stat", "strings", "strip", "su", "tail", "tar", "telnet",
		"timeout", "printf", "stdbuf", "top", "touch", "tr", "true", "tty",
		"uname", "uniq", "unzip", "uptime", "vi", "view", "vmstat", "w", "wc", "which",
		"who", "whoami", "logname", "groups", "xargs",
	})
	installStubs("/usr/sbin", []string{
		"chown", "cron", "jls", "nologin", "ntpd", "pciconf", "pkg", "service", "sshd", "swapinfo", "syslogd",
		"traceroute", "traceroute6",
		"pw", "adduser", "rmuser",
	})
	installStubs("/usr/libexec", []string{"sftp-server", "atrun"})
	for _, rc := range []string{"hostid", "zfs", "pf", "syslogd", "ntpd", "sshd", "cron"} {
		if nodes["/etc/rc.d/"+rc] == nil {
			setFile(nodes, "/etc/rc.d/"+rc, "#!/bin/sh\n# PROVIDE: "+rc+"\n. /etc/rc.subr\nname=\""+rc+"\"\nrun_rc_command \"$1\"\n", 0o555, "root", "wheel", now)
		}
	}
	if e.Config.ReferenceHost == "" {
		installStubs("/usr/local/bin", []string{"bash", "curl", "nvidia-smi", "screen", "sudo", "tmux", "wget"})
	} else {
		installStubs("/usr/local/bin", []string{"doas", "curl", "tmux"})
		if e.Config.ReferenceHost == "smaug" {
			installStubs("/usr/local/bin", []string{"wget"})
		}
	}
	env.ResolveNumericOwners(nodes)
	installation := env.Installation{
		Packaged: packagedAMD64, Built: time.Date(2026, 12, 2, 0, 39, 58, 0, time.UTC),
		Installed: now.AddDate(0, 0, -142), Commands: image,
	}
	if machine == elf.EM_AARCH64 {
		installation.Packaged, installation.Built = packagedARM64, time.Date(2026, 6, 12, 9, 52, 49, 0, time.UTC)
	}
	installation.Date(nodes, now, e.BootTime)
}

func populateFreeBSDAccounts(nodes map[string]*vfs.Node, now time.Time) {
	const defaultPasswd = "root:*:0:0:Charlie &:/root:/bin/sh\n" +
		"toor:*:0:0:Bourne-again Superuser:/root:\n" +
		"daemon:*:1:1:Owner of many system processes:/root:/usr/sbin/nologin\n" +
		"operator:*:2:5:System &:/:/usr/sbin/nologin\n" +
		"bin:*:3:7:Binaries Commands and Source:/:/usr/sbin/nologin\n" +
		"tty:*:4:65533:Tty Sandbox:/:/usr/sbin/nologin\n" +
		"kmem:*:5:65533:KMem Sandbox:/:/usr/sbin/nologin\n" +
		"games:*:7:13:Games pseudo-user:/:/usr/sbin/nologin\n" +
		"news:*:8:8:News Subsystem:/:/usr/sbin/nologin\n" +
		"man:*:9:9:Mister Man Pages:/usr/share/man:/usr/sbin/nologin\n" +
		"sshd:*:22:22:Secure Shell Daemon:/var/empty:/usr/sbin/nologin\n" +
		"smmsp:*:25:25:Sendmail Submission User:/var/spool/clientmqueue:/usr/sbin/nologin\n" +
		"mailnull:*:26:26:Sendmail Default User:/var/spool/mqueue:/usr/sbin/nologin\n" +
		"unbound:*:59:59:Unbound DNS Resolver:/var/unbound:/usr/sbin/nologin\n" +
		"proxy:*:62:62:Packet Filter pseudo-user:/nonexistent:/usr/sbin/nologin\n" +
		"www:*:80:80:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\n" +
		"ntpd:*:123:123:NTP Daemon:/var/db/ntp:/usr/sbin/nologin\n" +
		"_ypldap:*:160:160:YP LDAP unprivileged user:/var/empty:/usr/sbin/nologin\n" +
		"auditdistd:*:78:77:Auditdistd unprivileged user:/var/empty:/usr/sbin/nologin\n" +
		"nobody:*:65534:65534:Unprivileged user:/nonexistent:/usr/sbin/nologin\n"
	passwd := env.MergeColonEntries(env.ReadNodeText(nodes["/etc/passwd"]), defaultPasswd, []string{
		"mysql:*:88:88:MySQL Daemon:/var/db/mysql:/usr/sbin/nologin",
		"ops:*:1001:1001:Operations:/home/ops:/bin/sh",
		"ahansen:*:1002:1002:Anders Hansen:/home/ahansen:/bin/sh",
		"zfsbackup:*:1003:1003:ZFS Offsite Replication:/var/empty:/usr/sbin/nologin",
		"admin:*:1004:1004:System Administrator:/home/admin:/bin/sh",
		"deploy:*:1005:1005:Deployment User:/home/deploy:/bin/sh",
	})
	setFile(nodes, "/etc/passwd", passwd, 0o644, "root", "wheel", now)

	master := env.EnsureMasterPasswdSync(env.ReadNodeText(nodes["/etc/master.passwd"]), passwd, map[string]string{
		"root":    "$6$Q4a9xR7vN2mK8pL1$9xK3mP7qR2vT8wZ1aB4cD6eF8gH0jK2lM4nP6qR8sT0",
		"ops":     "$6$V7b2mN9kP4qR6tY8$2aC4eG6iK8mO0qS2uW4yA6cE8gI0kM2oQ4sU6wY8aC0",
		"ahansen": "$6$W8c3nO0lQ5rS7uZ9$4bD6fH8jL0nP2rT4vX6zB8dF0hJ2lN4pR6tV8xZ0bD2",
		"admin":   "$6$X9d4oP1mR6sT8vA0$6cE8gI0kM2oQ4sU6wY8aC0eG2iK4mO6qS8uW0yA2cE4",
		"deploy":  "$6$Y0e5pQ2nS7tU9wB1$8dF0hJ2lN4pR6tV8xZ0bD2fH4jL6nP8rT0vX2zB4dF6",
	})
	setFile(nodes, "/etc/master.passwd", master, 0o600, "root", "wheel", now)

	const defaultGroup = "wheel:*:0:root\ndaemon:*:1:\nkmem:*:2:\nsys:*:3:\ntty:*:4:\noperator:*:5:root\n" +
		"mail:*:6:\nbin:*:7:\nnews:*:8:\nman:*:9:\nstaff:*:20:\nsshd:*:22:\nwww:*:80:\nntpd:*:123:\nnobody:*:65534:\n"
	group := env.MergeGroupEntries(env.ReadNodeText(nodes["/etc/group"]), defaultGroup, []env.GroupSpec{
		{Name: "wheel", Passwd: "*", GID: 0, Members: []string{"root", "ops", "ahansen", "admin"}},
		{Name: "operator", Passwd: "*", GID: 5, Members: []string{"root", "ops", "admin"}},
		{Name: "staff", Passwd: "*", GID: 20, Members: []string{"ops", "ahansen", "admin", "deploy"}},
		{Name: "mysql", Passwd: "*", GID: 88},
		{Name: "ops", Passwd: "*", GID: 1001},
		{Name: "ahansen", Passwd: "*", GID: 1002},
		{Name: "zfsbackup", Passwd: "*", GID: 1003},
		{Name: "admin", Passwd: "*", GID: 1004},
		{Name: "deploy", Passwd: "*", GID: 1005},
	})
	setFile(nodes, "/etc/group", group, 0o644, "root", "wheel", now)
	ensureDir(nodes, "/home/admin", 0o750, "admin", "admin", now)
	ensureDir(nodes, "/home/deploy", 0o750, "deploy", "deploy", now)
}

func seedFreeBSDDevices(nodes map[string]*vfs.Node, now time.Time) {
	putChar := func(dev string, perm fs.FileMode, group string) {
		nodes[dev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | perm,
			Owner: "root",
			Group: group,
			MTime: now,
		}
	}
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/urandom", "/dev/random", "/dev/tty"} {
		putChar(dev, 0o666, "wheel")
	}
	putChar("/dev/console", 0o600, "wheel")
	for _, dev := range []string{
		"/dev/nvd0", "/dev/nvd0p1", "/dev/nvd0p2", "/dev/nvd0p3",
		"/dev/nvd1", "/dev/nvd1p1", "/dev/nvd1p2", "/dev/nvd1p3",
		"/dev/nvme0", "/dev/nvme0ns1", "/dev/nvme1", "/dev/nvme1ns1",
	} {
		putChar(dev, 0o640, "operator")
	}
	putChar("/dev/zfs", 0o666, "wheel")
	putChar("/dev/pci", 0o644, "wheel")
	putChar("/dev/pf", 0o600, "wheel")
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
