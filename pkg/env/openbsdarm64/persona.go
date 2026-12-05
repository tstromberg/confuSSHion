package openbsdarm64

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, "root", "wheel", now)
	for _, dir := range []string{
		"/bin", "/dev", "/etc", "/etc/ssh", "/home", "/home/ops", "/home/ops/.ssh",
		"/mnt", "/root", "/root/.ssh", "/sbin", "/tmp",
		"/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/usr/share",
		"/var", "/var/empty", "/var/log", "/var/mail", "/var/run", "/var/tmp",
	} {
		mode := fs.FileMode(0o755)
		owner, group := "root", "wheel"
		switch dir {
		case "/tmp", "/var/tmp":
			mode = fs.ModeSticky | 0o777
		case "/root", "/root/.ssh":
			mode = 0o700
		case "/home/ops":
			owner, group = "ops", "ops"
		case "/home/ops/.ssh":
			mode = 0o700
			owner, group = "ops", "ops"
		default:
		}
		ensureDir(nodes, dir, mode, owner, group, now)
	}

	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/console"} {
		nodes[dev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o666,
			Owner: "root",
			Group: "wheel",
			MTime: now,
		}
	}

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

	passwd := "root:*:0:0:Charlie &:/root:/bin/ksh\n" +
		"daemon:*:1:1:The devil himself:/root:/sbin/nologin\n" +
		"_sshd:*:27:27:sshd privsep:/var/empty:/sbin/nologin\n" +
		"_pflogd:*:64:64:pflogd privsep:/var/empty:/sbin/nologin\n" +
		"_syslogd:*:73:73:Syslog Daemon:/var/empty:/sbin/nologin\n" +
		"_ntp:*:83:83:NTP Daemon:/var/empty:/sbin/nologin\n" +
		"ops:*:1000:1000:Operations:/home/ops:/bin/ksh\n" +
		"nobody:*:32767:32767:Unprivileged user:/nonexistent:/sbin/nologin\n"
	setFile(nodes, "/etc/passwd", passwd, 0o644, "root", "wheel", now)
	setFile(nodes, "/etc/master.passwd",
		"root:$2b$10$Qk8nP4rS6tV9wX1yZ3aB5cD7eF9gH1jK3lM5nP7qR9sT1uV3wX5yZ::0:0:daemon:0:0:Charlie &:/root:/bin/ksh\n"+
			"ops:$2b$10$M2oQ4sU6wY8aC0eG2iK4mO6qS8uW0yA2cE4gI6kM8oQ0sU2wY4aC6::0:0:staff:0:0:Operations:/home/ops:/bin/ksh\n",
		0o600, "root", "wheel", now)
	setFile(nodes, "/etc/group",
		"wheel:*:0:root,ops\ndaemon:*:1:daemon\nstaff:*:20:root,ops\n_sshd:*:27:\nops:*:1000:\nnobody:*:32767:\n",
		0o644, "root", "wheel", now)

	setFile(nodes, "/root/.profile", "export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin\n", 0o644, "root", "wheel", now)
	setFile(nodes, "/home/ops/.profile", "export PS1='\\h\\$ '\n", 0o644, "ops", "ops", now)
	setFile(nodes, "/home/ops/.ksh_history",
		"uname -a\npfctl -si\nrcctl ls started\nsysctl hw.model hw.ncpu\nifconfig bse0\n",
		0o600, "ops", "ops", now)

	ts := time.Now().UTC().Add(-90 * time.Minute).Format("Jan _2 15:04:05")
	setFile(nodes, "/var/log/authlog",
		fmt.Sprintf("%s %s sshd[412]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[1024]: Accepted publickey for ops from 10.64.4.2 port 49182 ssh2\n",
			ts, e.Config.Hostname, ts, e.Config.Hostname),
		0o640, "root", "wheel", now)
	setFile(nodes, "/var/log/messages",
		fmt.Sprintf("%s %s /bsd: OpenBSD %s (GENERIC.MP) #0\n%s %s ntpd[388]: clock is now synced\n",
			ts, e.Config.Hostname, osRelease, ts, e.Config.Hostname),
		0o640, "root", "wheel", now)

	arm64Stub := make([]byte, 64)
	copy(arm64Stub, "\x7fELF\x02\x01\x01\x00")
	arm64Stub[16] = 3   // ET_DYN
	arm64Stub[18] = 183 // EM_AARCH64

	binTools := []string{
		"ksh", "sh", "cat", "chmod", "cp", "date", "dd", "df", "echo", "hostname",
		"ln", "ls", "mkdir", "mv", "ps", "pwd", "rm", "rmdir", "sleep", "tar", "test", "[",
	}
	sbinTools := []string{
		"dmesg", "halt", "ifconfig", "mount", "pfctl", "reboot", "route", "shutdown", "sysctl",
	}
	usrBinTools := []string{
		"awk", "basename", "crontab", "cut", "dirname", "doas", "env", "false", "file", "find",
		"ftp", "grep", "egrep", "fgrep", "gunzip", "gzip", "head", "id", "last", "less", "machine",
		"man", "apropos", "whatis", "md5sum", "more", "nc", "netstat", "nice", "nohup", "openssl", "passwd", "pgrep", "pkill",
		"readlink", "renice", "scp", "sed", "seq", "setsid", "sha1sum", "sha256sum", "sha512sum", "sort",
		"ssh", "stat", "strings", "strip", "su", "tail", "telnet", "timeout", "top", "touch", "tr", "true",
		"uname", "uniq", "unzip", "uptime", "vmstat", "w", "wc", "which", "who", "whoami", "logname", "groups", "xargs", "arch",
	}
	usrSbinTools := []string{
		"chown", "cron", "pcidump", "pkg_add", "pkg_info", "rcctl", "sshd",
	}
	usrLocalBin := []string{"bash", "curl", "screen", "tmux", "wget"}

	installStubs := func(dir string, names []string) {
		for _, name := range names {
			p := dir + "/" + name
			if nodes[p] == nil {
				nodes[p] = &vfs.Node{
					Mode:   0o755,
					Owner:  "root",
					Group:  "wheel",
					MTime:  now,
					Source: bytes.NewReader(arm64Stub),
					Size:   int64(len(arm64Stub)),
				}
			}
		}
	}
	installStubs("/bin", binTools)
	installStubs("/sbin", sbinTools)
	installStubs("/usr/bin", usrBinTools)
	installStubs("/usr/sbin", usrSbinTools)
	installStubs("/usr/local/bin", usrLocalBin)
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
