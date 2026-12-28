package haiku

import (
	"fmt"
	"io"
	"io/fs"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime.Add(5 * time.Minute)
	ensureDir(nodes, "/", 0o755, now)
	for _, dir := range []string{
		"/boot", "/boot/home", "/boot/home/Desktop", "/boot/home/mail",
		"/boot/home/config", "/boot/home/config/bin", "/boot/home/config/lib",
		"/boot/home/config/non-packaged", "/boot/home/config/non-packaged/bin",
		"/boot/home/config/packages", "/boot/home/config/settings",
		"/boot/home/config/settings/ssh", "/boot/home/config/settings/network",
		"/boot/system", "/boot/system/apps", "/boot/system/bin", "/boot/system/cache",
		"/boot/system/cache/tmp", "/boot/system/data", "/boot/system/lib",
		"/boot/system/non-packaged", "/boot/system/non-packaged/bin",
		"/boot/system/packages", "/boot/system/preferences", "/boot/system/servers",
		"/boot/system/settings", "/boot/system/settings/etc", "/boot/system/settings/network",
		"/boot/system/settings/ssh", "/boot/system/var", "/boot/system/var/empty",
		"/boot/system/var/log", "/dev", "/dev/bus", "/dev/bus/pci", "/dev/bus/usb",
		"/dev/bus/usb/0", "/dev/disk", "/dev/disk/scsi", "/dev/disk/scsi/0",
		"/dev/disk/scsi/0/0", "/dev/disk/scsi/0/0/0", "/dev/net", "/dev/net/ipro1000",
	} {
		mode := fs.FileMode(0o755)
		if dir == "/boot/system/cache/tmp" {
			mode = fs.ModeSticky | 0o777
		}
		ensureDir(nodes, dir, mode, now)
	}

	// Haiku POSIX compatibility symlinks at /.
	for _, sym := range [][2]string{
		{"/bin", "/boot/system/bin"},
		{"/etc", "/boot/system/settings/etc"},
		{"/var", "/boot/system/var"},
		{"/tmp", "/boot/system/cache/tmp"},
	} {
		nodes[sym[0]] = &vfs.Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  "user",
			Group:  "root",
			MTime:  now,
			Target: sym[1],
			Size:   int64(len(sym[1])),
		}
	}

	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty"} {
		nodes[dev] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o666,
			Owner: "user",
			Group: "root",
			MTime: now,
		}
	}
	for _, dev := range []string{"/dev/disk/scsi/0/0/0/raw", "/dev/disk/scsi/0/0/0/0"} {
		nodes[dev] = &vfs.Node{
			Mode:  fs.ModeDevice | 0o600,
			Owner: "user",
			Group: "root",
			MTime: now,
		}
	}
	nodes["/dev/net/ipro1000/0"] = &vfs.Node{
		Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o600,
		Owner: "user",
		Group: "root",
		MTime: now,
	}
	for _, usb := range []string{"/dev/bus/usb/0/hub", "/dev/bus/usb/0/1"} {
		nodes[usb] = &vfs.Node{
			Mode:  fs.ModeDevice | fs.ModeCharDevice | 0o644,
			Owner: "user",
			Group: "root",
			MTime: now,
		}
	}

	setFile(nodes, "/boot/system/settings/etc/passwd",
		"user:x:0:0:Baron Arnold:/boot/home:/bin/bash\n"+
			"root:x:0:0:Baron Arnold:/boot/home:/bin/bash\n"+
			"admin:x:0:0:System Admin:/boot/home:/bin/bash\n"+
			"sshd:x:27:27:sshd privilege separation:/boot/system/var/empty:/bin/false\n"+
			"nobody:x:65534:65534:Nobody:/nonexistent:/bin/false\n",
		0o644, now)
	setFile(nodes, "/boot/system/settings/etc/group",
		"root:x:0:user,root,admin\nsshd:x:27:sshd\nusers:x:100:user,admin\nnobody:x:65534:\n", 0o644, now)
	setFile(nodes, "/boot/system/settings/etc/hosts",
		fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s %s.%s\n::1\t\tlocalhost\n",
			e.Config.IPv4, e.Config.Hostname, e.Config.Hostname, e.Config.Domain),
		0o644, now)
	if _, exists := nodes["/boot/system/settings/etc/profile"]; !exists {
		setFile(nodes, "/boot/system/settings/etc/profile",
			"echo \"Welcome to the Haiku shell.\"\necho\n",
			0o644, now)
	}
	setFile(nodes, "/boot/system/settings/network/hostname", e.Config.Hostname+"\n", 0o644, now)
	setFile(nodes, "/boot/system/settings/network/interfaces",
		fmt.Sprintf("interface /dev/net/ipro1000/0 {\n\taddress {\n\t\tfamily inet\n\t\taddress %s\n\t\tmask %s\n\t}\n}\n",
			e.Config.IPv4, e.Config.Netmask),
		0o644, now)
	setFile(nodes, "/boot/system/settings/network/resolv.conf", "nameserver "+e.Config.Gateway+"\n", 0o644, now)
	setFile(nodes, "/boot/system/settings/ssh/sshd_config",
		"Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem\tsftp\t/boot/system/lib/sftp-server\n",
		0o644, now)

	setFile(nodes, "/boot/home/.profile", "export PS1='\\w> '\n", 0o644, now)
	setFile(nodes, "/boot/home/.bash_history",
		"sysinfo\nuname -a\npkgman list\nifconfig\nlistdev\ndf\n", 0o600, now)
	setFile(nodes, "/boot/home/Desktop/Welcome.txt",
		"Haiku R1/beta5 (x86_64) workstation\nRevision: "+kernelRevision+"\n", 0o644, now)
	setFile(nodes, "/boot/system/var/log/syslog",
		fmt.Sprintf("KERN: Welcome to kernel debugger output!\n"+
			"KERN: Haiku revision: %s, debug level: 0\n"+
			"KERN: CPU 0: type 0 family 6 extended_family 0 model 142 stepping 10, Intel(R) Core(TM) i5-8250U\n"+
			"KERN: ahci: port 0: SATA device detected (3.0 Gbps)\n"+
			"KERN: scsi_disk: /dev/disk/scsi/0/0/0/raw: Crucial M4-CT064M4SSD2, 64.00 GiB (134217728 blocks of 512 bytes)\n"+
			"KERN: bfs: mounted \"Haiku\" (/dev/disk/scsi/0/0/0/0) at /boot (64.00 GiB, 2048 byte blocks)\n"+
			"KERN: net_server: interface /dev/net/ipro1000/0 configured with %s/%s\n"+
			"DAEMON 'sshd': Server listening on 0.0.0.0 port 22.\n",
			kernelRevision, e.Config.IPv4, e.Config.Netmask),
		0o644, now)

	// Stubs for tools supplied by HaikuPorts packages (bash, coreutils, openssh, etc.)
	// when running from the core haiku HPKG alone.
	x86Stub := make([]byte, 64)
	copy(x86Stub, "\x7fELF\x02\x01\x01\x00")
	x86Stub[16] = 3  // ET_DYN
	x86Stub[18] = 62 // EM_X86_64
	tools := []string{
		"bash", "sh", "true", "false", "echo", "test", "[",
		"sleep", "nohup", "setsid", "nice", "timeout", "screen", "tmux",
		"pwd", "env", "which", "basename", "dirname",
		"readlink", "seq", "xargs", "renice", "strip", "cat", "more", "less",
		"rm", "mkdir", "rmdir", "cp", "mv", "touch", "chmod", "chown", "ln",
		"find", "file", "strings", "dd", "tar", "gzip", "gunzip", "unzip",
		"sha256sum", "sha512sum", "sha1sum", "md5sum", "base64", "openssl",
		"head", "tail", "grep", "egrep", "fgrep", "wc", "sort", "uniq",
		"cut", "tr", "sed", "awk", "date", "whoami", "logname", "groups",
		"man", "apropos", "whatis",
		"uname", "sysinfo", "pkgman", "ps", "top", "vi", "vim", "view", "df", "mount", "mountvolume", "ifconfig", "route",
		"netstat", "listdev", "listusb", "driveinfo", "listarea", "listsem", "listattr", "catattr",
		"lsindex", "query", "uptime", "hostname", "id", "who", "ls", "stat",
		"passwd", "su", "ping", "traceroute", "shutdown", "reboot", "wget", "curl", "scp", "ssh", "sshd", "telnet", "nc",
		"useradd", "usermod", "userdel", "groupadd",
	}
	for _, name := range tools {
		p := "/boot/system/bin/" + name
		if nodes[p] == nil {
			sz := haikuToolSize(name)
			nodes[p] = &vfs.Node{
				Mode:   0o755,
				Owner:  "user",
				Group:  "root",
				MTime:  now,
				Source: &paddedReader{header: x86Stub, size: sz},
				Size:   sz,
			}
		}
	}
	// Seed Haiku system servers, Tracker/Deskbar, and sftp-server referenced by ps and sshd_config.
	for _, bin := range []string{
		"/boot/system/servers/launch_daemon",
		"/boot/system/servers/package_daemon",
		"/boot/system/servers/registrar",
		"/boot/system/servers/app_server",
		"/boot/system/servers/input_server",
		"/boot/system/servers/net_server",
		"/boot/system/Tracker",
		"/boot/system/Deskbar",
		"/boot/system/lib/sftp-server",
	} {
		if nodes[bin] == nil {
			sz := haikuToolSize(bin)
			nodes[bin] = &vfs.Node{
				Mode:   0o755,
				Owner:  "user",
				Group:  "root",
				MTime:  now,
				Source: &paddedReader{header: x86Stub, size: sz},
				Size:   sz,
			}
		}
	}
}

func haikuToolSize(name string) int64 {
	switch name {
	case "bash", "sh":
		return 1142784
	case "ls":
		return 142336
	case "sshd":
		return 835584
	case "ssh":
		return 761856
	case "openssl":
		return 712704
	case "awk":
		return 540672
	case "wget":
		return 462848
	case "tar":
		return 425984
	case "curl":
		return 348160
	case "find":
		return 278528
	case "grep", "egrep", "fgrep":
		return 221184
	case "sed":
		return 139264
	case "passwd":
		return 65536
	default:
		var h int64
		for i := range len(name) {
			h = h*31 + int64(name[i])
		}
		if h < 0 {
			h = -h
		}
		return 36864 + (h%32)*4096
	}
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

func ensureDir(nodes map[string]*vfs.Node, dir string, mode fs.FileMode, mtime time.Time) {
	if n := nodes[dir]; n != nil && n.Mode.IsDir() {
		return
	}
	nodes[dir] = &vfs.Node{
		Mode:  fs.ModeDir | mode,
		Owner: "user",
		Group: "root",
		MTime: mtime,
		Size:  2048,
	}
}

func setFile(nodes map[string]*vfs.Node, filePath, content string, mode fs.FileMode, mtime time.Time) {
	data := []byte(content)
	nodes[filePath] = &vfs.Node{
		Mode:  mode,
		Owner: "user",
		Group: "root",
		MTime: mtime,
		Data:  data,
		Size:  int64(len(data)),
	}
}
