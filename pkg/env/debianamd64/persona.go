package debianamd64

import (
	"debug/elf"
	_ "embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// packaged is what packages of Debian sid own; see env.Installation.
//
//go:embed packaged.txt
var packaged string

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := time.Now().UTC()
	elfHdr := linuxfs.ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64)

	ensureDir := func(p string, mode fs.FileMode, owner, group string) {
		p = path.Clean(p)
		if p == "/" || p == "." {
			if nodes["/"] == nil {
				nodes["/"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 4096}
			}
			return
		}
		// Preserve merged-/usr symlinks (e.g. /bin -> usr/bin) from a real Debian rootfs.
		if existing := nodes[p]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			return
		}
		var missing []string
		for cur := p; cur != "/" && nodes[cur] == nil; cur = path.Dir(cur) {
			missing = append(missing, cur)
		}
		for _, d := range slices.Backward(missing) {
			m := fs.FileMode(0o755)
			o, g := "root", "root"
			if d == p {
				if mode != 0 {
					m = mode
				}
				if owner != "" {
					o = owner
				}
				if group != "" {
					g = group
				}
			}
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | m, Owner: o, Group: g, MTime: now, Size: 4096}
		}
		if existing := nodes[p]; existing != nil && existing.Mode.IsDir() {
			if mode != 0 {
				existing.Mode = fs.ModeDir | mode
			}
			if owner != "" {
				existing.Owner = owner
			}
			if group != "" {
				existing.Group = group
			}
		}
	}

	putFile := func(p, body string, mode fs.FileMode, owner, group string) {
		ensureDir(path.Dir(p), 0o755, "root", "root")
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: now, Data: data, Size: int64(len(data))}
	}

	putSymlink := func(p, target string) {
		if existing := nodes[p]; existing != nil && existing.Mode&fs.ModeSymlink != 0 {
			return
		}
		ensureDir(path.Dir(p), 0o755, "root", "root")
		nodes[p] = &vfs.Node{
			Mode:   fs.ModeSymlink | fs.ModePerm,
			Owner:  "root",
			Group:  "root",
			MTime:  now,
			Target: target,
			Size:   int64(len(target)),
		}
	}

	putDev := func(p string, mode fs.FileMode, major, minor int, group string) {
		ensureDir(path.Dir(p), 0o755, "root", "root")
		nodes[p] = &vfs.Node{
			Mode:  mode,
			Owner: "root",
			Group: group,
			MTime: now,
			Major: major,
			Minor: minor,
		}
	}

	// putBin seeds a synthetic ELF stub only when the binary is not already
	// present in the mounted official Debian rootfs tarball.
	putBin := func(p string, size int64) {
		if nodes[p] != nil {
			return
		}
		ensureDir(path.Dir(p), 0o755, "root", "root")
		nodes[p] = &vfs.Node{
			Mode:   0o755,
			Owner:  "root",
			Group:  "root",
			MTime:  now,
			Source: &linuxfs.PaddedReader{Header: elfHdr, Size: size},
			Size:   size,
		}
	}

	// Core root directories and Debian merged-/usr layout.
	ensureDir("/", 0o755, "root", "root")
	for _, d := range []struct {
		p     string
		mode  fs.FileMode
		owner string
		group string
	}{
		{"/boot", 0o755, "root", "root"},
		{"/boot/efi", 0o700, "root", "root"},
		{"/dev", 0o755, "root", "root"},
		{"/dev/shm", 0o1777, "root", "root"},
		{"/etc", 0o755, "root", "root"},
		{"/etc/apt", 0o755, "root", "root"},
		{"/etc/apt/sources.list.d", 0o755, "root", "root"},
		{"/etc/cron.d", 0o755, "root", "root"},
		{"/etc/ssh", 0o755, "root", "root"},
		{"/etc/sudoers.d", 0o750, "root", "root"},
		{"/etc/systemd/system", 0o755, "root", "root"},
		{"/etc/update-motd.d", 0o755, "root", "root"},
		{"/etc/zrepl", 0o755, "root", "root"},
		{"/home", 0o755, "root", "root"},
		{"/home/ops", 0o750, "ops", "ops"},
		{"/home/ops/.ssh", 0o700, "ops", "ops"},
		{"/home/ops/notes", 0o755, "ops", "ops"},
		{"/home/ops/scripts", 0o755, "ops", "ops"},
		{"/home/deploy", 0o750, "deploy", "deploy"},
		{"/home/deploy/.ssh", 0o700, "deploy", "deploy"},
		{"/media/cdrom0", 0o755, "root", "root"},
		{"/mnt", 0o755, "root", "root"},
		{"/opt", 0o755, "root", "root"},
		{"/root", 0o700, "root", "root"},
		{"/root/.ssh", 0o700, "root", "root"},
		{"/run", 0o755, "root", "root"},
		{"/run/user/1000", 0o700, "ops", "ops"},
		{"/srv", 0o755, "root", "root"},
		{"/srv/data", 0o755, "ops", "root"},
		{"/srv/data/archive", 0o755, "ops", "root"},
		{"/backup", 0o755, "root", "root"},
		{"/backup/rsync", 0o755, "root", "root"},
		{"/backup/rsync/sauron", 0o755, "root", "root"},
		{"/backup/rsync/galadriel", 0o755, "root", "root"},
		{"/tmp", 0o1777, "root", "root"},
		{"/usr", 0o755, "root", "root"},
		{"/usr/bin", 0o755, "root", "root"},
		{"/usr/sbin", 0o755, "root", "root"},
		{"/usr/games", 0o755, "root", "root"},
		{"/usr/lib", 0o755, "root", "root"},
		{"/usr/lib/systemd/system", 0o755, "root", "root"},
		{"/usr/lib/x86_64-linux-gnu", 0o755, "root", "root"},
		{"/usr/lib64", 0o755, "root", "root"},
		{"/usr/local/bin", 0o755, "root", "root"},
		{"/usr/local/sbin", 0o755, "root", "root"},
		{"/usr/share/doc", 0o755, "root", "root"},
		{"/var", 0o755, "root", "root"},
		{"/var/cache/apt", 0o755, "root", "root"},
		{"/var/lib/apt/lists", 0o755, "root", "root"},
		{"/var/lib/dpkg", 0o755, "root", "root"},
		{"/var/log", 0o755, "root", "root"},
		{"/var/log/apt", 0o755, "root", "root"},
		{"/var/spool/cron/crontabs", 0o730, "root", "crontab"},
		{"/var/tmp", 0o1777, "root", "root"},
	} {
		ensureDir(d.p, d.mode, d.owner, d.group)
	}

	// Debian merged-/usr top-level symlinks.
	putSymlink("/bin", "usr/bin")
	putSymlink("/sbin", "usr/sbin")
	putSymlink("/lib", "usr/lib")
	putSymlink("/lib64", "usr/lib64")
	putSymlink("/usr/bin/sh", "dash")
	putSymlink("/usr/lib64/ld-linux-x86-64.so.2", "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")

	// Realistic ELF stubs in /usr/bin and /usr/sbin so `which`, `file`, `ls -lh $(which ls)` match Debian.
	putBin("/usr/lib/x86_64-linux-gnu/libc.so.6", 2014248)
	putBin("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", 240192)
	putBin("/usr/lib/systemd/systemd", 148200)
	putSymlink("/usr/sbin/init", "../lib/systemd/systemd")

	for _, name := range []string{
		"bash", "dash", "rbash", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch",
		"chmod", "chown", "ln", "readlink", "stat", "find", "grep", "egrep", "fgrep",
		"sed", "awk", "gawk", "mawk", "cut", "sort", "uniq", "wc", "head", "tail", "tr",
		"tee", "xargs", "echo", "printf", "pwd", "date", "sleep", "true", "false", "test",
		"expr", "seq", "basename", "dirname", "env", "printenv", "id", "whoami", "groups",
		"uname", "arch", "hostname", "nproc", "uptime", "w", "who", "last", "free", "ps",
		"top", "pgrep", "pkill", "kill", "killall", "lscpu", "lsblk", "lspci", "lsusb",
		"df", "du", "mount", "umount", "findmnt", "dmesg", "ip", "ss", "ping", "traceroute", "traceroute6", "dig",
		"host", "curl", "wget", "ssh", "scp", "sftp", "rsync", "tar", "gzip", "gunzip",
		"xz", "bzip2", "zip", "unzip", "7z", "base64", "md5sum", "sha256sum", "sha1sum",
		"xxd", "od", "strings", "file", "which", "whereis", "su", "sudo", "doas", "passwd",
		"crontab", "systemctl", "journalctl", "hostnamectl", "timedatectl", "loginctl",
		"systemd-detect-virt", "apt", "apt-get", "apt-cache", "dpkg", "dpkg-query",
		"zpool", "zfs", "python3", "gcc", "clang", "go", "git", "vim", "vi", "nano",
		"tmux", "less", "more", "diff", "patch", "chattr", "lsattr", "clear", "reset",
		"nohup", "timeout", "[", "stdbuf", "nice", "renice", "ionice", "watch", "dd", "mktemp", "realpath",
	} {
		p := "/usr/bin/" + name
		if nodes[p] == nil {
			nodes[p] = linuxfs.Command(elfHdr).Node(p, now)
		}
	}
	for _, name := range []string{
		"sshd", "cron", "zed", "zrepl", "smartd", "dmidecode", "blkid", "fdisk", "swapon",
		"swapoff", "nft", "sysctl", "lsmod", "modprobe", "rmmod", "insmod", "chpasswd",
		"useradd", "usermod", "userdel", "groupadd", "shutdown", "reboot", "poweroff",
		"halt", "service", "update-grub", "fsck", "e2fsck", "fstrim", "dhcpcd",
	} {
		p := "/usr/sbin/" + name
		if nodes[p] == nil {
			nodes[p] = linuxfs.Command(elfHdr).Node(p, now)
		}
	}

	// Populate server package files (GRUB, headers, systemd units, AppArmor, tzdata,
	// man pages, bash completions, shared libraries) when absent from the base rootfs.
	seedServerPackages(nodes, elfHdr, now, ensureDir)

	// Device nodes.
	putDev("/dev/null", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 3, "root")
	putDev("/dev/zero", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 5, "root")
	putDev("/dev/full", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 7, "root")
	putDev("/dev/random", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 8, "root")
	putDev("/dev/urandom", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 9, "root")
	putDev("/dev/tty", fs.ModeDevice|fs.ModeCharDevice|0o666, 5, 0, "tty")
	putDev("/dev/console", fs.ModeDevice|fs.ModeCharDevice|0o600, 5, 1, "root")
	putDev("/dev/kvm", fs.ModeDevice|fs.ModeCharDevice|0o660, 10, 232, "kvm")
	putDev("/dev/zfs", fs.ModeDevice|fs.ModeCharDevice|0o666, 10, 249, "root")
	putDev("/dev/dri/card0", fs.ModeDevice|fs.ModeCharDevice|0o660, 226, 0, "video")
	putDev("/dev/dri/renderD128", fs.ModeDevice|fs.ModeCharDevice|0o666, 226, 128, "render")
	putDev("/dev/nvme0n1", fs.ModeDevice|0o660, 259, 0, "disk")
	putDev("/dev/nvme0n1p1", fs.ModeDevice|0o660, 259, 1, "disk")
	putDev("/dev/nvme0n1p2", fs.ModeDevice|0o660, 259, 2, "disk")
	putDev("/dev/nvme0n1p3", fs.ModeDevice|0o660, 259, 3, "disk")
	putDev("/dev/nvme0n1p4", fs.ModeDevice|0o660, 259, 4, "disk")
	putDev("/dev/nvme0n1p5", fs.ModeDevice|0o660, 259, 5, "disk")
	putDev("/dev/sda", fs.ModeDevice|0o660, 8, 0, "disk")
	putDev("/dev/sda1", fs.ModeDevice|0o660, 8, 1, "disk")
	putDev("/dev/sdb", fs.ModeDevice|0o660, 8, 16, "disk")
	putDev("/dev/sdc", fs.ModeDevice|0o660, 8, 32, "disk")

	// Kernel images in /boot matching dpkg list on gandalf.
	putFile("/boot/vmlinuz-7.2.12+deb14-amd64", "ELF-kernel-placeholder\n", 0o644, "root", "root")
	putFile("/boot/initrd.img-7.2.12+deb14-amd64", "initrd-placeholder\n", 0o644, "root", "root")
	putFile("/boot/config-7.2.12+deb14-amd64", "# Linux/x86 7.2.12 Kernel Configuration\nCONFIG_64BIT=y\nCONFIG_SMP=y\nCONFIG_DRM_NOUVEAU=m\n", 0o644, "root", "root")

	// /etc identity files matching gandalf verbatim.
	putFile("/etc/os-release", `PRETTY_NAME="Debian GNU/Linux forky/sid"
NAME="Debian GNU/Linux"
VERSION_CODENAME=forky
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
`, 0o644, "root", "root")
	putFile("/etc/debian_version", "forky/sid\n", 0o644, "root", "root")
	putFile("/etc/issue", "Debian GNU/Linux forky/sid \\n \\l\n\n", 0o644, "root", "root")
	putFile("/etc/motd", strings.TrimPrefix(debianMOTD, "\n"), 0o644, "root", "root")
	putFile("/etc/update-motd.d/10-uname", "#!/bin/sh\nuname -snrvm\n", 0o755, "root", "root")
	putFile("/etc/hostname", e.Config.Hostname+"\n", 0o644, "root", "root")
	putFile("/etc/hosts", fmt.Sprintf(`127.0.0.1	localhost
127.0.1.1	%s	%s
%s	%s

# The following lines are desirable for IPv6 capable hosts
::1     localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
`, e.FQDN(), e.Config.Hostname, e.Config.IPv4, e.Config.Hostname), 0o644, "root", "root")

	putFile("/etc/resolv.conf", fmt.Sprintf(`# Generated by dhcpcd from enp8s0.dhcp, enp8s0.dhcp6, enp8s0.ra
domain %s
nameserver %s
`, e.Config.Domain, e.Config.Gateway), 0o644, "root", "root")

	putFile("/etc/shells", `# /etc/shells: valid login shells
/bin/sh
/usr/bin/sh
/bin/bash
/usr/bin/bash
/bin/rbash
/usr/bin/rbash
/usr/bin/dash
`, 0o644, "root", "root")

	putFile("/etc/passwd", `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:997:997:systemd Network Management:/:/usr/sbin/nologin
_dhcpcd:x:995:995:DHCP Client Daemon:/var/lib/dhcpcd:/usr/sbin/nologin
systemd-timesync:x:988:988:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:987:987::/nonexistent:/usr/sbin/nologin
sshd:x:985:65534:sshd Privilege Separation:/run/sshd:/usr/sbin/nologin
polkitd:x:984:984:User for polkitd:/:/usr/sbin/nologin
_chrony:x:983:983:Chrony daemon:/var/lib/chrony:/usr/sbin/nologin
alloy:x:981:980:Grafana Alloy:/var/lib/alloy:/usr/sbin/nologin
ops:x:1000:1000:Operations:/home/ops:/bin/bash
deploy:x:1001:1001:Deploy:/home/deploy:/bin/bash
`, 0o644, "root", "root")

	putFile("/etc/group", `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:ops
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
sudo:x:27:ops
www-data:x:33:
backup:x:34:
list:x:38:
irc:x:39:
shadow:x:42:
video:x:44:ops
games:x:60:
crontab:x:102:
alloy:x:980:
_chrony:x:983:
polkitd:x:984:
messagebus:x:987:
systemd-timesync:x:988:
kvm:x:991:ops
render:x:992:ops
_dhcpcd:x:995:
systemd-network:x:997:
systemd-journal:x:999:ops
nogroup:x:65534:
ops:x:1000:
deploy:x:1001:
`, 0o644, "root", "root")

	putFile("/etc/shadow", `root:!:20419:0:99999:7:::
daemon:*:20419:0:99999:7:::
bin:*:20419:0:99999:7:::
nobody:*:20419:0:99999:7:::
ops:$y$j9T$gandalfOpsSalt99$x09uW8kQ2mZ3vN1pL6rT4bC5dE7fG8hI9jK0lM1nO2/:20419:0:99999:7:::
deploy:$y$j9T$gandalfDepSalt88$a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1/:20419:0:99999:7:::
`, 0o640, "root", "shadow")

	putFile("/etc/doas.conf", "permit nopass ops as root\n", 0o600, "root", "root")
	putFile("/etc/sudoers", `# /etc/sudoers
Defaults	env_reset
Defaults	mail_badpass
Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
root	ALL=(ALL:ALL) ALL
%sudo	ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
`, 0o440, "root", "root")
	putFile("/etc/sudoers.d/zfs", "# Allow zfs read-only monitoring for alloy\nCmnd_Alias ZFS_RO = /usr/sbin/zpool status, /usr/sbin/zpool list, /usr/sbin/zfs list\n", 0o440, "root", "root")

	putFile("/etc/fstab", `# /etc/fstab: static file system information.
# <file system> <mount point>   <type>  <options>       <dump>  <pass>
UUID=588e5ae2-3579-4a0b-911b-11440187dcf3 /               ext4    errors=remount-ro 0       1
UUID=7AF6-333D  /boot/efi       vfat    umask=0077      0       1
UUID=abcc86c0-5167-4c05-929c-caf772dc02e9 /srv            ext4    defaults        0       2
UUID=612f73b4-1c25-464a-9f21-ee5747358768 /var            ext4    defaults        0       2
UUID=c8ae8eed-fb1d-41ca-a587-8af8914cf2fd none            swap    sw              0       0
/dev/sr0        /media/cdrom0   udf,iso9660 user,noauto     0       0
`, 0o644, "root", "root")

	putFile("/etc/crontab", `# /etc/crontab: system-wide crontab
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

17 *	* * *	root	cd / && run-parts --report /etc/cron.hourly
25 6	* * *	root	test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
47 6	* * 7	root	test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }
52 6	1 * *	root	test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }
`, 0o644, "root", "root")
	putFile("/etc/cron.d/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n", 0o644, "root", "root")
	putFile("/etc/cron.d/zfsutils-linux", "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n24 0 8-14 * * root [ $(date +%w) -eq 0 ] && [ -x /usr/lib/zfs-linux/scrub ] && /usr/lib/zfs-linux/scrub\n", 0o644, "root", "root")

	putFile("/etc/apt/sources.list", `deb http://ftp.us.debian.org/debian/ forky main contrib non-free-firmware
deb-src http://ftp.us.debian.org/debian/ forky main contrib non-free-firmware

deb http://security.debian.org/debian-security forky-security main contrib non-free-firmware
deb-src http://security.debian.org/debian-security forky-security main contrib non-free-firmware

deb http://ftp.us.debian.org/debian/ forky-updates main contrib non-free-firmware
deb-src http://ftp.us.debian.org/debian/ forky-updates main contrib non-free-firmware
`, 0o644, "root", "root")
	putFile("/etc/apt/sources.list.d/grafana.list", "deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main\n", 0o644, "root", "root")
	putFile("/etc/apt/sources.list.d/zrepl.list", "deb [arch=amd64 signed-by=/usr/share/keyrings/zrepl.asc] https://zrepl.cschwarz.com/apt/debian trixie main\n", 0o644, "root", "root")

	putFile("/etc/ssh/sshd_config", `Include /etc/ssh/sshd_config.d/*.conf
Port 22
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding no
PrintMotd no
AcceptEnv LANG LC_*
Subsystem	sftp	/usr/lib/openssh/sftp-server
`, 0o644, "root", "root")

	putFile("/etc/profile", `# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))
if [ "$(id -u)" -eq 0 ]; then
  PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
else
  PATH="/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
fi
export PATH
`, 0o644, "root", "root")
	putFile("/etc/bash.bashrc", `[ -z "${PS1-}" ] && return
PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
`, 0o644, "root", "root")

	putFile("/etc/zrepl/zrepl.yml", `global:
  logging:
    - type: syslog
      format: human
      level: info
  monitoring:
    - type: prometheus
      listen: "127.0.0.1:9811"
jobs:
  - name: sink
    type: sink
    root_fs: "backup"
    serve:
      type: tcp
      listen: "10.9.8.3:8888"
`, 0o644, "root", "root")

	putFile("/etc/systemd/system/zrepl.service", `[Unit]
Description=zrepl daemon
After=zfs-import.target network-online.target

[Service]
ExecStart=/usr/sbin/zrepl daemon
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 0o644, "root", "root")

	putFile("/etc/systemd/system/host-alloy.service", `[Unit]
Description=Alloy host vitals (host-mon)
After=network-online.target

[Service]
ExecStart=/usr/bin/alloy run --server.http.listen-addr=127.0.0.1:12346 /etc/alloy/config.alloy
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 0o644, "root", "root")

	putFile("/etc/systemd/system/smartctl_exporter.service", `[Unit]
Description=smartctl exporter service
After=network-online.target

[Service]
ExecStart=/usr/local/bin/smartctl_exporter --web.listen-address=:9633
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 0o644, "root", "root")

	// /var/lib/dpkg/status populated from gandalf's authentic package table.
	putFile("/var/lib/dpkg/status", buildDpkgStatus(), 0o644, "root", "root")

	// Logs.
	putFile("/var/log/auth.log", fmt.Sprintf(
		"%s %s sshd[1276]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[1276]: Server listening on :: port 22.\n"+
			"%s %s sshd-session[1631232]: Accepted publickey for ops from 10.9.8.5 port 52418 ssh2: ED25519 SHA256:gandalfOpsKey\n"+
			"%s %s doas[1631290]: ops ran command /usr/sbin/zpool status as root from /home/ops\n",
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		now.Add(-2*time.Hour).Format(time.Stamp), e.Config.Hostname,
		now.Add(-90*time.Minute).Format(time.Stamp), e.Config.Hostname,
	), 0o640, "root", "adm")

	putFile("/var/log/syslog", fmt.Sprintf(
		"%s %s systemd[1]: Started ssh.service - OpenBSD Secure Shell server.\n"+
			"%s %s systemd[1]: Started zrepl.service - zrepl daemon.\n"+
			"%s %s systemd[1]: Started zfs-zed.service - ZFS Event Daemon (zed).\n"+
			"%s %s systemd[1]: Started smartctl_exporter.service - smartctl exporter service.\n"+
			"%s %s zrepl[8350]: received replication snapshot backup/minas-tirith/tank/pgdata@zrepl_20261207_0900\n",
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		e.BootTime.Format(time.Stamp), e.Config.Hostname,
		now.Add(-30*time.Minute).Format(time.Stamp), e.Config.Hostname,
	), 0o640, "root", "adm")

	putFile("/var/log/dpkg.log", `2026-11-27 12:33:14 status installed linux-image-7.2.12+deb14-amd64:amd64 7.2.12-1
2026-11-27 12:35:02 status installed zfsutils-linux:amd64 2.4.4-1
2026-11-27 12:36:18 status installed zrepl:amd64 0.6.1-1
2026-11-27 13:05:11 status installed alloy:amd64 1.22.0-1
2026-12-04 06:14:22 status installed linux-image-7.3.5+deb14-amd64:amd64 7.3.5-1
`, 0o644, "root", "root")

	// Lived-in user files.
	putFile("/home/ops/.bashrc", `# ~/.bashrc: executed by bash(1) for non-login shells.
PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
`, 0o644, "ops", "ops")
	putFile("/home/ops/.profile", `# ~/.profile
if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then
    . "$HOME/.bashrc"
fi
export PATH="$HOME/bin:$HOME/.local/bin:$PATH"
`, 0o644, "ops", "ops")
	putFile("/home/ops/.bash_history", strings.Join([]string{
		"zpool status",
		"zpool list",
		"zfs list -t filesystem -o name,used,avail,refer,mountpoint",
		"df -h",
		"free -h",
		"systemctl list-timers --no-pager",
		"systemctl status zrepl zfs-zed smartctl_exporter",
		"doas /usr/sbin/dmidecode -t bios -t system -t baseboard",
		"apt list --upgradable",
		"exit",
	}, "\n")+"\n", 0o600, "ops", "ops")
	putFile("/home/ops/notes/backup-layout.md", `# gandalf — Backup & ZFS Notes
- Pool: backup (ST28000NM001C 28TB Seagate Exos, 25.5T usable, ~44% full)
- Replication targets via zrepl: bilbo, galadriel, minas-tirith, nazgul
- Rsync pulls via systemd timers: sauron, galadriel -> /backup/rsync/
- OS NVMe: WD_BLACK SN850X 4TB (/ 92G, /var 37G, /srv 3.5T, swap 977M)
- Pending reboot for linux-image-7.3.5+deb14-amd64 (currently running 7.2.12+deb14-amd64)
`, 0o644, "ops", "ops")
	putFile("/home/ops/scripts/check-pools.sh", `#!/bin/sh
set -eu
zpool status -x
zpool list -o name,size,alloc,free,frag,cap,health
df -h / /var /srv /backup/rsync
`, 0o755, "ops", "ops")
	putFile("/root/.bash_history", strings.Join([]string{
		"apt update && apt list --upgradable",
		"zpool status",
		"systemctl status zrepl host-alloy smartctl_exporter",
		"journalctl -u zrepl -n 30",
		"blkid",
		"swapon --show",
	}, "\n")+"\n", 0o600, "root", "root")
	putFile("/srv/data/README.txt", "Local staging area for batch jobs and dataset archives on gandalf.\n", 0o644, "ops", "root")

	// /proc hardware & memory files seeded with gandalf's exact figures before linuxfs.Apply fills the rest.
	putFile("/proc/cpuinfo", buildCPUInfo(), 0o444, "root", "root")
	putFile("/proc/meminfo", buildMemInfo(), 0o444, "root", "root")
	putFile("/proc/version", kernelBuildLine+"\n", 0o444, "root", "root")
	putFile("/proc/cmdline", "BOOT_IMAGE=/boot/vmlinuz-7.2.12+deb14-amd64 root=UUID=588e5ae2-3579-4a0b-911b-11440187dcf3 ro quiet\n", 0o444, "root", "root")
	upSec := max(time.Since(e.BootTime).Seconds(), 120.0)
	putFile("/proc/uptime", fmt.Sprintf("%.2f %.2f\n", upSec, upSec*float64(cpuThreads)*0.45), 0o444, "root", "root")
	nodes["/proc/uptime"].Gen = env.ProcUptime(e.BootTime, float64(cpuThreads)*0.45)
	putFile("/proc/loadavg", "12.33 13.36 14.32 13/778 1631291\n", 0o444, "root", "root")
	nodes["/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{12.33, 13.36, 14.32}, e.BootTime, 13, 778, 1631291)
	putFile("/proc/mounts", `sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime,size=65823572k,nr_inodes=16455893,mode=755,inode64 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=600,ptmxmode=000 0 0
tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=13177372k,mode=755,inode64 0 0
/dev/nvme0n1p2 / ext4 rw,relatime,errors=remount-ro 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,size=65886860k,nr_inodes=1048576,inode64 0 0
/dev/nvme0n1p3 /var ext4 rw,relatime 0 0
/dev/nvme0n1p5 /srv ext4 rw,relatime 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077 0 0
backup/rsync /backup/rsync zfs rw,noatime,xattr,noacl,casesensitive 0 0
backup/rsync/sauron /backup/rsync/sauron zfs rw,noatime,xattr,noacl,casesensitive 0 0
backup/rsync/galadriel /backup/rsync/galadriel zfs rw,noatime,xattr,noacl,casesensitive 0 0
`, 0o444, "root", "root")

	// Shared Linux /proc and /sys synthesis via pkg/env/linuxfs.
	linuxfs.Apply(nodes, &linuxfs.Spec{
		Login:         linuxfs.LoginDebian,
		BootTime:      e.BootTime,
		Hostname:      e.Config.Hostname,
		KernelRelease: kernelRelease,
		KernelVersion: kernelVersion,
		Cmdline:       "BOOT_IMAGE=/boot/vmlinuz-7.2.12+deb14-amd64 root=UUID=588e5ae2-3579-4a0b-911b-11440187dcf3 ro quiet",
		CPUCores:      cpuThreads,
		ELFHeader:     elfHdr,
		InitComm:      "systemd",
		InitCmdline:   "/sbin/init\x00",
		InitExe:       "/usr/lib/systemd/systemd",
		InitCgroup:    "0::/init.scope",
		SelfComm:      "bash",
		SelfCmdline:   "bash\x00",
		SelfExe:       "/usr/bin/bash",
		SelfPID:       1200,
		SelfPPID:      1276,
		SelfCgroup:    "0::/user.slice/user-1000.slice/session-671.scope",
		LibcPath:      "/usr/lib/x86_64-linux-gnu/libc.so.6",
		Bits:          64,
		DmesgRestrict: "1",
		IPForward:     "0",
		PIDMax:        "4194304",
		Swappiness:    "60",
		CgroupV2:      true,
		CgroupCtrls:   "cpuset cpu io memory hugetlb pids rdma misc",
		Interfaces: []linuxfs.NetInterface{
			{
				Name:      "enp3s0",
				MAC:       enp3s0MAC,
				OperState: "down",
				MTU:       1500,
			},
			{
				Name:      "enp8s0",
				MAC:       defaultMAC,
				IPv4:      e.Config.IPv4,
				Netmask:   defaultNetmask,
				Gateway:   e.Config.Gateway,
				OperState: "up",
				MTU:       1500,
				Speed:     10000,
				RxBytes:   54732057379494,
				TxBytes:   411746898766,
			},
		},
		ListenTCP: []linuxfs.ListenSocket{
			{Addr: "0.0.0.0", Port: 22, UID: 0},
			{Addr: "0.0.0.0", Port: 2375, UID: 0},
			{Addr: "127.0.0.1", Port: 9811, UID: 0},
			{Addr: "127.0.0.1", Port: 12346, UID: 981},
			{Addr: "0.0.0.0", Port: 9633, UID: 0},
		},
		TCPConns: []linuxfs.TCPConn{
			{LocalAddr: e.Config.IPv4, LocalPort: 22, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.5"), RemotePort: 52418, UID: 0},
			{LocalAddr: e.Config.IPv4, LocalPort: 8888, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.2"), RemotePort: 41892, UID: 0},
			{LocalAddr: e.Config.IPv4, LocalPort: 37702, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.2"), RemotePort: 9090, UID: 981},
			{LocalAddr: e.Config.IPv4, LocalPort: 38342, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.10"), RemotePort: 8081, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 50760, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.10"), RemotePort: 8081, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 50762, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.10"), RemotePort: 8081, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 56620, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.10"), RemotePort: 8081, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 60696, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.10"), RemotePort: 8081, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 35058, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.149"), RemotePort: 9000, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 35628, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.149"), RemotePort: 9000, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 54014, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.149"), RemotePort: 9000, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 47974, RemoteAddr: env.SubnetJumpIP(e.Config.IPv4, "10.9.8.149"), RemotePort: 22, UID: 1000},
			{LocalAddr: "127.0.0.1", LocalPort: 51890, RemoteAddr: "127.0.0.1", RemotePort: 9633, UID: 981},
			{LocalAddr: "127.0.0.1", LocalPort: 9633, RemoteAddr: "127.0.0.1", RemotePort: 51890, UID: 0},
			{LocalAddr: "127.0.0.1", LocalPort: 44120, RemoteAddr: "127.0.0.1", RemotePort: 9811, UID: 981},
			{LocalAddr: "127.0.0.1", LocalPort: 9811, RemoteAddr: "127.0.0.1", RemotePort: 44120, UID: 0},
			{LocalAddr: e.Config.IPv4, LocalPort: 53450, RemoteAddr: "140.82.113.10", RemotePort: 443, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 53462, RemoteAddr: "140.82.113.10", RemotePort: 443, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 41274, RemoteAddr: "185.199.108.133", RemotePort: 443, UID: 1000},
			{LocalAddr: e.Config.IPv4, LocalPort: 35574, RemoteAddr: "151.101.66.132", RemotePort: 443, UID: 0},
		},
		Procs: []linuxfs.ProcEntry{
			{
				PID: 598, PPID: 1, Comm: "systemd-journal",
				Cmdline: "/usr/lib/systemd/systemd-journald\x00",
				Exe:     "/usr/lib/systemd/systemd-journald",
				Cgroup:  "0::/system.slice/systemd-journald.service",
				VMSize:  414452, VMRSS: 300304,
			},
			{
				PID: 618, PPID: 1, Comm: "systemd-udevd",
				Cmdline: "/usr/lib/systemd/systemd-udevd\x00",
				Exe:     "/usr/lib/systemd/systemd-udevd",
				Cgroup:  "0::/system.slice/systemd-udevd.service",
				VMSize:  39224, VMRSS: 8356,
			},
			{
				PID: 620, PPID: 1, Comm: "systemd-userdbd",
				Cmdline: "/usr/lib/systemd/systemd-userdbd\x00",
				Exe:     "/usr/lib/systemd/systemd-userdbd",
				Cgroup:  "0::/system.slice/systemd-userdbd.service",
				VMSize:  9848, VMRSS: 5576,
			},
			{
				PID: 742, PPID: 1, UID: 988, GID: 988, Comm: "systemd-timesyn",
				Cmdline: "/usr/lib/systemd/systemd-timesyncd\x00",
				Exe:     "/usr/lib/systemd/systemd-timesyncd",
				Cgroup:  "0::/system.slice/systemd-timesyncd.service",
				VMSize:  91240, VMRSS: 6420,
			},
			{
				PID: 1089, PPID: 1, Comm: "cron",
				Cmdline: "/usr/sbin/cron\x00-f\x00",
				Exe:     "/usr/sbin/cron",
				Cgroup:  "0::/system.slice/cron.service",
				VMSize:  6920, VMRSS: 4200,
			},
			{
				PID: 1090, PPID: 1, UID: 987, GID: 987, Comm: "dbus-daemon",
				Cmdline: "/usr/bin/dbus-daemon\x00--system\x00--address=systemd:\x00--nofork\x00" +
					"--nopidfile\x00--systemd-activation\x00--syslog-only\x00",
				Exe:    "/usr/bin/dbus-daemon",
				Cgroup: "0::/system.slice/dbus.service",
				VMSize: 8956, VMRSS: 3856,
			},
			{
				PID: 1095, PPID: 1, Comm: "systemd-logind",
				Cmdline: "/usr/lib/systemd/systemd-logind\x00",
				Exe:     "/usr/lib/systemd/systemd-logind",
				Cgroup:  "0::/system.slice/systemd-logind.service",
				VMSize:  11768, VMRSS: 7156,
			},
			{
				PID: 1104, PPID: 1, Comm: "zed",
				Cmdline: "/usr/sbin/zed\x00-F\x00",
				Exe:     "/usr/sbin/zed",
				Cgroup:  "0::/system.slice/zfs-zed.service",
				VMSize:  244092, VMRSS: 3540,
			},
			{
				PID: 1122, PPID: 1, Comm: "smartd",
				Cmdline: "/usr/sbin/smartd\x00-n\x00-q\x00never\x00",
				Exe:     "/usr/sbin/smartd",
				Cgroup:  "0::/system.slice/smartmontools.service",
				VMSize:  14220, VMRSS: 4880,
			},
			{
				PID: containerdPID, PPID: 1, Comm: "containerd",
				Cmdline: "/usr/bin/containerd\x00",
				Exe:     "/usr/bin/containerd",
				Cgroup:  "0::/system.slice/containerd.service",
				VMSize:  1421680, VMRSS: 58240,
			},
			{
				PID: dockerdPID, PPID: 1, Comm: "dockerd",
				Cmdline: "/usr/bin/dockerd\x00-H\x00fd://\x00-H\x00tcp://0.0.0.0:2375\x00--containerd=/run/containerd/containerd.sock\x00",
				Exe:     "/usr/bin/dockerd",
				Cgroup:  "0::/system.slice/docker.service",
				VMSize:  1842200, VMRSS: 98420,
			},
			{
				PID: dockerShimPID, PPID: 1, Comm: "containerd-shim",
				Cmdline: "/usr/bin/containerd-shim-runc-v2\x00-namespace\x00moby\x00",
				Exe:     "/usr/bin/containerd-shim-runc-v2",
				Cgroup:  "0::/system.slice/containerd.service",
				VMSize:  1238480, VMRSS: 13120,
			},
			{
				PID: dockerAppPID, PPID: dockerShimPID, UID: 65534, GID: 65534, Comm: "node_exporter",
				Cmdline: "/bin/node_exporter\x00--collector.zfs\x00",
				Exe:     "/bin/node_exporter",
				Cgroup:  "0::/system.slice/docker.service",
				VMSize:  1248600, VMRSS: 16420,
			},
			{
				PID: 1276, PPID: 1, Comm: "sshd",
				Cmdline: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\x00",
				Exe:     "/usr/sbin/sshd",
				Cgroup:  "0::/system.slice/ssh.service",
				VMSize:  18420, VMRSS: 9640,
			},
			{
				PID: 1301, PPID: 1, Comm: "agetty",
				Cmdline: "/sbin/agetty\x00-o\x00-- \\u\x00--noreset\x00--noclear\x00-\x00linux\x00",
				Exe:     "/usr/sbin/agetty",
				Cgroup:  "0::/system.slice/system-getty.slice/getty@tty1.service",
				VMSize:  5820, VMRSS: 2140,
			},
			{
				PID: 1320, PPID: 1, Comm: "systemd-hostnam",
				Cmdline: "/usr/lib/systemd/systemd-hostnamed\x00",
				Exe:     "/usr/lib/systemd/systemd-hostnamed",
				Cgroup:  "0::/system.slice/systemd-hostnamed.service",
				VMSize:  9420, VMRSS: 4820,
			},
			{
				PID: 1487, PPID: 1, UID: 995, GID: 995, Comm: "dhcpcd",
				Cmdline: "dhcpcd: enp8s0 [ip4] [ip6]\x00",
				Exe:     "/usr/sbin/dhcpcd",
				Cgroup:  "0::/system.slice/dhcpcd.service",
				VMSize:  5120, VMRSS: 2640,
			},
			{
				PID: 8350, PPID: 1, Comm: "zrepl",
				Cmdline: "/usr/sbin/zrepl\x00daemon\x00",
				Exe:     "/usr/sbin/zrepl",
				Cgroup:  "0::/system.slice/zrepl.service",
				VMSize:  1298420, VMRSS: 64820,
			},
			{
				PID: 17967, PPID: 1, Comm: "smartctl_export",
				Cmdline: "/usr/local/bin/smartctl_exporter\x00--web.listen-address=:9633\x00",
				Exe:     "/usr/local/bin/smartctl_exporter",
				Cgroup:  "0::/system.slice/smartctl_exporter.service",
				VMSize:  1244800, VMRSS: 28410,
			},
			{
				PID: 18494, PPID: 1, UID: 981, GID: 980, Comm: "alloy",
				Cmdline: "/usr/bin/alloy\x00run\x00--server.http.listen-addr=127.0.0.1:12346\x00" +
					"/etc/alloy/config.alloy\x00",
				Exe:    "/usr/bin/alloy",
				Cgroup: "0::/system.slice/host-alloy.service",
				VMSize: 2148200, VMRSS: 182440,
			},
		},
		BlockDevices: []linuxfs.BlockDevice{
			{Name: "nvme0n1", Model: "WD_BLACK SN850X 4000GB", Size: 7814037168, Rotational: 0},
			{Name: "sda", Model: "ST28000NM001C-4CA103", Size: 54689529856, Rotational: 1},
			{Name: "sdb", Model: "Samsung SSD 870 EVO 1TB", Size: 1953525168, Rotational: 0},
			{Name: "sdc", Model: "WDC WD6003FFBX-68MU3N0", Size: 11721045168, Rotational: 1},
		},
		Swaps: "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" +
			"/dev/nvme0n1p4                          partition\t1000444\t\t55228\t\t-1\n",
		Partitions: `major minor  #blocks  name

 259        0 3907018584 nvme0n1
 259        1     999424 nvme0n1p1
 259        2   97655808 nvme0n1p2
 259        3   39062528 nvme0n1p3
 259        4    1000448 nvme0n1p4
 259        5 3768298496 nvme0n1p5
   8        0 27344764928 sda
   8        1 27344754688 sda1
   8        9       8192 sda9
   8       16  976762584 sdb
   8       17  976754247 sdb1
   8       25       8192 sdb9
   8       32 5860522584 sdc
   8       33 5860514247 sdc1
   8       41       8192 sdc9
`,
		Filesystems: `nodev	sysfs
nodev	tmpfs
nodev	proc
nodev	cgroup
nodev	cgroup2
nodev	devtmpfs
nodev	debugfs
nodev	tracefs
nodev	securityfs
nodev	sockfs
nodev	bpf
nodev	pipefs
nodev	ramfs
nodev	hugetlbfs
nodev	devpts
	fuseblk
nodev	fuse
nodev	fusectl
nodev	virtiofs
nodev	mqueue
nodev	pstore
	ext3
	ext2
	ext4
nodev	autofs
nodev	efivarfs
nodev	configfs
	vfat
nodev	zfs
nodev	binfmt_misc
`,
		Modules: `nf_tables 417792 0 - Live 0xffffffffc1a20000
tcp_diag 20480 0 - Live 0xffffffffc1a10000
udp_diag 12288 0 - Live 0xffffffffc1a08000
inet_diag 20480 2 tcp_diag,udp_diag, Live 0xffffffffc19fc000
dm_mod 229376 0 - Live 0xffffffffc1840000
binfmt_misc 28672 1 - Live 0xffffffffc1720000
nouveau 3358720 0 - Live 0xffffffffc1320000
edac_mce_amd 28672 0 - Live 0xffffffffc12c0000
zfs 7004160 9 - Live 0xffffffffc0a10000 (POE)
kvm_amd 245760 0 - Live 0xffffffffc08c0000
ixgbe 446464 0 - Live 0xffffffffc0720000
igb 311296 0 - Live 0xffffffffc0690000
nvme 65536 4 - Live 0xffffffffc0610000
`,
		DMI: map[string]string{
			"sys_vendor":      "System manufacturer",
			"product_name":    "System Product Name",
			"product_version": "System Version",
			"product_family":  "To be filled by O.E.M.",
			"board_vendor":    "ASUSTeK COMPUTER INC.",
			"board_name":      "ROG ZENITH EXTREME",
			"board_version":   "Rev 1.xx",
			"bios_vendor":     "American Megatrends Inc.",
			"bios_version":    "1901",
			"bios_date":       "05/10/2019",
			"chassis_type":    "3",
		},
	})
	(&env.Installation{
		Packaged:  packaged,
		Built:     time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
		Installed: now.AddDate(0, 0, -356),
		Commands:  linuxfs.Command(elfHdr),
	}).Date(nodes, now)
}

func buildCPUInfo() string {
	const flags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid amd_dcm aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb hw_pstate ssbd ibpb vmmcall fsgsbase bmi1 avx2 smep bmi2 rdseed adx smap clflushopt sha_ni xsaveopt xsavec xgetbv1 clzero xsaveerptr arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif overflow_recov succor smca sev"
	const bugs = "sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass retbleed smt_rsb srso div0 ibpb_no_ret spectre_v2_user vmscape"
	var b strings.Builder
	for i := range cpuThreads {
		coreID := i % cpuCores
		fmt.Fprintf(&b, "processor\t: %d\n", i)
		fmt.Fprintf(&b, "vendor_id\t: AuthenticAMD\n")
		fmt.Fprintf(&b, "cpu family\t: 23\n")
		fmt.Fprintf(&b, "model\t\t: 1\n")
		fmt.Fprintf(&b, "model name\t: %s\n", cpuModelName)
		fmt.Fprintf(&b, "stepping\t: 1\n")
		fmt.Fprintf(&b, "microcode\t: 0x8001137\n")
		fmt.Fprintf(&b, "cpu MHz\t\t: 3691.057\n")
		fmt.Fprintf(&b, "cache size\t: 512 KB\n")
		fmt.Fprintf(&b, "physical id\t: 0\n")
		fmt.Fprintf(&b, "siblings\t: %d\n", cpuThreads)
		fmt.Fprintf(&b, "core id\t\t: %d\n", coreID)
		fmt.Fprintf(&b, "cpu cores\t: %d\n", cpuCores)
		fmt.Fprintf(&b, "apicid\t\t: %d\n", i)
		fmt.Fprintf(&b, "initial apicid\t: %d\n", i)
		fmt.Fprintf(&b, "fpu\t\t: yes\n")
		fmt.Fprintf(&b, "fpu_exception\t: yes\n")
		fmt.Fprintf(&b, "cpuid level\t: 13\n")
		fmt.Fprintf(&b, "wp\t\t: yes\n")
		fmt.Fprintf(&b, "flags\t\t: %s\n", flags)
		fmt.Fprintf(&b, "bugs\t\t: %s\n", bugs)
		fmt.Fprintf(&b, "bogomips\t: 7398.89\n")
		fmt.Fprintf(&b, "TLB size\t: 2560 4K pages\n")
		fmt.Fprintf(&b, "clflush size\t: 64\n")
		fmt.Fprintf(&b, "cache_alignment\t: 64\n")
		fmt.Fprintf(&b, "address sizes\t: 43 bits physical, 48 bits virtual\n")
		fmt.Fprintf(&b, "power management: ts ttp tm hwpstate eff_freq_ro [13] [14]\n\n")
	}
	return b.String()
}

func buildMemInfo() string {
	return `MemTotal:       131773716 kB
MemFree:        40141028 kB
MemAvailable:   64230292 kB
Buffers:          132772 kB
Cached:          7900276 kB
SwapCached:         1620 kB
Active:         15971292 kB
Inactive:       34953908 kB
Active(anon):   13192636 kB
Inactive(anon): 25554468 kB
Active(file):    2778656 kB
Inactive(file):  9399440 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:       1000444 kB
SwapFree:         944548 kB
Zswap:                 0 kB
Zswapped:              0 kB
Dirty:            106400 kB
Writeback:             0 kB
AnonPages:      42860496 kB
Mapped:           508760 kB
Shmem:           3289848 kB
KReclaimable:   13163864 kB
Slab:           30072972 kB
SReclaimable:   13163864 kB
SUnreclaim:     16909108 kB
KernelStack:       12848 kB
PageTables:       254408 kB
CommitLimit:    66887300 kB
Committed_AS:   31689304 kB
`
}

func buildDpkgStatus() string {
	var b strings.Builder
	for _, pkg := range installedPackages {
		status := "install ok installed"
		if pkg.hold {
			status = "hold ok installed"
		}
		fmt.Fprintf(&b, "Package: %s\nStatus: %s\nArchitecture: %s\nVersion: %s\nDescription: %s\n\n",
			pkg.name, status, pkg.arch, pkg.version, pkg.desc)
	}
	return b.String()
}

func parseUsers(nodes map[string]*vfs.Node) []env.User {
	n := nodes["/etc/passwd"]
	if n == nil {
		return nil
	}
	var users []env.User
	for line := range strings.Lines(string(n.Data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		gid, _ := strconv.Atoi(f[3])
		users = append(users, env.User{
			Name:  f[0],
			UID:   uid,
			GID:   gid,
			Group: f[0],
			Home:  f[5],
			Shell: f[6],
		})
	}
	return users
}
