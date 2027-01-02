package inferno

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// The host is kept minimal: its files are the namespace's /n/local (the
// conventional mount point for the host's root in a hosted install), its
// programs the few os needs, and the Inferno root, /usr/local/inferno, is
// the namespace itself.

// hostLocal is where the host's files live in the namespace.
const hostLocal = "/n/local"

// seedHost writes the host's files under /n/local, dated from when the
// node was installed; /proc's are as old as the last boot.
func (e *Env) seedHost(nodes map[string]*vfs.Node, installed time.Time) {
	put := func(p, group string, mode fs.FileMode, body string) {
		now := installed.Add(time.Duration(len(p)*len(body)%97) * time.Hour)
		if strings.HasPrefix(p, "/proc/") {
			now = e.BootTime
		}
		p = hostLocal + p
		for d := path.Dir(p); d != hostLocal && d != "/"; d = path.Dir(d) {
			if _, ok := nodes[d]; !ok {
				nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: installed}
			}
		}
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: group, MTime: now, Data: []byte(body), Size: int64(len(body))}
	}
	dir := func(p, owner string, mode fs.FileMode) {
		nodes[hostLocal+p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: owner, MTime: installed}
	}
	dir("/root", "root", 0o700)
	dir("/tmp", "root", 0o777|fs.ModeSticky)
	for _, u := range e.Users {
		if u.UID != 0 {
			dir("/home/"+u.Name, u.Name, 0o700)
		}
	}
	put("/etc/os-release", "root", 0o644, osRelease)
	put("/etc/debian_version", "root", 0o644, "13.2\n")
	put("/etc/hostname", "root", 0o644, e.Config.Hostname+"\n")
	put("/etc/hosts", "root", 0o644, fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s\n\n"+
		"# The following lines are desirable for IPv6 capable hosts\n::1     localhost ip6-localhost ip6-loopback\n"+
		"ff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n", e.Config.IPv4, e.Config.Hostname))
	put("/etc/passwd", "root", 0o644, hostPasswd)
	put("/etc/group", "root", 0o644, hostGroup)
	put("/etc/shadow", "shadow", 0o640, hostShadow)
	put("/etc/shells", "root", 0o644, "# /etc/shells: valid login shells\n/bin/sh\n/usr/bin/sh\n/bin/bash\n/usr/bin/bash\n"+
		"/bin/rbash\n/usr/bin/rbash\n/usr/bin/dash\n"+emuShell+"\n")
	put("/etc/issue", "root", 0o644, "Debian GNU/Linux 13 \\n \\l\n\n")
	put("/etc/issue.net", "root", 0o644, "Debian GNU/Linux 13\n")
	put("/etc/resolv.conf", "root", 0o644, "nameserver "+e.Config.Gateway+"\n")
	put("/etc/machine-id", "root", 0o444, "6f1e0c9a2b7d4e8f9a0b1c2d3e4f5a6b\n")
	put("/etc/systemd/system/inferno-styx.service", "root", 0o644, styxUnit)
	put("/etc/systemd/system/inferno-collect.service", "root", 0o644, collectUnit)
	put("/proc/version", "root", 0o444, "Linux version "+release+" (debian-kernel@lists.debian.org) "+
		"(x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44) "+kversion+"\n")
	put("/proc/cpuinfo", "root", 0o444, cpuinfo)
	put("/proc/meminfo", "root", 0o444, "MemTotal:        2014724 kB\nMemFree:          914212 kB\n"+
		"MemAvailable:    1612480 kB\nBuffers:           48212 kB\nCached:           702144 kB\nSwapTotal:        998396 kB\n"+
		"SwapFree:         998396 kB\n")
	put("/proc/loadavg", "root", 0o444, "0.04 0.03 0.00 1/121 1932\n")
	nodes[hostLocal+"/proc/loadavg"].Gen = env.ProcLoadavg([3]float64{0.04, 0.03, 0.00}, e.BootTime, 1, 121, 1932)
	put("/usr/local/bin/emush", "root", 0o755, emushScript)
}

const osRelease = `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
DEBIAN_VERSION_FULL=13.2
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
`

const hostPasswd = `root:x:0:0:root:/root:` + emuShell + `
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
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:996:996:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:990:990:System Message Bus:/nonexistent:/usr/sbin/nologin
sshd:x:989:65534:sshd user:/run/sshd:/usr/sbin/nologin
inferno:x:1000:1000:Inferno,,,:/home/inferno:` + emuShell + `
dbarrett:x:1001:1001:Dana Barrett,,,:/home/dbarrett:` + emuShell + `
akaur:x:1002:1002:A Kaur,,,:/home/akaur:` + emuShell + `
mfell:x:1003:1003:M Fell,,,:/home/mfell:` + emuShell + `
`

const hostGroup = `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
kmem:x:15:
dialout:x:20:
cdrom:x:24:inferno
floppy:x:25:inferno
sudo:x:27:dbarrett
audio:x:29:inferno
www-data:x:33:
backup:x:34:
shadow:x:42:
utmp:x:43:
video:x:44:inferno
plugdev:x:46:inferno
staff:x:50:
users:x:100:inferno,dbarrett,akaur,mfell
nogroup:x:65534:
systemd-journal:x:999:
systemd-network:x:998:
systemd-timesync:x:996:
netdev:x:106:inferno
messagebus:x:990:
inferno:x:1000:
dbarrett:x:1001:
akaur:x:1002:
mfell:x:1003:
`

const hostShadow = `root:$y$j9T$4Hc2EwUq0oQ1i.9TnF4n0/$dPq3l8xvN7mWQkB2c5yZ0sJ1rV6tA9uE3fG4hK8iL7O:20348:0:99999:7:::
daemon:*:20348:0:99999:7:::
bin:*:20348:0:99999:7:::
sys:*:20348:0:99999:7:::
nobody:*:20348:0:99999:7:::
sshd:!:20348::::::
inferno:$y$j9T$Lm0aP2kQ7rT9wX1zB3dF5h$Q8sV2nC6xZ4bN1mL9kJ7hG5fD3sA0pO8iU6yT4rE2wQ:20349:0:99999:7:::
dbarrett:$y$j9T$pQ7wN2xKc9mV4bZ1sD8fG/$hT3yU6iO0pA2sD4fG6hJ8kL1zX3cV5bN7mQ9wE2rT4y:20361:0:99999:7:::
akaur:$y$j9T$Zx3cV6bN9mA2sD5fG8hJ1/$kL4qW7eR0tY3uI6oP9aS2dF5gH8jK1lZ4xC7vB0nM3q:20402:0:99999:7:::
mfell:!$y$j9T$Hn5mJ8kL2pO4iU7yT0rE3/$wQ6aS9dF1gH4jK7lZ0xC3vB6nM9qW2eR5tY8uI1oP4a:20377:0:99999:7:::
`

const styxUnit = `[Unit]
Description=Inferno Styx export
After=network-online.target

[Service]
User=inferno
WorkingDirectory=` + emuRoot + `
ExecStart=` + emuBin + ` -r` + emuRoot + ` /dis/sh.dis -c 'styxlisten -A tcp!*!styx export /'
Restart=on-failure

[Install]
WantedBy=multi-user.target
`

const collectUnit = `[Unit]
Description=Inferno gateway log collector
After=inferno-styx.service

[Service]
User=inferno
WorkingDirectory=` + emuRoot + `
ExecStart=` + emuBin + ` -r` + emuRoot + ` /dis/sh.dis /usr/inferno/lib/collect
Restart=always

[Install]
WantedBy=multi-user.target
`

const emushScript = `#!/bin/sh
# login shell: every account lands in hosted Inferno, in its own /usr/$USER
ROOT=` + emuRoot + `
[ -d "$ROOT/usr/$USER" ] || cp -r "$ROOT/usr/inferno" "$ROOT/usr/$USER"
cd "$ROOT/usr/$USER" || cd "$ROOT"
if [ "$1" = "-c" ] && [ $# -ge 2 ]; then
    shift
    st=$(mktemp "$ROOT/tmp/emush.XXXXXX")
    trap 'rm -f "$st"' EXIT
    "$ROOT/Linux/386/bin/emu" -r"$ROOT" -c1 /dis/sh.dis -c \
        'run /lib/sh/profile; /dis/sh.dis -c $1 >[2]/dev/hoststderr; echo -n $status > /tmp/'$(basename "$st") \
        "$1"
    [ ! -s "$st" ]
    exit $?
fi
exec "$ROOT/Linux/386/bin/emu" -r"$ROOT" -c1 /dis/sh.dis -l "$@"
`

// cpuFlags are the host's vCPU flags, a KVM guest's on a Cascade Lake host.
const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 " +
	"ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni " +
	"pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand " +
	"hypervisor lahf_lm abm 3dnowprefetch avx512f avx512dq avx512cd avx512bw avx512vl"

// cpuinfo is the host's /proc/cpuinfo: two vCPUs.
var cpuinfo = cpuBlock(0) + "\n" + cpuBlock(1)

func cpuBlock(n int) string {
	return fmt.Sprintf("processor\t: %[1]d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\n"+
		"model name\t: Intel Xeon Processor (Cascadelake)\nstepping\t: 6\ncpu MHz\t\t: 2294.608\ncache size\t: 16384 KB\n"+
		"physical id\t: 0\nsiblings\t: 2\ncore id\t\t: %[1]d\ncpu cores\t: 2\napicid\t\t: %[1]d\nfpu\t\t: yes\n"+
		"fpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: %[2]s\nbogomips\t: 4589.21\n"+
		"clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n", n, cpuFlags)
}

// hostPath maps a host path to the namespace: the Inferno root is the
// namespace's own root, anything else is under /n/local.
func hostPath(p string) string {
	p = path.Clean(p)
	if rel, ok := strings.CutPrefix(p, emuRoot); ok && (rel == "" || rel[0] == '/') {
		return path.Clean("/" + rel)
	}
	return path.Clean(hostLocal + p)
}

// hostProc runs a host program for os, in the host directory dir.
type hostProc struct {
	s    *session
	out  io.Writer
	err  io.Writer
	in   io.Reader
	dir  string
	user string
}

// cmdOS is os(1): it runs a host command through /cmd, as the account emu
// runs as, in emu's host directory unless -d names another.
func cmdOS(ctx context.Context, s *session, args []string, sio stdio) string {
	const usage = "usage: os [-d dir] [-m mount] [-n] [-N nice] [-b] command [arg...]\n"
	dir := emuRoot + "/usr/" + s.user
	args = args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		opt := args[0]
		args = args[1:]
		switch opt {
		case "-d", "-m", "-N":
			if len(args) == 0 {
				wprint(sio.err, usage)
				return "usage"
			}
			if opt == "-d" {
				dir = args[0]
			}
			args = args[1:]
		case "-n", "-b":
		default:
			wprint(sio.err, usage)
			return "usage"
		}
	}
	if len(args) == 0 {
		wprint(sio.err, usage)
		return "usage"
	}
	s.env.notifyOutbound("os", args)
	h := &hostProc{s: s, out: sio.out, err: sio.err, in: sio.in, dir: dir, user: s.user}
	if _, err := s.fsys.Stat(hostPath(dir)); err != nil {
		wprintf(sio.err, "os: cannot exec: can't chdir to %s: No such file or directory\n", dir)
		return "can't chdir"
	}
	code, ok := h.run(ctx, args)
	if !ok {
		wprint(sio.err, "os: cannot exec: exec failed: No such file or directory\n")
		return "exec failed"
	}
	if code != 0 {
		return strconv.Itoa(code)
	}
	return ""
}

func (e *Env) notifyOutbound(tool string, args []string) {
	if e.OnOutbound != nil {
		e.OnOutbound(tool, args)
	}
}

// hostBins are the host programs os can run, by name and directory.
var hostBins = map[string]string{
	"sh": "/usr/bin", "dash": "/usr/bin", "bash": "/usr/bin", "uname": "/usr/bin", "id": "/usr/bin",
	"whoami": "/usr/bin", "hostname": "/usr/bin", "pwd": "/usr/bin", "echo": "/usr/bin", "cat": "/usr/bin",
	"ls": "/usr/bin", "ps": "/usr/bin", "uptime": "/usr/bin", "nproc": "/usr/bin", "free": "/usr/bin",
	"df": "/usr/bin", "ip": "/usr/sbin", "ss": "/usr/bin", "wget": "/usr/bin", "curl": "/usr/bin",
	"chmod": "/usr/bin", "mkdir": "/usr/bin", "rm": "/usr/bin", "touch": "/usr/bin", "sleep": "/usr/bin",
	"true": "/usr/bin", "false": "/usr/bin", "kill": "/usr/bin", "nohup": "/usr/bin", "which": "/usr/bin",
	"crontab": "/usr/bin", "w": "/usr/bin", "who": "/usr/bin", "head": "/usr/bin", "env": "/usr/bin",
	"perl": "/usr/bin", "chattr": "/usr/bin", "lscpu": "/usr/bin", "date": "/usr/bin",
	"grep": "/usr/bin", "tail": "/usr/bin", "find": "/usr/bin", "last": "/usr/bin", "systemctl": "/usr/bin",
	"journalctl": "/usr/bin", "sudo": "/usr/bin",
}

// run runs argv; ok is false if no such program exists.
func (h *hostProc) run(ctx context.Context, argv []string) (code int, ok bool) {
	name := path.Base(argv[0])
	if dir, found := hostBins[name]; !found || strings.Contains(argv[0], "/") && path.Dir(argv[0]) != dir && path.Dir(argv[0]) != "/bin" {
		return 127, false
	}
	args := argv[1:]
	switch name {
	case "sh", "dash", "bash":
		if len(args) >= 2 && args[0] == "-c" {
			return h.shell(ctx, args[1]), true
		}
		return 0, true
	case "uname":
		return h.uname(args), true
	case "id":
		wprint(h.out, h.id()+"\n")
	case "whoami":
		wprint(h.out, h.user+"\n")
	case "hostname":
		wprint(h.out, h.s.env.Config.Hostname+"\n")
	case "pwd":
		wprint(h.out, h.dir+"\n")
	case "echo":
		wprint(h.out, strings.Join(args, " ")+"\n")
	case "cat", "head":
		return h.cat(name, args), true
	case "ls":
		return h.ls(args), true
	case "ps":
		h.ps(args)
	case "uptime":
		now := time.Now().UTC()
		up := now.Sub(h.s.env.BootTime)
		l := env.LoadAverages([3]float64{0.04, 0.03, 0.00}, h.s.env.BootTime, now)
		wprintf(h.out, " %s up %d days, %2d:%02d,  1 user,  load average: %.2f, %.2f, %.2f\n",
			now.Format("15:04:05"), int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60, l[0], l[1], l[2])
	case "nproc":
		wprint(h.out, "2\n")
	case "free":
		wprint(h.out, "               total        used        free      shared  buff/cache   available\n"+
			"Mem:         2014724      402244      914212        1240      750356     1612480\n"+
			"Swap:         998396           0      998396\n")
	case "df":
		wprint(h.out, "Filesystem     1K-blocks    Used Available Use% Mounted on\n"+
			"udev              986312       0    986312   0% /dev\ntmpfs             201476     612    200864   1% /run\n"+
			"/dev/vda1       20470152 3214876  16192596  17% /\ntmpfs            1007360       0   1007360   0% /dev/shm\n")
	case "ip":
		h.ip(args)
	case "ss":
		wprint(h.out, "State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n"+
			"LISTEN 0      128          0.0.0.0:22         0.0.0.0:*          \n"+
			"LISTEN 0      5            0.0.0.0:6666       0.0.0.0:*          \n"+
			"LISTEN 0      128             [::]:22            [::]:*          \n")
	case "wget", "curl":
		return h.download(ctx, name, args), true
	case "date":
		wprint(h.out, time.Now().UTC().Format("Mon Jan _2 03:04:05 PM UTC 2006")+"\n")
	case "which":
		code = 1
		for _, a := range args {
			if dir, found := hostBins[a]; found {
				wprint(h.out, dir+"/"+a+"\n")
				code = 0
			}
		}
		return code, true
	case "crontab":
		return h.crontab(args), true
	case "grep":
		return h.grep(args), true
	case "tail":
		return h.tail(args), true
	case "find":
		return h.find(args), true
	case "last":
		h.last()
	case "systemctl":
		return h.systemctl(args), true
	case "journalctl":
		return h.journal(args), true
	case "sudo":
		wprintf(h.err, "sudo: a terminal is required to read the password; either use the -S option to read from "+
			"standard input or configure an askpass helper\nsudo: a password is required\n")
		return 1, true
	case "w", "who":
		wprintf(h.out, "%-8s pts/0        %s (%s)\n", h.user, h.s.login.Format("2006-01-02 15:04"), h.s.env.jumpIP())
	case "env":
		wprintf(h.out, "USER=%s\nLOGNAME=%s\nHOME=/home/%s\nPATH=/usr/local/bin:/usr/bin:/bin:/usr/games\n"+
			"SHELL=%s\nPWD=%s\nLANG=C.UTF-8\n", h.user, h.user, h.user, emuShell, h.dir)
	case "false":
		return 1, true
	case "nohup":
		if len(args) > 0 {
			return h.run(ctx, args)
		}
	case "mkdir", "touch":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			p := hostPath(h.abs(a))
			if name == "mkdir" {
				_ = h.s.fsys.Mkdir(p, 0o755) //nolint:errcheck // GNU mkdir's errors are not modelled
			} else if _, err := h.s.fsys.Stat(p); err != nil {
				_ = h.s.fsys.WriteFile(p, nil, 0o644, false) //nolint:errcheck // as above
			}
		}
	case "rm":
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				_ = h.s.fsys.Remove(hostPath(h.abs(a))) //nolint:errcheck // rm -f is what scripts use
			}
		}
	case "chmod":
		if len(args) >= 2 && strings.ContainsAny(args[0], "+x7") {
			for _, a := range args[1:] {
				_ = h.s.fsys.Chmod(hostPath(h.abs(a)), 0o755) //nolint:errcheck // best-effort mode change
			}
		}
	default: // true, sleep, kill, perl, chattr, lscpu: nothing to show
	}
	return 0, true
}

func (h *hostProc) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(h.dir, p)
}

func (h *hostProc) uid() int {
	if u, ok := h.s.env.LookupPersonaUser(h.user); ok {
		return u.UID
	}
	return dynamicUID
}

func (h *hostProc) id() string {
	switch uid := h.uid(); uid {
	case 0:
		return "uid=0(root) gid=0(root) groups=0(root)"
	case 1000:
		return "uid=1000(inferno) gid=1000(inferno) groups=1000(inferno),24(cdrom),25(floppy),29(audio)," +
			"44(video),46(plugdev),100(users),106(netdev)"
	default:
		sudo := ""
		if h.user == "dbarrett" {
			sudo = ",27(sudo)"
		}
		return fmt.Sprintf("uid=%d(%s) gid=%d(%s) groups=%d(%s)%s,100(users)", uid, h.user, uid, h.user, uid, h.user, sudo)
	}
}

func (h *hostProc) uname(args []string) int {
	fields := map[byte]string{
		's': "Linux", 'n': h.s.env.Config.Hostname, 'r': release, 'v': kversion,
		'm': "x86_64", 'p': "unknown", 'i': "unknown", 'o': "GNU/Linux",
	}
	want := ""
	for _, a := range args {
		switch {
		case a == "--all":
			want += "a"
		case strings.HasPrefix(a, "--"):
			wprintf(h.err, "uname: unrecognized option '%s'\nTry 'uname --help' for more information.\n", a)
			return 1
		case strings.HasPrefix(a, "-"):
			want += a[1:]
		default:
			wprintf(h.err, "uname: extra operand '%s'\nTry 'uname --help' for more information.\n", a)
			return 1
		}
	}
	if want == "" {
		want = "s"
	}
	var out []string
	for _, f := range []byte("snrvmpio") {
		if strings.IndexByte(want, f) >= 0 || strings.IndexByte(want, 'a') >= 0 && f != 'p' && f != 'i' {
			out = append(out, fields[f])
		}
	}
	for _, c := range []byte(want) {
		if _, ok := fields[c]; !ok && c != 'a' {
			wprintf(h.err, "uname: invalid option -- '%c'\nTry 'uname --help' for more information.\n", c)
			return 1
		}
	}
	wprint(h.out, strings.Join(out, " ")+"\n")
	return 0
}

func (h *hostProc) cat(name string, args []string) int {
	code, count := 0, 10
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if name == "head" && a == "-n" && i+1 < len(args) {
			i++
			a = "-" + args[i]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			files = append(files, a)
		} else if v, err := strconv.Atoi(a[1:]); err == nil && v >= 0 {
			count = v
		}
	}
	if len(files) == 0 {
		_, _ = io.Copy(h.out, io.LimitReader(h.in, maxCapture)) //nolint:errcheck // best-effort copy of stdin
		return 0
	}
	for _, f := range files {
		data, err := h.s.fsys.ReadFile(hostPath(h.abs(f)))
		if err != nil {
			wprintf(h.err, "%s: %s: %s\n", name, f, hostErr(err))
			code = 1
			continue
		}
		if name == "head" {
			lines := strings.SplitAfter(string(data), "\n")
			data = []byte(strings.Join(lines[:min(count, len(lines))], ""))
		}
		_, _ = h.out.Write(data) //nolint:errcheck // best-effort terminal output
	}
	return code
}

// hostErr words a namespace error as glibc's strerror does.
func hostErr(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	default:
		return "Input/output error"
	}
}

func (h *hostProc) ls(args []string) int {
	long, all := false, false
	var dirs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			long = long || strings.Contains(a, "l")
			all = all || strings.Contains(a, "a")
			continue
		}
		dirs = append(dirs, a)
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	code := 0
	for _, d := range dirs {
		p := hostPath(h.abs(d))
		names, err := h.s.fsys.ReadDir(p)
		if err != nil {
			st, serr := h.s.fsys.Stat(p)
			if serr == nil && st.Mode.IsDir() {
				wprintf(h.err, "ls: cannot open directory '%s': %s\n", d, hostErr(err))
				code = 2
				continue
			}
			if serr != nil {
				wprintf(h.err, "ls: cannot access '%s': %s\n", d, hostErr(err))
				code = 2
				continue
			}
			names, p = []string{path.Base(p)}, path.Dir(p)
		}
		if all {
			names = append([]string{".", ".."}, names...)
		}
		for _, n := range names {
			if !all && strings.HasPrefix(n, ".") {
				continue
			}
			if !long {
				wprint(h.out, n+"\n")
				continue
			}
			st, err := h.s.fsys.Stat(path.Join(p, n))
			if err != nil {
				continue
			}
			size := st.Size
			if st.Mode.IsDir() {
				size = 4096
			}
			wprintf(h.out, "%s %2d %-8s %-8s %8d %s %s\n", unixMode(st.Mode), 1,
				st.Owner, st.Group, size, st.MTime.Format("Jan _2 15:04"), n)
		}
	}
	return code
}

func (h *hostProc) ip(args []string) {
	if len(args) > 0 && strings.HasPrefix(args[0], "r") {
		wprintf(h.out, "default via %s dev ens3 proto static\n10.20.6.0/24 dev ens3 proto kernel scope link src %s\n",
			h.s.env.Config.Gateway, h.s.env.Config.IPv4)
		return
	}
	wprintf(h.out, "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"+
		"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n"+
		"       valid_lft forever preferred_lft forever\n"+
		"2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"+
		"    link/ether 52:54:00:3a:6e:42 brd ff:ff:ff:ff:ff:ff\n    altname enp0s3\n"+
		"    inet %s/24 brd 10.20.6.255 scope global ens3\n       valid_lft forever preferred_lft forever\n",
		h.s.env.Config.IPv4)
}

// hostProcs are the host's processes before a login's own.
var hostProcs = []struct{ user, cmd string }{
	{"root", "/sbin/init"},
	{"root", "[kthreadd]"},
	{"root", "[rcu_preempt]"},
	{"root", "[kworker/0:1-events]"},
	{"root", "/usr/lib/systemd/systemd-journald"},
	{"root", "/usr/lib/systemd/systemd-udevd"},
	{"systemd-timesync", "/usr/lib/systemd/systemd-timesyncd"},
	{"messagebus", "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"},
	{"root", "/usr/lib/systemd/systemd-logind"},
	{"root", "/usr/sbin/rsyslogd -n -iNONE"},
	{"root", "/usr/sbin/cron -f"},
	{"root", "/sbin/agetty -o -- \\u --noreset --noclear - linux"},
	{"root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"},
	{emuOwner, emuBin + " -r" + emuRoot + " /dis/sh.dis -c styxlisten -A tcp!*!styx export /"},
	{emuOwner, emuBin + " -r" + emuRoot + " /dis/sh.dis /usr/inferno/lib/collect"},
}

var hostPIDs = []int{1, 2, 14, 31, 312, 355, 512, 540, 548, 560, 603, 611, 640, 702, 731}

func (h *hostProc) ps(args []string) {
	procs := slices.Clone(hostProcs)
	pids := slices.Clone(hostPIDs)
	procs = append(procs,
		struct{ user, cmd string }{"root", "sshd-session: " + h.user + " [priv]"},
		struct{ user, cmd string }{h.user, "sshd-session: " + h.user + "@notty"},
		struct{ user, cmd string }{h.user, emuBin + " -r" + emuRoot + " -c1 /dis/sh.dis -l"},
		struct{ user, cmd string }{h.user, "ps " + strings.Join(args, " ")},
	)
	pids = append(pids, 1912, 1918, 1919, 1932)
	start := h.s.env.BootTime.Format("Jan02")
	for i, p := range procs {
		if len(p.user) > 8 { // as procps shortens a long name
			procs[i].user = p.user[:7] + "+"
		}
	}
	switch {
	case len(args) == 0:
		wprint(h.out, "    PID TTY          TIME CMD\n")
		wprintf(h.out, "%7d ?        00:00:00 emu\n%7d ?        00:00:00 ps\n", 1919, 1932)
	case strings.Contains(args[0], "e") || strings.Contains(args[0], "f"):
		wprint(h.out, "UID          PID    PPID  C STIME TTY          TIME CMD\n")
		for i, p := range procs {
			wprintf(h.out, "%-8s %7d %7d  0 %s ?        00:00:00 %s\n", p.user, pids[i], min(pids[i]-1, 1), start, p.cmd)
		}
	default:
		wprint(h.out, "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
		for i, p := range procs {
			wprintf(h.out, "%-8s %7d  0.0  0.4  %6d %5d ?        Ss   %s   0:00 %s\n",
				p.user, pids[i], 9000+pids[i]*7%40000, 2000+pids[i]*3%9000, start, p.cmd)
		}
	}
}

// shell runs a host sh -c line: its commands, separated by ;, &&, ||, and
// newlines, each a program os could run.
func (h *hostProc) shell(ctx context.Context, line string) int {
	code := 0
	cond := ""
	for _, part := range hostSplit(line) {
		switch part {
		case ";", "\n":
			cond = ""
			continue
		case "&&", "||":
			cond = part
			continue
		default:
		}
		if cond == "&&" && code != 0 || cond == "||" && code == 0 {
			continue
		}
		argv := hostFields(part)
		if len(argv) == 0 {
			continue
		}
		if argv[0] == "cd" {
			dir := "/home/" + h.user
			if len(argv) > 1 {
				dir = h.abs(argv[1])
			}
			if _, err := h.s.fsys.Stat(hostPath(dir)); err != nil {
				wprintf(h.err, "sh: 1: cd: can't cd to %s\n", argv[min(1, len(argv)-1)])
				code = 2
				continue
			}
			h.dir, code = dir, 0
			continue
		}
		var ok bool
		if code, ok = h.run(ctx, argv); !ok {
			wprintf(h.err, "sh: 1: %s: not found\n", argv[0])
			code = 127
		}
	}
	return code
}

// hostSplit splits a host shell line at its unquoted separators, which it
// returns as elements of their own.
func hostSplit(line string) []string {
	var out []string
	var cur strings.Builder
	var q byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
			cur.WriteByte(c)
		case c == '\'' || c == '"':
			q = c
			cur.WriteByte(c)
		case c == ';' || c == '\n':
			out = append(out, cur.String(), string(c))
			cur.Reset()
		case (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c:
			out = append(out, cur.String(), string([]byte{c, c}))
			cur.Reset()
			i++
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}

// hostFields splits a host command into words, removing quotes.
func hostFields(s string) []string {
	var out []string
	var cur strings.Builder
	var q byte
	have := false
	for i := range len(s) {
		c := s[i]
		switch {
		case q != 0 && c == q:
			q = 0
		case q != 0:
			cur.WriteByte(c)
		case c == '\'' || c == '"':
			q, have = c, true
		case c == ' ' || c == '\t':
			if have || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
		}
	}
	if have || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// download runs GNU wget or curl: the URL is fetched, and the file saved
// to the host directory, which is captured from the namespace.
func (h *hostProc) download(ctx context.Context, tool string, args []string) int {
	var rawURL, out, ua string
	toStdout := false
	quiet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "-O" && tool == "wget", a == "-o" && tool == "curl", a == "--output":
			out = next()
		case a == "-O" && tool == "curl", a == "--remote-name":
			out = "\x00remote"
		case a == "-q" || a == "-s" || a == "-sS" || a == "--quiet" || a == "--silent":
			quiet = true
		case a == "-U" || a == "-A" || a == "--user-agent":
			ua = next()
		case strings.HasPrefix(a, "--user-agent="):
			ua = strings.TrimPrefix(a, "--user-agent=")
		case strings.HasPrefix(a, "-O") && tool == "wget" && len(a) > 2:
			out = a[2:]
		case strings.HasPrefix(a, "-"):
		default:
			rawURL = a
		}
	}
	if rawURL == "" {
		if tool == "wget" {
			wprint(h.err, "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
			return 1
		}
		wprint(h.err, "curl: try 'curl --help' or 'curl --manual' for more information\n")
		return 2
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		wprintf(h.err, "%s: unable to resolve host address '%s'\n", tool, rawURL)
		return 4
	}
	base := path.Base(u.Path)
	if base == "/" || base == "." || base == "" {
		base = "index.html"
	}
	switch {
	case out == "\x00remote":
		out = base
	case out == "" && tool == "wget":
		out = base
	case out == "" || out == "-":
		toStdout = true
	default:
	}
	if ua == "" {
		ua = map[string]string{"wget": "Wget/1.25.0", "curl": "curl/8.14.1"}[tool]
	}
	if !quiet && tool == "wget" {
		wprintf(h.err, "--%s--  %s\nResolving %s (%s)... ", time.Now().UTC().Format(time.DateTime), rawURL, u.Hostname(), u.Hostname())
	}
	if h.s.env.Fetcher == nil {
		if tool == "wget" {
			wprint(h.err, "failed: Temporary failure in name resolution.\n")
			wprintf(h.err, "wget: unable to resolve host address '%s'\n", u.Hostname())
			return 4
		}
		wprintf(h.err, "curl: (6) Could not resolve host: %s\n", u.Hostname())
		return 6
	}
	start := time.Now()
	resp, err := h.s.env.Fetcher.Get(ctx, rawURL, ua)
	t := vfs.Transfer{Tool: tool, Target: rawURL, Status: "failed"}
	if resp != nil {
		t.Received, t.Status = int64(len(resp.Body)), resp.Status
	}
	if err != nil && ctx.Err() != nil {
		t.Status = vfs.TransferAbandoned
	}
	t.Duration = time.Since(start)
	h.s.fsys.RecordTransfer(t)
	cut := err != nil && resp != nil && len(resp.Body) > 0
	if err != nil && !cut {
		if tool == "wget" {
			wprintf(h.err, "%s\nConnecting to %s (%s)|%s|:%s... failed: Connection refused.\n", u.Hostname(), u.Hostname(), u.Hostname(),
				u.Hostname(), cmpPort(u))
			return 4
		}
		wprintf(h.err, "curl: (7) Failed to connect to %s port %s after 0 ms: Couldn't connect to server\n", u.Hostname(), cmpPort(u))
		return 7
	}
	if toStdout {
		capture := h.s.fsys.CaptureSample
		if cut {
			capture = h.s.fsys.CapturePartial
		}
		capture("/dev/stdout/"+path.Base(u.Path), rawURL, resp.Body)
		_, _ = h.out.Write(resp.Body) //nolint:errcheck // best-effort terminal output
		return 0
	}
	dst := h.abs(out)
	if err := h.s.fsys.WriteDownload(hostPath(dst), rawURL, resp.Body, cut); err != nil {
		wprintf(h.err, "%s: %s: %s\n", tool, out, hostErr(err))
		return 1
	}
	if cut && !errors.Is(err, fetch.ErrTooLarge) {
		if tool == "wget" {
			wprintf(h.err, "Connection closed at byte %d. Giving up.\n\n", len(resp.Body))
			return 4
		}
		wprintf(h.err, "curl: (18) end of response with %d bytes missing\n", max(resp.Length-int64(len(resp.Body)), 0))
		return 18
	}
	if !quiet && tool == "wget" {
		wprintf(h.err, "%s\nConnecting to %s (%s)|%s|:%s... connected.\nHTTP request sent, awaiting response... %s\n"+
			"Length: %d [%s]\nSaving to: ‘%s’\n\n     0K %s 100%%\n\n%s - ‘%s’ saved [%d/%d]\n\n",
			resp.Addr, u.Hostname(), u.Hostname(), resp.Addr, cmpPort(u), resp.Status, len(resp.Body),
			cmpType(resp.Type), out, strings.Repeat(".", min(50, len(resp.Body)/1024+1)),
			time.Now().UTC().Format(time.DateTime), out, len(resp.Body), len(resp.Body))
	}
	return 0
}

func cmpPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func cmpType(t string) string {
	if t == "" {
		return "application/octet-stream"
	}
	return t
}

// cmdWebgrab is webgrab(1): it fetches url with HTTP/1.0 as Inferno/webgrab
// and saves it as a stem derived from the URL, stem.html for HTML.
func cmdWebgrab(ctx context.Context, s *session, args []string, sio stdio) string {
	const usage = "usage: webgrab [-r] [-v[v]] [-p postbody] [-o stem] url\n"
	stem, raw := "", false
	args = args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-r":
			raw = true
		case "-v", "-vv":
		case "-o", "-p":
			if len(args) < 2 {
				wprint(sio.err, usage)
				return "usage"
			}
			if args[0] == "-o" {
				stem = args[1]
			}
			args = args[1:]
		default:
			wprint(sio.err, usage)
			return "usage"
		}
		args = args[1:]
	}
	if len(args) != 1 {
		wprint(sio.err, usage)
		return "usage"
	}
	rawURL := args[0]
	if !strings.Contains(rawURL, "//") && !strings.Contains(rawURL, ":") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		wprint(sio.err, "can't dial tcp!!80: name syntax\n")
		return "error"
	}
	if stem == "" {
		stem = webgrabStem(u)
	}
	dest := "tcp!" + u.Hostname() + "!" + cmpPort(u)
	if s.env.Fetcher == nil {
		wprintf(sio.err, "can't dial %s: cs: can't translate address\n", dest)
		return "error"
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "Inferno/webgrab")
	switch {
	case err != nil && !errors.Is(err, fetch.ErrTooLarge):
		wprintf(sio.err, "can't dial %s: Connection refused\n", dest)
		return "error"
	case resp.Code != 200:
		wprintf(sio.err, "status not ok: HTTP/1.1 %s\n", resp.Status)
		return "error"
	default:
	}
	name := stem
	if !raw && strings.HasPrefix(strings.TrimLeft(string(resp.Body[:min(len(resp.Body), 512)]), " \t\r\n"), "<") {
		name += ".html"
	}
	p := s.abs(name)
	s.fsys.SetSourceURL(p, rawURL)
	if err := s.fsys.WriteFile(p, resp.Body, 0o664, false); err != nil {
		wprintf(sio.err, "webgrab: can't create %s: %s\n", name, s.ioErr(name, err))
		return "error"
	}
	wprintf(sio.err, "created %s, %d bytes\n", name, len(resp.Body))
	return ""
}

// webgrabStem is webgrab's getstem: the URL path's last element without
// its extension, else the host's last label, else "grabout".
func webgrabStem(u *url.URL) string {
	stem := ""
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		stem = path.Base(p)
		if stem == "/" {
			stem = ""
		}
	}
	if stem == "" {
		stem = u.Hostname()
	}
	if i := strings.LastIndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	if i := strings.LastIndexByte(stem, '.'); i >= 0 {
		stem = stem[i+1:]
	}
	if stem == "" {
		return "grabout"
	}
	return stem
}

// unixMode formats a mode as GNU ls -l does.
func unixMode(m fs.FileMode) string {
	b := []byte("----------")
	if m.IsDir() {
		b[0] = 'd'
	}
	for i := range 9 {
		if m&(1<<(8-i)) != 0 {
			b[i+1] = "rwx"[i%3]
		}
	}
	if m&fs.ModeSticky != 0 {
		b[9] = 't'
	}
	return string(b)
}
