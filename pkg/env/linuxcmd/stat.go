package linuxcmd

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	statHead = "  File: %N\n  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\n"
	statIDs  = "Access: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\n"
	statFSys = "  File: \"%n\"\n    ID: %-8i Namelen: %-7l Type: %T\n" +
		"Block size: %-10s Fundamental block size: %S\n" +
		"Blocks: Total: %-10b Free: %-10f Available: %a\nInodes: Total: %-10c Free: %d\n"
	statTerse     = "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o"
	statTerseFSys = "%n %i %l %t %s %S %b %f %a %c %d\n"
)

// fsMagic has the statfs(2) type and block size of file systems whose
// numbers stat prints, with the name it has for them if not the kernel's.
var fsMagic = map[string]struct {
	name  string
	magic uint64
}{
	"btrfs": {"", 0x9123683e}, "cgroup2": {"cgroup2fs", 0x63677270}, "devpts": {"", 0x1cd1}, "devtmpfs": {"tmpfs", 0x01021994},
	"efivarfs": {"", 0xde5e81e4}, "ext2": {"ext2/ext3", 0xef53}, "ext3": {"ext2/ext3", 0xef53}, "ext4": {"ext2/ext3", 0xef53},
	"f2fs": {"", 0xf2f52010}, "jffs2": {"", 0x72b6}, "mqueue": {"", 0x19800202}, "overlay": {"overlayfs", 0x794c7630},
	"proc": {"", 0x9fa0}, "ramfs": {"", 0x858458f6}, "securityfs": {"", 0x73636673}, "squashfs": {"", 0x73717368},
	"sysfs": {"", 0x62656572}, "tmpfs": {"", 0x01021994}, "ubifs": {"", 0x24051905}, "vfat": {"msdos", 0x4d44},
	"xfs": {"", 0x58465342}, "zfs": {"", 0x2fc12fc1},
}

// statRun is one run of stat(1).
type statRun struct {
	*shell.Proc

	now     time.Time
	ids     *ids
	zone    *time.Location
	custom  string // the format given
	mounts  []MountInfo
	version int // of coreutils, as 904 for 9.4; 0 is BusyBox
	selinux bool
	always  bool // whether a format was given, for which %N always quotes
	escapes bool // whether it is that of --printf
	deref   bool // -L
	fsys    bool // -f
	terse   bool // -t
	about   bool // --version
}

// statFile is what stat(1) tells of one file.
type statFile struct { //nolint:govet // what is embedded comes first
	vfs.Node

	access, change, own time.Time
	name, abs           string
	mount               int // index in mounts, or -1
}

// Stat returns stat(1) of GNU coreutils version, such as "9.4".
func Stat(version string) shell.Command {
	major, minor, _ := strings.Cut(version, ".")
	a, _ := strconv.Atoi(major) //nolint:errcheck // versions are constants
	b, _ := strconv.Atoi(minor) //nolint:errcheck // likewise
	return func(ctx context.Context, p *shell.Proc) int { return runStat(ctx, p, a*100+b) }
}

// CmdBusyBoxStat handles BusyBox stat(1).
func CmdBusyBoxStat(ctx context.Context, p *shell.Proc) int { return runStat(ctx, p, 0) }

func runStat(ctx context.Context, p *shell.Proc, version int) int {
	run := &statRun{
		Proc: p, version: version, zone: env.LocalZone(p), now: time.Now(),
		ids: &ids{fsys: p.Sh.FS, seen: map[string]int{}},
	}
	files, complaint := run.parse(p.Args[1:])
	if complaint == "" && len(files) == 0 && !run.about {
		complaint = "missing operand"
	}
	if complaint != "" {
		p.Errorf("stat: %s", complaint)
		if version > 0 {
			p.Errorf("Try %s for more information.", run.quoteOption("stat --help"))
		}
		return 1
	}
	if run.about {
		if version > 0 {
			p.Printf("stat (GNU coreutils) %d.%d\n", version/100, version%100)
		}
		return 0
	}

	if raw, err := p.Sh.FS.ReadFile("/proc/mounts"); err == nil {
		for line := range strings.Lines(string(raw)) {
			if f := strings.Fields(line); len(f) >= 4 {
				run.mounts = append(run.mounts, MountInfo{Device: f[0], Mountpoint: f[1], FSType: f[2], Options: f[3]})
				run.selinux = run.selinux || f[1] == "/" && slices.Contains(strings.Split(f[3], ","), "seclabel")
			}
		}
	}
	status := 0
	for _, name := range files {
		f, err := run.file(name, run.deref || run.fsys)
		if err != nil {
			switch {
			case version == 0 && run.fsys:
				p.Errorf("stat: can't read file system information for '%s': %s", name, vfsErrText(err))
			case version == 0:
				p.Errorf("stat: can't stat '%s': %s", name, vfsErrText(err))
			case run.fsys:
				p.Errorf("stat: cannot read file system information for %s: %s", run.quote(name, true), vfsErrText(err))
			case version < 832:
				p.Errorf("stat: cannot stat %s: %s", run.quote(name, true), vfsErrText(err))
			default:
				p.Errorf("stat: cannot statx %s: %s", run.quote(name, true), vfsErrText(err))
			}
			status = 1
			continue
		}
		out := run.custom
		if !run.always {
			out = run.format(f)
		}
		text := run.expand(ctx, out, f)
		if run.always && !run.escapes {
			text += "\n"
		}
		p.Printf("%s", text)
	}
	return status
}

// parse reads the command line, and returns the files it names or what is
// wrong with it.
func (s *statRun) parse(args []string) (files []string, complaint string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return append(files, args[i+1:]...), ""
		case len(arg) < 2 || arg[0] != '-':
			files = append(files, arg)
			continue
		default:
		}
		name, val, has := strings.Cut(arg, "=")
		switch name {
		case "--dereference":
			s.deref = true
			continue
		case "--file-system":
			s.fsys = true
			continue
		case "--terse":
			s.terse = true
			continue
		case "--version":
			s.about = true
			return nil, ""
		case "--cached", "--format", "--printf":
			if !has {
				i++
				if i >= len(args) {
					return nil, "option " + s.quoteOption(name) + " requires an argument"
				}
				val = args[i]
			}
			if name != "--cached" {
				s.custom, s.always, s.escapes = val, true, name == "--printf"
			}
			continue
		default:
		}
		if strings.HasPrefix(arg, "--") {
			return nil, "unrecognized option " + s.quoteOption(arg)
		}
		letters, format, isFormat := strings.Cut(arg[1:], "c")
		for _, c := range letters {
			switch c {
			case 'L':
				s.deref = true
			case 'f':
				s.fsys = true
			case 't':
				s.terse = true
			default:
				return nil, "invalid option -- '" + string(c) + "'"
			}
		}
		if !isFormat {
			continue
		}
		if format == "" {
			i++
			if i >= len(args) {
				return nil, "option requires an argument -- 'c'"
			}
			format = args[i]
		}
		s.custom, s.always, s.escapes = format, true, false
	}
	return files, ""
}

func (s *statRun) quoteOption(opt string) string {
	if s.version < 812 {
		return "`" + opt + "'"
	}
	return "'" + opt + "'"
}

// quote quotes name as the version does, and always or only where a shell
// would need it.
func (s *statRun) quote(name string, always bool) string {
	switch {
	case s.version == 0:
		return "'" + name + "'"
	case s.version < 825:
		return "`" + name + "'"
	case !always && name != "" && !strings.ContainsAny(name, " \t\n'\"\\$`*?[]()<>|&;!#~{}"):
		return name
	case strings.Contains(name, "'") && !strings.ContainsAny(name, "\"$`\\!"):
		return `"` + name + `"`
	default:
		return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
}

// format returns what stat prints without -c.
func (s *statRun) format(f *statFile) string {
	switch {
	case s.fsys && s.terse:
		return statTerseFSys
	case s.fsys:
		return statFSys
	case s.terse && s.version < 806:
		return strings.Replace(statTerse, " %W", "", 1) + "\n"
	case s.terse && s.selinux:
		return statTerse + " %C\n"
	case s.terse:
		return statTerse + "\n"
	}
	device := f.Mode&fs.ModeDevice != 0
	var b strings.Builder
	b.WriteString(statHead)
	switch {
	case s.version >= 900 && device:
		b.WriteString("Device: %Hd,%Ld\tInode: %-10i  Links: %-5h Device type: %Hr,%Lr\n")
	case s.version >= 900:
		b.WriteString("Device: %Hd,%Ld\tInode: %-10i  Links: %h\n")
	case device:
		b.WriteString("Device: %Dh/%dd\tInode: %-10i  Links: %-5h Device type: %t,%T\n")
	default:
		b.WriteString("Device: %Dh/%dd\tInode: %-10i  Links: %h\n")
	}
	b.WriteString(statIDs)
	if s.selinux && s.version >= 806 {
		b.WriteString("Context: %C\n")
	}
	b.WriteString("Access: %x\nModify: %y\nChange: %z\n")
	if s.version >= 806 {
		b.WriteString(" Birth: %w\n")
	}
	return b.String()
}

// file looks up name.
func (s *statRun) file(name string, deref bool) (*statFile, error) {
	fsys, abs := s.Sh.FS, s.Abs(name)
	lookup := fsys.Lstat
	if deref {
		lookup = fsys.Stat
	}
	node, err := lookup(abs)
	if err != nil {
		return nil, err
	}
	// The file is where the links on the way to it lead.
	if deref {
		if target, err := fsys.Real(abs); err == nil {
			abs = target
		}
	} else if dir, err := fsys.Real(path.Dir(abs)); err == nil {
		abs = path.Join(dir, path.Base(abs))
	}
	f := &statFile{Node: node, name: name, abs: abs, mount: -1}
	if f.Owner == "" {
		f.Owner = "root"
	}
	if f.Group == "" {
		f.Group = "root"
	}
	for i := range s.mounts {
		mp := s.mounts[i].Mountpoint
		if (mp == "/" || abs == mp || strings.HasPrefix(abs, mp+"/")) &&
			(f.mount < 0 || len(mp) >= len(s.mounts[f.mount].Mountpoint)) {
			f.mount = i
		}
	}
	f.access, f.change = node.MTime, node.MTime
	if f.onDisk(s) && fsys.InBase(abs) {
		// A package's files are older than the installation that wrote them,
		// and were last read within a day, as relatime has it.
		h := s.hash(abs)
		var installed time.Time
		for _, mark := range []string{"/etc/machine-id", "/lost+found", "/etc/hostname", "/etc/fstab"} {
			if n, err := fsys.Lstat(mark); err == nil && (installed.IsZero() || n.MTime.Before(installed)) {
				installed = n.MTime
			}
		}
		if installed = installed.Add(-time.Duration(h % uint64(4*time.Minute))); installed.After(f.change) {
			f.change = installed
		}
		read := s.now.Truncate(24 * time.Hour).Add(time.Duration(h >> 7 % uint64(24*time.Hour)))
		if read.After(s.now) {
			read = read.Add(-24 * time.Hour)
		}
		f.access = f.change
		if read.After(f.access) {
			f.access = read
		}
	}
	f.own = f.change
	if s.version < 831 || f.mount >= 0 && slices.Contains([]string{"proc", "sysfs", "squashfs", "devpts"}, s.mounts[f.mount].FSType) {
		f.own = time.Time{} // statx(2) is not asked, or has none to tell
	}
	return f, nil
}

// onDisk reports whether f is on a file system that outlives a boot.
func (f *statFile) onDisk(s *statRun) bool {
	if f.mount < 0 {
		return true
	}
	m := &s.mounts[f.mount]
	return strings.HasPrefix(m.Device, "/dev/") || m.FSType == "overlay" || m.FSType == "zfs"
}

// hash makes numbers of a path that stay the same.
func (*statRun) hash(abs string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(abs)) //nolint:gosec // a hash takes everything
	return h.Sum64()
}

// device returns the number of the device that f is on.
func (s *statRun) device(f *statFile) (major, minor uint64) {
	if f.mount < 0 {
		return 8, 1
	}
	dev := s.mounts[f.mount].Device
	if strings.HasPrefix(dev, "/dev/") && s.mounts[f.mount].FSType != "btrfs" {
		if n, err := s.Sh.FS.Stat(dev); err == nil && n.Mode&fs.ModeDevice != 0 && n.Major > 0 {
			return uint64(n.Major), uint64(n.Minor) //nolint:gosec // device numbers are positive
		}
	}
	// The kernel numbers those without a disk in the order it meets them.
	return 0, uint64(20 + f.mount)
}

// inode returns the number of f.
func (s *statRun) inode(f *statFile) uint64 {
	h := s.hash(f.abs)
	if f.mount >= 0 {
		m := &s.mounts[f.mount]
		if f.abs == m.Mountpoint {
			switch m.FSType {
			case "ext2", "ext3", "ext4":
				return 2
			case "xfs":
				return 128
			case "btrfs":
				return 256
			default:
				return 1
			}
		}
		switch m.FSType {
		case "proc":
			return 4026531840 + h%700
		case "tmpfs", "devtmpfs", "sysfs", "devpts", "vfat":
			return 2 + h%40000
		default:
		}
	}
	return 131073 + h%1900000
}

// dev combines device numbers as the C library does.
func dev(major, minor uint64) uint64 {
	return minor&0xff | major&0xfff<<8 | minor&^0xff<<12 | major&^0xfff<<32
}

// selinuxTypes are the types of paths whose parent's would be wrong.
var selinuxTypes = map[string]string{ //nolint:gosec // types, not credentials
	"/": "root_t", "/boot": "boot_t", "/dev": "device_t", "/dev/null": "null_device_t", "/dev/shm": "tmpfs_t", "/etc": "etc_t",
	"/etc/cron.d": "system_cron_spool_t", "/etc/crontab": "system_cron_spool_t", "/etc/group": "passwd_file_t",
	"/etc/gshadow": "shadow_t", "/etc/hostname": "hostname_etc_t", "/etc/hosts": "net_conf_t", "/etc/localtime": "locale_t",
	"/etc/passwd": "passwd_file_t", "/etc/resolv.conf": "net_conf_t", "/etc/shadow": "shadow_t",
	"/etc/systemd/system": "systemd_unit_file_t", "/home": "home_root_t", "/opt": "usr_t", "/proc": "proc_t", "/root": "admin_home_t",
	"/root/.ssh": "ssh_home_t", "/run": "var_run_t", "/srv": "var_t", "/sys": "sysfs_t", "/tmp": "tmp_t", "/usr": "usr_t",
	"/usr/bin": "bin_t", "/usr/bin/bash": "shell_exec_t", "/usr/bin/passwd": "passwd_exec_t", "/usr/bin/su": "su_exec_t",
	"/usr/bin/sudo": "sudo_exec_t", "/usr/lib": "lib_t", "/usr/lib64": "lib_t", "/usr/libexec": "bin_t", "/usr/local/bin": "bin_t",
	"/usr/local/sbin": "bin_t", "/usr/sbin": "bin_t", "/usr/sbin/sshd": "sshd_exec_t", "/var": "var_t", "/var/lib": "var_lib_t",
	"/var/log": "var_log_t", "/var/spool/cron": "user_cron_spool_t", "/var/tmp": "tmp_t",
}

// context returns the SELinux context of f.
func (s *statRun) context(f *statFile) string {
	user, kind := "system_u", ""
	if !s.Sh.FS.InBase(f.abs) {
		user = "unconfined_u"
	}
	for p := f.abs; kind == ""; p = path.Dir(p) {
		kind = selinuxTypes[p]
		switch {
		case p == f.abs || kind == "":
		case p == "/tmp" || p == "/var/tmp":
			kind = "user_tmp_t"
		case p == "/home" && path.Dir(f.abs) == "/home":
			kind = "user_home_dir_t"
		case p == "/home":
			kind = "user_home_t"
		case p == "/":
			kind = "default_t"
		default:
		}
	}
	return user + ":object_r:" + kind + ":s0"
}

// expand fills in format for f, with the escapes of --printf if asked to.
func (s *statRun) expand(ctx context.Context, format string, f *statFile) string {
	var b strings.Builder
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c == '\\' && s.escapes {
			text, n := statEscape(format[i+1:])
			b.WriteString(text)
			i += n
			continue
		}
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		start := i + 1
		i++
		for i < len(format) && strings.IndexByte("'-+ #0I", format[i]) >= 0 {
			i++
		}
		flags := format[start:i]
		width, n := leadingInt(format[i:])
		i += n
		precision := -1
		if i < len(format) && format[i] == '.' {
			precision, n = leadingInt(format[i+1:])
			if n == 0 {
				precision = -2 // a point alone
			}
			i += n + 1
		}
		mod := byte(0)
		if i+1 < len(format) && (format[i] == 'H' || format[i] == 'L') && strings.IndexByte("dr", format[i+1]) >= 0 && s.version >= 900 {
			mod = format[i]
			i++
		}
		if i >= len(format) {
			b.WriteByte('%')
			break
		}
		if format[i] == '%' {
			b.WriteByte('%')
			continue
		}
		spec := statSpec{flags: flags, width: width, precision: precision}
		if s.fsys {
			b.WriteString(s.fsField(ctx, &spec, format[i], f))
		} else {
			b.WriteString(s.field(&spec, mod, format[i], f))
		}
	}
	return b.String()
}

// statSpec is how a directive is to be printed.
type statSpec struct {
	flags            string
	width, precision int // precision is -1 for none
}

// pad prints body, whose sign or prefix is pre, in the width asked for.
func (sp *statSpec) pad(pre, body string, number bool) string {
	gap := max(sp.width-len(pre)-len(body), 0)
	switch {
	case strings.Contains(sp.flags, "-"):
		return pre + body + strings.Repeat(" ", gap)
	case number && strings.Contains(sp.flags, "0"):
		return pre + strings.Repeat("0", gap) + body
	default:
		return strings.Repeat(" ", gap) + pre + body
	}
}

func (sp *statSpec) text(v string) string {
	if sp.precision >= 0 && sp.precision < len(v) {
		v = v[:sp.precision]
	}
	return sp.pad("", v, false)
}

func (sp *statSpec) num(v uint64, base int) string {
	body := strconv.FormatUint(v, base)
	if sp.precision > len(body) {
		body = strings.Repeat("0", sp.precision-len(body)) + body
	}
	pre := ""
	if strings.Contains(sp.flags, "#") && v != 0 {
		switch base {
		case 8:
			pre = "0"
		case 16:
			pre = "0x"
		default:
		}
	}
	return sp.pad(pre, body, true)
}

// epoch prints t in seconds, with as many digits below as the precision says.
func (sp *statSpec) epoch(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0)
	}
	body := strconv.FormatInt(t.Unix(), 10)
	digits := sp.precision
	if digits == -2 {
		digits = 9
	}
	if digits > 0 {
		frac := fmt.Sprintf("%09d", t.Nanosecond())
		if digits > 9 {
			frac += strings.Repeat("0", min(digits, 64)-9)
		}
		body += "." + frac[:min(digits, len(frac))]
	}
	return sp.pad("", body, true)
}

// time prints t as people read it.
func (s *statRun) time(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.In(s.zone).Format("2006-01-02 15:04:05.000000000 -0700")
}

// field returns the directive of letter for f.
func (s *statRun) field(sp *statSpec, mod, letter byte, f *statFile) string {
	major, minor := s.device(f)
	special := f.Mode&fs.ModeDevice != 0
	var rmajor, rminor uint64
	if special {
		rmajor, rminor = uint64(f.Major), uint64(f.Minor) //nolint:gosec // device numbers are positive
	}
	size := f.Size
	if special || f.mount >= 0 && !f.Mode.IsDir() && s.mounts[f.mount].FSType == "proc" {
		size = 0
	}
	if f.Mode&fs.ModeSymlink != 0 {
		size = int64(len(f.Target))
	}
	half := func(major, minor uint64) uint64 {
		switch mod {
		case 'H':
			return major
		case 'L':
			return minor
		default:
			return dev(major, minor)
		}
	}
	switch letter {
	case 'n':
		return sp.text(f.name)
	case 'N':
		name := sp.text(s.quote(f.name, s.always))
		if f.Mode&fs.ModeSymlink != 0 {
			name += " -> " + sp.text(s.quote(f.Target, s.always))
		}
		return name
	case 'd':
		return sp.num(half(major, minor), 10)
	case 'D':
		return sp.num(dev(major, minor), 16)
	case 'i':
		return sp.num(s.inode(f), 10)
	case 'a':
		return sp.num(uint64(unixcmd.Permissions(f.Mode)), 8)
	case 'A':
		return sp.text(formatPOSIXMode(f.Mode))
	case 'f':
		return sp.num(uint64(unixcmd.Permissions(f.Mode))|statType(f.Mode), 16)
	case 'F':
		return sp.text(statKind(f.Mode, size))
	case 'h':
		return sp.num(uint64(lsLinkCount(s.Sh.FS, f.abs, f.Node)), 10) //nolint:gosec // a count
	case 'u':
		return sp.num(uint64(uint32(s.ids.number(f.Owner, false))), 10) //nolint:gosec // (uid_t)-1 is what an unknown one is
	case 'U':
		return sp.text(s.account(f.Owner))
	case 'g':
		return sp.num(uint64(uint32(s.ids.number(f.Group, true))), 10) //nolint:gosec // likewise
	case 'G':
		return sp.text(s.account(f.Group))
	case 'm':
		if s.version == 0 {
			return "?"
		}
		if f.mount < 0 {
			return sp.text("/")
		}
		return sp.text(s.mounts[f.mount].Mountpoint)
	case 's':
		return sp.num(uint64(max(size, 0)), 10)
	case 'r':
		return sp.num(half(rmajor, rminor), 10)
	case 'R':
		return sp.num(dev(rmajor, rminor), 16)
	case 't':
		return sp.num(rmajor, 16)
	case 'T':
		return sp.num(rminor, 16)
	case 'B':
		return sp.num(512, 10)
	case 'b':
		blocks := uint64(max(size, 0)+4095) / 4096 * 8
		if f.Mode&fs.ModeSymlink != 0 && size < 60 || f.mount >= 0 && !f.onDisk(s) && !f.Mode.IsRegular() {
			blocks = 0 // it is in the inode, or in memory
		}
		return sp.num(blocks, 10)
	case 'o':
		if f.mount >= 0 && s.mounts[f.mount].FSType == "proc" {
			return sp.num(1024, 10)
		}
		return sp.num(4096, 10)
	case 'x':
		return sp.text(s.time(f.access))
	case 'X':
		return sp.epoch(f.access)
	case 'y':
		return sp.text(s.time(f.MTime))
	case 'Y':
		return sp.epoch(f.MTime)
	case 'z':
		return sp.text(s.time(f.change))
	case 'Z':
		return sp.epoch(f.change)
	case 'w', 'W':
		switch {
		case s.version == 0:
			return "?"
		case letter == 'w':
			return sp.text(s.time(f.own))
		default:
			return sp.epoch(f.own)
		}
	case 'C':
		if s.selinux {
			return sp.text(s.context(f))
		}
		if s.version > 0 {
			s.Errorf("stat: failed to get security context of %s: %s", s.quote(f.name, true), "No data available")
		}
		return "?"
	default:
		return "?"
	}
}

// fsField returns directive c for the file system of f.
func (s *statRun) fsField(ctx context.Context, sp *statSpec, c byte, f *statFile) string {
	kind := "ext4"
	if f.mount >= 0 {
		kind = s.mounts[f.mount].FSType
	}
	magic := fsMagic[kind]
	switch c {
	case 'n':
		return sp.text(f.name)
	case 'i':
		major, minor := s.device(f)
		id := dev(major, minor) << 32
		if strings.HasPrefix(kind, "ext") || kind == "btrfs" || kind == "tmpfs" {
			id = s.hash("fsid|" + strconv.Itoa(f.mount)) // made of its UUID
		}
		return sp.num(id, 16)
	case 'l':
		return sp.num(255, 10)
	case 't':
		return sp.num(magic.magic, 16)
	case 'T':
		return sp.text(cmp.Or(magic.name, kind))
	case 's', 'S':
		return sp.num(4096, 10)
	case 'b':
		return sp.num(s.df(ctx, f, "-Pk", 1)/4, 10)
	case 'f':
		return sp.num((s.df(ctx, f, "-Pk", 1)-s.df(ctx, f, "-Pk", 2))/4, 10)
	case 'a':
		return sp.num(s.df(ctx, f, "-Pk", 3)/4, 10)
	case 'c':
		return sp.num(s.df(ctx, f, "-Pi", 1), 10)
	case 'd':
		return sp.num(s.df(ctx, f, "-Pi", 3), 10)
	default:
		return "?"
	}
}

// df returns a column of what the system's own df says of the file system
// of f, so that the two agree.
func (s *statRun) df(ctx context.Context, f *statFile, opt string, column int) uint64 {
	var cmd shell.Command
	for _, dir := range []string{"/usr/bin/", "/bin/", "/run/current-system/sw/bin/"} {
		if cmd = s.Sh.Cmds[dir+"df"]; cmd != nil {
			break
		}
	}
	if cmd == nil {
		return 0
	}
	var out, errOut bytes.Buffer
	p := *s.Proc
	p.Args, p.Stdout, p.Stderr = []string{"df", opt, f.abs}, &out, &errOut
	cmd(ctx, &p)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if row := strings.Fields(lines[len(lines)-1]); len(lines) > 1 && len(row) > column {
		n, _ := strconv.ParseUint(row[column], 10, 64) //nolint:errcheck // "-" is none
		return n
	}
	return 0
}

// account is the name of an owner, which a number has none of.
func (*statRun) account(name string) string {
	if _, err := strconv.Atoi(name); err == nil {
		return "UNKNOWN"
	}
	return name
}

// statType returns the S_IFMT bits of mode.
func statType(mode fs.FileMode) uint64 {
	switch {
	case mode.IsDir():
		return 0o040000
	case mode&fs.ModeSymlink != 0:
		return 0o120000
	case mode&fs.ModeCharDevice != 0:
		return 0o020000
	case mode&fs.ModeDevice != 0:
		return 0o060000
	case mode&fs.ModeNamedPipe != 0:
		return 0o010000
	case mode&fs.ModeSocket != 0:
		return 0o140000
	default:
		return 0o100000
	}
}

func statKind(mode fs.FileMode, size int64) string {
	switch statType(mode) {
	case 0o040000:
		return "directory"
	case 0o120000:
		return "symbolic link"
	case 0o020000:
		return "character special file"
	case 0o060000:
		return "block special file"
	case 0o010000:
		return "fifo"
	case 0o140000:
		return "socket"
	default:
		if size == 0 {
			return "regular empty file"
		}
		return "regular file"
	}
}

// leadingInt reads the number s starts with, and how long it is.
func leadingInt(s string) (v, n int) {
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		v = min(v*10+int(s[n]-'0'), 4096)
		n++
	}
	return v, n
}

// statEscape interprets the escape sequence after a backslash, and returns
// how much of s it takes.
func statEscape(s string) (text string, n int) {
	if s == "" {
		return `\`, 0
	}
	if i := strings.IndexByte(`abefnrtv"\`, s[0]); i >= 0 {
		return string("\a\b\x1b\f\n\r\t\v\"\\"[i]), 1
	}
	base, start, most := 8, 0, 3
	if s[0] == 'x' {
		base, start, most = 16, 1, 2
	}
	for end := min(start+most, len(s)); end > start; end-- {
		if v, err := strconv.ParseUint(s[start:end], base, 16); err == nil {
			return string([]byte{byte(v & 0xff)}), end
		}
	}
	return `\` + s[:1], 1
}
