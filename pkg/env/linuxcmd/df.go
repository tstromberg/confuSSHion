package linuxcmd

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// A dfField is one of the columns df can print, by its --output name.
type dfField struct {
	name    string
	caption string
	width   int // at least
	left    bool
}

// dfFields are the columns in the order a bare --output prints them.
var dfFields = []dfField{
	{"source", "Filesystem", 14, true},
	{"fstype", "Type", 4, true},
	{"itotal", "Inodes", 5, false},
	{"iused", "IUsed", 5, false},
	{"iavail", "IFree", 5, false},
	{"ipcent", "IUse%", 4, false},
	{"size", "blocks", 5, false},
	{"used", "Used", 5, false},
	{"avail", "Available", 5, false},
	{"pcent", "Use%", 4, false},
	{"file", "File", 0, true},
	{"target", "Mounted on", 0, true},
}

// dfLong are df's long options and the short ones they stand for, if any;
// a trailing = marks one that takes an argument, and ? an optional one.
var dfLong = []struct{ name, short string }{
	{"all", "a"},
	{"block-size=", "B"},
	{"human-readable", "h"},
	{"si", "H"},
	{"inodes", "i"},
	{"local", "l"},
	{"megabytes", "m"}, // an obsolete spelling
	{"no-sync", "v"},
	{"output?", "output"},
	{"portability", "P"},
	{"print-type", "T"},
	{"sync", "v"},
	{"total", "total"},
	{"type=", "t"},
	{"exclude-type=", "x"},
}

type dfOpts struct {
	suffix   string   // printed after each size, as -BG has it
	fields   []string // of --output
	only     []string // file system types
	except   []string
	operands []string
	block    uint64 // unit of sizes, unless auto
	base     uint64 // 1024 or 1000, what auto scales by
	auto     bool
	inodes   bool
	posix    bool
	showType bool
	all      bool
	total    bool
	output   bool
}

// A dfRow is a file system, or the sum of several.
type dfRow struct {
	file                string // the operand
	mount               MountInfo
	size, used, avail   uint64 // bytes
	inodes, inodesInUse uint64
}

// RunDf implements df(1) of GNU coreutils 8.10 and later, which makes each
// column as wide as what it holds.
func RunDf(proc *shell.Proc, mounts []MountInfo) int {
	opts, rows, status := selectDf(proc, mounts)
	if len(rows) == 0 {
		return status
	}
	table := [][]string{make([]string, len(opts.fields))}
	width := make([]int, len(opts.fields))
	left := make([]bool, len(opts.fields))
	for i, name := range opts.fields {
		f := dfFields[slices.IndexFunc(dfFields, func(f dfField) bool { return f.name == name })]
		width[i], left[i] = f.width, f.left
		table[0][i] = opts.caption(f)
	}
	for i := range rows {
		cells := make([]string, len(opts.fields))
		for j, name := range opts.fields {
			cells[j] = opts.cell(&rows[i], name)
		}
		table = append(table, cells)
	}
	for _, cells := range table {
		for i, c := range cells {
			width[i] = max(width[i], len(c))
		}
	}
	for _, cells := range table {
		for i, c := range cells {
			switch {
			case left[i] && i == len(cells)-1:
			case left[i]:
				c = fmt.Sprintf("%-*s", width[i], c)
			default:
				c = fmt.Sprintf("%*s", width[i], c)
			}
			if i > 0 {
				c = " " + c
			}
			proc.Printf("%s", c)
		}
		proc.Printf("\n")
	}
	return status
}

// RunDf84 implements df(1) of coreutils 8.4, as in RHEL 6: its columns have
// fixed widths, and a device name too long for its own has a line to itself.
func RunDf84(proc *shell.Proc, mounts []MountInfo) int {
	opts, rows, status := selectDf(proc, mounts)
	if len(rows) == 0 {
		return status
	}
	wide, usePct := 9, 4
	head := fmt.Sprintf(" %11s      Used Available Use%%", opts.blocks())
	first := wide
	switch {
	case opts.inodes:
		wide, usePct = 7, 5
		head, first = "    Inodes   IUsed   IFree IUse%", wide+3
	case opts.auto && opts.base == 1024:
		wide = 5
		head, first = "    Size  Used Avail Use%", wide
	case opts.auto:
		wide = 6
		head, first = "     Size   Used  Avail Use%", wide
	case opts.posix:
		usePct = 8
		head, first = fmt.Sprintf(" %d-blocks      Used Available Capacity", opts.block), len(strconv.FormatUint(opts.block, 10))+5
	default:
	}
	if opts.showType {
		proc.Printf("Filesystem    Type%s Mounted on\n", head)
	} else {
		proc.Printf("Filesystem        %s Mounted on\n", head)
	}
	size, used, avail, pct := "size", "used", "avail", "pcent"
	if opts.inodes {
		size, used, avail, pct = "itotal", "iused", "iavail", "ipcent"
	}
	for i := range rows {
		r := &rows[i]
		dev, kind := r.mount.Device, r.mount.FSType
		switch {
		case opts.showType && len(dev)+len(kind) < 18:
			proc.Printf("%s%*s  ", dev, 18-len(dev), kind)
		case opts.showType && opts.posix:
			proc.Printf("%s %s", dev, kind)
		case opts.showType:
			proc.Printf("%s\n%18s  ", dev, kind)
		case len(dev) > 20 && !opts.posix:
			proc.Printf("%s\n%20s", dev, "")
		default:
			proc.Printf("%-20s", dev)
		}
		proc.Printf(" %*s %*s %*s %*s %s\n", first, opts.cell(r, size), wide, opts.cell(r, used),
			wide, opts.cell(r, avail), usePct, opts.cell(r, pct), r.mount.Mountpoint)
	}
	return status
}

// selectDf parses df's arguments and returns what it is to print. Without
// rows, it has reported why.
func selectDf(proc *shell.Proc, mounts []MountInfo) (*dfOpts, []dfRow, int) {
	opts, ok := parseDf(proc)
	if !ok {
		return nil, nil, 1
	}
	wanted := func(m *MountInfo) bool {
		return (len(opts.only) == 0 || slices.Contains(opts.only, m.FSType)) && !slices.Contains(opts.except, m.FSType)
	}
	ram := uint64(0) // what a tmpfs may have as inodes by default depends on it
	for i := range mounts {
		if mounts[i].Mountpoint == "/dev/shm" {
			ram = 2 * mounts[i].SizeKB
		}
	}
	var rows []dfRow
	status := 0
	add := func(m *MountInfo, file string) {
		r := dfRow{mount: *m, file: file, size: m.SizeKB << 10, used: m.UsedKB << 10, avail: m.AvailKB << 10}
		r.inodes, r.inodesInUse = m.inodes(ram)
		rows = append(rows, r)
	}
	for _, op := range opts.operands {
		abs := proc.Abs(op)
		if _, err := proc.Sh.FS.Stat(abs); err != nil {
			proc.Errorf("df: %s: No such file or directory", op)
			status = 1
			continue
		}
		if m := mountOf(abs, mounts); m != nil && wanted(m) {
			add(m, op)
		}
	}
	if len(opts.operands) == 0 {
		for i := range mounts {
			m := &mounts[i]
			if wanted(m) && (opts.all || m.SizeKB > 0 && (!m.Dummy || len(opts.only) > 0)) {
				add(m, "-")
			}
		}
	}
	if len(rows) == 0 {
		if status == 0 {
			proc.Errorf("df: no file systems processed")
		}
		return nil, nil, 1
	}
	if opts.total {
		sum := dfRow{mount: MountInfo{Device: "total", FSType: "-", Mountpoint: "-"}, file: "-"}
		for i := range rows {
			sum.size += rows[i].size
			sum.used += rows[i].used
			sum.avail += rows[i].avail
			sum.inodes += rows[i].inodes
			sum.inodesInUse += rows[i].inodesInUse
		}
		if !slices.Contains(opts.fields, "source") {
			sum.mount.Mountpoint = "total"
		}
		rows = append(rows, sum)
	}
	return opts, rows, status
}

// parseDf parses df's arguments, reporting whether they are valid.
func parseDf(proc *shell.Proc) (*dfOpts, bool) {
	opts := &dfOpts{block: 1024}
	usage := func(format string, args ...any) (*dfOpts, bool) {
		proc.Errorf("df: "+format+"\nTry 'df --help' for more information.", args...)
		return nil, false
	}
	args := proc.Args[1:]
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--":
			opts.operands = append(opts.operands, args...)
			args = nil
		case strings.HasPrefix(arg, "--"):
			name, val, hasVal := strings.Cut(arg[2:], "=")
			if name == "help" || name == "version" {
				continue
			}
			l, complaint := dfLongOption(arg, name)
			if complaint != "" {
				return usage("%s", complaint)
			}
			long, needs := strings.CutSuffix(l.name, "=")
			if needs && !hasVal {
				if len(args) == 0 {
					return usage("option '--%s' requires an argument", long)
				}
				val, args = args[0], args[1:]
			}
			if hasVal && !needs && l.short != "output" {
				return usage("option '--%s' doesn't allow an argument", long)
			}
			if msg := opts.set(l.short, val); msg != "" {
				proc.Errorf("%s", msg)
				return nil, false
			}
		case len(arg) > 1 && arg[0] == '-':
			for i := 1; i < len(arg); i++ {
				val, takes := "", strings.IndexByte("BFtx", arg[i]) >= 0
				if takes {
					val = arg[i+1:]
				}
				switch {
				case takes && val == "" && len(args) == 0:
					return usage("option requires an argument -- '%c'", arg[i])
				case takes && val == "":
					val, args = args[0], args[1:]
				case !takes && strings.IndexByte("ahHiklmPTv", arg[i]) < 0:
					return usage("invalid option -- '%c'", arg[i])
				default:
				}
				if msg := opts.set(arg[i:i+1], val); msg != "" {
					proc.Errorf("%s", msg)
					return nil, false
				}
				if val != "" {
					break
				}
			}
		default:
			opts.operands = append(opts.operands, arg)
		}
	}
	if msg := opts.conflict(); msg != "" {
		proc.Errorf("df: %s", msg)
		return nil, false
	}
	opts.columns()
	return opts, true
}

// set applies an option, and returns what is wrong with its argument.
func (o *dfOpts) set(opt, arg string) string {
	switch opt {
	case "a":
		o.all = true
	case "B":
		if !o.setBlock(arg) {
			return fmt.Sprintf("df: invalid --block-size argument '%s'", arg)
		}
	case "h":
		o.auto, o.base, o.suffix = true, 1024, ""
	case "H":
		o.auto, o.base, o.suffix = true, 1000, ""
	case "i":
		o.inodes = true
	case "k":
		o.auto, o.block, o.suffix = false, 1<<10, ""
	case "m":
		o.auto, o.block, o.suffix = false, 1<<20, ""
	case "P":
		o.posix = true
	case "T":
		o.showType = true
	case "t", "F":
		o.only = append(o.only, arg)
	case "x":
		o.except = append(o.except, arg)
	case "total":
		o.total = true
	case "output":
		o.output = true
		for name := range strings.SplitSeq(arg, ",") {
			if arg == "" {
				break
			}
			if !slices.ContainsFunc(dfFields, func(f dfField) bool { return f.name == name }) {
				return fmt.Sprintf("df: option --output: field '%s' unknown\nTry 'df --help' for more information.", name)
			}
			if slices.Contains(o.fields, name) {
				return fmt.Sprintf("df: option --output: field '%s' used more than once\nTry 'df --help' for more information.", name)
			}
			o.fields = append(o.fields, name)
		}
	default: // -l and -v, which change nothing here
	}
	return ""
}

// dfLongOption finds the option that name, as given in arg, is or abbreviates,
// or returns what is wrong with it.
func dfLongOption(arg, name string) (opt struct{ name, short string }, complaint string) {
	var names []string
	for _, l := range dfLong {
		long := strings.TrimRight(l.name, "=?")
		if long == name {
			return l, ""
		}
		if strings.HasPrefix(long, name) {
			names = append(names, "'--"+long+"'")
			opt = l
		}
	}
	switch len(names) {
	case 0:
		return opt, "unrecognized option '" + arg + "'"
	case 1:
		return opt, ""
	default:
		return opt, "option '--" + name + "' is ambiguous; possibilities: " + strings.Join(names, " ")
	}
}

// conflict returns which options contradict each other.
func (o *dfOpts) conflict() string {
	for _, c := range []struct {
		name string
		on   bool
	}{{"-i", o.inodes}, {"-P", o.posix}, {"-T", o.showType}} {
		if o.output && c.on {
			return "options " + c.name + " and --output are mutually exclusive\nTry 'df --help' for more information."
		}
	}
	for _, t := range o.only {
		if slices.Contains(o.except, t) {
			return "file system type '" + t + "' both selected and excluded"
		}
	}
	return ""
}

// columns settles on what to print of each file system.
func (o *dfOpts) columns() {
	switch {
	case o.output && len(o.fields) == 0:
		for _, f := range dfFields {
			o.fields = append(o.fields, f.name)
		}
	case o.output:
	default:
		o.fields = []string{"source"}
		if o.showType {
			o.fields = append(o.fields, "fstype")
		}
		if o.inodes {
			o.fields = append(o.fields, "itotal", "iused", "iavail", "ipcent", "target")
		} else {
			o.fields = append(o.fields, "size", "used", "avail", "pcent", "target")
		}
	}
}

// setBlock applies the argument of -B, such as 1M, MB, or human-readable. A
// unit without a number is printed after each size.
func (o *dfOpts) setBlock(arg string) bool {
	switch arg {
	case "human-readable":
		o.auto, o.base, o.suffix = true, 1024, ""
		return true
	case "si":
		o.auto, o.base, o.suffix = true, 1000, ""
		return true
	}
	unit := strings.TrimLeft(arg, "0123456789")
	n := uint64(1)
	if digits := strings.TrimSuffix(arg, unit); digits != "" {
		v, err := strconv.ParseUint(digits, 10, 64)
		if err != nil || v == 0 {
			return false
		}
		n = v
	}
	o.auto, o.block, o.suffix = false, n, ""
	if unit == "" {
		return arg != ""
	}
	power := strings.IndexByte("KMGTPE", unit[0]&^0x20) + 1
	base := uint64(1024)
	switch unit[1:] {
	case "", "iB":
	case "B":
		base = 1000
	default:
		return false
	}
	if power == 0 {
		return false
	}
	for range power {
		if o.block > 1<<63/base {
			return false
		}
		o.block *= base
	}
	if unit == arg {
		o.suffix = unit
		if base == 1000 && power == 1 {
			o.suffix = "kB"
		}
	}
	return true
}

// blocks is the heading of sizes in fixed units, such as 1K-blocks.
func (o *dfOpts) blocks() string {
	n, base, power := o.block, uint64(1024), 0
	if n%1024 != 0 && n%1000 == 0 {
		base = 1000
	}
	for n >= base && n%base == 0 {
		n /= base
		power++
	}
	unit := ""
	if power > 0 {
		unit = "KMGTPE"[power-1 : power]
		if base == 1000 && power == 1 {
			unit = "k"
		}
	}
	if base == 1000 || power == 0 {
		unit += "B"
	}
	return strconv.FormatUint(n, 10) + unit + "-blocks"
}

func (o *dfOpts) caption(f dfField) string {
	posix := o.posix && !o.auto && !o.inodes
	switch {
	case f.name == "size" && o.auto:
		return "Size"
	case f.name == "size" && posix:
		return strconv.FormatUint(o.block, 10) + "-blocks"
	case f.name == "size":
		return o.blocks()
	case f.name == "avail" && o.auto:
		return "Avail"
	case f.name == "pcent" && posix:
		return "Capacity"
	default:
		return f.caption
	}
}

func (o *dfOpts) cell(r *dfRow, field string) string {
	size := func(n uint64) string {
		if o.auto {
			return humanCeil(n, o.base)
		}
		return strconv.FormatUint((n+o.block-1)/o.block, 10) + o.suffix
	}
	count := func(n uint64) string {
		if o.auto {
			return humanCeil(n, o.base)
		}
		return strconv.FormatUint(n, 10)
	}
	pct := func(used, avail uint64) string {
		if used+avail == 0 {
			return "-"
		}
		return strconv.FormatUint(GNUUsePct(used, avail), 10) + "%"
	}
	switch field {
	case "source":
		return r.mount.Device
	case "fstype":
		return r.mount.FSType
	case "itotal":
		return count(r.inodes)
	case "iused":
		return count(r.inodesInUse)
	case "iavail":
		return count(r.inodes - r.inodesInUse)
	case "ipcent":
		return pct(r.inodesInUse, r.inodes-r.inodesInUse)
	case "size":
		return size(r.size)
	case "used":
		return size(r.used)
	case "avail":
		return size(r.avail)
	case "pcent":
		return pct(r.used>>10, r.avail>>10)
	case "file":
		return r.file
	default:
		return r.mount.Mountpoint
	}
}

// humanCeil formats n as gnulib's human_readable does for df -h (base 1024)
// and df -H (1000): rounded up, with a decimal place below ten.
func humanCeil(n, base uint64) string {
	if n < base {
		return strconv.FormatUint(n, 10)
	}
	unit, power := uint64(1), -1
	for power < 5 && n/unit >= base {
		unit *= base
		power++
	}
	whole, rest := n/unit, n%unit
	if whole < 10 {
		// Rounded up to a tenth, without overflowing for the largest units.
		tenths := rest / (unit / 10)
		for tenths*unit/10 < rest {
			tenths++
		}
		if whole*10+tenths < 100 {
			whole += tenths / 10
			return fmt.Sprintf("%d.%d%s", whole, tenths%10, humanUnit(power, base))
		}
		return "10" + humanUnit(power, base)
	}
	if rest > 0 {
		whole++
	}
	if whole == base && power < 5 {
		return "1.0" + humanUnit(power+1, base)
	}
	return strconv.FormatUint(whole, 10) + humanUnit(power, base)
}

func humanUnit(power int, base uint64) string {
	if power == 0 && base == 1000 {
		return "k"
	}
	return "KMGTPE"[power : power+1]
}

// GNUHumanKB formats a KiB quantity as GNU df -h and ls -h do.
func GNUHumanKB(kb uint64) string { return humanCeil(kb<<10, 1024) }

// GNUUsePct computes GNU coreutils df Use% as ceil(Used * 100 / (Used + Avail)).
func GNUUsePct(usedKB, availKB uint64) uint64 {
	if usedKB == 0 {
		return 0
	}
	nonRoot := usedKB + availKB
	return (usedKB*100 + nonRoot - 1) / nonRoot
}

// mountOf returns the file system that abs is on. The path of a mounted
// device stands for what is mounted from it.
func mountOf(abs string, mounts []MountInfo) *MountInfo {
	var best *MountInfo
	for i := range mounts {
		m := &mounts[i]
		if m.Device == abs {
			return m
		}
		mp := m.Mountpoint
		if (abs == mp || mp == "/" || strings.HasPrefix(abs, mp+"/")) && (best == nil || len(mp) >= len(best.Mountpoint)) {
			best = m
		}
	}
	return best
}

// inodes returns how many inodes statfs(2) counts on m, and how many are in
// use, where ramKB is the machine's memory. Btrfs and FAT have no such number.
func (m *MountInfo) inodes(ramKB uint64) (total, used uint64) {
	inUse := m.UsedKB/112 + 11 // what an installed system's files average
	switch m.FSType {
	case "ext2", "ext3", "ext4", "ext2fs":
		total = m.SizeKB / 16 &^ 7 // mke2fs makes one per 16 KiB
	case "xfs":
		total = m.AvailKB*2 + (inUse+63)&^63 // as many as fit in what is free
	case "tmpfs", "devtmpfs":
		total = ramKB / 8 // half as many as there are pages
		for opt := range strings.SplitSeq(m.Options, ",") {
			if n, ok := strings.CutPrefix(opt, "nr_inodes="); ok {
				v, err := strconv.ParseUint(strings.TrimSuffix(n, "k"), 10, 64)
				if err == nil {
					total = v
				}
			}
		}
		inUse = map[string]uint64{"/dev": 667, "/run": 1184, "/tmp": 31, "/run/lock": 3}[m.Mountpoint]
		inUse = cmp.Or(inUse, 1)
		if path.Dir(m.Mountpoint) == "/run/user" {
			total, inUse = ramKB/40, 32
		}
	default:
		return 0, 0
	}
	return total, min(inUse, total)
}
