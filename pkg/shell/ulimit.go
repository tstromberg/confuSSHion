package shell

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// A limit is one resource limit as ulimit reports it.
type limit struct {
	desc, units        string // bash's description and units
	dashDesc           string // dash's label, with its units; the FreeBSD shell's label
	ashUnits           string // the FreeBSD shell's units
	value              string
	bashFlag, dashFlag byte // option letter, 0 if the shell lacks it; dashFlag is also the FreeBSD shell's
}

// limits returns the resource limits of a login session on the persona, in
// bash's order, or nil if the persona's system is not one modelled here
// (GNU/Linux, GNU/Hurd, FreeBSD, or macOS).
func (s *Shell) limits() []limit {
	switch {
	case s.Bash.apple():
		// Monterey on Intel: launchd's soft file limit and kern.maxprocperuid.
		return []limit{
			{"core file size", "blocks", "", "", "0", 'c', 0},
			{"data seg size", "kbytes", "", "", "unlimited", 'd', 0},
			{"file size", "blocks", "", "", "unlimited", 'f', 0},
			{"max locked memory", "kbytes", "", "", "unlimited", 'l', 0},
			{"max memory size", "kbytes", "", "", "unlimited", 'm', 0},
			{"open files", "", "", "", "256", 'n', 0},
			{"pipe size", "512 bytes", "", "", "1", 'p', 0},
			{"stack size", "kbytes", "", "", "8192", 's', 0},
			{"cpu time", "seconds", "", "", "unlimited", 't', 0},
			{"max user processes", "", "", "", "2784", 'u', 0},
			{"virtual memory", "kbytes", "", "", "unlimited", 'v', 0},
		}
	case strings.HasSuffix(s.Bash.MachType, "-gnu"):
		return s.gnuLimits()
	case strings.Contains(s.Bash.MachType, "-freebsd") && s.Bash.PhysMem > 0:
		return freeBSDLimits(s.Bash.PhysMem)
	default:
		return nil
	}
}

// gnuLimits returns the limits of a GNU/Linux or GNU/Hurd session. The
// process and signal limits scale with memory as the kernel sets them; the
// rest are kernel and systemd defaults.
func (s *Shell) gnuLimits() []limit {
	memKB := 0
	if data, err := s.FS.ReadFile("/proc/meminfo"); err == nil {
		for line := range strings.Lines(string(data)) {
			if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
				memKB, _ = strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(rest), " kB")) //nolint:errcheck // zero if malformed
				break
			}
		}
	}
	// RLIMIT_NPROC defaults to half of max_threads: a 16 KiB kernel stack per
	// thread on 64-bit kernels, 8 KiB on i686.
	tasks := memKB / 256
	if strings.HasPrefix(s.Bash.MachType, "i686-") {
		tasks = memKB / 128
	}
	nproc := strconv.Itoa(max(tasks, 1024))
	memlock := "8192" // kernel 5.16 and systemd 243 defaults
	if rel, err := s.FS.ReadFile("/proc/sys/kernel/osrelease"); err == nil && strings.HasPrefix(string(rel), "2.") {
		memlock = "64"
	}
	limits := []limit{
		{"real-time non-blocking time", "microseconds", "", "", "unlimited", 'R', 0},
		{"core file size", "blocks", "coredump(blocks)", "", "0", 'c', 'c'},
		{"data seg size", "kbytes", "data(kbytes)", "", "unlimited", 'd', 'd'},
		{"scheduling priority", "", "", "", "0", 'e', 0},
		{"file size", "blocks", "file(blocks)", "", "unlimited", 'f', 'f'},
		{"pending signals", "", "", "", nproc, 'i', 0},
		{"max locked memory", "kbytes", "locked memory(kbytes)", "", memlock, 'l', 'l'},
		{"max memory size", "kbytes", "memory(kbytes)", "", "unlimited", 'm', 'm'},
		{"open files", "", "nofiles", "", "1024", 'n', 'n'},
		{"pipe size", "512 bytes", "", "", "8", 'p', 0},
		{"POSIX message queues", "bytes", "", "", "819200", 'q', 0},
		{"real-time priority", "", "rtprio", "", "0", 'r', 'r'},
		{"stack size", "kbytes", "stack(kbytes)", "", "8192", 's', 's'},
		{"cpu time", "seconds", "time(seconds)", "", "unlimited", 't', 't'},
		{"max user processes", "", "process", "", nproc, 'u', 'p'},
		{"virtual memory", "kbytes", "vmemory(kbytes)", "", "unlimited", 'v', 'v'},
		{"file locks", "", "locks", "", "unlimited", 'x', 'w'},
	}
	if strings.Contains(s.Bash.MachType, "-linux") {
		return limits
	}
	// GNU/Hurd's glibc defines only the BSD resource limits, and its servers
	// leave the memory and process limits unset.
	hurd := limits[:0]
	for _, l := range limits {
		switch l.bashFlag {
		case 'l', 'u':
			l.value = "unlimited"
			hurd = append(hurd, l)
		case 'c', 'd', 'f', 'm', 'n', 'p', 's', 't', 'v':
			hurd = append(hurd, l)
		default:
		}
	}
	return hurd
}

// FreeBSDTunables are the process and open file limits a FreeBSD kernel
// sizes from its memory, named for their sysctls.
type FreeBSDTunables struct {
	MaxProc, MaxProcPerUID, MaxFiles, MaxFilesPerProc int64
}

// NewFreeBSDTunables returns the limits a FreeBSD/amd64 kernel sets with
// physmem bytes of memory and no loader tunables.
func NewFreeBSDTunables(physmem int64) FreeBSDTunables {
	const pageSize = 4096
	pages := physmem / pageSize
	maxusers := pages / (2 << 20 / pageSize)
	if maxusers > 384 {
		maxusers = 384 + (maxusers-384)/8
	}
	t := FreeBSDTunables{MaxProc: 20 + 16*maxusers, MaxFiles: pages / 8}
	t.MaxProcPerUID = t.MaxProc * 9 / 10
	t.MaxFilesPerProc = t.MaxFiles / 10 * 9
	return t
}

// freeBSDLimits returns the limits of a FreeBSD/amd64 login session in the
// default login class: the kernel's maximum data and stack sizes, 64 KiB of
// locked memory, and the per-user process and file limits. The rows carry
// bash 5.3's labels in its order and the FreeBSD shell's labels and flags.
func freeBSDLimits(physmem int64) []limit {
	t := NewFreeBSDTunables(physmem)
	const unl = "unlimited"
	return []limit{
		{"number of pseudoterminals", "", "pseudo-terminals", "", unl, 'P', 'p'},
		{"socket buffer size", "bytes", "socket buffer size", "bytes", unl, 'b', 'b'},
		{"core file size", "blocks", "core file size", "512-blocks", unl, 'c', 'c'},
		{"data seg size", "kbytes", "data seg size", "kbytes", "33554432", 'd', 'd'},
		{"file size", "blocks", "file size", "512-blocks", unl, 'f', 'f'},
		{"max kqueues", "", "kqueues", "", unl, 'k', 'k'},
		{"max locked memory", "kbytes", "locked memory", "kbytes", "64", 'l', 'l'},
		{"max memory size", "kbytes", "max memory size", "kbytes", unl, 'm', 'm'},
		{"open files", "", "open files", "", strconv.FormatInt(t.MaxFilesPerProc, 10), 'n', 'n'},
		{"pipe size", "512 bytes", "", "", "1", 'p', 0},
		{"stack size", "kbytes", "stack size", "kbytes", "524288", 's', 's'},
		{"cpu time", "seconds", "cpu time", "seconds", unl, 't', 't'},
		{"max user processes", "", "max user processes", "", strconv.FormatInt(t.MaxProcPerUID, 10), 'u', 'u'},
		{"virtual memory", "kbytes", "virtual mem size", "kbytes", unl, 'v', 'v'},
		{"swap size", "kbytes", "swap limit", "kbytes", unl, 'w', 'w'},
		{"", "", "umtx shared locks", "", unl, 0, 'o'},
		{"", "", "pipebuf", "", unl, 0, 'y'},
	}
}

// ashLimitOrder is the order the FreeBSD shell's ulimit -a lists its limits in.
const ashLimitOrder = "tfdscmlunvwbpkoy"

// dashLimitOrder is the order dash's ulimit -a lists its limits in.
const dashLimitOrder = "tfdscmlpnvwr"

// ulimitUsage is bash's usage line for ulimit, which lists the options of
// its release.
func (b BashInfo) ulimitUsage() string {
	switch {
	case b.atLeast(5, 1):
		return "ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]"
	case b.atLeast(4, 4):
		return "ulimit [-SHabcdefiklmnpqrstuvxPT] [limit]"
	case b.atLeast(4, 0):
		return "ulimit [-SHacdefilmnpqrstuvx] [limit]"
	default:
		return "ulimit [-SHacdfilmnpqstuvx] [limit]"
	}
}

// wantedLimits prints the limits that the letters in wanted stand for.
func wantedLimits(p *Proc, limits []limit, wanted string) int {
	dash := p.Sh.almquist()
	for _, opt := range []byte(wanted) {
		for _, l := range limits {
			flag := l.bashFlag
			if dash {
				flag = l.dashFlag
			}
			if flag != opt {
				continue
			}
			unit := ""
			if len(wanted) > 1 && !dash {
				unit = fmt.Sprintf("(-%c) ", flag)
				if l.units != "" {
					unit = fmt.Sprintf("(%s, -%c) ", l.units, flag)
				}
				unit = fmt.Sprintf("%-20s %20s", l.desc, unit)
			}
			p.Printf("%s%s\n", unit, l.value)
		}
	}
	return 0
}

// modelledUlimit is ulimit on a system whose limits are modelled, as bash or
// dash reports them.
func modelledUlimit(p *Proc, limits []limit, wanted string, all bool) int {
	dash := p.Sh.almquist()
	if !all {
		return wantedLimits(p, limits, wanted)
	}
	if p.Sh.Dialect == DialectAsh {
		for _, c := range []byte(ashLimitOrder) {
			for _, l := range limits {
				if l.dashFlag != c {
					continue
				}
				unit := fmt.Sprintf("(-%c)", c)
				if l.ashUnits != "" {
					unit = fmt.Sprintf("(%s, -%c)", l.ashUnits, c)
				}
				p.Printf("%-18s %17s  %s\n", l.dashDesc, unit, l.value)
			}
		}
		return 0
	}
	if dash {
		for _, c := range []byte(dashLimitOrder) {
			for _, l := range limits {
				if l.dashFlag == c {
					p.Printf("%-20s %s\n", l.dashDesc, l.value)
				}
			}
		}
		return 0
	}
	// Bash 5.1 added -R and widened the column for its label.
	width, modern := 16, p.Sh.Bash.atLeast(5, 1)
	if modern {
		width = 20
	}
	for _, l := range limits {
		if l.bashFlag == 0 || l.bashFlag == 'R' && !modern {
			continue
		}
		unit := fmt.Sprintf("(-%c) ", l.bashFlag)
		if l.units != "" {
			unit = fmt.Sprintf("(%s, -%c) ", l.units, l.bashFlag)
		}
		p.Printf("%-20s %*s%s\n", l.desc, width, unit, l.value)
	}
	return 0
}

func ulimit(_ context.Context, p *Proc) int {
	if p.Sh.zos {
		return zosUlimit(p)
	}
	s := p.Sh
	letters := "SHabcdefiklmnpqrstuvxPRT"
	switch {
	case s.Dialect == DialectBash && !s.Bash.atLeast(5, 1):
		letters, _, _ = strings.Cut(strings.TrimPrefix(s.Bash.ulimitUsage(), "ulimit [-"), "]")
	case s.Dialect == DialectBash:
	case s.Dialect == DialectDash:
		letters = "HSa" + dashLimitOrder
	case s.Dialect == DialectAsh:
		letters = "HSa" + ashLimitOrder
	default:
		letters = ""
		if opt := strings.TrimLeft(strings.Join(p.Args[1:], " "), "-"); s.ksh93 && len(p.Args) > 1 && p.Args[1][0] == '-' &&
			strings.Trim(opt[:1], "HSaMctdfxlqenupmrbiswTv") != "" {
			p.Warnf("ulimit: -%.1s: unknown option", opt)
			printf(p.Stderr, "Usage: ulimit [-HSalimits] [limit]\n")
			return 2
		}
		if len(p.Args) > 2 && s.Dialect == DialectKsh {
			if val := p.Args[2]; s.ksh93 && val != "unlimited" && strings.Trim(val, "0123456789") != "" {
				p.Warnf("ulimit: %s: parameter not set", val)
				return 1
			}
			return 0
		}
	}
	if letters != "" {
		return s.ulimit(p, letters)
	}
	// Solaris 11 limits, the first system modelled.
	switch {
	case len(p.Args) == 1 || p.Args[1] == "-f":
		printf(p.Stdout, "%s\n", "unlimited")
	case p.Args[1] == "-a":
		printf(p.Stdout, "%s", `time(seconds)        unlimited
file(blocks)         unlimited
data(kbytes)         unlimited
stack(kbytes)        8192
coredump(blocks)     unlimited
nofiles(descriptors) 256
vmemory(kbytes)      unlimited
`)
	case p.Args[1] == "-n":
		printf(p.Stdout, "%s\n", "256")
	default: // the other limits are not reported singly
	}
	return 0
}

// currentLimits returns the soft limits, or the hard ones, as the script has
// set them.
func (s *Shell) currentLimits(hard bool) []limit {
	limits := s.limits()
	if limits == nil {
		limits = append(limits, plainLimits...)
	}
	for i := range limits {
		flag := limits[i].bashFlag
		if s.almquist() {
			flag = limits[i].dashFlag
		}
		if hard {
			if v, known := hardLimits[flag]; known && strings.HasSuffix(s.Bash.MachType, "-gnu") {
				limits[i].value = v
			}
			if v, set := s.ulimits["H"+string(flag)]; set {
				limits[i].value = v
			}
		} else if v, set := s.ulimits[string(flag)]; set {
			limits[i].value = v
		}
	}
	return limits
}

// ulimit is the builtin of bash and the Almquist shells, whose options are
// letters.
func (s *Shell) ulimit(p *Proc, letters string) int {
	var wanted string
	var soft, hard, all bool
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			break
		}
		for _, c := range arg[1:] {
			switch {
			case !strings.ContainsRune(letters, c):
				return p.usage("-"+string(c), strings.TrimPrefix(s.Bash.ulimitUsage(), "ulimit: usage: "))
			case c == 'H':
				hard = true
			case c == 'S':
				soft = true
			case c == 'a':
				all = true
			default:
				wanted += string(c)
			}
		}
	}
	if wanted == "" {
		wanted = "f"
	}
	if s.almquist() {
		wanted = wanted[len(wanted)-1:] // the last is all it heeds
	}
	if len(args) > 1 && s.almquist() {
		p.Warnf("ulimit: too many arguments")
		return 2
	}
	limits := s.currentLimits(hard)
	if len(args) == 0 || all {
		return modelledUlimit(p, limits, wanted, all)
	}
	val := args[0]
	if val == "soft" || val == "hard" {
		return 0
	}
	if _, err := strconv.ParseUint(val, 10, 63); err != nil && val != "unlimited" {
		if s.Dialect == DialectBash {
			p.Warnf("ulimit: %s: invalid number", val)
			return 1
		}
		p.Warnf("ulimit: bad number")
		return 2
	}
	if s.ulimits == nil {
		s.ulimits = make(map[string]string)
	}
	for _, c := range []byte(wanted) {
		if c == 'n' && val == "unlimited" && strings.HasSuffix(s.Bash.MachType, "-gnu") || !s.FS.Superuser() && !s.lowers(c, val) {
			if s.Dialect != DialectBash {
				p.Warnf("ulimit: error setting limit (Operation not permitted)")
				return 2
			}
			name := "file size"
			for _, l := range limits {
				if l.bashFlag == c {
					name = l.desc
				}
			}
			p.Warnf("ulimit: %s: cannot modify limit: Operation not permitted", name)
			return 1
		}
		if soft || !hard {
			s.ulimits[string(c)] = val
		}
		if hard || !soft {
			s.ulimits["H"+string(c)] = val
		}
	}
	return 0
}

// lowers reports whether val does not exceed the hard limit c.
func (s *Shell) lowers(c byte, val string) bool {
	top, set := s.ulimits["H"+string(c)]
	if !set {
		top = hardLimits[c]
	}
	limit, err := strconv.ParseUint(top, 10, 63)
	if err != nil { // none
		return true
	}
	n, err := strconv.ParseUint(val, 10, 63)
	return err == nil && n <= limit
}

// hardLimits are those of Linux that differ from the soft ones, as systemd
// sets them.
var hardLimits = map[byte]string{'c': "unlimited", 'n': "524288", 's': "unlimited"}

// plainLimits are the limits where nothing better is known.
var plainLimits = []limit{
	{"core file size", "blocks", "coredump(blocks)", "", "unlimited", 'c', 'c'},
	{"data seg size", "kbytes", "data(kbytes)", "", "unlimited", 'd', 'd'},
	{"file size", "blocks", "file(blocks)", "", "unlimited", 'f', 'f'},
	{"open files", "", "nofiles", "", "256", 'n', 'n'},
	{"pipe size", "512 bytes", "", "", "10", 'p', 0},
	{"stack size", "kbytes", "stack(kbytes)", "", "8192", 's', 's'},
	{"cpu time", "seconds", "time(seconds)", "", "unlimited", 't', 't'},
	{"max user processes", "", "process", "", "29995", 'u', 'p'},
	{"virtual memory", "kbytes", "vmemory(kbytes)", "", "unlimited", 'v', 'v'},
}

// zosUlimit is the z/OS UNIX shell's ulimit, whose limits come from BPXPRMxx:
// MAXFILEPROC(65535), MAXASSIZE at 2 GB, MAXCORESIZE at its 4 MB default, and
// a 2 GB MEMLIMIT above the bar.
func zosUlimit(p *Proc) int {
	flag := "-f"
	if len(p.Args) > 1 {
		flag = p.Args[1]
	}
	switch flag {
	case "-a":
		p.Printf("%s", `core file         8192b
cpu time          unlimited
data size         unlimited
file size         unlimited
stack size        unlimited
file descriptors  65535
address space     2097151k
memory above bar  2048m
`)
	case "-n":
		p.Printf("65535\n")
	case "-c":
		p.Printf("8192\n")
	case "-A":
		p.Printf("2097151\n")
	case "-M":
		p.Printf("2048\n")
	default:
		p.Printf("unlimited\n")
	}
	return 0
}
