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
	dashDesc           string // dash's label, with its units
	value              string
	bashFlag, dashFlag byte // option letter, 0 if the shell lacks it
}

// limits returns the resource limits of a login session on the persona, in
// bash's order, or nil if the persona's system is not one modelled here
// (GNU/Linux, GNU/Hurd, or macOS).
func (s *Shell) limits() []limit {
	switch {
	case s.Bash.apple():
		// Monterey on Intel: launchd's soft file limit and kern.maxprocperuid.
		return []limit{
			{"core file size", "blocks", "", "0", 'c', 0},
			{"data seg size", "kbytes", "", "unlimited", 'd', 0},
			{"file size", "blocks", "", "unlimited", 'f', 0},
			{"max locked memory", "kbytes", "", "unlimited", 'l', 0},
			{"max memory size", "kbytes", "", "unlimited", 'm', 0},
			{"open files", "", "", "256", 'n', 0},
			{"pipe size", "512 bytes", "", "1", 'p', 0},
			{"stack size", "kbytes", "", "8192", 's', 0},
			{"cpu time", "seconds", "", "unlimited", 't', 0},
			{"max user processes", "", "", "2784", 'u', 0},
			{"virtual memory", "kbytes", "", "unlimited", 'v', 0},
		}
	case strings.HasSuffix(s.Bash.MachType, "-gnu"):
		return s.gnuLimits()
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
		{"real-time non-blocking time", "microseconds", "", "unlimited", 'R', 0},
		{"core file size", "blocks", "coredump(blocks)", "0", 'c', 'c'},
		{"data seg size", "kbytes", "data(kbytes)", "unlimited", 'd', 'd'},
		{"scheduling priority", "", "", "0", 'e', 0},
		{"file size", "blocks", "file(blocks)", "unlimited", 'f', 'f'},
		{"pending signals", "", "", nproc, 'i', 0},
		{"max locked memory", "kbytes", "locked memory(kbytes)", memlock, 'l', 'l'},
		{"max memory size", "kbytes", "memory(kbytes)", "unlimited", 'm', 'm'},
		{"open files", "", "nofiles", "1024", 'n', 'n'},
		{"pipe size", "512 bytes", "", "8", 'p', 0},
		{"POSIX message queues", "bytes", "", "819200", 'q', 0},
		{"real-time priority", "", "rtprio", "0", 'r', 'r'},
		{"stack size", "kbytes", "stack(kbytes)", "8192", 's', 's'},
		{"cpu time", "seconds", "time(seconds)", "unlimited", 't', 't'},
		{"max user processes", "", "process", nproc, 'u', 'p'},
		{"virtual memory", "kbytes", "vmemory(kbytes)", "unlimited", 'v', 'v'},
		{"file locks", "", "locks", "unlimited", 'x', 'w'},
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

// modelledUlimit is ulimit on a system whose limits are modelled, as bash or
// dash reports them.
func modelledUlimit(p *Proc, limits []limit) int {
	dash := p.Sh.Dialect == DialectDash
	flag := func(l limit) byte {
		if dash {
			return l.dashFlag
		}
		return l.bashFlag
	}
	opt := "f"
	if len(p.Args) > 1 {
		opt = strings.TrimLeft(p.Args[1], "-HS")
	}
	if opt != "a" {
		for _, l := range limits {
			if len(opt) == 1 && flag(l) == opt[0] {
				p.Printf("%s\n", l.value)
				return 0
			}
		}
		if dash {
			p.Warnf("ulimit: Illegal option %s", p.Args[1])
			return 2
		}
		p.Warnf("ulimit: %s: invalid option", p.Args[1])
		printf(p.Stderr, "ulimit: usage: %s\n", p.Sh.Bash.ulimitUsage())
		return 2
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
		if l.bashFlag == 'R' && !modern {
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
	if p.Sh.Dialect == DialectBash || p.Sh.Dialect == DialectDash {
		if limits := p.Sh.limits(); limits != nil {
			return modelledUlimit(p, limits)
		}
	}
	// Solaris 11 limits, the first system modelled.
	switch {
	case len(p.Args) == 1 || p.Args[1] == "-f":
		printf(p.Stdout, "%s\n", "unlimited")
	case p.Args[1] == "-a":
		if p.Sh.Dialect == DialectBash {
			printf(p.Stdout, "%s", `core file size          (blocks, -c) unlimited
data seg size           (kbytes, -d) unlimited
file size               (blocks, -f) unlimited
open files                      (-n) 256
pipe size            (512 bytes, -p) 10
stack size              (kbytes, -s) 8192
cpu time               (seconds, -t) unlimited
max user processes              (-u) 29995
virtual memory          (kbytes, -v) unlimited
`)
		} else {
			printf(p.Stdout, "%s", `time(seconds)        unlimited
file(blocks)         unlimited
data(kbytes)         unlimited
stack(kbytes)        8192
coredump(blocks)     unlimited
nofiles(descriptors) 256
vmemory(kbytes)      unlimited
`)
		}
	case p.Args[1] == "-n":
		printf(p.Stdout, "%s\n", "256")
	default: // the other limits are not reported singly
	}
	return 0
}
