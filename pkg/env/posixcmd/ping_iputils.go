package posixcmd

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// iputilsRelease is what -V says of a release.
//
//nolint:exhaustive // these only
var iputilsRelease = map[PingProgram]string{
	PingIputils20071127: "ping utility, iputils-sss20071127",
	PingIputils20180629: "ping utility, iputils-s20180629",
	PingIputils20210202: "ping from iputils 20210202",
	PingIputils20221126: "ping from iputils 20221126",
	PingIputils20231222: "ping from iputils 20231222",
	PingIputils20240117: "ping from iputils 20240117",
	PingIputils20240905: "ping from iputils 20240905",
	PingIputils20250605: "ping from iputils 20250605",
}

// iputilsUsage returns what ping of a release prints about its options.
func iputilsUsage(program PingProgram) string {
	switch program {
	case PingIputils20071127:
		return "Usage: ping [-LRUbdfnqrvVaA] [-c count] [-i interval] [-w deadline]\n" +
			"            [-p pattern] [-s packetsize] [-t ttl] [-I interface or address]\n" +
			"            [-M mtu discovery hint] [-S sndbuf]\n" +
			"            [ -T timestamp option ] [ -Q tos ] [hop1 ...] destination\n"
	case PingIputils20180629:
		return "Usage: ping [-aAbBdDfhLnOqrRUvV64] [-c count] [-i interval] [-I interface]\n" +
			"            [-m mark] [-M pmtudisc_option] [-l preload] [-p pattern] [-Q tos]\n" +
			"            [-s packetsize] [-S sndbuf] [-t ttl] [-T timestamp_option]\n" +
			"            [-w deadline] [-W timeout] [hop1 ...] destination\n" +
			"Usage: ping -6 [-aAbBdDfhLnOqrRUvV] [-c count] [-i interval] [-I interface]\n" +
			"             [-l preload] [-m mark] [-M pmtudisc_option]\n" +
			"             [-N nodeinfo_option] [-p pattern] [-Q tclass] [-s packetsize]\n" +
			"             [-S sndbuf] [-t ttl] [-T timestamp_option] [-w deadline]\n" +
			"             [-W timeout] destination\n"
	default:
	}
	var b strings.Builder
	since := func(release PingProgram, text string) {
		if program >= release {
			b.WriteString(text)
		}
	}
	host, mtu, numeric, nodeinfo := "dns name or ip address", "define mtu discovery, can be one of <do|dont|want>",
		"no dns name resolution", "use icmp6 node info query, try <help> as argument"
	if program >= PingIputils20231222 {
		host, mtu, numeric, nodeinfo = "DNS name or IP address", "define path MTU discovery, can be one of <do|dont|want|probe>",
			"no reverse DNS name resolution, override -H", "use IPv6 node info query, try <help> as argument"
	}
	b.WriteString("\nUsage\n  ping [options] <destination>\n\nOptions:\n  <destination>      " + host + "\n")
	since(PingIputils20240905, "  -3                 RTT precision (do not round up the result time)\n")
	b.WriteString("  -a                 use audible ping\n" +
		"  -A                 use adaptive ping\n" +
		"  -B                 sticky source address\n" +
		"  -c <count>         stop after <count> replies\n")
	since(PingIputils20221126, "  -C                 call connect() syscall on socket creation\n")
	b.WriteString("  -D                 print timestamps\n" +
		"  -d                 use SO_DEBUG socket option\n")
	since(PingIputils20221126, "  -e <identifier>    define identifier for ping session, default is random for\n"+
		"                     SOCK_RAW and kernel defined for SOCK_DGRAM\n"+
		"                     Imply using SOCK_RAW (for IPv4 only for identifier 0)\n")
	b.WriteString("  -f                 flood ping\n" +
		"  -h                 print help and exit\n")
	since(PingIputils20231222, "  -H                 force reverse DNS name resolution (useful for numeric\n"+
		"                     destinations or for -f), override -n\n")
	b.WriteString("  -I <interface>     either interface name or address\n" +
		"  -i <interval>      seconds between sending each packet\n" +
		"  -L                 suppress loopback of multicast packets\n" +
		"  -l <preload>       send <preload> number of packages while waiting replies\n" +
		"  -m <mark>          tag the packets going out\n" +
		"  -M <pmtud opt>     " + mtu + "\n" +
		"  -n                 " + numeric + "\n" +
		"  -O                 report outstanding replies\n" +
		"  -p <pattern>       contents of padding byte\n" +
		"  -q                 quiet output\n" +
		"  -Q <tclass>        use quality of service <tclass> bits\n" +
		"  -s <size>          use <size> as number of data bytes to be sent\n" +
		"  -S <size>          use <size> as SO_SNDBUF socket option value\n" +
		"  -t <ttl>           define time to live\n" +
		"  -U                 print user-to-user latency\n" +
		"  -v                 verbose output\n" +
		"  -V                 print version and exit\n" +
		"  -w <deadline>      reply wait <deadline> in seconds\n" +
		"  -W <timeout>       time to wait for response\n" +
		"\nIPv4 options:\n" +
		"  -4                 use IPv4\n" +
		"  -b                 allow pinging broadcast\n" +
		"  -R                 record route\n" +
		"  -T <timestamp>     define timestamp, can be one of <tsonly|tsandaddr|tsprespec>\n" +
		"\nIPv6 options:\n" +
		"  -6                 use IPv6\n" +
		"  -F <flowlabel>     define flow label, default is random\n" +
		"  -N <nodeinfo opt>  " + nodeinfo + "\n" +
		"\nFor more details see ping(8).\n")
	return b.String()
}

// iputilsOptions returns the getopt(3) string of a release.
func iputilsOptions(program PingProgram) string {
	switch program {
	case PingIputils20071127:
		return "h?VQ:I:M:aUc:dfi:w:l:S:np:qrs:vLt:AW:BbRT:"
	case PingIputils20180629, PingIputils20210202:
		return "h?4bRT:6F:N:aABc:dDfi:I:l:Lm:M:nOp:qQ:rs:S:t:UvVw:W:"
	case PingIputils20221126:
		return "h?4bRT:6F:N:aABc:CdDe:fi:I:l:Lm:M:nOp:qQ:rs:S:t:UvVw:W:"
	case PingIputils20231222, PingIputils20240117:
		return "h?4bRT:6F:N:aABc:CdDe:fHi:I:l:Lm:M:nOp:qQ:rs:S:t:UvVw:W:"
	default:
		return "h?4bRT:6F:N:3aABc:CdDe:fHi:I:l:Lm:M:nOp:qQ:rs:S:t:UvVw:W:"
	}
}

// iputilsFlags are the options given to ping.
type iputilsFlags struct {
	values   map[byte]int64 // of c, s, t, and w
	set      map[byte]bool
	iface    string
	interval time.Duration
	linger   time.Duration
}

// number parses the argument of the option opt, which the releases up to 2018
// did with atoi(3).
func (f *iputilsFlags) number(program PingProgram, opt byte, arg string) (status int, err error) {
	if program <= PingIputils20180629 {
		n := atoi(arg)
		f.values[opt] = n
		switch {
		case opt == 'c' && n <= 0:
			return 2, errors.New("bad number of packets to transmit.") //nolint:revive,staticcheck // the program's words
		case opt == 's' && n < 0:
			return 2, fmt.Errorf("illegal negative packet size %d.", n) //nolint:revive,staticcheck // the program's words
		case opt == 't' && (n < 0 || n > 255):
			return 2, fmt.Errorf("ttl %d out of range", uint32(n)) //nolint:gosec // as %u prints it
		case opt == 'w' && n < 0:
			return 2, errors.New("bad wait time.") //nolint:revive,staticcheck // the program's words
		default:
			return 0, nil
		}
	}
	low, high := int64(0), int64(math.MaxInt32)
	switch opt {
	case 'c':
		low, high = 1, math.MaxInt64
	case 't':
		high = 255
	default:
	}
	n, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 1, fmt.Errorf("invalid argument: '%s'", arg)
	}
	if err != nil || n < low || n > high {
		return 1, fmt.Errorf("invalid argument: '%s': out of range: %d <= value <= %d", arg, low, high)
	}
	f.values[opt] = n
	return 0, nil
}

// atoi is C's.
func atoi(s string) int64 {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || end == 0 && (s[0] == '-' || s[0] == '+')) {
		end++
	}
	n, err := strconv.ParseInt(s[:end], 10, 32)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	return n
}

// duration parses the argument of -i or -W, in seconds. Until something else
// becomes of it, garbage after the number only gets a warning.
func (f *iputilsFlags) duration(program PingProgram, p *shell.Proc, prog string, opt byte, arg string) bool {
	what, to := "bad timing interval", &f.interval
	if opt == 'W' {
		what, to = "bad linger time", &f.linger
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(arg), 64)
	switch {
	case program <= PingIputils20180629 && opt == 'W':
		if n = float64(atoi(arg)); n < 0 || n > math.MaxInt32/1000000 {
			p.Errorf("ping: bad linger time.")
			return false
		}
	case program <= PingIputils20180629:
		if err != nil || n < 0 || n >= math.MaxInt32/1000 {
			if program == PingIputils20071127 {
				what += "."
			}
			p.Errorf("ping: %s", what)
			return false
		}
	case err != nil:
		end := 0
		for end < len(arg) && strings.IndexByte("0123456789.", arg[end]) >= 0 {
			end++
		}
		n, _ = strconv.ParseFloat(arg[:end], 64) //nolint:errcheck // strtod(3) gives 0 then
		p.Errorf("%s: option argument contains garbage: %s", prog, arg[end:])
		p.Errorf("%s: this will become fatal error in the future", prog)
	case n < 0 || n > math.MaxInt32/1000 || math.IsNaN(n):
		p.Errorf("%s: %s: %s", prog, what, arg)
		return false
	default:
	}
	*to = floatSeconds(n).Truncate(time.Millisecond)
	return true
}

// minInterval is how often a user other than root may send.
func minInterval(program PingProgram) time.Duration {
	if program >= PingIputils20231222 {
		return 2 * time.Millisecond
	}
	return 200 * time.Millisecond
}

// iputils is the ping of Linux distributions.
func (h *Pinger) iputils(ctx context.Context, proc *shell.Proc) int {
	old := h.Program <= PingIputils20180629
	prog := "ping"
	if !old {
		prog = proc.Args[0]
	}
	f := iputilsFlags{
		values: map[byte]int64{'s': 56}, set: map[byte]bool{},
		interval: time.Second, linger: 10 * time.Second,
	}
	usage := func() int {
		proc.Errorf("%s", strings.TrimSuffix(iputilsUsage(h.Program), "\n"))
		return 2
	}
	opts := getopt{options: iputilsOptions(h.Program), permute: true}
	status := opts.parse(proc.Args[1:], func(opt byte, arg string) int {
		f.set[opt] = true
		switch opt {
		case 'h', '?':
			return usage()
		case 'V':
			proc.Printf("%s\n", iputilsRelease[h.Program])
			if h.Program >= PingIputils20221126 {
				nls := "yes"
				if _, err := proc.Sh.FS.Stat("/etc/debian_version"); err == nil {
					nls = "no"
				}
				proc.Printf("libcap: yes, IDN: yes, NLS: %s, error.h: yes, getrandom(): yes, __fpending(): yes\n", nls)
			}
			return 0
		case 'c', 's', 't', 'w':
			if status, err := f.number(h.Program, opt, arg); err != nil {
				proc.Errorf("%s: %v", prog, err)
				return status
			}
		case 'i', 'W':
			if !f.duration(h.Program, proc, prog, opt, arg) {
				return 2
			}
		case 'I':
			f.iface = arg
		default:
		}
		return -1
	}, func(opt byte, unknown bool) int {
		if unknown {
			proc.Errorf("%s: invalid option -- '%c'", proc.Args[0], opt)
		} else {
			proc.Errorf("%s: option requires an argument -- '%c'", proc.Args[0], opt)
		}
		return usage()
	})
	if status >= 0 {
		return status
	}
	switch {
	case len(opts.operands) > 0:
	case old:
		return usage()
	default:
		proc.Errorf("%s: usage error: Destination address required", prog)
		if h.Program < PingIputils20240905 {
			return 1
		}
		return 2
	}

	target := opts.operands[len(opts.operands)-1]
	var family byte
	switch {
	case f.set['6'] || strings.HasSuffix(path.Base(proc.Args[0]), "6"):
		family = '6'
	case f.set['4'] || h.Program == PingIputils20071127:
		family = '4'
	default:
	}
	dest, ok := h.lookup(ctx, proc, target, family)
	switch {
	case ok:
	case h.Program == PingIputils20071127:
		proc.Errorf("ping: unknown host %s", target)
		return 2
	case dest.addr.IsValid():
		proc.Errorf("%s: %s: Address family for hostname not supported", prog, target)
		return 2
	default:
		proc.Errorf("%s: %s: Name or service not known", prog, target)
		return 2
	}
	return h.iputilsRun(ctx, proc, &dest, &f, len(opts.operands) > 1)
}

// iputilsRun pings dest, by way of other hosts if routed.
func (h *Pinger) iputilsRun(ctx context.Context, proc *shell.Proc, dest *pingDest, f *iputilsFlags, routed bool) int {
	old := h.Program <= PingIputils20180629
	prog := "ping"
	if !old {
		prog = proc.Args[0]
	}
	size, root, v6 := f.values['s'], proc.Sh.FS.Superuser(), dest.addr.Is6()
	const largest = math.MaxUint16 - 8 - 20
	overhead, complaint := int64(8+20), ""
	switch {
	case v6 && !dest.alive():
		if old {
			proc.Errorf("connect: Network is unreachable")
		} else {
			proc.Errorf("%s: connect: Network is unreachable", prog)
		}
		return 2
	case routed && !root:
		proc.Errorf("ping: record route: Operation not permitted")
		return 2
	case routed:
		overhead += 40
		dest.rtt = 0 // no router takes source routes any more
	case f.set['t'] && f.values['t'] == 0 && old:
		proc.Errorf("ping: can't set unicast time-to-live: Invalid argument")
		return 2
	case f.set['t'] && f.values['t'] == 0:
		proc.Errorf("%s: cannot set unicast time-to-live: Invalid argument", prog)
		return 2
	default:
	}
	if size > largest {
		switch {
		case old:
			proc.Errorf("Error: packet size %d is too large. Maximum is %d", size, largest)
			return 2
		case h.Program >= PingIputils20240905:
			proc.Errorf("%s: invalid -s value: '%d': out of range: 0 <= value <= %d", prog, size, largest)
			return 1
		default:
			dest.rtt = 0
			complaint = prog + ": sendmsg: Message too long"
		}
	}

	from := h.iputilsHeader(proc, dest, f, overhead)
	if h.iputilsTooFast(proc, prog, f) {
		return 2
	}
	flood, adaptive, least := f.set['f'], f.set['A'], minInterval(h.Program)
	run := echoRun{
		proc: proc, dest: dest, count: f.values['c'],
		interval: f.interval, linger: f.linger, deadline: time.Duration(f.values['w']) * time.Second, complaint: complaint,
	}
	run.repliesCount = run.deadline > 0
	fast := flood && !f.set['i'] || adaptive || f.interval == 0
	if f.interval == 0 || flood && !f.set['i'] {
		run.interval = floodInterval
	}
	if fast && dest.alive() {
		run.interval = dest.rtt + 15*time.Microsecond
		if !root {
			run.interval = least
		}
	}
	if run.linger == 0 { // which means no limit
		run.linger = clock.Forever
	}
	run.drift = run.interval / 25
	stamp := func() string {
		if !f.set['D'] {
			return ""
		}
		now := time.Now()
		return fmt.Sprintf("[%d.%06d] ", now.Unix(), now.Nanosecond()/1000)
	}
	timing := size >= 16 // a struct timeval
	switch {
	case f.set['q']:
	case flood:
		run.reply = func(int64, time.Duration) string { return ".\b \b" }
		run.lost = func(int64) string { return "." }
	default:
		run.reply = func(seq int64, rtt time.Duration) string {
			s := fmt.Sprintf("%s%d bytes from %s: icmp_seq=%d ttl=%d", stamp(), size+8, from, uint16(seq+1), dest.ttl) //nolint:gosec // it wraps
			if timing {
				s += " time=" + iputilsTime(rtt, f.set['3']) + " ms"
			}
			return s + "\n"
		}
		if f.set['O'] {
			run.lost = func(seq int64) string {
				return fmt.Sprintf("%sno answer yet for icmp_seq=%d\n", stamp(), uint16(seq+1)) //nolint:gosec // it wraps
			}
		}
	}
	if status := run.run(ctx); status >= 0 {
		return status
	}

	proc.Printf("\n--- %s ping statistics ---\n%d packets transmitted, %d received, %s%% packet loss, time %dms\n",
		dest.name, run.sent, run.received, iputilsLoss(h.Program, &run), run.elapsed.Milliseconds())
	if run.received > 0 && timing {
		took := run.times()
		proc.Printf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms", took.lowest, took.average, took.highest, took.deviation)
		if fast && run.sent > 1 {
			proc.Printf(", ipg/ewma %.3f/%.3f ms", milliseconds(run.elapsed)/float64(run.sent-1), took.average)
		}
	}
	proc.Printf("\n")
	if run.received == 0 || run.repliesCount && run.received < run.count {
		return 1
	}
	return 0
}

// iputilsHeader prints the first line, and returns what replies come from.
func (h *Pinger) iputilsHeader(p *shell.Proc, dest *pingDest, f *iputilsFlags, overhead int64) string {
	size, v6 := f.values['s'], dest.addr.Is6()
	name := hostName(h.hosts(p), dest.addr)
	if name == "" && dest.addr.IsLoopback() {
		name = "localhost"
	}
	from := dest.addr.String()
	if name != "" && !f.set['n'] && (!dest.numeric || f.set['H']) {
		from = name + " (" + from + ")"
	}
	if v6 {
		if h.Program >= PingIputils20231222 {
			p.Printf("PING %s (%s) ", dest.name, dest.addr)
		} else {
			p.Printf("PING %s(%s) ", dest.name, from)
		}
	} else {
		p.Printf("PING %s (%s) ", dest.name, dest.addr)
	}
	if f.iface != "" {
		source, device := h.IPv4, f.iface
		if device == "lo" {
			source = "127.0.0.1"
		} else if addr, ok := atonIPv4(device); ok {
			source, device = addr.String(), ""
		}
		p.Printf("from %s %s: ", source, device)
	}
	if v6 {
		p.Printf("%d data bytes\n", size)
	} else {
		p.Printf("%d(%d) bytes of data.\n", size, size+overhead)
	}
	return from
}

// iputilsTooFast complains if the user may not send as often as asked to.
func (h *Pinger) iputilsTooFast(p *shell.Proc, prog string, f *iputilsFlags) bool {
	least := minInterval(h.Program)
	if p.Sh.FS.Superuser() || f.interval >= least && (!f.set['f'] || f.set['i']) {
		return false
	}
	switch {
	case h.Program <= PingIputils20180629:
		sep := ""
		if h.Program == PingIputils20071127 {
			sep = ","
		}
		p.Errorf("ping: cannot flood; minimal interval%s allowed for user%s is %dms", sep, sep, least.Milliseconds())
	case h.Program < PingIputils20231222:
		p.Errorf("%s: cannot flood; minimal interval allowed for user is %dms", prog, least.Milliseconds())
	default:
		p.Errorf("%s: cannot flood, minimal interval for user must be >= 2 ms, use -i 0.002 (or higher)", prog)
	}
	return true
}

// iputilsLoss renders the share of lost packets, which older releases round
// down.
func iputilsLoss(program PingProgram, run *echoRun) string {
	if program <= PingIputils20071127 {
		return strconv.Itoa(int(run.loss()))
	}
	return strconv.FormatFloat(run.loss(), 'g', 6, 32)
}

// iputilsTime renders a round trip time with three significant digits or so,
// unless precise.
func iputilsTime(rtt time.Duration, precise bool) string {
	ms := milliseconds(rtt)
	switch {
	case precise || ms < 1:
		return fmt.Sprintf("%.3f", ms)
	case ms < 9.995:
		return fmt.Sprintf("%.2f", ms)
	case ms < 99.95:
		return fmt.Sprintf("%.1f", ms)
	default:
		return fmt.Sprintf("%.0f", ms)
	}
}
