package posixcmd

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	freeBSDPingUsage = "usage:\n" +
		"\tping [-4AaDdfHnoQqRrv] [-C pcp] [-c count] [-G sweepmaxsize]\n" +
		"\t    [-g sweepminsize] [-h sweepincrsize] [-i wait] [-l preload]\n" +
		"\t    [-M mask | time] [-m ttl] [-P policy] [-p pattern] [-S src_addr] \n" +
		"\t    [-s packetsize] [-t timeout] [-W waittime] [-z tos] IPv4-host\n" +
		"\tping [-4AaDdfHLnoQqRrv] [-C pcp] [-c count] [-I iface] [-i wait]\n" +
		"\t    [-l preload] [-M mask | time] [-m ttl] [-P policy] [-p pattern]\n" +
		"\t    [-S src_addr] [-s packetsize] [-T ttl] [-t timeout] [-W waittime]\n" +
		"\t    [-z tos] IPv4-mcast-group\n" +
		"\tping [-6AaDdfHnNoOquvyY] [-b bufsiz] [-C pcp] [-c count] [-e gateway]\n" +
		"\t    [-I interface] [-i wait] [-k addrtype] [-l preload] [-m hoplimit]\n" +
		"\t    [-p pattern] [-P policy] [-S sourceaddr] [-s packetsize] [-t timeout]\n" +
		"\t    [-W waittime] [-z tclass] [IPv6-hops ...] IPv6-host"
	dragonFlyPingUsage = "usage: ping [-AaDdfnoQqRrv] [-c count] [-G sweepmaxsize] [-g sweepminsize]\n" +
		"            [-h sweepincrsize] [-i wait] [-l preload] [-M mask | time] [-m ttl]\n" +
		"            [-p pattern] [-S src_addr] [-s packetsize] [-t timeout]\n" +
		"            [-W waittime] [-z tos] host\n" +
		"       ping [-AaDdfLnoQqRrv] [-c count] [-I iface] [-i wait] [-l preload]\n" +
		"            [-M mask | time] [-m ttl] [-p pattern] [-S src_addr]\n" +
		"            [-s packetsize] [-T ttl] [-t timeout] [-W waittime]\n" +
		"            [-z tos] mcast-group"
	macOSPingUsage = "usage: ping [-AaDdfnoQqRrv] [-c count] [-G sweepmaxsize]\n" +
		"            [-g sweepminsize] [-h sweepincrsize] [-i wait]\n" +
		"            [-l preload] [-M mask | time] [-m ttl] [-p pattern]\n" +
		"            [-S src_addr] [-s packetsize] [-t timeout][-W waittime]\n" +
		"            [-z tos] host\n" +
		"       ping [-AaDdfLnoQqRrv] [-c count] [-I iface] [-i wait]\n" +
		"            [-l preload] [-M mask | time] [-m ttl] [-p pattern] [-S src_addr]\n" +
		"            [-s packetsize] [-T ttl] [-t timeout] [-W waittime]\n" +
		"            [-z tos] mcast-group\n" +
		"Apple specific options (to be specified before mcast-group or host like all options)\n" +
		"            -b boundif           # bind the socket to the interface\n" +
		"            -k traffic_class     # set traffic class socket option\n" +
		"            -K net_service_type  # set traffic class socket options\n" +
		"            --apple-connect      # call connect(2) in the socket\n" +
		"            --apple-time         # display current time\n" +
		"            --apple-print-id     # display echo ID\n" +
		"            --apple-print-req    # display echo request"
	openBSDPingUsage = "usage: ping [-DdEefgHLnqRv] [-c count] [-I sourceaddr] [-i interval]\n" +
		"\t[-l preload] [-p pattern] [-s packetsize] [-T toskeyword]\n" +
		"\t[-t ttl] [-V rtable] [-w maxwait] host"
	netBSDPingUsage = "usage: \n" +
		"ping [-aCDdfLnoPQqRrv] [-c count] [-g gateway] [-h host] [-I addr] [-i interval]\n" +
		"     [-l preload] [-p pattern] [-s size] [-T ttl] [-t tos] [-w maxwait] \n" +
		"     [-E policy] host"
	irixPingUsage = "usage: \n" +
		"ping [-dDfLnoPqQrRv] [-c count] [-g gateway] [-h host] [-I addr] [-i interval]\n" +
		"     [-l preload] [-p pattern] [-s size] [-t tos] [-T ttl] [-w maxwait] host"
	renoPingUsage = "usage: ping [-Rdfnqrv] [-c count] [-i wait] [-l preload]\n" +
		"\t[-p pattern] [-s packetsize] host"
	aixPingUsage = "Usage: ping [-dDFnqrRv] [-a addr_family] [-c count] [-w timeout] [-f | -i wait]\n" +
		"            [-l preload] [-p pattern] [-s packetsize] [-S hostname/IP addr]\n" +
		"            [-L] [-I a.b.c.d.] [-o interface] [-T ttl] host [packetsize] [count]"
	inetutilsTryHelp = "Try 'ping --help' or 'ping --usage' for more information."
)

// bsdPing tells how the ping programs that come from BSD differ.
type bsdPing struct {
	options string
	usage   string
	unknown string        // the format for an unknown option
	status  int           // after the usage
	silent  int           // if nothing answers
	least   time.Duration // that a user other than root may have as interval

	// wait is the option for how long to wait for the last reply, in units
	// of unit, and limit that for the whole run, in seconds.
	unit        time.Duration
	wait, limit byte
}

const (
	illegalOption = "ping: illegal option -- %c"
	unknownOption = "ping: unknown option -- %c"
	gnuOption     = "ping: invalid option -- '%c'"
)

//nolint:exhaustive // these only
var bsdPings = map[PingProgram]bsdPing{
	PingFreeBSD: {
		options: "46AaC:c:DdfG:g:Hh:I:i:Ll:M:m:nop:QqRrS:s:T:t:vW:z:P:", usage: freeBSDPingUsage, status: 1, silent: 2,
		unknown: illegalOption, least: time.Second, wait: 'W', limit: 't', unit: time.Millisecond,
	},
	PingDragonFly: {
		options: "Aac:DdfG:g:h:I:i:Ll:M:m:nop:QqRrS:s:T:t:vW:z:", usage: dragonFlyPingUsage, status: exUsage, silent: 2,
		unknown: illegalOption, least: 2 * time.Millisecond, wait: 'W', limit: 't', unit: time.Millisecond,
	},
	PingHaiku: {
		options: "46AaC:c:DdfG:g:Hh:I:i:Ll:M:m:nop:QqRrS:s:T:t:vW:z:", usage: strings.NewReplacer(" [-P policy]", "").Replace(freeBSDPingUsage),
		status: exUsage, silent: 2, unknown: gnuOption, least: time.Second, wait: 'W', limit: 't', unit: time.Millisecond,
	},
	PingMacOS: {
		options: "AaDdfnoQqRrvLc:G:g:h:i:l:M:m:p:S:s:t:W:z:I:T:b:k:K:", usage: macOSPingUsage, status: exUsage, silent: 2,
		unknown: "ping: invalid option -- %c", least: 100 * time.Millisecond, wait: 'W', limit: 't', unit: time.Millisecond,
	},
	PingOpenBSD: {
		options: "DEI:LRS:c:defgHi:l:np:qs:T:t:V:vw:", usage: openBSDPingUsage, status: 1, silent: 1,
		unknown: unknownOption, least: time.Second, wait: 'w', unit: time.Second,
	},
	PingNetBSD: {
		options: "ac:CdDfg:h:i:I:l:Lnop:PqQrRs:t:T:vw:E:", usage: netBSDPingUsage, status: 1, silent: 2,
		unknown: unknownOption, least: time.Second, limit: 'w',
	},
	PingIRIX: {
		options: "c:dDfg:h:i:I:l:Lnop:PqQrRs:t:T:vw:", usage: irixPingUsage, status: 1, silent: 2,
		unknown: illegalOption, least: time.Second, limit: 'w',
	},
	PingReno:     {options: "Rc:dfh:i:l:np:qrs:v", usage: renoPingUsage, status: 1, unknown: illegalOption},
	PingRhapsody: {options: "Rc:dfh:i:l:np:qrs:v", usage: renoPingUsage, status: 1, unknown: illegalOption},
	PingAIX: {
		options: "a:c:dDE:fFI:i:Ll:M:no:P:p:qrRS:s:T:uvw:", usage: aixPingUsage, status: 1, silent: 1,
		unknown: "ping: Not a recognized flag: %c", wait: 'w', unit: time.Second,
	},
	PingInetutils: {
		options: "t:c:di:nrT:vw:W:fl:p:qRs:V", usage: "ping: missing host operand\n" + inetutilsTryHelp, status: exUsage, silent: 1,
		unknown: gnuOption, least: 200 * time.Millisecond, wait: 'W', limit: 'w', unit: time.Second,
	},
}

// An optionError is what a program says of an option, and how it exits then.
type optionError struct {
	text   string
	status int
}

func (e *optionError) Error() string { return e.text }

// bsdNumber parses the argument of opt, one of c, i, s, t, w, and W.
func bsdNumber(program PingProgram, opt byte, arg string) (float64, error) {
	n, err := strconv.ParseFloat(arg, 64) //nolint:varnamelen // what it returns
	bad := err != nil || math.IsNaN(n) || n < 0
	whole := !bad && n == math.Trunc(n)
	fail := func(status int, format string, a ...any) (float64, error) {
		return 0, &optionError{fmt.Sprintf(format, a...), status}
	}
	switch program {
	case PingFreeBSD, PingDragonFly, PingHaiku, PingMacOS:
		switch {
		case opt == 'c' && (!whole || n == 0):
			return fail(exUsage, "invalid count of packets to transmit: `%s'", arg)
		case opt == 'W' && program == PingDragonFly && (bad || n == 0):
			return fail(exUsage, "invalid wait timeout: `%s'", arg)
		case (opt == 'i' || opt == 'W') && (bad || n == 0):
			return fail(exUsage, "invalid timing interval: `%s'", arg)
		case opt == 's' && !whole:
			return fail(exUsage, "invalid packet size: `%s'", arg)
		case opt == 't' && (!whole || n == 0):
			return fail(exUsage, "invalid timeout: `%s'", arg)
		default:
		}
	case PingOpenBSD:
		why := "invalid"
		switch {
		case bad && err == nil:
			why = "too small"
		case !bad && opt == 's' && n > math.MaxUint16-28:
			why, bad = "too large", true
		default:
		}
		what := map[byte]string{'c': "number of packets to transmit", 's': "packet size", 'w': "maxwait value"}[opt]
		switch {
		case opt == 'i' && bad:
			return fail(1, "interval is invalid: %s", arg)
		case opt == 'i' && n < 1e-6:
			return fail(1, "interval is too small: %s", arg)
		case opt == 'w' && whole && n == 0:
			return fail(1, "%s is too small: %s", what, arg)
		case opt != 'i' && (bad || !whole):
			return fail(1, "%s is %s: %s", what, why, arg)
		default:
		}
	case PingNetBSD, PingIRIX:
		switch {
		case opt == 'c' && (!whole || n == 0):
			return fail(1, "Bad/invalid number of packets: %s", arg)
		case opt == 'i' && (bad || n == 0):
			return fail(1, "Bad/invalid interval: %s", arg)
		case opt == 's' && !whole:
			return fail(1, "Bad/invalid packet size: %s", arg)
		case opt == 's' && n > math.MaxUint16-28:
			return fail(1, "packet size is too large")
		case opt == 'w' && (bad || n == 0):
			return fail(1, "Bad/invalid maxwait time: %s", arg)
		default:
		}
	case PingInetutils:
		number := strings.TrimLeft(arg, "0123456789")
		if opt == 'i' {
			number = strings.TrimLeft(number, ".0123456789")
		}
		switch {
		case number != "" || arg == "":
			return fail(1, "invalid value (`%s' near `%s')", arg, number)
		case (opt == 'w' || opt == 'W') && n == 0:
			return fail(1, "option value too small: %s", arg)
		case opt == 's' && n > math.MaxUint16-60-76:
			return fail(1, "option value too big: %s", arg)
		default:
		}
	default: // those that use atoi(3)
		n = float64(atoi(arg))
		switch {
		case opt == 'c' && n <= 0:
			return fail(1, "bad number of packets to transmit.")
		case opt == 'i' && n <= 0:
			return fail(1, "bad timing interval.")
		case opt == 's' && n > math.MaxUint16-60-76:
			return fail(1, "packet size too large.")
		case opt == 's' && n <= 0:
			return fail(1, "illegal packet size.")
		default:
		}
	}
	return n, nil
}

// inetutilsLong has the long options of GNU ping that do something here.
var inetutilsLong = map[string]string{
	"--count": "-c", "--interval": "-i", "--size": "-s", "--timeout": "-w", "--linger": "-W", "--pattern": "-p",
	"--preload": "-l", "--tos": "-T", "--type": "-t",
	"--quiet": "-q", "--numeric": "-n", "--flood": "-f", "--verbose": "-v", "--debug": "-d", "--version": "-V",
}

// bsd is ping as it has come down from 4.3BSD.
func (h *Pinger) bsd(ctx context.Context, proc *shell.Proc) int {
	traits := bsdPings[h.Program]
	root := proc.Sh.FS.Superuser()
	values := map[byte]float64{'s': 56, 'i': 1}
	set := map[byte]bool{}
	usage := func() int {
		proc.Errorf("%s", traits.usage)
		return traits.status
	}
	args := append([]string(nil), proc.Args[1:]...)
	if h.Program == PingInetutils {
		for i, arg := range args {
			name, value, _ := strings.Cut(arg, "=")
			if short := inetutilsLong[name]; short != "" {
				args[i] = short + value
			}
		}
	}
	opts := getopt{options: traits.options, permute: h.Program == PingInetutils || h.Program == PingHaiku}
	status := opts.parse(args, func(opt byte, arg string) int {
		set[opt] = true
		switch {
		case opt == 'f' && !root && h.Program <= PingMacOS:
			proc.Errorf("ping: -f flag: Operation not permitted")
			return exNoPerm
		case opt == 'V' && h.Program == PingInetutils:
			proc.Printf("ping (GNU inetutils) 2.5\n" +
				"Copyright (C) 2023 Free Software Foundation, Inc.\n" +
				"License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n" +
				"This is free software: you are free to change and redistribute it.\n" +
				"There is NO WARRANTY, to the extent permitted by law.\n\n" +
				"Written by Sergey Poznyakoff.\n")
			return 0
		case opt == 'c' || opt == 'i' || opt == 's' || opt == traits.wait || opt == traits.limit:
			n, err := bsdNumber(h.Program, opt, arg)
			if bad := (*optionError)(nil); errors.As(err, &bad) {
				proc.Errorf("ping: %s", bad.text)
				return bad.status
			}
			values[opt] = n
		default:
		}
		return -1
	}, func(opt byte, unknown bool) int {
		switch {
		case unknown:
			proc.Errorf(traits.unknown, opt)
		case h.Program == PingFreeBSD:
		case traits.unknown == gnuOption:
			proc.Errorf("ping: option requires an argument -- '%c'", opt)
		case h.Program == PingAIX:
			proc.Errorf("ping: Option requires an argument: %c", opt)
		default:
			proc.Errorf("ping: option requires an argument -- %c", opt)
		}
		if h.Program == PingInetutils {
			proc.Errorf("%s", inetutilsTryHelp)
			return exUsage
		}
		return usage()
	})
	if status >= 0 {
		return status
	}
	operands := opts.operands
	if h.Program == PingAIX { // host [packetsize] [count]
		for i, opt := range []byte{'s', 'c'} {
			if len(operands) > 1 && i < len(operands)-1 {
				values[opt] = float64(max(atoi(operands[i+1]), 0))
			}
		}
		operands = operands[:min(len(operands), 1)]
	}
	if len(operands) != 1 && (len(operands) == 0 || h.Program != PingInetutils) {
		return usage()
	}
	interval := floatSeconds(values['i'])
	size := int(values['s'])
	if status := h.bsdRefuse(proc, traits.least, interval, size, set['f']); status >= 0 {
		return status
	}

	target := operands[0]
	family := byte('4')
	if h.Program == PingFreeBSD || h.Program == PingOpenBSD {
		v6 := strings.Contains(target, ":") || set['6'] && h.Program == PingFreeBSD || strings.HasSuffix(proc.Args[0], "6")
		if v6 {
			family = '6'
		}
	}
	dest, ok := h.lookup(ctx, proc, target, family)
	if !ok {
		return h.bsdUnknown(proc, target)
	}
	run := echoRun{
		proc: proc, dest: &dest, count: int64(min(values['c'], math.MaxInt64/2)), interval: interval,
		linger: 10 * time.Second, deadline: floatSeconds(values[traits.limit]),
	}
	if traits.wait != 0 && set[traits.wait] {
		run.linger = time.Duration(min(values[traits.wait]*float64(traits.unit), math.MaxInt64/2))
	}
	switch h.Program {
	case PingNetBSD, PingIRIX:
		run.linger = 10 * interval
	case PingReno, PingRhapsody, PingAIX:
	default: // which notice that they are done when the next one would be due
		run.linger += interval
	}
	if set['f'] && !set['i'] {
		run.interval = floodInterval
		if dest.alive() {
			run.interval = dest.rtt + 15*time.Microsecond
		}
	}
	if set['o'] && dest.alive() {
		run.count = 1
	}
	h.bsdOutput(proc, &run, size, set)
	if status := run.run(ctx); status >= 0 {
		return status
	}
	return h.bsdStatistics(proc, &run, size, traits.silent)
}

// bsdRefuse returns the status of a ping that does not do what it was asked
// to, or -1.
func (h *Pinger) bsdRefuse(p *shell.Proc, least, interval time.Duration, size int, flood bool) int {
	root := p.Sh.FS.Superuser()
	refused, status := "", 1
	largest := math.MaxUint16 - 28
	if h.Program == PingDragonFly {
		largest = math.MaxUint16 - 68
	}
	switch {
	case !root && h.Program == PingFreeBSD && size > 56:
		refused, status = fmt.Sprintf("packet size too large: %d > 56: Operation not permitted", size), exNoPerm
	case h.Program <= PingMacOS && size > largest:
		refused, status = fmt.Sprintf("packet size too large: %d > %d", size, largest), exUsage
	case root:
	case interval < least && h.Program <= PingMacOS:
		refused, status = "-i interval too short: Operation not permitted", exNoPerm
	case interval < least && h.Program == PingOpenBSD:
		refused = "only root may use an interval smaller than one second"
	case interval < least && h.Program == PingInetutils:
		refused = "option value too small: " + strconv.FormatFloat(interval.Seconds(), 'g', -1, 64)
	case interval < least:
		refused = "Must be superuser to use < 1 sec ping interval"
	case !flood:
	case h.Program == PingOpenBSD:
		refused = "Operation not permitted"
	case h.Program == PingNetBSD || h.Program == PingIRIX:
		refused = "Must be superuser to use -f"
	case h.Program == PingReno:
		refused = "you must be root to use the -f option."
	default:
		refused = "Operation not permitted"
	}
	if refused == "" {
		return -1
	}
	p.Errorf("ping: %s", refused)
	return status
}

// bsdUnknown says that there is no such host as target.
func (h *Pinger) bsdUnknown(p *shell.Proc, target string) int {
	switch h.Program {
	case PingFreeBSD:
		p.Errorf("ping: cannot resolve %s: Name does not resolve", target)
		return exNoHost
	case PingDragonFly, PingHaiku, PingMacOS:
		p.Errorf("ping: cannot resolve %s: Unknown host", target)
		return exNoHost
	case PingOpenBSD:
		p.Errorf("ping: no address associated with name")
	case PingNetBSD, PingIRIX:
		p.Errorf(`ping: Cannot resolve "%s" (Unknown host)`, target)
	case PingAIX:
		p.Errorf("0821-062 ping: host name %s NOT FOUND", target)
	case PingInetutils:
		p.Errorf("ping: unknown host")
	default:
		p.Errorf("ping: unknown host %s", target)
	}
	return 1
}

// bsdOutput prints the first line, and sets what run prints after that.
func (h *Pinger) bsdOutput(p *shell.Proc, run *echoRun, size int, set map[byte]bool) {
	dest := run.dest
	timing := size >= 8
	v6 := dest.addr.Is6()
	reply := fmt.Sprintf("%d bytes from %s: icmp_seq=%%d ttl=%d", size+8, dest.addr, dest.ttl)
	switch {
	case v6 && h.Program == PingFreeBSD:
		if !set['s'] {
			size = 8
		}
		p.Printf("PING(%d=40+8+%d bytes) %s --> %s\n", size+48, size, dest.addr, dest.addr)
		reply = fmt.Sprintf("%d bytes from %s, icmp_seq=%%d hlim=%d", size+8, dest.addr, dest.ttl)
	case v6:
		p.Printf("PING %s (%s): %d data bytes\n", dest.name, dest.addr, size)
		reply = strings.Replace(reply, " ttl=", " hlim=", 1)
	case h.Program == PingAIX:
		p.Printf("PING %s: (%s): %d data bytes\n", dest.name, dest.addr, size)
	case h.Program == PingNetBSD && !set['n']:
		if name := hostName(h.hosts(p), dest.addr); name != "" {
			reply = strings.Replace(reply, dest.addr.String(), name+" ("+dest.addr.String()+")", 1)
		}
		fallthrough
	default:
		p.Printf("PING %s (%s): %d data bytes\n", dest.name, dest.addr, size)
	}
	switch {
	case set['q'] || set['Q'] && (h.Program == PingNetBSD || h.Program == PingIRIX):
	case set['f']:
		run.reply = func(int64, time.Duration) string { return ".\b" }
		run.lost = func(int64) string { return "." }
	default:
		run.reply = func(seq int64, rtt time.Duration) string {
			s := fmt.Sprintf(reply, uint16(seq)) //nolint:gosec // it wraps
			if !timing {
				return s + "\n"
			}
			return s + " time=" + h.bsdTime(milliseconds(rtt), set['F']) + " ms\n"
		}
		if h.Program == PingMacOS {
			run.lost = func(seq int64) string { return fmt.Sprintf("Request timeout for icmp_seq %d\n", seq) }
		}
	}
}

// bsdTime renders a time in milliseconds, which the oldest programs have as a
// whole number, as has AIX unless precise.
func (h *Pinger) bsdTime(ms float64, precise bool) string {
	switch {
	case h.Program == PingReno || h.Program == PingAIX && !precise:
		return strconv.Itoa(int(ms))
	case h.Program == PingRhapsody:
		return strconv.FormatFloat(math.Round(ms*1000)/1000, 'g', 6, 64)
	default:
		return fmt.Sprintf("%.3f", ms)
	}
}

// bsdStatistics prints how run went, and returns the status for that, silent
// if nothing came back.
func (h *Pinger) bsdStatistics(p *shell.Proc, run *echoRun, size, silent int) int {
	loss := fmt.Sprintf("%.1f", run.loss())
	switch h.Program {
	case PingNetBSD, PingIRIX:
		p.Printf("\n----%s PING Statistics----\n", run.dest.name)
	case PingInetutils:
		p.Printf("--- %s ping statistics ---\n", run.dest.name)
		loss = strconv.Itoa(int(run.loss()))
	case PingReno, PingRhapsody, PingAIX:
		loss = strconv.Itoa(int(run.loss()))
		fallthrough
	default:
		p.Printf("\n--- %s ping statistics ---\n", run.dest.name)
	}
	p.Printf("%d packets transmitted, %d packets received, %s%% packet loss\n", run.sent, run.received, loss)
	if run.received == 0 {
		return silent
	}
	if size < 8 {
		return 0
	}
	took := run.times()
	switch h.Program {
	case PingReno, PingRhapsody, PingAIX:
		p.Printf("round-trip min/avg/max = %s/%s/%s ms\n",
			h.bsdTime(took.lowest, false), h.bsdTime(took.average, false), h.bsdTime(took.highest, false))
	case PingIRIX:
		p.Printf("round-trip min/avg/max = %.3f/%.3f/%.3f ms\n", took.lowest, took.average, took.highest)
	case PingOpenBSD:
		p.Printf("round-trip min/avg/max/std-dev = %.3f/%.3f/%.3f/%.3f ms\n", took.lowest, took.average, took.highest, took.deviation)
	default:
		p.Printf("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n", took.lowest, took.average, took.highest, took.deviation)
	}
	return 0
}
