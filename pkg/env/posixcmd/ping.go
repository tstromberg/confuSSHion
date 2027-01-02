package posixcmd

import (
	"context"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// PingProgram is one of the implementations of ping(8). They differ in their
// options, their output, and how long they wait.
type PingProgram int

// Linux systems have the iputils, whose releases are named for their date.
const (
	PingIputils20071127 PingProgram = iota // Red Star OS 3.0
	PingIputils20180629                    // Debian 10
	PingIputils20210202                    // RHEL 9
	PingIputils20221126                    // openSUSE Leap 15.6
	PingIputils20231222                    // openEuler 24.03
	PingIputils20240117                    // Ubuntu 24.04
	PingIputils20240905                    // Debian 13, Fedora 42
	PingIputils20250605
	PingFreeBSD   // since 13.0, which merged ping6(8) into it
	PingDragonFly // as FreeBSD had it before
	PingHaiku
	PingMacOS
	PingOpenBSD
	PingNetBSD
	PingIRIX
	PingReno     // 4.3BSD-Reno, which UNICOS follows
	PingRhapsody // 4.4BSD
	PingAIX
	PingInetutils // GNU, as on the Hurd
	PingBusyBox   // see NewBusyBoxPingCommand
	PingSolaris
	PingUnixWare
	PingUltrix
	PingNeXTSTEP // 4.3BSD
	PingOS2      // and the TCP/IP of IBM OS/2
)

// Statuses from sysexits.h.
const (
	exUsage  = 64
	exNoHost = 68
	exNoPerm = 77
)

const (
	// pingUnseen is how many echoes are printed when nobody waits for them,
	// as those of a year would not fit.
	pingUnseen = 1000
	// pingPrinted bounds what one ping prints, as a flood has no end.
	pingPrinted = 64 << 20
	// pingBurst is how much of a flood is sent at a time.
	pingBurst = 5 * time.Millisecond
	// floodInterval is how long a flood waits for a reply that does not come.
	floodInterval = 10 * time.Millisecond
	// statusBrokenPipe and statusTerminated are those of a program ended by
	// SIGPIPE and SIGTERM.
	statusBrokenPipe = 128 + 13
	statusTerminated = 128 + 15
)

// A Pinger is ping on a host, which answers itself, as do its router and its
// neighbours. The Internet is behind a firewall that drops ICMP.
type Pinger struct {
	IPv4, Gateway string
	HostsFile     string   // if it is not /etc/hosts
	Neighbours    []string // addresses
	Program       PingProgram
}

// NewPingCommand returns the ping(8) program of a host.
func NewPingCommand(hostIPv4, gatewayIPv4 string, program PingProgram) shell.Command {
	return (&Pinger{IPv4: hostIPv4, Gateway: gatewayIPv4, Program: program}).Run
}

// Run is the program.
func (h *Pinger) Run(ctx context.Context, p *shell.Proc) int {
	switch {
	case h.Program <= PingIputils20250605:
		return h.iputils(ctx, p)
	case h.Program >= PingSolaris:
		return h.positional(ctx, p)
	default:
		return h.bsd(ctx, p)
	}
}

// hosts returns the entries of the hosts file.
func (h *Pinger) hosts(p *shell.Proc) []hostEntry {
	if h.HostsFile != "" {
		return hostsIn(p, h.HostsFile)
	}
	return etcHosts(p)
}

// pingDest is a host to ping.
type pingDest struct {
	addr    netip.Addr
	name    string // in full, or the address as given
	rtt     time.Duration
	ttl     int
	numeric bool // whether it was given by address
}

// alive reports whether the host answers.
func (d *pingDest) alive() bool { return d.rtt > 0 }

// lookup finds target, a name or an address. family is '4', '6', or 0 for
// either.
func (h *Pinger) lookup(ctx context.Context, p *shell.Proc, target string, family byte) (d pingDest, ok bool) {
	d = pingDest{name: target, numeric: true}
	addr, isAddr := atonIPv4(target)
	if !isAddr {
		var err error
		if addr, err = netip.ParseAddr(target); err == nil {
			isAddr = true
		}
	}
	if !isAddr {
		d.numeric = false
		hosts := h.hosts(p)
		found := hostsFor(ctx, p, hosts, "ahosts", target)
		if len(found) == 0 && target == "localhost" {
			found = []hostEntry{{ip: "127.0.0.1", names: []string{target}}}
		}
		var addrs []netip.Addr
		for _, e := range found {
			if a, err := netip.ParseAddr(e.ip); err == nil {
				addrs = append(addrs, a)
			}
		}
		// The host has no route to the IPv6 Internet, so that only the
		// loopback address comes before IPv4 ones.
		i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return family != '4' && a.Is6() && a.IsLoopback() })
		if i < 0 {
			i = slices.IndexFunc(addrs, func(a netip.Addr) bool { return family != '6' && a.Is4() })
		}
		if i < 0 {
			i = slices.IndexFunc(addrs, func(a netip.Addr) bool { return family != '4' && a.Is6() })
		}
		if i < 0 {
			return d, false
		}
		addr = addrs[i]
		if name := hostName(hosts, addr); name != "" {
			d.name = name
		}
	}
	d.addr = addr
	if family != 0 && addr.Is4() != (family == '4') {
		return d, false
	}
	d.ttl = 64
	switch {
	case addr.IsLoopback() || addr.IsUnspecified() || addr.String() == h.IPv4:
		if addr.IsUnspecified() && addr.Is4() {
			d.addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		d.rtt = h.loopbackTime()
		switch h.Program { // of the replies these send
		case PingOpenBSD, PingNetBSD, PingIRIX, PingReno, PingRhapsody, PingAIX, PingInetutils:
			d.ttl = 255
		case PingHaiku:
			d.ttl = 254
		default:
		}
	case addr.String() == h.Gateway || slices.Contains(h.Neighbours, addr.String()):
		d.rtt = h.loopbackTime() + 350*time.Microsecond
	default:
	}
	return d, true
}

// loopbackTime is how long an echo takes to come back on the host itself.
func (h *Pinger) loopbackTime() time.Duration {
	switch h.Program {
	case PingNetBSD: // on a VAX
		return 2100 * time.Microsecond
	case PingIRIX, PingRhapsody, PingNeXTSTEP, PingUltrix, PingUnixWare:
		return 190 * time.Microsecond
	case PingInetutils, PingHaiku:
		return 90 * time.Microsecond
	default:
		return 42 * time.Microsecond
	}
}

// hostName returns the name /etc/hosts gives addr, or "".
func hostName(hosts []hostEntry, addr netip.Addr) string {
	for _, e := range hosts {
		if e.ip == addr.String() && len(e.names) > 0 {
			return e.names[0]
		}
	}
	return ""
}

// atonIPv4 parses an address as inet_aton(3) does, such as 127.1 or
// 0x7f000001.
func atonIPv4(s string) (addr netip.Addr, ok bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return addr, false
	}
	var ip uint64
	for i, part := range parts {
		if low := strings.ToLower(part); strings.Contains(part, "_") || strings.HasPrefix(low, "0b") || strings.HasPrefix(low, "0o") {
			return addr, false // which only Go takes for numbers
		}
		limit, shift := uint64(math.MaxUint8), 8*(3-i)
		if i == len(parts)-1 {
			limit, shift = math.MaxUint32>>(8*i), 0
		}
		n, err := strconv.ParseUint(part, 0, 32)
		if err != nil || n > limit {
			return addr, false
		}
		ip |= n << shift
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

// A getopt parses arguments as getopt(3) does.
type getopt struct {
	options  string // as for getopt(3)
	operands []string
	permute  bool // as GNU does, whose options may come after operands
}

// parse calls each for every option, in order, up to the first that it returns
// a status for. bad is called for an unknown option, or one that lacks its
// argument. It returns that status, or -1.
func (g *getopt) parse(args []string, each func(opt byte, arg string) int, bad func(opt byte, unknown bool) int) int {
	for len(args) > 0 {
		arg := args[0]
		if arg == "--" {
			args = args[1:]
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			if !g.permute {
				break
			}
			g.operands, args = append(g.operands, arg), args[1:]
			continue
		}
		args = args[1:]
		for i := 1; i < len(arg); i++ {
			at := strings.IndexByte(g.options, arg[i])
			if at < 0 || arg[i] == ':' {
				return bad(arg[i], true)
			}
			value, takes := "", strings.HasPrefix(g.options[at+1:], ":")
			if takes {
				value = arg[i+1:]
				if value == "" {
					if len(args) == 0 {
						return bad(arg[i], false)
					}
					value, args = args[0], args[1:]
				}
			}
			if status := each(arg[i], value); status >= 0 {
				return status
			}
			if takes {
				break
			}
		}
	}
	g.operands = append(g.operands, args...)
	return -1
}

// An echoRun sends echo requests and prints what comes back.
type echoRun struct {
	proc *shell.Proc
	dest *pingDest
	// reply returns what to print for a reply, and lost for none before the
	// next request. Either may be nil.
	reply func(seq int64, rtt time.Duration) string
	lost  func(seq int64) string
	// complaint is what sending fails with, if it does.
	complaint string
	rtts      []time.Duration // of the first replies

	count    int64         // how many to send, or 0 for no end
	interval time.Duration // between them
	linger   time.Duration // for a reply to the last one
	deadline time.Duration // for all of it, or 0
	drift    time.Duration // by how much an interval may be longer

	// How it went, besides rtts.
	sent, received int64
	elapsed        time.Duration // up to the last request
	printed        int
	lowest         time.Duration
	highest        time.Duration
	// repliesCount has count be that of the replies to wait for.
	repliesCount bool
}

// print prints s, unless the pipe it goes to is closed, which ends the
// program.
func (r *echoRun) print(s string) bool {
	if s == "" || r.printed >= pingPrinted {
		return true
	}
	if r.proc.StdoutClosed() {
		return false
	}
	r.printed += len(s)
	r.proc.Printf("%s", s)
	return true
}

// run returns -1 once the program gets to print its statistics, be it because
// it is done or because the user presses Ctrl-C, or else the status of a
// program that a signal ended.
func (r *echoRun) run(ctx context.Context) int {
	ctx, stop := r.proc.Interruptible(ctx)
	open := r.exchange(ctx)
	terminated := ctx.Err() != nil
	switch interrupted := stop(); {
	case !open:
		return statusBrokenPipe
	case terminated && !interrupted:
		return statusTerminated
	default:
		return -1
	}
}

// exchange reports whether standard output stayed open.
func (r *echoRun) exchange(ctx context.Context) bool {
	var now, slept time.Duration
	// wait reports whether the program goes on after d.
	wait := func(d time.Duration) bool {
		if r.deadline > 0 {
			d = min(d, r.deadline-now)
		}
		now += min(d, clock.Forever-now)
		if now-slept >= pingBurst {
			r.proc.Wait(ctx, now-slept)
			slept = now
		}
		return ctx.Err() == nil && (r.deadline == 0 || now < r.deadline)
	}
	done := func() bool {
		if r.repliesCount {
			return r.count > 0 && r.received == r.count
		}
		return r.sent == r.count
	}
	for alone := 0; ; {
		r.sent++
		r.elapsed = now
		if r.complaint != "" && r.sent <= pingUnseen {
			r.proc.Errorf("%s", r.complaint)
		}
		if r.dest.alive() {
			rtt := r.roundTrip()
			r.received++
			if r.reply != nil && !r.print(r.reply(r.sent-1, rtt)) {
				return false
			}
		}
		if done() {
			break
		}
		if clock.Skips(ctx) {
			alone++
			if alone == pingUnseen {
				return r.skip(ctx, now)
			}
		}
		next := r.interval
		if r.drift > 0 {
			next += rand.N(r.drift) //nolint:gosec // not a secret
		}
		if !wait(next) {
			return true
		}
		if !r.dest.alive() && r.lost != nil && !r.print(r.lost(r.sent-1)) {
			return false
		}
	}
	if !r.dest.alive() {
		wait(r.linger)
	}
	r.proc.Wait(ctx, now-slept)
	return true
}

// skip passes what is left of a run that nobody waits for. It reports whether
// that comes to an end.
func (r *echoRun) skip(ctx context.Context, now time.Duration) bool {
	left := int64(math.MaxInt64)
	if r.count > 0 && (!r.repliesCount || r.dest.alive()) {
		left = r.count - r.sent
	}
	pace := max(r.interval, time.Microsecond)
	if r.deadline > 0 {
		left = min(left, int64((r.deadline-now)/pace))
	}
	if left > int64(clock.Forever/pace) {
		r.proc.Wait(ctx, clock.Forever)
		return false
	}
	r.sent += left
	if r.dest.alive() {
		r.received += left
	}
	r.elapsed += time.Duration(left) * pace
	r.proc.Wait(ctx, time.Duration(left)*pace)
	return true
}

// roundTrip makes up how long an echo took, which varies, the first one taking
// longer as nothing is cached yet.
func (r *echoRun) roundTrip() time.Duration {
	f := 0.75 + 0.5*rand.Float64() //nolint:gosec // not a secret
	switch {
	case r.received == 0:
		f += 0.3
	case rand.IntN(40) == 0: //nolint:gosec // not a secret
		f *= 2
	default:
	}
	rtt := time.Duration(f * float64(r.dest.rtt)).Truncate(time.Microsecond)
	if r.received == 0 || rtt < r.lowest {
		r.lowest = rtt
	}
	r.highest = max(r.highest, rtt)
	if len(r.rtts) < pingUnseen {
		r.rtts = append(r.rtts, rtt)
	}
	return rtt
}

// pingTimes are the minimum, average, and maximum round trip time in
// milliseconds, and the standard deviation.
type pingTimes struct{ lowest, average, highest, deviation float64 }

func (r *echoRun) times() pingTimes {
	var sum, squares float64
	for _, rtt := range r.rtts {
		ms := milliseconds(rtt)
		sum += ms
		squares += ms * ms
	}
	n := float64(max(len(r.rtts), 1))
	average := sum / n
	return pingTimes{milliseconds(r.lowest), average, milliseconds(r.highest), math.Sqrt(max(squares/n-average*average, 0))}
}

// loss returns the percentage of requests that were not answered.
func (r *echoRun) loss() float64 {
	return float64(r.sent-r.received) * 100 / float64(max(r.sent, 1))
}

func milliseconds(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// floatSeconds converts s, which may be more than a Duration can have.
func floatSeconds(s float64) time.Duration {
	if s >= clock.Forever.Seconds() {
		return clock.Forever
	}
	return time.Duration(s * float64(time.Second))
}
