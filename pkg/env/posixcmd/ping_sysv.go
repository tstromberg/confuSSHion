package posixcmd

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	solarisPingUsage = "usage: ping host [timeout]\n" +
		"usage: ping -s [-l | -U] [-abdDLnRrv] [-A addr_family] [-c traffic_class]\n" +
		"\t[-g gateway [-g gateway ...]] [-N nexthop] [-F flow_label] [-I interval]\n" +
		"\t[-i interface] [-P tos] [-p port] [-t ttl] host [data_size] [npackets]"
	unixWarePingUsage = "usage: ping host [timeout]\n" +
		"usage: ping -s [-drvRlfnq] [-i wait] [-p pattern] host [data_size [npackets]]"
)

// positionalFlags are the options of a ping whose operands are a host, a packet
// size, and a count.
type positionalFlags struct {
	operands   []string
	interval   time.Duration
	count      int64
	statistics bool // rather than only whether the host is alive
	numeric    bool
	quiet      bool
}

// sysVFlags parses the arguments of the ping of Solaris and UnixWare. status
// is that of a program that ends there, or -1.
func (h *Pinger) sysVFlags(p *shell.Proc) (f positionalFlags, status int) {
	f.interval = time.Second
	options, usage := "abA:c:dDF:G:g:I:i:LlnN:P:p:rRSsTt:UvX:x:Y0123", solarisPingUsage
	every := byte('I')
	if h.Program == PingUnixWare {
		options, usage, every = "sdrvRlfnqi:p:", unixWarePingUsage, 'i'
	}
	opts := getopt{options: options}
	status = opts.parse(p.Args[1:], func(opt byte, arg string) int {
		switch opt {
		case 's':
			f.statistics = true
		case 'n':
			f.numeric = true
		case 'q': // which only UnixWare has
			f.quiet = true
		case every:
			f.statistics = f.statistics || opt == 'I'
			n, err := strconv.ParseFloat(arg, 64)
			if err != nil || math.IsNaN(n) || n <= 0 || n >= math.MaxInt32 {
				p.Errorf("ping: bad interval: %s", arg)
				return 1
			}
			if n < 0.01 {
				p.Errorf("ping: interval too small: %f", n)
				return 1
			}
			f.interval = floatSeconds(n)
		default:
		}
		return -1
	}, func(opt byte, unknown bool) int {
		if unknown {
			p.Errorf("ping: illegal option -- %c", opt)
		} else {
			p.Errorf("ping: option requires an argument -- %c", opt)
		}
		p.Errorf("%s", usage)
		return 1
	})
	f.operands = opts.operands
	if status < 0 && len(f.operands) == 0 {
		p.Errorf("%s", usage)
		return f, 1
	}
	return f, status
}

// oldFlags is sysVFlags for the ping of 4.3BSD, ULTRIX, and OS/2.
func (h *Pinger) oldFlags(p *shell.Proc) (f positionalFlags, status int) {
	f = positionalFlags{interval: time.Second, statistics: h.Program != PingUltrix}
	flags := "drv"
	switch h.Program {
	case PingUltrix:
		flags = "ldrv"
	case PingOS2:
		flags = "?drvl"
	default:
	}
	status = -1
	if h.Program == PingOS2 {
		opts := getopt{options: flags + "c:"}
		status = opts.parse(p.Args[1:], func(opt byte, arg string) int {
			switch opt {
			case '?':
				return 1
			case 'c':
				f.count = max(atoi(arg), 0)
			default:
			}
			return -1
		}, func(byte, bool) int { return 1 })
		f.operands = opts.operands
	} else {
		f.operands = p.Args[1:]
		for len(f.operands) > 0 && strings.HasPrefix(f.operands[0], "-") {
			f.statistics = f.statistics || strings.ContainsAny(f.operands[0][1:], flags)
			f.operands = f.operands[1:]
		}
		f.statistics = f.statistics || len(f.operands) > 1
	}
	if status >= 0 || len(f.operands) == 0 {
		p.Printf("Usage:  ping [-%s] host [data size [npackets]]\n", flags)
		return f, 1
	}
	return f, -1
}

// positional is the ping whose operands are a host, a packet size, and a
// count: that of 4.3BSD, which ULTRIX and the Unix System V of Sun Microsystems
// and others have say no more than whether the host is alive, unless asked to.
func (h *Pinger) positional(ctx context.Context, proc *shell.Proc) int {
	parse := h.oldFlags
	if h.Program == PingSolaris || h.Program == PingUnixWare {
		parse = h.sysVFlags
	}
	flags, status := parse(proc)
	if status >= 0 {
		return status
	}
	operands := flags.operands
	dest, ok := h.lookup(ctx, proc, operands[0], '4')
	if !ok {
		if h.Program == PingSolaris || h.Program == PingUnixWare {
			proc.Errorf("ping: unknown host %s", operands[0])
		} else {
			proc.Printf("%s: unknown host %s\n", proc.Args[0], operands[0])
		}
		return 1
	}
	run := echoRun{proc: proc, dest: &dest, count: flags.count, interval: flags.interval, linger: 10 * time.Second}
	if !flags.statistics {
		return aliveOrNot(ctx, &run, operands[1:])
	}
	size, status := h.positionalCounts(proc, &run, operands[1:])
	if status >= 0 {
		return status
	}

	from := dest.addr.String()
	switch h.Program {
	case PingSolaris, PingUnixWare:
		if flags.numeric {
			proc.Printf("PING %s (%s): %d data bytes\n", dest.name, dest.addr, size)
			break
		}
		proc.Printf("PING %s: %d data bytes\n", dest.name, size)
		if name := hostName(h.hosts(proc), dest.addr); name != "" {
			from = name + " (" + from + ")"
		}
	case PingUltrix:
		shown := dest.name
		if !dest.numeric {
			shown += " (" + from + ")"
		}
		proc.Printf("PING %s: %d data bytes\n", shown, size)
	default:
		proc.Printf("PING %s: %d data bytes\n", dest.name, size)
	}
	// Solaris has had microseconds since version 10.
	precise, stamp := h.Program == PingSolaris, 8
	if precise {
		stamp = 16
	}
	if !flags.quiet {
		run.reply = func(seq int64, rtt time.Duration) string {
			s := fmt.Sprintf("%d bytes from %s: icmp_seq=%d. ", size+8, from, uint16(seq)) //nolint:gosec // it wraps
			switch {
			case size < stamp:
			case precise:
				s += fmt.Sprintf("time=%.3f ms", milliseconds(rtt))
			default:
				s += fmt.Sprintf("time=%d. ms", rtt.Milliseconds())
			}
			return s + "\n"
		}
	}
	if status := run.run(ctx); status >= 0 {
		return status
	}
	proc.Printf("\n----%s PING Statistics----\n%d packets transmitted, %d packets received, %d%% packet loss\n",
		dest.name, run.sent, run.received, int(run.loss()))
	if run.received > 0 && size >= stamp {
		took := run.times()
		if precise {
			proc.Printf("round-trip (ms)  min/avg/max/stddev = %.3f/%.3f/%.3f/%s\n", took.lowest, took.average, took.highest, solarisDeviation(&run))
		} else {
			proc.Printf("round-trip (ms)  min/avg/max = %d/%d/%d\n", int(took.lowest), int(took.average), int(took.highest))
		}
	}
	if run.received == 0 && precise {
		return 1
	}
	return 0
}

// solarisDeviation is the sample standard deviation, which one reply does not
// have.
func solarisDeviation(run *echoRun) string {
	n := float64(len(run.rtts))
	if n < 2 {
		return "-NaN"
	}
	return fmt.Sprintf("%.3f", run.times().deviation*math.Sqrt(n/(n-1)))
}

// aliveOrNot tells whether the host answers within the timeout that operands
// may give in seconds.
func aliveOrNot(ctx context.Context, run *echoRun, operands []string) int {
	run.count = 20
	if len(operands) > 0 {
		n, err := strconv.ParseInt(operands[0], 10, 32)
		if err != nil || n < 0 {
			run.proc.Errorf("ping: bad timeout: %s", operands[0])
			return 1
		}
		run.count = max(n, 1)
	}
	if run.dest.alive() {
		run.count = 1
	}
	run.linger = run.interval
	if status := run.run(ctx); status >= 0 {
		return status
	}
	switch {
	case run.received > 0:
		run.proc.Printf("%s is alive\n", run.dest.name)
		return 0
	case run.sent == run.count:
		run.proc.Printf("no answer from %s\n", run.dest.name)
	default: // interrupted
		return 128 + 2
	}
	return 1
}

// positionalCounts takes the packet size and the count from operands. It
// returns the size, and the status of a program that does not like them, or -1.
func (h *Pinger) positionalCounts(p *shell.Proc, run *echoRun, operands []string) (size, status int) {
	values, names := [2]int64{56, 0}, [2]string{"data size", "packet count"}
	strict := h.Program == PingSolaris || h.Program == PingUnixWare
	for i, arg := range operands[:min(len(operands), 2)] {
		values[i&1] = atoi(arg)
		n, err := strconv.ParseInt(arg, 0, 32)
		if strict && (err != nil || n < 0) {
			p.Errorf("ping: bad %s: %s", names[i&1], arg)
			return 0, 1
		}
	}
	largest := int64(4096)
	if strict {
		largest = math.MaxUint16 - 28
	}
	switch {
	case values[0] > largest:
		p.Errorf("ping: packet size too large")
		return 0, 1
	case values[0] < 0:
		p.Errorf("ping: invalid packet size")
		return 0, 1
	case strict && len(operands) > 1 && values[1] < 1:
		p.Errorf("ping: packet count %d out of range", values[1])
		return 0, 1
	default:
	}
	if len(operands) > 1 {
		run.count = max(values[1], 0)
	}
	return int(values[0]), -1
}
