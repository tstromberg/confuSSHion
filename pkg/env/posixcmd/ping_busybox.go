package posixcmd

import (
	"context"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	busyBoxPingHelp = "Usage: ping [OPTIONS] HOST\n\nSend ICMP ECHO_REQUESTs to HOST\n\n" +
		"\t-4,-6\t\tForce IP or IPv6 name resolution\n" +
		"\t-c CNT\t\tSend only CNT pings\n" +
		"\t-s SIZE\t\tSend SIZE data bytes in packets (default 56)\n" +
		"\t-i SECS\t\tInterval\n" +
		"\t-A\t\tPing as soon as reply is received\n" +
		"\t-t TTL\t\tSet TTL\n" +
		"\t-I IFACE/IP\tSource interface or IP address\n" +
		"\t-W SEC\t\tSeconds to wait for the first response (default 10)\n" +
		"\t\t\t(after all -c CNT packets are sent)\n" +
		"\t-w SEC\t\tSeconds until ping exits (default:infinite)\n" +
		"\t\t\t(can exit earlier with -c CNT)\n" +
		"\t-q\t\tQuiet, only display output at start/finish\n" +
		"\t-p HEXBYTE\tPayload pattern"
	oldBusyBoxPingHelp = "Usage: ping [OPTIONS] HOST\n\nSend ICMP ECHO_REQUEST packets to network hosts\n\n" +
		"\t-4,-6\t\tForce IP or IPv6 name resolution\n" +
		"\t-c CNT\t\tSend only CNT pings\n" +
		"\t-s SIZE\t\tSend SIZE data bytes in packets (default:56)\n" +
		"\t-t TTL\t\tSet TTL\n" +
		"\t-I IFACE/IP\tUse interface or IP address as source\n" +
		"\t-W SEC\t\tSeconds to wait for the first response (default:10)\n" +
		"\t\t\t(after all -c CNT packets are sent)\n" +
		"\t-w SEC\t\tSeconds until ping exits (default:infinite)\n" +
		"\t\t\t(can exit earlier with -c CNT)\n" +
		"\t-q\t\tQuiet, only displays output at start\n" +
		"\t\t\tand when finished\n"
)

// NewBusyBoxPingCommand returns the ping of the BusyBox of version, which was
// built on date.
func NewBusyBoxPingCommand(hostIPv4, gatewayIPv4, version, date string) shell.Command {
	h := &Pinger{IPv4: hostIPv4, Gateway: gatewayIPv4, Program: PingBusyBox}
	options, help := "qvAc:s:t:w:W:I:np:i:46", busyBoxPingHelp
	var major, minor int
	fmt.Sscanf(version, "%d.%d", &major, &minor) //nolint:errcheck,gosec // an unknown version reads as old
	if major <= 1 && minor < 30 {
		options, help = "qvc:s:t:w:W:I:46", oldBusyBoxPingHelp
	}
	help = "BusyBox v" + version + " (" + date + ") multi-call binary.\n\n" + help
	return func(ctx context.Context, p *shell.Proc) int { return h.busyBox(ctx, p, options, help) }
}

func (h *Pinger) busyBox(ctx context.Context, proc *shell.Proc, options, help string) int {
	prog := path.Base(proc.Args[0])
	values := map[byte]int64{'s': 56, 'W': 10}
	set := map[byte]bool{}
	interval, source := time.Second, ""
	opts := getopt{options: options, permute: true}
	status := opts.parse(proc.Args[1:], func(opt byte, arg string) int {
		set[opt] = true
		switch opt {
		case 'c', 's', 't', 'w', 'W':
			n, err := strconv.ParseUint(arg, 10, 31)
			if err != nil || opt == 's' && n > math.MaxUint16 {
				proc.Errorf("%s: invalid number '%s'", prog, arg)
				return 1
			}
			values[opt] = int64(n)
		case 'i':
			d, ok := seconds(arg, "smhd")
			if !ok {
				proc.Errorf("%s: invalid number '%s'", prog, arg)
				return 1
			}
			interval = max(d, time.Millisecond)
		case 'I':
			source = arg
		default:
		}
		return -1
	}, func(opt byte, unknown bool) int {
		if unknown {
			proc.Errorf("%s: invalid option -- '%c'", prog, opt)
		} else {
			proc.Errorf("%s: option requires an argument -- '%c'", prog, opt)
		}
		proc.Errorf("%s", help)
		return 1
	})
	if status >= 0 {
		return status
	}
	if len(opts.operands) != 1 || set['q'] && set['v'] {
		proc.Errorf("%s", help)
		return 1
	}
	target := opts.operands[0]
	var family byte
	switch {
	case set['6'] || strings.HasSuffix(prog, "6"):
		family = '6'
	case set['4'] || !strings.Contains(target, ":"): // which it prefers
		family = '4'
	default:
	}
	dest, ok := h.lookup(ctx, proc, target, family)
	if !ok {
		proc.Errorf("%s: bad address '%s'", prog, target)
		return 1
	}
	if dest.addr.Is6() && !dest.alive() {
		proc.Printf("PING %s (%s): %d data bytes\n", target, dest.addr, values['s'])
		proc.Errorf("%s: sendto: Network is unreachable", prog)
		return 1
	}
	proc.Printf("PING %s (%s)", target, dest.addr)
	if addr, ok := atonIPv4(source); ok {
		proc.Printf(" from %s", addr)
	}
	proc.Printf(": %d data bytes\n", values['s'])
	run := echoRun{
		proc: proc, dest: &dest, count: values['c'], interval: interval,
		linger: time.Duration(values['W']) * time.Second, deadline: time.Duration(values['w']) * time.Second,
	}
	if set['A'] && dest.alive() {
		run.interval = dest.rtt + 15*time.Microsecond
	}
	if !set['q'] {
		run.reply = func(seq int64, rtt time.Duration) string {
			s := fmt.Sprintf("%d bytes from %s: seq=%d ttl=%d", values['s']+8, dest.addr, uint16(seq), dest.ttl) //nolint:gosec // it wraps
			if values['s'] >= 4 {
				s += fmt.Sprintf(" time=%.3f ms", milliseconds(rtt))
			}
			return s + "\n"
		}
	}
	if status := run.run(ctx); status >= 0 {
		return status
	}
	proc.Printf("\n--- %s ping statistics ---\n%d packets transmitted, %d packets received, %d%% packet loss\n",
		target, run.sent, run.received, int(run.loss()))
	if run.received > 0 && values['s'] >= 4 {
		took := run.times()
		proc.Printf("round-trip min/avg/max = %.3f/%.3f/%.3f ms\n", took.lowest, took.average, took.highest)
	}
	if run.received == 0 || run.deadline > 0 && run.received < run.count {
		return 1
	}
	return 0
}
