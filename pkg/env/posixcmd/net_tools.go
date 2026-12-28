package posixcmd

import (
	"context"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NewSshdCommand returns an OS-authentic sshd(8) command handler supporting
// `-V`, `-t`, and `-T` derived from the persona's SSH banner and sshd_config.
func NewSshdCommand(banner string) shell.Command {
	ver := strings.TrimPrefix(banner, "SSH-2.0-")
	if ver == "" {
		ver = "OpenSSH_9.6p1"
	}
	return func(_ context.Context, p *shell.Proc) int {
		for _, arg := range p.Args[1:] {
			switch arg {
			case "-V":
				p.Errorf("%s, OpenSSL 3.0.13 30 Jan 2024", ver)
				return 0
			case "-t":
				return 0
			case "-T":
				p.Printf("port 22\naddressfamily any\nlistenaddress 0.0.0.0:22\n" +
					"permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication yes\n" +
					"usepam yes\nx11forwarding no\nprintmotd yes\n")
				return 0
			}
		}
		if !p.Sh.FS.Superuser() {
			p.Errorf("sshd re-exec requires execution with an absolute path")
			return 1
		}
		p.Errorf("sshd: no hostkeys available -- exiting.")
		return 1
	}
}

// CmdCronStub handles accidental direct invocation of cron(8)/crond(8).
func CmdCronStub(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if !p.Sh.FS.Superuser() {
		p.Errorf("%s: can't lock /var/run/%s.pid, otherpid may be 812: Permission denied", name, name)
		return 1
	}
	p.Errorf("%s: can't lock /var/run/%s.pid, otherpid may be 812: Resource temporarily unavailable", name, name)
	return 1
}

// NewPingCommand returns an OS-authentic ping(8) handler. Loopback and the
// host's own IPv4 succeed with realistic latency; external hosts time out
// (100% packet loss) since the honeypot has no outbound ICMP.
func NewPingCommand(hostIPv4, style string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		count := 4
		target := ""
		for i := 1; i < len(proc.Args); i++ {
			arg := proc.Args[i]
			switch {
			case strings.HasPrefix(arg, "-c") && (len(arg) > 2 || i+1 < len(proc.Args)):
				v := arg[2:] // -c1 as well as -c 1
				if v == "" {
					i++
					v = proc.Args[i]
				}
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					count = min(n, 5)
				}
			case (arg == "-W" || arg == "-w" || arg == "-i" || arg == "-s" || arg == "-I" || arg == "-t") && i+1 < len(proc.Args):
				i++
			case strings.HasPrefix(arg, "-"):
			default:
				target = arg
			}
		}
		if target == "" {
			switch style {
			case "bsd":
				proc.Errorf("usage: ping [-AaDdfnoQqRrv] [-c count] [-i wait] [-s packetsize] host")
				return 64
			case "solaris":
				proc.Errorf("usage: ping host [timeout]")
				return 1
			case "busybox":
				proc.Errorf("BusyBox v1.36.1 multi-call binary.\n\nUsage: ping [OPTIONS] HOST")
				return 1
			default:
				proc.Errorf("ping: usage error: Destination address required")
				return 2
			}
		}
		resolvedIP, isLocal, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok && style == "linux" && proc.Sh.Resolve != nil {
			proc.Errorf("ping: %s: Name or service not known", target)
			return 2
		}
		switch style {
		case "solaris":
			if isLocal {
				proc.Printf("%s is alive\n", target)
				return 0
			}
			proc.Printf("no answer from %s\n", target)
			return 1
		case "bsd":
			proc.Printf("PING %s (%s): 56 data bytes\n", target, resolvedIP)
			if isLocal {
				for seq := range count {
					proc.Printf("64 bytes from %s: icmp_seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq+1)
				}
				proc.Printf("\n--- %s ping statistics ---\n", target)
				proc.Printf("%d packets transmitted, %d packets received, 0.0%% packet loss\n", count, count)
				proc.Printf("round-trip min/avg/max/stddev = 0.041/0.043/0.045/0.002 ms\n")
				return 0
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, 0 packets received, 100.0%% packet loss\n", count)
			return 2
		case "busybox":
			proc.Printf("PING %s (%s): 56 data bytes\n", target, resolvedIP)
			if isLocal {
				for seq := range count {
					proc.Printf("64 bytes from %s: seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq+1)
				}
				proc.Printf("\n--- %s ping statistics ---\n", target)
				proc.Printf("%d packets transmitted, %d packets received, 0%% packet loss\n", count, count)
				proc.Printf("round-trip min/avg/max = 0.041/0.043/0.045 ms\n")
				return 0
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, 0 packets received, 100%% packet loss\n", count)
			return 1
		default:
		}
		proc.Printf("PING %s (%s) 56(84) bytes of data.\n", target, resolvedIP)
		if isLocal {
			for seq := 1; seq <= count; seq++ {
				proc.Printf("64 bytes from %s: icmp_seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq)
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, %d received, 0%% packet loss, time %dms\n", count, count, (count-1)*1000)
			proc.Printf("rtt min/avg/max/mdev = 0.041/0.043/0.045/0.002 ms\n")
			return 0
		}
		proc.Printf("\n--- %s ping statistics ---\n", target)
		proc.Printf("%d packets transmitted, 0 received, 100%% packet loss, time %dms\n", count, (count-1)*1000)
		return 1
	}
}

// NewUltrixPingCommand implements the positional arguments and output of
// ULTRIX ping(8). Repeated probes use the same bounded simulation as other pings.
func NewUltrixPingCommand(hostIPv4 string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		args := proc.Args[1:]
		long := false
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			long = long || strings.ContainsAny(args[0][1:], "ldrv")
			args = args[1:]
		}
		if len(args) == 0 {
			proc.Printf("Usage:  ping [-ldrv] host [data size [npackets]]\n")
			return 1
		}
		target := args[0]
		addr, local, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok || strings.Contains(addr, ":") {
			proc.Printf("%s: unknown host %s\n", proc.Args[0], target)
			return 1
		}
		if !long && len(args) == 1 {
			if local {
				proc.Printf("%s is alive\n", target)
				return 0
			}
			proc.Printf("no answer from %s\n", target)
			return 1
		}
		size, count := 56, 4
		if len(args) >= 2 {
			size, _ = strconv.Atoi(args[1]) //nolint:errcheck // legacy atoi treats malformed sizes as zero
			if size > 4096 {
				proc.Errorf("ping: packet size too large")
				return 1
			}
			if size < 0 {
				proc.Errorf("ping: invalid packet size")
				return 1
			}
		}
		if len(args) >= 3 {
			if n, err := strconv.Atoi(args[2]); err == nil && n > 0 {
				count = min(n, 5)
			}
		}
		proc.Printf("PING %s", target)
		if target != addr {
			proc.Printf(" (%s)", addr)
		}
		proc.Printf(": %d data bytes\n", size)
		received := 0
		if local {
			received = count
			for seq := range count {
				proc.Printf("%d bytes from %s: icmp_seq=%d. ", size+8, addr, seq)
				if size >= 8 {
					proc.Printf("time=0. ms")
				}
				proc.Printf("\n")
			}
		}
		proc.Printf("\n----%s PING Statistics----\n", target)
		proc.Printf("%d packets transmitted, %d packets received, %d%% packet loss\n", count, received, 100*(count-received)/count)
		if received > 0 && size >= 8 {
			proc.Printf("round-trip (ms)  min/avg/max = 0/0/0\n")
		}
		return 0
	}
}

// pingTarget returns the address ping sends to for target, and whether it
// is this host. A name gets the first IPv4 address /etc/hosts or DNS gives
// it, as getaddrinfo(3) sorts them on a host without an IPv6 route, or else
// its first address; ok is false, and the address target, for a name that
// does not resolve.
func pingTarget(ctx context.Context, proc *shell.Proc, target, hostIPv4 string) (addr string, local, ok bool) {
	switch target {
	case "localhost":
		return "127.0.0.1", true, true
	case "127.0.0.1", "::1", hostIPv4:
		return target, true, true
	default:
	}
	found := hostsFor(ctx, proc, etcHosts(proc), "ahosts", target)
	if len(found) == 0 {
		return target, false, false
	}
	addr = found[max(slices.IndexFunc(found, func(e hostEntry) bool { return !strings.Contains(e.ip, ":") }), 0)].ip
	return addr, addr == hostIPv4 || strings.HasPrefix(addr, "127."), true
}

type tracerouteOpts struct {
	pos      []string
	maxHops  int
	pktLen   int
	firstTTL int
	queries  int
	earlyRC  int
	numeric  bool
	done     bool
}

func parseTracerouteArgs(proc *shell.Proc, prog, style string) tracerouteOpts {
	o := tracerouteOpts{maxHops: 30, pktLen: 60, firstTTL: 1, queries: 3}
	switch style {
	case "bsd":
		o.maxHops, o.pktLen = 64, 52
	case "solaris":
		o.maxHops, o.pktLen = 30, 40
	case "busybox":
		o.maxHops, o.pktLen = 30, 46
	default:
	}
	endOpts := false
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case !endOpts && arg == "--":
			endOpts = true
		case endOpts || !strings.HasPrefix(arg, "-") || arg == "-":
			o.pos = append(o.pos, arg)
		case arg == "-V" || arg == "--version":
			if style == "linux" {
				proc.Printf("Modern traceroute for Linux, version 2.1.5\n" +
					"Copyright (c) 2016  Dmitry Butskoy,   License: GPL v2 or any later\n")
				o.done = true
				return o
			}
		case arg == "--help":
			proc.Printf("%s\n", tracerouteUsage(prog, style))
			o.done = true
			return o
		case arg == "-n":
			o.numeric = true
		case strings.HasPrefix(arg, "-m"), strings.HasPrefix(arg, "-q"), strings.HasPrefix(arg, "-f"):
			var v string
			v, i = flagArgValue(proc.Args, i)
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				switch arg[1] {
				case 'm':
					o.maxHops = min(n, 64)
				case 'q':
					o.queries = min(n, 5)
				case 'f':
					o.firstTTL = min(n, 64)
				default:
				}
			}
		case isTracerouteValFlag(arg) && i+1 < len(proc.Args):
			i++
		default:
			if strings.ContainsRune(arg[1:], 'n') {
				o.numeric = true
			}
		}
	}
	return o
}

func flagArgValue(args []string, i int) (val string, next int) {
	if len(args[i]) > 2 {
		return args[i][2:], i
	}
	if i+1 < len(args) {
		return args[i+1], i + 1
	}
	return "", i
}

func isTracerouteValFlag(arg string) bool {
	switch arg {
	case "-w", "-p", "-s", "-i", "-t", "-g", "-z", "-N", "-M", "-O":
		return true
	default:
		return false
	}
}

func validateTraceroutePos(proc *shell.Proc, o *tracerouteOpts, prog, style string) (int, bool) {
	if len(o.pos) == 0 {
		proc.Errorf("%s", tracerouteUsage(prog, style))
		if style == "linux" {
			return 2, false
		}
		return 1, false
	}
	if len(o.pos) > 2 {
		if style == "linux" {
			proc.Errorf("Extra arg `%s' (position 3, argc %d)", o.pos[2], len(proc.Args)-1)
			return 2, false
		}
		proc.Errorf("%s", tracerouteUsage(prog, style))
		return 1, false
	}
	if len(o.pos) == 2 {
		n, err := strconv.Atoi(o.pos[1])
		if err != nil || n < 28 || n > 65000 {
			switch style {
			case "linux":
				proc.Errorf("Cannot handle `packetlen' cmdline arg `%s' on position 2 (argc %d)", o.pos[1], len(proc.Args)-1)
				return 2, false
			case "busybox":
				proc.Errorf("%s: invalid number '%s'", prog, o.pos[1])
				return 1, false
			default:
				proc.Errorf("%s: packet length must be >= 28", prog)
				return 1, false
			}
		}
		o.pktLen = n
	}
	return 0, true
}

// NewTracerouteCommand returns an OS-authentic traceroute(8) / traceroute6(8)
// handler. Loopback, the host's own IPv4, and its default gateway respond on
// hop 1; external hosts show hop 1 (gateway, when known) followed by timed-out
// hops (* * *) since the honeypot has no outbound ICMP/UDP probing.
func NewTracerouteCommand(hostIPv4, gatewayIPv4, style string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		prog := path.Base(proc.Args[0])
		if prog == "" || prog == "." || prog == "/" {
			prog = "traceroute"
		}
		o := parseTracerouteArgs(proc, prog, style)
		if o.done {
			return o.earlyRC
		}
		if code, ok := validateTraceroutePos(proc, &o, prog, style); !ok {
			return code
		}
		target := o.pos[0]
		resolvedIP, isLocal, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok {
			switch style {
			case "linux":
				proc.Errorf("%s: Name or service not known\nCannot handle \"host\" cmdline arg `%s' on position 1 (argc 1)", target, target)
				return 2
			case "busybox":
				proc.Errorf("%s: bad address '%s'", prog, target)
				return 1
			default:
				proc.Errorf("%s: unknown host %s", prog, target)
				return 1
			}
		}
		printTracerouteHops(proc, &o, target, resolvedIP, gatewayIPv4, isLocal)
		return 0
	}
}

func printTracerouteHops(proc *shell.Proc, o *tracerouteOpts, target, resolvedIP, gatewayIPv4 string, isLocal bool) {
	proc.Printf("traceroute to %s (%s), %d hops max, %d byte packets\n", target, resolvedIP, o.maxHops, o.pktLen)
	if o.firstTTL > o.maxHops {
		return
	}
	if isLocal {
		label := resolvedIP
		if !o.numeric {
			hostName := target
			if target == "127.0.0.1" || target == "::1" {
				hostName = "localhost"
			}
			label = fmt.Sprintf("%s (%s)", hostName, resolvedIP)
		}
		proc.Printf("%2d  %s%s\n", o.firstTTL, label, tracerouteRTTs(o.queries, 0.038))
		return
	}
	if gatewayIPv4 != "" && resolvedIP == gatewayIPv4 {
		proc.Printf("%2d  %s%s\n", o.firstTTL, tracerouteHopLabel(gatewayIPv4, o.numeric), tracerouteRTTs(o.queries, 0.412))
		return
	}
	hop := o.firstTTL
	if hop == 1 && gatewayIPv4 != "" && !strings.Contains(resolvedIP, ":") {
		proc.Printf("%2d  %s%s\n", 1, tracerouteHopLabel(gatewayIPv4, o.numeric), tracerouteRTTs(o.queries, 0.412))
		hop = 2
	}
	stars := strings.TrimRight(strings.Repeat("* ", o.queries), " ")
	for ; hop <= o.maxHops; hop++ {
		proc.Printf("%2d  %s\n", hop, stars)
	}
}

func tracerouteHopLabel(ip string, numeric bool) string {
	if numeric {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, ip)
}

func tracerouteRTTs(queries int, base float64) string {
	var b strings.Builder
	for i := range queries {
		fmt.Fprintf(&b, "  %.3f ms", base+float64(i)*0.017)
	}
	return b.String()
}

func tracerouteUsage(prog, style string) string {
	switch style {
	case "bsd":
		return fmt.Sprintf(
			"usage: %s [-dDFInrvx] [-f first_ttl] [-g gateway] [-m max_ttl] [-p port] "+
				"[-q nqueries] [-s src_addr] [-t tos] [-w waittime] host [packetlen]", prog)
	case "solaris":
		return fmt.Sprintf(
			"Usage: %s [-adFIlnSvx] [-f first_ttl] [-g gateway] [-i iface] [-m max_ttl] "+
				"[-p port] [-q nqueries] [-s src_addr] [-t tos] [-w waittime] host [packetlen]", prog)
	case "busybox":
		return fmt.Sprintf(
			"Usage: %s [-FIlnrv] [-f 1ST_TTL] [-m MAXTTL] [-q PROBES] [-p PORT] "+
				"[-t TOS] [-w WAIT_SEC] [-s SRC_IP] [-i IFACE] HOST [BYTES]", prog)
	default:
		return fmt.Sprintf(
			"Usage:\n  %s [ -46dFITnreAUDV ] [ -f first_ttl ] [ -g gate,... ] [ -i device ] "+
				"[ -m max_ttl ] [ -N squeries ] [ -p port ] [ -t tos ] [ -w MAX,HERE,NEAR ] "+
				"[ -q nqueries ] [ -s src_addr ] [ -z sendwait ] host [ packetlen ]", prog)
	}
}

// PortListener describes a listening TCP/UDP socket for lsof(8) and fuser(1).
type PortListener struct {
	Command string
	User    string
	Proto   string // "TCP" or "UDP"
	Addr    string // e.g. "*:ssh" or "*:22"
	Port    int
	PID     int
}

// WebPortListeners converts active webapp daemons into PortListener entries
// for lsof(8) and fuser(1).
func WebPortListeners(daemons []webapp.Daemon) []PortListener {
	ls := webapp.Listeners(webapp.SelectDaemons(daemons, nil))
	out := make([]PortListener, 0, len(ls))
	for i := range ls {
		l := &ls[i]
		out = append(out, PortListener{
			Command: l.Daemon.Comm, User: l.Daemon.User, Proto: "TCP",
			Addr: "*:" + strconv.Itoa(l.Port), Port: l.Port, PID: l.Daemon.PID,
		})
	}
	return out
}

// NewLsofCommand returns a Linux/POSIX lsof(8) handler backed by the persona's
// listening sockets and active virtual processes.
func NewLsofCommand(listeners []PortListener) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		portFilter := 0
		pidFilter := 0
		terse := false
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case arg == "-t":
				terse = true
			case arg == "-i":
				if i+1 < len(p.Args) && !strings.HasPrefix(p.Args[i+1], "-") {
					i++
					portFilter = parseLsofPort(p.Args[i])
				}
			case strings.HasPrefix(arg, "-i") && len(arg) > 2:
				portFilter = parseLsofPort(arg[2:])
			case arg == "-p" && i+1 < len(p.Args):
				i++
				pidFilter = atoiLenient(p.Args[i])
			default:
			}
		}

		var rows []PortListener
		for _, l := range listeners {
			if portFilter > 0 && l.Port != portFilter {
				continue
			}
			if pidFilter > 0 && l.PID != pidFilter {
				continue
			}
			rows = append(rows, l)
		}
		if len(rows) == 0 {
			return 1
		}
		if terse {
			seen := make(map[int]bool)
			for _, r := range rows {
				if !seen[r.PID] {
					seen[r.PID] = true
					p.Printf("%d\n", r.PID)
				}
			}
			return 0
		}
		p.Printf("%-9s %6s %8s %4s %6s %8s %7s %4s %s\n",
			"COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME")
		for _, r := range rows {
			p.Printf("%-9s %6d %8s %4s %6s %8d %7s %4s %s (LISTEN)\n",
				r.Command, r.PID, r.User, "3u", "IPv4", 18420+r.PID, "0t0", r.Proto, r.Addr)
		}
		return 0
	}
}

func parseLsofPort(spec string) int {
	if _, portStr, ok := strings.Cut(spec, ":"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil {
			return n
		}
	}
	return 0
}

// NewFuserCommand returns a fuser(1) handler backed by the persona's listeners
// and virtual processes.
func NewFuserCommand(listeners []PortListener) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		proto := ""
		var targets []string
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			if arg == "-n" && i+1 < len(p.Args) {
				i++
				proto = strings.ToUpper(p.Args[i])
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			targets = append(targets, arg)
		}
		if len(targets) == 0 {
			return 1
		}
		matched := false
		for _, tgt := range targets {
			portStr, tgtProto, hasSlash := strings.Cut(tgt, "/")
			if hasSlash {
				proto = strings.ToUpper(tgtProto)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				continue
			}
			var pids []string
			for _, l := range listeners {
				if l.Port == port && (proto == "" || strings.EqualFold(l.Proto, proto)) {
					pids = append(pids, strconv.Itoa(l.PID))
				}
			}
			if len(pids) > 0 {
				matched = true
				p.Errorf("%s: ", tgt)
				p.Printf(" %s\n", strings.Join(pids, " "))
			}
		}
		if !matched {
			return 1
		}
		return 0
	}
}

// CmdLastlog renders authentic Linux lastlog(8) output from live /etc/passwd.
func CmdLastlog(_ context.Context, p *shell.Proc) int {
	userFilter := ""
	for i := 1; i < len(p.Args); i++ {
		if (p.Args[i] == "-u" || p.Args[i] == "--user") && i+1 < len(p.Args) {
			i++
			userFilter = p.Args[i]
		}
	}
	data, err := p.Sh.FS.ReadFile("/etc/passwd")
	if err != nil {
		return 1
	}
	p.Printf("%-16s %-8s %-16s %s\n", "Username", "Port", "From", "Latest")
	recent := time.Now().UTC().Add(-2 * time.Hour).Format("Mon Jan _2 15:04:05 +0000 2006")
	for raw := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 7 {
			continue
		}
		name, shPath := f[0], f[6]
		if userFilter != "" && name != userFilter {
			continue
		}
		switch {
		case name == "root" || name == p.Sh.FS.User:
			p.Printf("%-16s %-8s %-16s %s\n", name, "pts/0", "10.32.4.2", recent)
		case !strings.Contains(shPath, "nologin") && !strings.Contains(shPath, "false") && !strings.Contains(shPath, "sync"):
			p.Printf("%-16s %-8s %-16s %s\n", name, "pts/1", "10.32.4.2", recent)
		default:
			p.Printf("%-16s                                    **Never logged in**\n", name)
		}
	}
	return 0
}

// Ensure fs import is used cleanly.
var _ fs.FileMode
