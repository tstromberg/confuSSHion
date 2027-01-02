package windows11

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// statusControlC is STATUS_CONTROL_C_EXIT, 0xC000013A, as %errorlevel% has it.
const statusControlC = -1073741510

// watch returns a context that ends when the user types Ctrl-C, and a function
// that stops watching and reports whether that happened, in which case the
// rest of the command line is not to run. Anything else typed is left for the
// prompt, unless key takes it.
func (s *cmdSession) watch(ctx context.Context, key func(byte) bool) (watched context.Context, stop func() bool) {
	if s.keys == nil || clock.Skips(ctx) {
		return ctx, func() bool { return false }
	}
	ctx, unwatch := s.keys.Watch(ctx, key)
	return ctx, func() bool {
		if !unwatch() {
			return false
		}
		s.interrupted = true
		wprint(s.keys, "^C\r\n")
		return true
	}
}

const timeoutHelp = "\r\nTIMEOUT [/T] timeout [/NOBREAK] \r\n\r\n" +
	"Description:\r\n" +
	"    This utility accepts a timeout parameter to wait for the specified\r\n" +
	"    time period (in seconds) or until any key is pressed. It also \r\n" +
	"    accepts a parameter to ignore the key press. \r\n\r\n" +
	"Parameter List:\r\n" +
	"    /T        timeout       Specifies the number of seconds to wait.\r\n" +
	"                            Valid range is -1 to 99999 seconds.\r\n\r\n" +
	"    /NOBREAK                Ignore key presses and wait specified time.\r\n\r\n" +
	"    /?                      Displays this help message.\r\n\r\n" +
	"NOTE: A timeout value of -1 means to wait indefinitely for a key press.\r\n\r\n" +
	"Examples:\r\n" +
	"    TIMEOUT /?\r\n" +
	"    TIMEOUT /T 10\r\n" +
	"    TIMEOUT /T 300 /NOBREAK\r\n" +
	"    TIMEOUT /T -1\r\n"

// timeoutArgs parses the arguments of timeout.exe. Its errors do without the
// "ERROR: " before them.
func timeoutArgs(args []string) (seconds int, noBreak bool, err error) {
	invalid := func(format string, a ...any) error {
		return fmt.Errorf(format+"\r\nType \"TIMEOUT /?\" for usage.", a...)
	}
	value, named := "", false
	for i := 0; i < len(args); i++ {
		switch low := strings.ToLower(args[i]); {
		case low == "/nobreak" || low == "-nobreak":
			noBreak = true
			continue
		case low == "/t" || low == "-t":
			if named {
				return 0, false, invalid("Invalid syntax. '/t' option is not allowed more than '1' time(s).")
			}
			i++
			if i == len(args) {
				return 0, false, invalid("Invalid syntax. Value expected for '/t'.")
			}
			named = true
		case strings.HasPrefix(low, "/"):
			return 0, false, invalid("Invalid argument/option - '%s'.", args[i])
		default:
		}
		if value != "" {
			return 0, false, invalid("Invalid syntax. Default option is not allowed more than '1' time(s).")
		}
		value = args[i]
	}
	if value == "" {
		return 0, false, invalid("Invalid syntax. Mandatory default option is missing.")
	}
	seconds, err = strconv.Atoi(value)
	if err != nil || seconds < -1 || seconds > 99999 {
		return 0, false, errors.New("Invalid value for timeout (/T) specified. Valid range is -1 to 99999.") //nolint:revive,staticcheck // the program's words
	}
	return seconds, noBreak, nil
}

// cmdTimeout implements timeout.exe. It counts the seconds of the system
// clock, so that the first of them is hardly ever a whole one.
func (s *cmdSession) cmdTimeout(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if slices.Contains(args, "/?") || slices.Contains(args, "-?") {
		wprint(stdout, timeoutHelp)
		return 0
	}
	left, noBreak, err := timeoutArgs(args)
	if err != nil {
		wprintf(stderr, "ERROR: %v\r\n", err)
		return 1
	}
	if _, ok := stdin.(*shell.TerminalReader); !ok {
		wprint(stderr, "ERROR: Input redirection is not supported, exiting the process immediately.\r\n")
		return 1
	}

	waiting, enough := context.WithCancel(ctx)
	defer enough()
	waiting, stop := s.watch(waiting, func(b byte) bool {
		if noBreak || b == 0 || b == '\n' { // these come along with Enter
			return false
		}
		enough()
		return true
	})
	switch {
	case left < 0 && noBreak:
		wprint(stdout, "\r\nPress CTRL+C to quit ...")
		clock.Sleep(waiting, clock.Forever)
	case left < 0:
		wprint(stdout, "\r\nPress any key to continue ...")
		clock.Sleep(waiting, clock.Forever)
	default:
		s.countDown(waiting, left, noBreak, stdout)
	}
	wprint(stdout, "\r\n")
	switch interrupted := stop(); {
	case interrupted && noBreak:
		return 1
	case interrupted:
		return statusControlC
	default:
		return 0
	}
}

// countDown says how many seconds are left until none are or ctx ends. The
// numbers that follow the first replace it on a terminal, and are added to the
// end of a file.
func (s *cmdSession) countDown(ctx context.Context, left int, noBreak bool, stdout io.Writer) {
	rest := " seconds, press a key to continue ..."
	if noBreak {
		rest = " seconds, press CTRL+C to quit ..."
	}
	width := len(strconv.Itoa(left))
	wprintf(stdout, "\r\nWaiting for %d%s", left, rest)
	_, onTerminal := stdout.(*shell.TerminalWriter)
	next := time.Now().Truncate(time.Second)
	for left > 0 {
		next = next.Add(time.Second)
		if clock.Skips(ctx) {
			clock.Sleep(ctx, time.Duration(left)*time.Second)
			left = 0
		} else {
			clock.Sleep(ctx, time.Until(next))
			left--
		}
		switch {
		case ctx.Err() != nil:
			return
		case !onTerminal:
			wprintf(stdout, "%s%*d", strings.Repeat("\b", width), width, left)
		case s.keys != nil: // past the transcript, which has the first number
			wprintf(s.keys, "\x1b[%dD%*d\x1b[%dC", width+len(rest), width, left, len(rest))
		default:
		}
	}
}

// pingFlags are the options of ping.exe that take no value, and pingValues
// the range of those that take a number.
const pingFlags = "tafRp46"

var pingValues = map[string][2]int64{
	"n": {1, math.MaxUint32},
	"l": {0, 65500},
	"i": {1, 255},
	"v": {0, 255},
	"r": {1, 9},
	"s": {1, 4},
	"w": {0, math.MaxUint32},
	"c": {1, math.MaxUint32},
}

// pingUsage returns what ping.exe prints about its options.
func (f *Flavor) pingUsage() string {
	head := "\r\nUsage: ping [-t] [-a] [-n count] [-l size] [-f] [-i TTL] [-v TOS]\r\n" +
		"            [-r count] [-s count] [[-j host-list] | [-k host-list]]\r\n"
	common := "    -a             Resolve addresses to hostnames.\r\n" +
		"    -n count       Number of echo requests to send.\r\n" +
		"    -l size        Send buffer size.\r\n"
	old := "    -i TTL         Time To Live.\r\n" +
		"    -v TOS         Type Of Service.\r\n" +
		"    -r count       Record route for count hops.\r\n" +
		"    -s count       Timestamp for count hops.\r\n" +
		"    -j host-list   Loose source route along host-list.\r\n" +
		"    -k host-list   Strict source route along host-list.\r\n" +
		"    -w timeout     Timeout in milliseconds to wait for each reply.\r\n\r\n"
	untilStopped := "    -t             Ping the specified host until stopped.\r\n" +
		"                   To see statistics and continue - type Control-Break;\r\n" +
		"                   To stop - type Control-C.\r\n"
	switch {
	case f.isVintage():
		return head + "            [-w timeout] destination-list\r\n\r\nOptions:\r\n" +
			"    -t             Ping the specifed host until interrupted.\r\n" + common + //nolint:misspell // as the program has it
			"    -f             Set Don't Fragment flag in packet.\r\n" + old
	case !f.isModern():
		return head + "            [-w timeout] target_name\r\n\r\nOptions:\r\n" + untilStopped + common +
			"    -f             Set Don't Fragment flag in packet.\r\n" + old
	default:
	}
	return head + "            [-w timeout] [-R] [-S srcaddr] [-c compartment] [-p]\r\n" +
		"            [-4] [-6] target_name\r\n\r\nOptions:\r\n" + untilStopped + common +
		"    -f             Set Don't Fragment flag in packet (IPv4-only).\r\n" +
		"    -i TTL         Time To Live.\r\n" +
		"    -v TOS         Type Of Service (IPv4-only. This setting has been deprecated\r\n" +
		"                   and has no effect on the type of service field in the IP\r\n" +
		"                   Header).\r\n" +
		"    -r count       Record route for count hops (IPv4-only).\r\n" +
		"    -s count       Timestamp for count hops (IPv4-only).\r\n" +
		"    -j host-list   Loose source route along host-list (IPv4-only).\r\n" +
		"    -k host-list   Strict source route along host-list (IPv4-only).\r\n" +
		"    -w timeout     Timeout in milliseconds to wait for each reply.\r\n" +
		"    -R             Use routing header to test reverse route also (IPv6-only).\r\n" +
		"                   Per RFC 5095 the use of this routing header has been\r\n" +
		"                   deprecated. Some systems may drop echo requests if\r\n" +
		"                   this header is used.\r\n" +
		"    -S srcaddr     Source address to use.\r\n" +
		"    -c compartment Routing compartment identifier.\r\n" +
		"    -p             Ping a Hyper-V Network Virtualization provider address.\r\n" +
		"    -4             Force using IPv4.\r\n" +
		"    -6             Force using IPv6.\r\n\r\n"
}

// pingTarget is a host to ping. Only this one answers.
type pingTarget struct {
	name  string // if it is not given by address
	addr  string
	local bool
}

// pingLookup finds host, which may be an address. family is '4', '6', or 0 for
// either, and reverse whether to look up the name of an address.
func (s *cmdSession) pingLookup(ctx context.Context, host string, family byte, reverse bool) (t pingTarget, ok bool) {
	own, ipv6 := s.env.Config.Hostname, s.env.flavor.HasIPv6 && family != '4'
	linkLocal := linkLocalIPv6(s.env.flavor.MAC)
	if ip, err := netip.ParseAddr(host); err == nil {
		t = pingTarget{addr: host, local: ip.IsLoopback() || host == s.env.Config.IPv4}
		if ip.Is6() {
			bare, _, _ := strings.Cut(linkLocal, "%")
			t.local = t.local || ip.WithZone("").String() == bare
		}
		if t.local && reverse {
			t.name = own
		}
		return t, family == 0 || ip.Is6() == (family == '6') && (ip.Is4() || ipv6)
	}
	name, _, _ := strings.Cut(host, ".")
	switch {
	case strings.EqualFold(host, "localhost"):
		t = pingTarget{name: own, addr: "127.0.0.1", local: true}
		if s.env.flavor.isVintage() {
			t.name = host // as the hosts file has it
		}
		if ipv6 {
			t.addr = "::1"
		}
	case strings.EqualFold(name, own):
		t = pingTarget{name: own, addr: s.env.Config.IPv4, local: true}
		if ipv6 {
			t.addr = linkLocal
		}
	case s.env.Fetcher != nil && family != '6': // there is no route to the IPv6 Internet
		addrs, err := s.env.Fetcher.LookupHost(ctx, host)
		if err != nil {
			return t, false
		}
		for _, a := range addrs {
			if a.Is4() {
				return pingTarget{name: host, addr: a.String()}, true
			}
		}
		return t, false
	default:
		return t, false
	}
	return t, family != '6' || ipv6
}

// cmdPing implements ping.exe, which sends an echo request every second, or
// as soon after that as it has given up on the one before.
func (s *cmdSession) cmdPing(ctx context.Context, args []string, stdout io.Writer) int {
	fl := s.env.flavor
	values := map[string]int64{"n": 4, "l": 32, "w": 4000}
	endless, reverse := false, false
	var family byte
	host := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "" || (args[i][0] != '-' && args[i][0] != '/') {
			if host != "" {
				wprintf(stdout, "Bad parameter %s.\r\n", args[i])
				return 1
			}
			host = args[i]
			continue
		}
		opt := args[i][1:]
		limits, number := pingValues[opt]
		switch {
		case opt == "?":
			wprint(stdout, fl.pingUsage())
			return 0
		case number || opt == "j" || opt == "k" || opt == "S":
			i++
			if i == len(args) {
				wprintf(stdout, "Value must be supplied for option %s.\r\n", args[i-1])
				return 1
			}
			if !number {
				continue
			}
			n, err := strconv.ParseInt(args[i], 0, 64)
			if err != nil || n < limits[0] || n > limits[1] {
				wprintf(stdout, "Bad value for option %s, valid range is from %d to %d.\r\n", args[i-1], limits[0], limits[1])
				return 1
			}
			values[opt] = n
		case len(opt) != 1 || !strings.Contains(pingFlags, opt):
			wprintf(stdout, "Bad option %s.\r\n\r\n%s", args[i], strings.TrimPrefix(fl.pingUsage(), "\r\n"))
			return 1
		case opt == "t":
			endless = true
		case opt == "a":
			reverse = true
		case opt == "4" || opt == "6":
			family = opt[0]
		default:
		}
	}
	if host == "" {
		if len(args) == 0 {
			wprint(stdout, fl.pingUsage())
		} else {
			wprint(stdout, "IP address must be specified.\r\n")
		}
		return 1
	}
	target, ok := s.pingLookup(ctx, host, family, reverse)
	if !target.local && s.env.OnOutbound != nil {
		s.env.OnOutbound("ping", args)
	}
	if !ok {
		if fl.isVintage() {
			wprintf(stdout, "Bad IP address %s.\r\n", host)
		} else {
			wprintf(stdout, "Ping request could not find host %s. Please check the name and try again.\r\n", host)
		}
		return 1
	}

	shown := target.addr
	if target.name != "" {
		shown = target.name + " [" + target.addr + "]"
	}
	wprintf(stdout, "\r\nPinging %s with %d bytes of data:\r\n", shown, values["l"])
	if !fl.isModern() {
		wprint(stdout, "\r\n")
	}
	answer, patience := "Request timed out.\r\n", time.Duration(values["w"])*time.Millisecond
	if v6 := strings.Contains(target.addr, ":"); target.local {
		patience = 0
		answer = fmt.Sprintf("Reply from %s: bytes=%d time<1ms TTL=128\r\n", target.addr, values["l"])
		switch {
		case v6:
			answer = fmt.Sprintf("Reply from %s: time<1ms \r\n", target.addr)
		case fl.FSKind == "nt40":
			answer = strings.Replace(answer, "<1ms", "<10ms", 1)
		case fl.isVintage(): // before NT 4.0 SP6 and Windows 98
			answer = strings.NewReplacer("<1ms", "<10ms", "=128", "=32").Replace(answer)
		default:
		}
	} else if v6 {
		answer, patience = "PING: transmit failed. General failure. \r\n", 0
	}

	ctx, stop := s.watch(ctx, func(byte) bool { return false })
	sent := pingEchoes(ctx, stdout, values["n"], endless, answer, patience)
	received := int64(0)
	if target.local {
		received = sent
	}
	if !fl.isVintage() && sent > 0 {
		wprintf(stdout, "\r\nPing statistics for %s:\r\n    Packets: Sent = %d, Received = %d, Lost = %d (%d%% loss),\r\n",
			target.addr, sent, received, sent-received, (sent-received)*100/sent)
		if received > 0 {
			wprint(stdout, "Approximate round trip times in milli-seconds:\r\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\r\n")
		}
		if ctx.Err() != nil {
			wprint(stdout, "Control-C\r\n")
		}
	}
	switch {
	case stop():
		return statusControlC
	case received == 0:
		return 1
	default:
		return 0
	}
}

// pingEchoes sends count echo requests, or any number if endless is set, and
// prints what comes of each after patience. It returns how many it sent before
// ctx ended.
func pingEchoes(ctx context.Context, stdout io.Writer, count int64, endless bool, answer string, patience time.Duration) (sent int64) {
	// unseen is how many echoes are printed when nobody waits for them, as
	// those of a year would not fit.
	const unseen = 1000
	pace := max(patience, time.Second)
	if endless {
		count = math.MaxInt64
	}
	for alone := 0; ; {
		sent++
		clock.Sleep(ctx, patience)
		if ctx.Err() != nil {
			return sent
		}
		wprint(stdout, answer)
		if sent == count {
			return sent
		}
		if clock.Skips(ctx) {
			alone++
			if alone == unseen {
				left := min(count-sent, int64(clock.Forever/pace))
				clock.Sleep(ctx, time.Duration(left)*pace)
				return count
			}
		}
		clock.Sleep(ctx, pace-patience)
		if ctx.Err() != nil {
			return sent
		}
	}
}
