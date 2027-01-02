package zos

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// daemon is a z/OS UNIX process of a started task or a daemon, with the
// job name netstat reports for its sockets.
type daemon struct {
	job   string
	user  string
	cmd   string
	ports []int
	local bool // bound to the loopback address only
	pid   int
	ppid  int
	start time.Duration // after IPL
	cpu   time.Duration
}

// zosPID returns the n-th process ID as z/OS assigns them, with the slot
// of the process table entry in the high bits; n stays below 128 so the
// result is a positive 32-bit pid_t.
func zosPID(n int) int { return n<<24 | (n+1)&0xffff }

// Command lines of the started tasks' z/OS UNIX processes.
const (
	liberty  = "/usr/lpp/zosmf/liberty/lib/native/zos/s390x/"
	httpdCmd = "/usr/lpp/ihsa_zos/bin/httpd -d /usr/lpp/ihsa_zos -k start -f /etc/websrv1/conf/httpd.conf -DNO_DETACH"
	hodCmd   = "/usr/lpp/java/J8.0_64/bin/java -Xmx256m -classpath .:../HOD com.ibm.eNetwork.HODUtil.services.admin.ServiceManager"
	zweStart = "/bin/sh -c /usr/lpp/zowe/bin/zwe internal start -c /global/zowe/zowe.yaml -ha __ha_instance_id__"
	zweJava  = "/usr/lpp/java/J17.0_64/bin/java -Xms32m -Xmx256m -Dibm.serversocket.recover=true -jar /usr/lpp/zowe/components/"
)

// daemons returns the long-running z/OS UNIX processes of this system.
func daemons() []daemon {
	const m, s = time.Minute, time.Second
	return []daemon{
		{job: "BPXOINIT", user: "OMVSKERN", cmd: "BPXPINPR", pid: 1, start: 40 * time.Second, cpu: 2 * time.Second},
		{job: "SYSLOGD", user: "OMVSKERN", cmd: "/usr/sbin/syslogd -f /etc/syslog.conf", pid: zosPID(1), ppid: 1, start: 2 * m, cpu: 41 * s},
		{
			job: "INETD1", user: "OMVSKERN", cmd: "/usr/sbin/inetd /etc/inetd.conf", ports: []int{23},
			pid: zosPID(2), ppid: 1, start: 2 * m, cpu: time.Second,
		},
		{job: "CRON", user: "OMVSKERN", cmd: "/usr/sbin/cron", pid: zosPID(3), ppid: 1, start: 2 * m, cpu: 6 * time.Second},
		{
			job: "SSHD", user: "OMVSKERN", cmd: "/usr/sbin/sshd -f /etc/ssh/sshd_config", ports: []int{22},
			pid: zosPID(4), ppid: 1, start: 3 * m, cpu: 19 * time.Second,
		},
		{job: "IZUANG1", user: "IZUSVR", cmd: liberty + "bbgzangl", pid: zosPID(5), ppid: 1, start: 4 * m, cpu: 3 * time.Second},
		{
			job: "IZUSVR1", user: "IZUSVR", cmd: liberty + "bbgzsrv --clean=N zosmfServer", ports: []int{443},
			pid: zosPID(6), ppid: 1, start: 4 * m, cpu: 47 * m,
		},
		{job: "WEBSRV1", user: "WEBSRV", cmd: httpdCmd, ports: []int{80}, pid: zosPID(7), ppid: 1, start: 5 * m, cpu: 2 * m},
		{job: "WEBSRV12", user: "WEBSRV", cmd: httpdCmd, pid: zosPID(8), ppid: zosPID(7), start: 5 * m, cpu: 4 * m},
		{job: "HODSRV", user: "WEBSRV", cmd: hodCmd, ports: []int{8999}, pid: zosPID(9), ppid: 1, start: 5 * m, cpu: 9 * m},
		{job: "ZWE1SV", user: "ZWESVUSR", cmd: zweStart, pid: zosPID(10), ppid: 1, start: 6 * m, cpu: time.Second},
		{
			job: "ZWE1AD", user: "ZWESVUSR", cmd: zweJava + "discovery/bin/discovery-service.jar", ports: []int{7552}, local: true,
			pid: zosPID(11), ppid: zosPID(10), start: 7 * m, cpu: 11 * m,
		},
		{
			job: "ZWE1AG", user: "ZWESVUSR", cmd: zweJava + "gateway/bin/gateway-service.jar", ports: []int{7554},
			pid: zosPID(12), ppid: zosPID(10), start: 7 * m, cpu: 23 * m,
		},
		{
			job: "ZWE1AC", user: "ZWESVUSR", cmd: zweJava + "api-catalog/bin/api-catalog-services.jar", ports: []int{7553}, local: true,
			pid: zosPID(13), ppid: zosPID(10), start: 7 * m, cpu: 5 * m,
		},
	}
}

// otelnetdCmd is the z/OS UNIX Telnet server as /etc/inetd.conf starts it.
const otelnetdCmd = "otelnetd -D login -c 900"

// viaTelnet reports whether the session came in through otelnetd, not sshd.
func viaTelnet(fsys *vfs.FS) bool {
	v, _ := fsys.Meta(env.MetaService)
	return v == "telnet"
}

// sessionPIDs returns the process IDs of the caller's sshd or otelnetd,
// and of its shell.
func sessionPIDs(p *shell.Proc) (sshd, sh int) {
	k := p.Sh.PID % 20
	return zosPID(20+k) + 2, zosPID(60+k) + 3
}

// cmdDf is the z/OS UNIX df(1): file systems by data set name, with sizes
// in 512-byte blocks unless -k or -P asks otherwise.
// posixLine is m's line in df -P, in units of div 512-byte blocks.
func (m zfsMount) posixLine(div int) string {
	used := m.total - m.avail
	return fmt.Sprintf("%-18s %11d %11d %10d %8d%% %s\n", m.dsn, m.total/div, used/div, m.avail/div, m.capacity(), m.point)
}

// capacity is the percentage of m in use, rounded up as df rounds it.
func (m zfsMount) capacity() int {
	return ((m.total-m.avail)*100 + m.total - 1) / m.total
}

func (e *Env) cmdDf(_ context.Context, p *shell.Proc) int {
	kilo, posix := false, false
	var paths []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || a == "-" {
			paths = append(paths, a)
			continue
		}
		for _, c := range a[1:] {
			switch c {
			case 'k':
				kilo = true
			case 'P':
				posix = true
			case 'v', 'S', 't':
			default:
				p.Errorf("df: Unknown option -%c\nUsage: df [-kPStv] [filesystem ...] [file ...]", c)
				return 1
			}
		}
	}
	ms := e.mounts()
	if len(paths) > 0 {
		var sel []zfsMount
		for _, a := range paths {
			abs := p.Abs(a)
			if _, err := p.Sh.FS.Stat(abs); err != nil {
				p.Errorf("df: %s: EDC5129I No such file or directory.", a)
				return 1
			}
			best := ms[0]
			for _, m := range ms {
				if abs == m.point || strings.HasPrefix(abs, strings.TrimSuffix(m.point, "/")+"/") {
					if len(m.point) > len(best.point) {
						best = m
					}
				}
			}
			sel = append(sel, best)
		}
		ms = sel
	}
	if posix || kilo {
		unit := "512-blocks"
		div := 1
		if kilo {
			unit, div = "1024-blocks", 2
		}
		p.Printf("Filesystem         %s        Used  Available  Capacity Mounted on\n", unit)
		for _, m := range ms {
			p.Printf("%s", m.posixLine(div))
		}
		return 0
	}
	p.Printf("Mounted on     Filesystem                Avail/Total    Files      Status    \n")
	for _, m := range slices.Backward(ms) {
		p.Printf("%-14s %-25s %-14s %-10d Available\n", m.point, "("+m.dsn+")", strconv.Itoa(m.avail)+"/"+strconv.Itoa(m.total), m.files)
	}
	return 0
}

// peer returns the session's client address and port.
func (e *Env) peer(p *shell.Proc) (host, port string) {
	if v, ok := p.Sh.FS.Meta(env.MetaPeer); ok && v != "" {
		if h, pt, err := net.SplitHostPort(v); err == nil {
			return h, pt
		}
	}
	return env.SubnetJumpIP(e.Config.IPv4, "10.20.4.2"), "52144"
}

// maxPings is how many echoes are printed when nobody waits for them.
const maxPings = 1000

// pingLimits are the lowest and highest values of ping's numeric options.
var pingLimits = map[byte][2]int{'c': {0, math.MaxInt32}, 'l': {8, 65487}, 't': {1, 100}}

// pingFlags are the arguments of ping.
type pingFlags struct {
	values  map[byte]int // of the numeric options
	host    string
	count   int
	verbose bool
}

// pingArgs parses the arguments of ping, reporting whether they are valid.
func pingArgs(args []string) (f pingFlags, ok bool) {
	f.values = map[byte]int{'c': -1, 'l': 256, 't': 10}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) < 2 || arg[0] != '-' {
			f.host = arg
			continue
		}
		switch opt := arg[1]; opt {
		case 'c', 'l', 't', 'A', 'i', 'P', 'p', 's':
			value := arg[2:]
			if value == "" {
				i++
				if i == len(args) {
					return f, false
				}
				value = args[i]
			}
			if limits, numeric := pingLimits[opt]; numeric {
				n, err := strconv.Atoi(value)
				if err != nil || n < limits[0] || n > limits[1] {
					return f, false
				}
				f.values[opt] = n
			}
		case 'v':
			f.verbose = true
		case 'n':
		default:
			return f, false
		}
	}
	f.count = f.values['c']
	switch {
	case f.count < 0 && f.verbose:
		f.count = 3
	case f.count < 0:
		f.count = 1
	default:
	}
	return f, f.host != "" && (f.count > 0 || !f.verbose)
}

// cmdPing is the z/OS UNIX ping (oping). The LPAR reaches only its own
// networks; everything else times out.
func (e *Env) cmdPing(ctx context.Context, p *shell.Proc) int {
	flags, ok := pingArgs(p.Args[1:])
	if !ok {
		p.Errorf("Usage: ping [-?] [-A addrtype] [-c count] [-i interface] [-l length] [-n] [-P pmtu] [-p tcpname] [-s srcip] [-t timeout] [-v] host")
		return 1
	}
	values, host, count, verbose := flags.values, flags.host, flags.count, flags.verbose
	ip := host
	if net.ParseIP(host) == nil {
		switch strings.ToLower(host) {
		case "localhost":
			ip = "127.0.0.1"
		case strings.ToLower(e.Config.Hostname), e.fqdn():
			ip = e.Config.IPv4
		default:
			p.Errorf("CS V3R1: Pinging host %s. Use ^C to abort.\nUnknown host '%s'", host, host)
			return 2
		}
	}
	p.Printf("CS V3R1: Pinging host %s (%s)\n", host, ip)
	if verbose {
		p.Printf("with %d bytes of ICMP data\n", values['l'])
	}
	local := ip == "127.0.0.1" || ip == e.Config.IPv4 || ip == e.Config.Gateway
	times := make([]float64, 0, 3) // of the first replies, in milliseconds
	for i := 1; count == 0 || i <= count; i++ {
		pause := time.Duration(values['t']) * time.Second
		if local {
			pause = time.Second
			if i == count {
				pause = 0
			}
			ms := 1 + rand.Float64() //nolint:gosec // not a secret
			if len(times) < maxPings {
				times = append(times, ms)
			}
			if verbose {
				p.Printf("Ping #%d from %s: bytes=%d seq=%d ttl=64 time=%.2f ms\n", i, ip, values['l']+8, i, ms)
			} else {
				p.Printf("Ping #%d response took %.3f seconds.\n", i, ms/1000)
			}
		}
		if clock.Skips(ctx) && i == maxPings { // nobody reads on
			return p.Sleep(ctx, clock.Forever)
		}
		if status := p.Sleep(ctx, pause); status != 0 || ctx.Err() != nil {
			return 128 + 2
		}
		if !local {
			p.Printf("Ping #%d timed out\n", i)
		}
	}
	if verbose {
		received := 0
		if local {
			received = count
		}
		p.Printf("Ping statistics for %s (%s)\n  Packets: Sent=%d, Received=%d, Lost=%d (%d%% loss)\n",
			host, ip, count, received, count-received, (count-received)*100/count)
	}
	if !local {
		return 2
	}
	if verbose {
		var sum, squares float64
		for _, ms := range times {
			sum += ms
			squares += ms * ms
		}
		n := float64(len(times))
		p.Printf("  Approximate round trip times in milliseconds:\n  Minimum=%.2f ms, Maximum=%.2f ms, Average=%.2f ms, StdDev=%.2f ms\n",
			slices.Min(times), slices.Max(times), sum/n, math.Sqrt(max(squares/n-sum*sum/n/n, 0)))
	}
	return 0
}
