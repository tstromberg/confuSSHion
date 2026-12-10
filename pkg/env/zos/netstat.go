package zos

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// tcpConn is a TCP connection or listener of the stack, as the netstat
// connection reports show it.
type tcpConn struct {
	start                          time.Time
	job, id, local, foreign, state string
}

// conns returns the stack's TCP connections: each daemon's listeners, the
// TN3270 server, and the caller's own session.
func (e *Env) conns(p *shell.Proc) []tcpConn {
	var out []tcpConn
	id := 0x2a
	for _, d := range daemons() {
		for _, port := range d.ports {
			addr := "0.0.0.0"
			if d.local {
				addr = "127.0.0.1"
			}
			out = append(out, tcpConn{
				e.BootTime.Add(d.start + 20*time.Second), d.job, fmt.Sprintf("%08X", id),
				addr + ".." + strconv.Itoa(port), "0.0.0.0..0", "Listen",
			})
			id += 7
		}
	}
	// TN3270 is a started task of its own, not a z/OS UNIX process.
	out = append(out, tcpConn{e.BootTime.Add(150 * time.Second), "TN3270", fmt.Sprintf("%08X", id), "0.0.0.0..992", "0.0.0.0..0", "Listen"})
	job, local := "SSHD", "..22"
	if viaTelnet(p.Sh.FS) {
		job, local = "INETD1", "..23"
	}
	peer, port := e.peer(p)
	return append(out, tcpConn{p.Sh.Login, job, fmt.Sprintf("%08X", 0x1c4b+p.Sh.PID%97), e.Config.IPv4 + local, peer + ".." + port, "Establsh"})
}

// netstatHeader is the first line of every netstat report.
func (e *Env) netstatHeader() string {
	return fmt.Sprintf("MVS TCP/IP NETSTAT CS V3R1       TCPIP Name: TCPIP           %s\n", e.localTime(time.Now(), "15:04:05"))
}

// cmdNetstat is the z/OS UNIX netstat (onetstat). Each report has a
// letter: -c (and -a) connections, -A all details, -h home addresses,
// -r routes, -s sockets; -p names the stack.
func (e *Env) cmdNetstat(_ context.Context, proc *shell.Proc) int {
	report := ""
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			continue
		}
	letters:
		for _, c := range a[1:] {
			r := ""
			switch c {
			case '?':
				proc.Printf("Usage: netstat [-A|-a|-c|-h|-r|-s] [-p tcpname]\n")
				return 0
			case 'p':
				if strings.HasSuffix(a, "p") {
					i++ // the stack name is the next argument
				}
				break letters
			case 'a', 'c':
				r = "conn"
			case 'A':
				r = "all"
			case 'h':
				r = "home"
			case 'r':
				r = "route"
			case 's':
				r = "sockets"
			default: // other letters change no report
			}
			if report == "" {
				report = r
			}
		}
	}
	proc.Printf("%s", e.netstatHeader())
	switch report {
	case "route":
		proc.Printf("IPv4 Destinations\nDestination        Gateway         Flags    Refcnt     Interface\n" +
			"-----------        -------         -----    ------     ---------\n")
		proc.Printf("Default            %-15s UGS      0000000004 OSAQDIO1\n", e.Config.Gateway)
		proc.Printf("%-18s 0.0.0.0         US       0000000000 OSAQDIO1\n", subnet(e.Config.IPv4)+"/24")
		proc.Printf("%-18s 0.0.0.0         UH       0000000000 OSAQDIO1\n", e.Config.IPv4+"/32")
		proc.Printf("127.0.0.1/32       0.0.0.0         UH       0000000002 LOOPBACK\n")
	case "home":
		proc.Printf("Home address list:\nAddress          Link             Flg\n-------          ----             ---\n")
		proc.Printf("%-16s OSAQDIO1         P\n127.0.0.1        LOOPBACK\n", e.Config.IPv4)
	case "sockets":
		proc.Printf("Sockets interface status:\nType   Bound to               Connected to           State    Conn\n" +
			"====   ========               ============           =====    ====\n")
		// One block per client, its sockets beneath it.
		cs := e.conns(proc)
		var jobs []string
		for _, c := range cs {
			if !slices.Contains(jobs, c.job) {
				jobs = append(jobs, c.job)
			}
		}
		for i, j := range jobs {
			proc.Printf("Name: %-8s  Subtask: %08X\n", j, 0x007E6408+i*0x58)
			for _, c := range cs {
				if c.job == j {
					proc.Printf("Stream %-22s %-22s %-8s %s\n", c.local, c.foreign, c.state, c.id)
				}
			}
		}
		proc.Printf("Name: SYSLOGD   Subtask: 007E2A40\nDgram  0.0.0.0..514           *..*                   UDP      00000010\n")
	case "all":
		for _, c := range e.conns(proc) {
			start := c.start.In(e.TimeZone())
			proc.Printf("Client Name: %-8s                 Client Id: %s\n", c.job, c.id)
			proc.Printf("  Local Socket: %-21s Foreign Socket: %s\n", c.local, c.foreign)
			for _, f := range []string{"BytesIn", "BytesOut", "SegmentsIn", "SegmentsOut"} {
				proc.Printf("    %-20s%020d\n", f+":", 0)
			}
			proc.Printf("    StartDate:          %s    StartTime:         %s\n", start.Format("01/02/2006"), start.Format("15:04:05"))
			proc.Printf("    Last Touched:       %s      State:             %s\n", e.localTime(time.Now(), "15:04:05"), c.state)
		}
	default:
		proc.Printf("User Id  Conn     Local Socket           Foreign Socket         State\n" +
			"-------  ----     ------------           --------------         -----\n")
		for _, c := range e.conns(proc) {
			proc.Printf("%-8s %s %-22s %-22s %s\n", c.job, c.id, c.local, c.foreign, c.state)
		}
	}
	return 0
}

// cmdMount is the z/OS UNIX mount(1). It mounts with -f, which needs mount
// authority, or lists with -q the file systems mounted over the one that
// holds a path; it has no form that lists every mount.
func (e *Env) cmdMount(_ context.Context, p *shell.Proc) int {
	var query, mount bool
	var operands []string
	for _, a := range p.Args[1:] {
		switch {
		case a == "-q":
			query = true
		case a == "-f":
			mount = true
		case strings.HasPrefix(a, "-"):
		default:
			operands = append(operands, a)
		}
	}
	switch {
	case query && len(operands) == 1:
		ms := e.mounts()
		dir := p.Abs(operands[0])
		holder := ms[0]
		for _, m := range ms {
			if dir == m.point || strings.HasPrefix(dir, strings.TrimSuffix(m.point, "/")+"/") {
				if len(m.point) > len(holder.point) {
					holder = m
				}
			}
		}
		for _, m := range ms {
			if m.point == holder.point {
				continue
			}
			parent := ms[0]
			for _, o := range ms {
				if o.point != m.point && (o.point == "/" || strings.HasPrefix(m.point, o.point+"/")) && len(o.point) > len(parent.point) {
					parent = o
				}
			}
			if parent.point == holder.point {
				p.Printf("%s\n", m.point)
			}
		}
		return 0
	case mount && !query && len(operands) == 2 && !p.Sh.FS.Superuser():
		p.Errorf("mount: %s: EDC5139I Operation not permitted.", operands[1])
		return 1
	case mount && !query && len(operands) == 2:
		p.Errorf("mount: %s: EDC5129I No such file or directory.", strings.ToUpper(operands[0]))
		return 1
	}
	p.Errorf("Usage: mount [-t fstype] [-rv] [-a yes|no|unmount] [-o fsoptions] [-d destsys]\n" +
		"             [-s nosecurity|nosetuid] -f fsname pathname\n" +
		"       mount -q [-d destsys] [-v] pathname")
	return 1
}

func cmdUnmount(_ context.Context, p *shell.Proc) int {
	p.Errorf("unmount: EDC5139I Operation not permitted.")
	return 1
}

// cmdZfsadm answers zfsadm aggrinfo, one line per attached aggregate, and
// its help; the other subcommands need zFS administrator authority.
func (e *Env) cmdZfsadm(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: zfsadm <command> [options]\nzfsadm: Type 'zfsadm help' for a list of commands")
		return 1
	}
	switch p.Args[1] {
	case "aggrinfo":
		want := ""
		for i, a := range p.Args[2:] {
			if a == "-aggregate" && i+3 < len(p.Args) {
				want = strings.ToUpper(p.Args[i+3])
			}
		}
		p.Printf("%s", e.aggrinfo(want))
		return 0
	case "help":
		p.Printf("zfsadm: Commands are:\naggrinfo   attach    chaggr    config    configquery\n" +
			"define     detach    fileinfo  format    fsinfo    grow      help\nlsaggr     lsfs      query     setauditfid\n")
		return 0
	default:
		p.Errorf("zfsadm: %s: EDC5111I Permission denied.", path.Base(p.Args[1]))
		return 1
	}
}

// aggrinfo is zfsadm aggrinfo's report of the attached aggregates, or of
// one named aggregate.
func (e *Env) aggrinfo(want string) string {
	var b strings.Builder
	for _, m := range e.mounts() {
		if want != "" && m.dsn != want {
			continue
		}
		mode := "R/O"
		if m.readWr {
			mode = "R/W"
		}
		fmt.Fprintf(&b, "%s (%s COMP): %d K free out of total %d\n", m.dsn, mode, m.avail/2, m.total/2)
	}
	return b.String()
}

// zfsfreeReport is what KMORGAN's zfsfree.sh prints: the df -kP lines of
// file systems over 75% full, then zfsadm aggrinfo.
func (e *Env) zfsfreeReport() string {
	var b strings.Builder
	for _, m := range e.mounts() {
		if m.capacity() > 75 {
			b.WriteString(m.posixLine(2))
		}
	}
	return b.String() + e.aggrinfo("")
}
