package unicos

import (
	"fmt"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// sessionTTY is the pseudo-terminal an interactive login is given, as
// telnetd and utmp name it; ps shows it without the "tty" prefix.
const sessionTTY = "ttyp004"

// proc is one process as ps and jstat show it.
type proc struct {
	user   string
	tty    string // ps TTY column: "?" or "p004"
	cmd    string // command name, all that ps shows
	cpu    time.Duration
	pid    int
	ppid   int
	jid    int
	sz     int // core image size in 512-word blocks
	state  byte
	shared bool // a multitasking slave, sharing its master's memory
}

// daemon is a process started at boot from /etc/rc and /etc/config/daemons.
type daemon struct {
	user  string
	args  string
	share float64 // fraction of uptime spent on CPU
	pid   int
	ppid  int
	sz    int
	jid   int
}

// daemons are the processes /etc/rc and sdaemon start, in PID order.
var daemons = []daemon{
	{pid: 0, ppid: 0, user: "root", args: "swapper", share: 0.0011, sz: 0},
	{pid: 1, ppid: 0, user: "root", args: "/etc/init", share: 0.00002, sz: 41},
	{pid: 63, ppid: 1, user: "root", args: "/etc/errdemon", share: 0.000004, sz: 38, jid: 2},
	{pid: 71, ppid: 1, user: "root", args: "/etc/cron", share: 0.00003, sz: 52, jid: 3},
	{pid: 76, ppid: 1, user: "root", args: "/usr/lib/msg/msgdaemon", share: 0.000002, sz: 61, jid: 4},
	{pid: 88, ppid: 1, user: "root", args: "/etc/syslogd", share: 0.00001, sz: 47, jid: 5},
	{pid: 101, ppid: 1, user: "root", args: "/etc/inetd /etc/inetd.conf", share: 0.00002, sz: 55, jid: 6},
	{pid: 109, ppid: 1, user: "root", args: "/usr/lib/sendmail -bd -q30m", share: 0.00001, sz: 118, jid: 7},
	{pid: 115, ppid: 1, user: "root", args: "/usr/lib/lpd -l", share: 0.000001, sz: 44, jid: 8},
	{pid: 122, ppid: 1, user: "root", args: "/etc/portmap -i", share: 0.000003, sz: 36, jid: 9},
	{pid: 127, ppid: 1, user: "root", args: "/etc/ntpd -r4", share: 0.00004, sz: 58, jid: 10},
	{pid: 134, ppid: 1, user: "root", args: "/etc/nfsd 4", share: 0.00002, sz: 31, jid: 11},
	{pid: 141, ppid: 1, user: "root", args: "/etc/mountd", share: 0.000001, sz: 49, jid: 12},
	{pid: 146, ppid: 1, user: "root", args: "/etc/biod 4", share: 0.000005, sz: 29, jid: 13},
	{pid: 158, ppid: 1, user: "root", args: "/usr/lib/tp/tpdaemon -cr", share: 0.00006, sz: 97, jid: 14},
	{pid: 166, ppid: 1, user: "root", args: "/usr/lib/dm/dmdaemon", share: 0.0002, sz: 212, jid: 15},
	{pid: 174, ppid: 1, user: "root", args: "/usr/lib/nqs/nqsdaemon", share: 0.0003, sz: 164, jid: 16},
	{pid: 176, ppid: 174, user: "root", args: "/usr/lib/nqs/logdaemon", share: 0.00001, sz: 40, jid: 16},
	{pid: 177, ppid: 174, user: "root", args: "/usr/lib/nqs/netdaemon", share: 0.00001, sz: 52, jid: 16},
	{pid: 183, ppid: 1, user: "root", args: "/usr/lib/sam/samdaemon", share: 0.00008, sz: 73, jid: 17},
	{pid: 398, ppid: 1, user: "root", args: "/usr/local/sbin/sshd", share: 0.00002, sz: 96, jid: 18},
}

// nqsRequest is one NQS batch request.
type nqsRequest struct {
	name    string
	user    string
	queue   string
	state   string        // qstat ST column: R05 (running, 5 processes), Q, W, H
	program string        // the executable the job script runs
	started time.Duration // how long ago it started running
	cpus    float64       // average CPUs busy, at most one per task
	tasks   int           // processes the program runs as (multitasking)
	seq     int
	jid     int
	prty    int
	reqMem  int // memory limit, Kwords
	reqTim  int // CPU time limit, seconds
	pid     int
	sz      int // blocks (clicks) in use
}

// requests are the batch requests NQS knows about.
var requests = []nqsRequest{
	{
		// NCPUS=4 under cpu -n 0-3: a master and three slave tasks.
		seq: 4113, name: "ccm3_t42", user: "mrivera", queue: "long", state: "R05", jid: 2207, prty: 31,
		reqMem: 49152, reqTim: 432000, pid: 31877, program: "ccm3.x",
		started: 31*time.Hour + 12*time.Minute, cpus: 3.1, tasks: 4, sz: 88920,
	},
	{
		seq: 4120, name: "wing3d", user: "hpark", queue: "medium", state: "R02", jid: 2231, prty: 24,
		reqMem: 16384, reqTim: 14400, pid: 33104, program: "wing3d.x",
		started: 2*time.Hour + 47*time.Minute, cpus: 0.94, tasks: 1, sz: 29440,
	},
	{seq: 4121, name: "wing3d_b", user: "hpark", queue: "medium", state: "Q", prty: 24, reqMem: 16384, reqTim: 14400},
	{seq: 4117, name: "ens_post", user: "mrivera", queue: "weekend", state: "W", prty: 20, reqMem: 8192, reqTim: 28800},
}

func (r nqsRequest) id(host string) string { return fmt.Sprintf("%d.%s", r.seq, host) }

func (r nqsRequest) running() bool { return r.state[0] == 'R' }

// cpuUsed is the CPU time a running request has consumed.
func (r nqsRequest) cpuUsed() time.Duration { return time.Duration(float64(r.started) * r.cpus) }

// memNow is qstat's REQMEM: the kilowords a running request is consuming,
// or its limit while it waits.
func (r nqsRequest) memNow() int {
	if r.running() {
		return r.sz / 2
	}
	return r.reqMem
}

// timeLeft is qstat's REQTIM: the CPU seconds a request has remaining.
func (r nqsRequest) timeLeft() int { return r.reqTim - int(r.cpuUsed().Seconds()) }

// processes returns every process on the machine for p's session: the boot
// daemons, Apache, the currently running batch jobs (reflecting qdel -k),
// and the caller's own shell and the programs it started.
func (e *Env) processes(p *shell.Proc) []proc {
	out := e.systemProcsFor(activeRequests(p.Sh.FS))
	user := p.Sh.FS.User
	tty := "?"
	if p.Sh.OnTerminal() {
		tty = sessionTTY[3:]
	}
	jid := sessionJID(p)
	// The connection's sshd stays in the listener's job (18); the login
	// shell starts the session's own.
	sh := "sh"
	if u, ok := lookupAccount(user); ok {
		sh = baseCmd(u.shell)
	}
	out = append(out,
		proc{pid: p.Sh.PID - 1, ppid: 398, jid: 18, user: "root", tty: "?", cmd: "sshd", sz: 99, state: 'S'},
		proc{pid: p.Sh.PID, ppid: p.Sh.PID - 1, jid: jid, user: user, tty: tty, cmd: sh, sz: 46, state: 'S'},
	)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		vt, vjid, state, sz := tty, jid, byte('S'), 52
		if vp.State != "" {
			vt, vjid, state, sz = "?", 2100, vp.State[0], max(vp.RSSKB/4, 1)
		}
		out = append(out, proc{
			pid: vp.PID, ppid: vp.PPID, jid: vjid, user: vp.User, tty: vt, cmd: baseCmd(vp.Cmd),
			sz: sz, state: state, cpu: vp.CPU,
		})
	}
	return out
}

// systemProcs returns the processes every session sees at boot: the boot
// daemons, Apache, and the running batch jobs.
func (e *Env) systemProcs() []proc {
	return e.systemProcsFor(requests)
}

func (e *Env) systemProcsFor(reqs []nqsRequest) []proc {
	up := time.Since(e.BootTime)
	var out []proc
	for _, d := range daemons {
		out = append(out, proc{
			pid: d.pid, ppid: d.ppid, jid: d.jid, user: d.user, tty: "?", cmd: baseCmd(d.args),
			cpu: time.Duration(float64(up) * d.share), sz: d.sz, state: 'S',
		})
	}
	ds := e.web.daemons()
	for i := range ds {
		d := &ds[i]
		out = append(out, proc{
			pid: d.PID, ppid: d.PPID, jid: 19, user: d.User, tty: "?", cmd: "httpd",
			cpu: d.CPU, sz: 88 + i, state: 'S',
		})
	}
	for i := range reqs {
		r := &reqs[i]
		if !r.running() {
			continue
		}
		u, _ := lookupAccount(r.user)
		out = append(out, proc{
			pid: r.pid - 7, ppid: 174, jid: r.jid, user: r.user, tty: "?", cmd: baseCmd(u.shell),
			cpu: 900 * time.Millisecond, sz: 46, state: 'S',
		})
		for t := range r.tasks {
			pr := proc{
				pid: r.pid + t, ppid: r.pid, jid: r.jid, user: r.user, tty: "?", cmd: r.program,
				cpu: r.cpuUsed() / time.Duration(r.tasks), sz: r.sz, state: 'R', shared: t > 0,
			}
			if t == 0 {
				pr.ppid = r.pid - 7
			}
			out = append(out, pr)
		}
	}
	return out
}

// sessionJID is the UNICOS job ID of p's login session.
func sessionJID(p *shell.Proc) int { return 2300 + p.Sh.PID%500 }

func baseCmd(args string) string {
	cmd := args
	for i := range len(args) {
		if args[i] == ' ' {
			cmd = args[:i]
			break
		}
	}
	for i := len(cmd) - 1; i >= 0; i-- {
		if cmd[i] == '/' {
			return cmd[i+1:]
		}
	}
	return cmd
}

// cpuTime formats a cumulative CPU time as ps prints it: minutes:seconds.
func cpuTime(d time.Duration) string {
	s := int(d / time.Second)
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}
