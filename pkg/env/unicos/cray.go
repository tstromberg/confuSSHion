package unicos

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	nqsVersion = "NQS 3.3"
	nqsSpool   = "/usr/spool/nqs/private/requests"
	nqsDeleted = "/usr/spool/nqs/private/deleted"
	dmRecalled = "/usr/spool/dm/recalled"
	dmMigrated = "/usr/spool/dm/migrated"
	nextSeq    = 4126
)

// queue is one NQS batch queue.
type queue struct {
	name    string
	cpu     string
	mem     string
	limit   int
	enabled bool
	started bool
}

var queues = []queue{
	{name: "express", limit: 2, cpu: "10:00", mem: "8Mw", enabled: true, started: true},
	{name: "short", limit: 4, cpu: "1:00:00", mem: "16Mw", enabled: true, started: true},
	{name: "medium", limit: 3, cpu: "4:00:00", mem: "32Mw", enabled: true, started: true},
	{name: "long", limit: 2, cpu: "120:00:00", mem: "64Mw", enabled: true, started: true},
	{name: "weekend", limit: 1, cpu: "60:00:00", mem: "100Mw", enabled: true, started: false},
}

func knownQueue(name string) bool {
	return slices.ContainsFunc(queues, func(q queue) bool { return q.name == name })
}

// rootView returns fsys as the privileged NQS and DMF daemons see it.
func rootView(fsys *vfs.FS) *vfs.FS {
	return &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: "root", Group: "root", SkipSampleHooks: true}
}

// activeRequests returns the batch requests NQS holds for this session:
// the machine's own, less those deleted, plus those the visitor submitted.
func activeRequests(fsys *vfs.FS) []nqsRequest {
	var out []nqsRequest
	var deleted []string
	if fsys != nil {
		deleted, _ = rootView(fsys).ReadDir(nqsDeleted) //nolint:errcheck // no deletions yet
	}
	for i := range requests {
		r := &requests[i]
		if !slices.Contains(deleted, strconv.Itoa(r.seq)) {
			out = append(out, *r)
		}
	}
	if fsys == nil {
		return out
	}
	names, _ := rootView(fsys).ReadDir(nqsSpool) //nolint:errcheck // an empty spool
	for _, n := range names {
		data, err := rootView(fsys).ReadFileLimit(nqsSpool+"/"+n, 4096)
		if err != nil {
			continue
		}
		seq, err := strconv.Atoi(n)
		if err != nil || slices.Contains(deleted, n) {
			continue
		}
		r := nqsRequest{seq: seq, state: "Q", prty: 20, reqMem: 8192, reqTim: 3600}
		for line := range strings.SplitSeq(string(data), "\n") {
			k, v, ok := strings.Cut(strings.TrimPrefix(line, "#NQS "), "=")
			if !ok || !strings.HasPrefix(line, "#NQS ") {
				continue
			}
			switch k {
			case "name":
				r.name = v
			case "user":
				r.user = v
			case "queue":
				r.queue = v
			default:
			}
		}
		out = append(out, r)
	}
	return out
}

// qstatAll renders qstat -a, optionally for one queue or user.
func qstatAll(host, queueName, user string) string {
	return renderQstat(host, requests, queueName, user)
}

func renderQstat(host string, reqs []nqsRequest, queueName, user string) string {
	var b strings.Builder
	var rows []nqsRequest
	for i := range reqs {
		r := &reqs[i]
		if queueName != "" && r.queue != queueName || user != "" && r.user != user {
			continue
		}
		rows = append(rows, *r)
	}
	if len(rows) == 0 {
		b.WriteString("no batch queue entries\n")
	} else {
		fmt.Fprintf(&b, "-------------------------------\n%s BATCH REQUEST SUMMARY\n-------------------------------\n", nqsVersion)
		b.WriteString("IDENTIFIER    NAME    USER     QUEUE                 JID  PRTY REQMEM REQTIM ST\n")
		b.WriteString("------------- ------- -------- --------------------- ---- ---- ------ ------ ---\n")
		for i := range rows {
			r := &rows[i]
			jid := ""
			if r.running() {
				jid = strconv.Itoa(r.jid)
			}
			fmt.Fprintf(&b, "%-13.13s %-7.7s %-8.8s %-21.21s %4s %4d %6d %6d %s\n",
				r.id(host), r.name, r.user, r.queue+"@"+host, jid, r.prty, r.memNow(), r.timeLeft(), r.state)
		}
	}
	b.WriteString("no pipe queue entries\nno device queue entries\n")
	return b.String()
}

func (e *Env) cmdQstat(_ context.Context, p *shell.Proc) int {
	var all, batch, full bool
	var user, queueName string
	var ids []string
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-a":
			all = true
		case a == "-b":
			batch = true
		case a == "-f":
			full = true
		case a == "-u" && i+1 < len(args):
			i++
			user = args[i]
		case a == "-p" || a == "-d" || a == "-l" || a == "-s" || a == "-m" || a == "-x":
		case strings.HasPrefix(a, "-"):
			p.Errorf("nqs-4510 qstat: CAUTION\n  Invalid option <%s>.", a)
			p.Errorf("Usage: qstat [-a] [-b] [-d] [-f] [-l] [-m] [-p] [-s] [-x] [-u user] [queue|request-id ...]")
			return 2
		case strings.Contains(a, ".") || strings.Trim(a, "0123456789") == "":
			ids = append(ids, a)
		default:
			queueName = strings.TrimSuffix(a, "@"+e.Config.Hostname)
		}
	}
	reqs := activeRequests(p.Sh.FS)
	if batch {
		p.Printf("%s", queueSummary(e.Config.Hostname, reqs))
		return 0
	}
	var rows []nqsRequest
	if len(ids) > 0 {
		for _, id := range ids {
			r, ok := findRequest(reqs, id)
			if !ok {
				p.Errorf("nqs-4519 qstat: CAUTION\n  Request <%s> does not exist.", id)
				continue
			}
			rows = append(rows, r)
		}
		if len(rows) == 0 {
			return 1
		}
	} else {
		if !all && user == "" && p.Sh.FS.User != "root" {
			user = p.Sh.FS.User
		}
		for i := range reqs {
			r := &reqs[i]
			if (queueName == "" || r.queue == queueName) && (user == "" || r.user == user) {
				rows = append(rows, *r)
			}
		}
	}
	if !full || len(rows) == 0 {
		p.Printf("%s", renderQstat(e.Config.Hostname, rows, "", ""))
		return 0
	}
	for i := range rows {
		p.Printf("%s", fullRequest(e.Config.Hostname, &rows[i]))
	}
	return 0
}

func findRequest(reqs []nqsRequest, id string) (nqsRequest, bool) {
	seq, _, _ := strings.Cut(id, ".")
	for i := range reqs {
		r := &reqs[i]
		if strconv.Itoa(r.seq) == seq {
			return *r, true
		}
	}
	return nqsRequest{}, false
}

func queueSummary(host string, reqs []nqsRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-----------------------------\n%s BATCH QUEUE SUMMARY\n-----------------------------\n", nqsVersion)
	b.WriteString("QUEUE NAME              LIM TOT ENA STS QUE RUN WAI HLD ARR EXI\n")
	rule := "----------------------- --- --- --- --- --- --- --- --- --- ---\n"
	b.WriteString(rule)
	var tt, tq, tr, tw, th int
	for _, q := range queues {
		var tot, que, run, wai, hld int
		for i := range reqs {
			r := &reqs[i]
			if r.queue != q.name {
				continue
			}
			tot++
			switch r.state[0] {
			case 'R':
				run++
			case 'W':
				wai++
			case 'H':
				hld++
			default:
				que++
			}
		}
		ena, sts := "no", "off"
		if q.enabled {
			ena = "yes"
		}
		if q.started {
			sts = "on"
		}
		fmt.Fprintf(&b, "%-23s %3d %3d %3s %3s %3d %3d %3d %3d %3d %3d\n", q.name, q.limit, tot, ena, sts, que, run, wai, hld, 0, 0)
		tt += tot
		tq += que
		tr += run
		tw += wai
		th += hld
	}
	b.WriteString(rule)
	fmt.Fprintf(&b, "%-23s %3d %3d         %3d %3d %3d %3d %3d %3d\n", host, 6, tt, tq, tr, tw, th, 0, 0)
	b.WriteString(rule)
	return b.String()
}

func fullRequest(host string, r *nqsRequest) string {
	status := map[byte]string{'R': "RUNNING", 'Q': "QUEUED", 'W': "WAITING", 'H': "HOLDING"}[r.state[0]]
	var b strings.Builder
	fmt.Fprintf(&b, "-----------------------------------\n%s BATCH REQUEST: %-15s Status: %s\n-----------------------------------\n",
		nqsVersion, r.name, status)
	if r.running() {
		fmt.Fprintf(&b, "\t\t%c Processes Active\n", r.state[2])
	}
	fmt.Fprintf(&b, "  Request Number:  %s\n  Owner:           %s\n  Queue:           %s@%s\n  Priority:        %d\n",
		r.id(host), r.user, r.queue, host, r.prty)
	if r.running() {
		fmt.Fprintf(&b, "  Job Identifier:  %d\n", r.jid)
	}
	fmt.Fprintf(&b, "\n  RESOURCES          LIMIT          USED\n  Per-req CPU time   %-14d %d\n  Per-req memory     %-14s %dkw\n\n",
		r.reqTim, int(r.cpuUsed().Seconds()), strconv.Itoa(r.reqMem)+"kw", r.sz/2)
	return b.String()
}

func (e *Env) cmdQsub(_ context.Context, p *shell.Proc) int {
	queueName, name, script := "", "", ""
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-q" || a == "-r" || a == "-o" || a == "-e" || a == "-s" || a == "-a" || a == "-A" || a == "-p" ||
			(strings.HasPrefix(a, "-l") && len(a) == 3):
			if i+1 >= len(args) {
				p.Errorf("nqs-4511 qsub: CAUTION\n  Option <%s> requires an argument.", a)
				return 2
			}
			i++
			switch a {
			case "-q":
				queueName = args[i]
			case "-r":
				name = args[i]
			default:
			}
		case strings.HasPrefix(a, "-"):
		default:
			script = a
		}
	}
	var body []byte
	if script != "" {
		data, err := p.Sh.FS.ReadFile(p.Abs(script))
		if err != nil {
			p.Errorf("nqs-4516 qsub: CAUTION\n  Unable to open script file <%s>.", script)
			return 2
		}
		body = data
		if name == "" {
			name = path.Base(script)
		}
	} else {
		data, _ := io.ReadAll(io.LimitReader(p.Stdin, 64<<10)) //nolint:errcheck // a short script is submitted as read
		body = data
		if name == "" {
			name = "STDIN"
		}
	}
	dq, dn := qsubDirectives(body)
	if queueName == "" {
		queueName = dq
	}
	if dn != "" && (name == "STDIN" || name == path.Base(script)) {
		name = dn
	}
	if queueName == "" {
		queueName = "short"
	}
	if !knownQueue(queueName) {
		p.Errorf("nqs_4517 qsub: CAUTION\n  No such queue <%s> at local host.", queueName)
		return 2
	}
	user := p.Sh.FS.User
	usr, _ := e.LookupPersonaUser(user)
	root := rootView(p.Sh.FS)
	existing, _ := root.ReadDir(nqsSpool) //nolint:errcheck // an empty spool
	seq := nextSeq + len(existing)
	rec := fmt.Sprintf("#NQS name=%s\n#NQS user=%s\n#NQS queue=%s\n%s", name, user, queueName, body)
	if err := root.WriteFile(fmt.Sprintf("%s/%d", nqsSpool, seq), []byte(rec), 0o600, false); err != nil {
		p.Errorf("nqs-4520 qsub: ERROR\n  Unable to queue request: %v.", err)
		return 3
	}
	p.Printf("nqs-181 qsub: INFO\n  Request <%d.%s>: Submitted to queue <%s> by <%s(%d)>.\n",
		seq, e.Config.Hostname, queueName, user, usr.UID)
	return 0
}

// qsubDirectives returns the queue and request name a job script's #QSUB
// lines ask for.
func qsubDirectives(body []byte) (queueName, name string) {
	for line := range strings.SplitSeq(string(body), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "#QSUB" {
			continue
		}
		switch f[1] {
		case "-q":
			if queueName == "" {
				queueName = f[2]
			}
		case "-r":
			name = f[2]
		default:
		}
	}
	return queueName, name
}

func (e *Env) cmdQdel(_ context.Context, p *shell.Proc) int {
	kill := false
	var ids []string
	for _, a := range p.Args[1:] {
		switch {
		case a == "-k":
			kill = true
		case strings.HasPrefix(a, "-"):
		default:
			ids = append(ids, a)
		}
	}
	if len(ids) == 0 {
		p.Errorf("Usage: qdel [-k] [-u username] request-id ...")
		return 2
	}
	user := p.Sh.FS.User
	usr, _ := e.LookupPersonaUser(user)
	reqs := activeRequests(p.Sh.FS)
	rc := 0
	for _, id := range ids {
		r, ok := findRequest(reqs, id)
		switch {
		case !ok:
			p.Printf("nqs-4519 qdel: CAUTION\n  Request <%s> does not exist.\n", id)
			rc = 1
		case r.user != user && user != "root":
			p.Printf("nqs-4522 qdel: CAUTION\n  Request <%s>: Insufficient privilege to delete request.\n", r.id(e.Config.Hostname))
			rc = 1
		case r.running() && !kill:
			p.Printf("nqs-462 qdel: WARNING\n  Request <%s>: is running on local host.\n", r.id(e.Config.Hostname))
			rc = 1
		default:
			if err := rootView(p.Sh.FS).WriteFile(fmt.Sprintf("%s/%d", nqsDeleted, r.seq), nil, 0o600, false); err != nil {
				rc = 1
				continue
			}
			p.Printf("nqs-98 qdel: INFO\n  Request <%s>: Deleted by <%s(%d)>.\n", r.id(e.Config.Hostname), user, usr.UID)
		}
	}
	return rc
}

// cmdQmgr is the NQS manager's interactive interface.
func (e *Env) cmdQmgr(_ context.Context, p *shell.Proc) int {
	tty := p.Sh.TTY
	interactive := tty != nil && p.Stdin == p.Sh.Stdin
	var in *bufio.Reader
	if !interactive {
		in = bufio.NewReader(io.LimitReader(p.Stdin, 64<<10))
	}
	for range 200 {
		var line string
		var err error
		if interactive {
			tty.SetPrompt("Qmgr: ")
			line, err = tty.ReadLine()
		} else {
			p.Printf("Qmgr: ")
			line, err = in.ReadString('\n')
		}
		line = strings.TrimSpace(line)
		if err != nil && line == "" {
			p.Printf("\n")
			return 0
		}
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 {
			continue
		}
		if !interactive {
			p.Printf("%s\n", line)
		}
		switch {
		case f[0] == "exit" || f[0] == "quit":
			return 0
		case f[0] == "help" || f[0] == "?":
			p.Printf("Commands: abort, create, delete, disable, enable, exit, help, hold, lock, modify,\n" +
				"          move, purge, quit, release, set, show, shutdown, start, stop, unlock\n")
		case strings.HasPrefix(f[0], "sho"):
			e.qmgrShow(p, f[1:])
		case slices.Contains([]string{
			"abort", "create", "delete", "disable", "enable", "hold", "lock", "modify",
			"move", "purge", "release", "set", "shutdown", "start", "stop", "unlock", "add",
		}, f[0]):
			if p.Sh.FS.User != "root" && p.Sh.FS.User != "dkowalsk" {
				p.Printf("NQS manager[TCML_INSUFFPRV]: Insufficient privilege to perform operation.\n")
				continue
			}
			p.Printf("NQS manager[TCML_COMPLETE ]:  Transaction complete at local host.\n")
		default:
			p.Printf("NQS manager[TCML_SYNTAX   ]:  Unrecognized command.\n")
		}
	}
	return 0
}

func (e *Env) qmgrShow(p *shell.Proc, f []string) {
	what := ""
	if len(f) > 0 {
		what = f[0]
	}
	switch {
	case strings.HasPrefix(what, "que"):
		p.Printf("%s", queueSummary(e.Config.Hostname, activeRequests(p.Sh.FS)))
	case strings.HasPrefix(what, "man"):
		p.Printf("\n   root:m\n   dkowalsk:m\n   oper:o\n\n")
	case strings.HasPrefix(what, "par"):
		p.Printf("\n  Checkpoint directory = /usr/spool/nqs/private/root/chkt\n" +
			"  Debug level = 0\n  Default batch_request priority = 20\n" +
			"  Default batch_request queue = short\n  Default destination_retry time = 72 hours\n" +
			"  Default destination_retry wait = 5 minutes\n  Default return_request_limit = 0\n" +
			"  Global batch run-limit:       6\n  Global batch user run-limit:  2\n" +
			"  Log_file = /usr/spool/nqs/log\n  Mail account = root\n  Maximum global batch run-limit = 6\n" +
			"  Netdaemon = /usr/lib/nqs/netdaemon\n  Network client = /usr/lib/nqs/netclient\n" +
			"  Network retry time = 31 seconds\n  Network server = /usr/lib/nqs/netserver\n" +
			"  Periodic_checkpoint = OFF\n  Snapfile = /usr/spool/nqs/nqs_snapfile\n\n" +
			"  Job Scheduling:   Configured = nqs normal   Active = nqs normal\n\n")
	default:
		p.Printf("NQS manager[TCML_SYNTAX   ]:  Show what? (all, limits_supported, long, managers, parameters, queue)\n")
	}
}

// cmdJstat is jstat(1): the active jobs and their limits. Memory is in
// clicks of 512 words, and "****" means no limit.
func (e *Env) cmdJstat(_ context.Context, p *shell.Proc) int {
	procs := append(e.processes(p), proc{
		pid: p.PID, ppid: p.Sh.PID, jid: sessionJID(p), user: p.Sh.FS.User, cmd: "jstat", sz: 58, state: 'R',
	})
	args := p.Args[1:]
	if len(args) >= 1 && strings.HasPrefix(args[0], "-j") {
		jidStr := strings.TrimPrefix(args[0], "-j")
		if jidStr == "" && len(args) > 1 {
			jidStr = args[1]
		}
		jid, _ := strconv.Atoi(jidStr) //nolint:errcheck // jstat uses 0 for a jid that is not a number
		p.Printf("  pid   status   state    utime    stime    size    addr  system call     command\n")
		p.Printf("  ---   ------   -----    -----    -----    ----    ----  -----------     -------\n")
		for _, pr := range procs {
			if pr.jid != jid {
				continue
			}
			status, state, call := "sleep", "SLEEP", "read"
			if pr.state == 'R' {
				status, state, call = "run", "ONPROC", "-"
			}
			p.Printf("%5d   %-6s   %-6s %8.2f %8.2f %7d %7d  %-15s %s\n", pr.pid, status, state, pr.cpu.Seconds(),
				pr.cpu.Seconds()/90, pr.sz, 2097152+pr.pid*64, call, pr.cmd)
		}
		return 0
	}
	type job struct {
		owner   string
		cmd     string
		memLim  string
		cpuLim  string
		nproc   int
		procLim int
		mem     int
		cpu     time.Duration
	}
	var jobs []int
	byJID := map[int]*job{}
	for _, pr := range procs {
		if pr.jid < 100 {
			continue // system daemons have no job of their own to show
		}
		j, ok := byJID[pr.jid]
		if !ok {
			j = &job{owner: pr.user, memLim: "****", cpuLim: "****", procLim: procLimit(pr.user, false)}
			byJID[pr.jid] = j
			jobs = append(jobs, pr.jid)
		}
		if pr.user != "root" {
			j.owner = pr.user
		}
		j.nproc++
		if !pr.shared {
			j.mem += pr.sz
		}
		j.cpu += pr.cpu
		j.cmd = pr.cmd
		for i := range requests {
			r := &requests[i]
			if r.jid == pr.jid {
				j.memLim, j.cpuLim, j.cmd = strconv.Itoa(r.reqMem*2), strconv.Itoa(r.reqTim), r.program
				j.procLim = procLimit(r.user, true)
			}
		}
	}
	slices.Sort(jobs)
	p.Printf("                  nproc       sds          memory          cpu\n")
	p.Printf("   jid  owner    use  lim   use   lim    use     lim     use     lim  command\n")
	p.Printf("   ---  -----    ---  ---   ---   ---    ---     ---     ---     ---  -------\n")
	for _, jid := range jobs {
		j := byJID[jid]
		p.Printf("%6d  %-8s %3d  %3d     0  ****  %5d  %6s  %6d  %6s  %s\n", jid, j.owner, j.nproc, j.procLim, j.mem, j.memLim,
			int(j.cpu.Seconds()), j.cpuLim, j.cmd)
	}
	return 0
}

// cmdJa is ja(1). Run bare, it enables job accounting for the session by
// creating $TMPDIR/.jacct<jid>; the reports read that file, which only
// exists once accounting is on, and -t ends accounting by removing it.
func (e *Env) cmdJa(_ context.Context, p *shell.Proc) int {
	report, terminate := false, false
	file := ""
	for _, a := range p.Args[1:] {
		switch {
		case !strings.HasPrefix(a, "-"):
			file = a
		case strings.ContainsAny(a, "cfos"):
			report = true
			terminate = terminate || strings.Contains(a, "t")
		case strings.Contains(a, "t"):
			terminate = true
		default:
		}
	}
	if file == "" {
		tmp := p.Env["TMPDIR"]
		if tmp == "" {
			tmp = "/tmp"
		}
		file = fmt.Sprintf("%s/.jacct%d", tmp, sessionJID(p))
	}
	abs := p.Abs(file)
	st, err := p.Sh.FS.Stat(abs)
	if !report && !terminate {
		if err == nil {
			return 0 // already enabled
		}
		if err := p.Sh.FS.WriteFile(abs, []byte(strconv.Itoa(len(p.Sh.History))+"\n"), 0o600, false); err != nil {
			p.Errorf("ja: cannot create %s: Permission denied", file)
			return 1
		}
		return 0
	}
	if err != nil {
		p.Errorf("ja: cannot open job accounting file %s: No such file or directory", file)
		return 1
	}
	if report {
		enabledAt := 0
		if data, err := p.Sh.FS.ReadFileLimit(abs, 64); err == nil {
			enabledAt, _ = strconv.Atoi(strings.TrimSpace(string(data))) //nolint:errcheck // a damaged file counts from zero
		}
		e.jaSummary(p, abs, st.MTime, max(1, len(p.Sh.History)-enabledAt))
	}
	if terminate {
		if err := p.Sh.FS.Remove(abs); err != nil {
			p.Errorf("ja: cannot remove %s: Permission denied", file)
			return 1
		}
	}
	return 0
}

// jaSummary prints ja -s, the summary report, for the accounting file abs
// created at enabled.
func (e *Env) jaSummary(p *shell.Proc, abs string, enabled time.Time, commands int) {
	zone := e.TimeZone()
	user := p.Sh.FS.User
	acct, ok := lookupAccount(user)
	if !ok {
		usr, _ := e.LookupPersonaUser(user)
		acct = account{name: user, uid: usr.UID, gid: usr.GID, acid: usr.GID}
	}
	start := enabled.In(zone)
	now := time.Now().In(zone)
	elapsed := int(now.Sub(start).Seconds())
	p.Printf("Job Accounting - Summary Report\n")
	p.Printf("===============================\n\n")
	p.Printf("Job Accounting File Name               : %s\n", abs)
	p.Printf("Operating System                       : %s %s %s %s %s\n", sysname, e.Config.Hostname, release, version, machine)
	p.Printf("User Name (ID)                         : %s (%d)\n", acct.name, acct.uid)
	p.Printf("Group Name (ID)                        : %s (%d)\n", groupName(acct.gid), acct.gid)
	p.Printf("Account Name (ID)                      : %s (%d)\n", groupName(acct.acid), acct.acid)
	p.Printf("Job ID                                 : %d\n", sessionJID(p))
	p.Printf("Report Starts                          : %s\n", start.Format("01/02/06 15:04:05"))
	p.Printf("Report Ends                            : %s\n", now.Format("01/02/06 15:04:05"))
	p.Printf("Elapsed Time                           :   %10d      Seconds\n", elapsed)
	p.Printf("User CPU Time                          :   %12.4f    Seconds\n", float64(elapsed)*0.0004+0.0312)
	p.Printf("System CPU Time                        :   %12.4f    Seconds\n", float64(elapsed)*0.0002+0.0119)
	p.Printf("I/O Wait Time (Locked)                 :   %12.4f    Seconds\n", 0.0411)
	p.Printf("I/O Wait Time (Unlocked)               :   %12.4f    Seconds\n", 0.0083)
	p.Printf("CPU Time Memory Integral               :   %12.4f    Mword-seconds\n", 0.0207)
	p.Printf("SDS Time Memory Integral               :   %12.4f    Mword-seconds\n", 0.0)
	p.Printf("I/O Wait Time Memory Integral          :   %12.4f    Mword-seconds\n", 0.0031)
	p.Printf("Data Transferred                       :   %12.4f    MWords\n", 0.0014)
	p.Printf("Maximum memory used                    :   %12.4f    MWords\n", 0.1182)
	p.Printf("Logical I/O Requests                   :   %10d\n", 41)
	p.Printf("Physical I/O Requests                  :   %10d\n", 17)
	p.Printf("Number of Commands                     :   %10d\n", commands)
	p.Printf("Billing Units                          :   %12.4f\n", 0.0)
}

// cmdUdbsee prints user database records as udbgen source.
func cmdUdbsee(_ context.Context, p *shell.Proc) int {
	all := false
	var ids []string
	for _, a := range p.Args[1:] {
		switch {
		case a == "-a" || a == "-d":
			all = true
		case a == "-h":
			p.Errorf("usage: udbsee [-g] [-l] [-q] [-s] [-u] [-v] [-o filename] [-p udb_path] [id]")
			return 0
		case strings.HasPrefix(a, "-"):
		default:
			ids = append(ids, a)
		}
	}
	privileged := p.Sh.FS.User == "root"
	var recs []account
	switch {
	case all:
		recs = accounts
	case len(ids) == 0:
		a, ok := lookupAccount(p.Sh.FS.User)
		if !ok {
			p.Errorf("udbsee: no udb entry for uid %d", 1100)
			return 1
		}
		recs = []account{a}
	default:
		for _, id := range ids {
			a, ok := lookupAccount(id)
			if !ok {
				if uid, err := strconv.Atoi(id); err == nil {
					for i := range accounts {
						c := &accounts[i]
						if c.uid == uid {
							a, ok = *c, true
						}
					}
				}
			}
			if !ok {
				p.Errorf("udbsee: %s: no such user", id)
				return 1
			}
			recs = append(recs, a)
		}
	}
	for i := range recs {
		a := &recs[i]
		if i > 0 {
			p.Printf("\n")
		}
		p.Printf("%s", udbRecord(a, privileged))
	}
	return 0
}

func udbRecord(a *account, privileged bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create  :%s:    uid       :%d:\n", a.name, a.uid)
	fmt.Fprintf(&b, "        comment   :%s:\n", a.gecos)
	if privileged {
		fmt.Fprintf(&b, "        passwd    :%s:\n", a.hash)
		if a.uid >= 1000 {
			b.WriteString("        pwage     :-force,-superuser,\n                   26w,1w,1009843200: #Max,min age,changed 01/01/02 00:00:00\n")
		}
	}
	gids := a.gids
	if len(gids) == 0 {
		gids = []int{a.gid}
	}
	fmt.Fprintf(&b, "        gids      :%s:\n", joinInts(gids))
	acid := a.acid
	if acid == 0 && a.uid != 0 {
		acid = a.gid
	}
	fmt.Fprintf(&b, "        acids     :%d:\n", acid)
	fmt.Fprintf(&b, "        dir       :%s:\n", a.home)
	if a.shell != shellPath {
		fmt.Fprintf(&b, "        shell     :%s:\n", a.shell)
	}
	b.WriteString("        resgrp            :0: # uid\n")
	for _, kind := range []string{"b", "i"} {
		fmt.Fprintf(&b, "        jproclim[%s]       :%d:\n", kind, procLimit(a.name, kind == "b"))
		for _, lim := range []string{"jcpulim", "jmemlim", "jfilelim", "pcpulim", "pmemlim", "pfilelim"} {
			fmt.Fprintf(&b, "        %s[%s]%s:unlimited:\n", lim, kind, strings.Repeat(" ", 9-len(lim)))
		}
	}
	return b.String()
}

// procLimit is a user's per-job process limit from the UDB: jproclim[b] for
// batch jobs, jproclim[i] for interactive ones, which is tighter for the
// department's users than for staff and system accounts.
func procLimit(user string, batch bool) int {
	if a, ok := lookupAccount(user); !batch && (!ok || a.uid >= 1000) {
		return 16
	}
	return 98
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}

// cmdSar is sar(1) reading today's record, or sampling now. The CPU report
// has the UNICOS columns: %usr, %sys, %idle and %guest make up the total,
// %wsem is part of %sys and %wio part of %idle.
func (e *Env) cmdSar(_ context.Context, p *shell.Proc) int {
	zone := e.TimeZone()
	now := time.Now().In(zone)
	var nums []int
	queueReport := false
	for _, a := range p.Args[1:] {
		if n, err := strconv.Atoi(a); err == nil && n > 0 {
			nums = append(nums, n)
		}
		if strings.HasPrefix(a, "-") && strings.Contains(a, "q") {
			queueReport = true
		}
	}
	p.Printf("\n%s %s %s %s %s    %s\n\n", sysname, e.Config.Hostname, release, version, machine, now.Format("01/02/06"))
	head := []string{"%usr", "%sys", "%wsem", "#locks", "%idle", "%wio", "%guest"}
	if queueReport {
		head = []string{"runq-sz", "%runocc", "swpq-sz", "%swpocc"}
	}
	sample := func(i int) []int { return sarSample(queueReport, i) }
	format := func(v []int) string { return sarFormat(queueReport, v) }
	var times []time.Time
	var rows [][]int
	if len(nums) > 0 {
		count := 1
		if len(nums) > 1 {
			count = min(nums[1], 20)
		}
		times = append(times, now)
		for i := range count {
			times = append(times, now.Add(time.Duration((i+1)*nums[0])*time.Second))
			rows = append(rows, sample(i+int(now.Unix()%7)))
		}
	} else {
		midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
		times = append(times, midnight)
		for t := midnight.Add(20 * time.Minute); t.Before(now); t = t.Add(20 * time.Minute) {
			times = append(times, t)
			rows = append(rows, sample(len(rows)))
		}
	}
	var b strings.Builder
	for _, h := range head {
		fmt.Fprintf(&b, "%8s", h)
	}
	p.Printf("%s%s\n", times[0].Format("15:04:05"), b.String())
	for i, r := range rows {
		p.Printf("%s%s\n", times[i+1].Format("15:04:05"), format(r))
	}
	if len(rows) == 0 {
		return 0
	}
	avg := make([]int, len(rows[0]))
	for j := range avg {
		sum := 0
		for _, r := range rows {
			sum += r[j]
		}
		avg[j] = (sum + len(rows)/2) / len(rows)
	}
	if !queueReport {
		avg[4] = 100 - avg[0] - avg[1] - avg[6]
		avg[2], avg[5] = min(avg[2], avg[1]), min(avg[5], avg[4])
	}
	p.Printf("\nAverage %s\n", format(avg))
	return 0
}

// sarSample is the i'th sample of the CPU report, or of the queue report:
// runq-sz in tenths and %runocc, the swap queue being always empty.
func sarSample(queueReport bool, i int) []int {
	if queueReport {
		return []int{52 + i%5, 99}
	}
	usr, sys := 58+(i*7)%13, 3+i%3
	idle := 100 - usr - sys
	return []int{usr, sys, i % 2, 4 + (i*5)%11, idle, min(idle, i%3), 0}
}

func sarFormat(queueReport bool, v []int) string {
	var b strings.Builder
	for j, n := range v {
		if queueReport && j == 0 {
			fmt.Fprintf(&b, "%8.1f", float64(n)/10)
			continue
		}
		fmt.Fprintf(&b, "%8d", n)
	}
	return b.String()
}

// cmdTarget is target(1): the CPU characteristics compilers target.
func cmdTarget(_ context.Context, p *shell.Proc) int {
	subtypeOnly := false
	cpu := "target"
	for _, a := range p.Args[1:] {
		switch {
		case a == "-s":
			subtypeOnly = true
		case strings.HasPrefix(a, "-"):
			p.Errorf("target: illegal option -- %s\nusage: target [-s] [cpuname]", strings.TrimPrefix(a, "-"))
			return 1
		default:
			cpu = strings.ToLower(strings.TrimPrefix(a, `\*`))
		}
	}
	subtypes := map[string]string{
		"target": "CRAY-J90", "host": "CRAY-J90", "cray-j90": "CRAY-J90", "cray-jse": "CRAY-JSE",
		"cray-c90": "CRAY-C90", "cray-el": "CRAY-EL", "cray-ts": "CRAY-TS", "cray-ymp": "CRAY-YMP",
		"cray-t3d": "CRAY-T3D", "cray-t3e": "CRAY-T3E",
	}
	sub, ok := subtypes[cpu]
	if !ok {
		p.Errorf("target: %s: unknown cpu name", cpu)
		return 1
	}
	if subtypeOnly {
		p.Printf("%s\n", sub)
		return 0
	}
	p.Printf("Primary machine type is: %s\n\n", strings.TrimPrefix(sub, "CRAY-"))
	for _, kv := range [][2]string{
		{"banks", "256"},
		{"numcpus", strconv.Itoa(ncpu)},
		{"ibufsize", "32"},
		{"memsize", strconv.Itoa(memWords)},
		{"memspeed", "14"},
		{"clocktim", strconv.Itoa(clockPS)},
		{"numclstr", strconv.Itoa(ncpu + 1)},
		{"bankbusy", "14"}, // a J90 bank can be accessed once every 14 clocks
	} {
		p.Printf("    %-10s= %s\n", kv[0], kv[1])
	}
	p.Printf("\n    Characteristics:\n    nobmm, avl, cigs, vpop, avpop, readvl, hpm, statrg, cori, pc,\n" +
		"    noema, nobdm, novrecur, addr32, noxea, noieee\n")
	return 0
}

// cmdSysconf is sysconf(1): the Cray-specific sysconf(2) values.
func cmdSysconf(_ context.Context, p *shell.Proc) int {
	for _, kv := range [][2]string{
		{"SYSTEM", machine},
		{"SERIAL", serial},
		{"RELEASE", "10000"},
		{"MFTYPE", "1"},
		{"MFSUBTYPE", "6"},
		{"NCPU", strconv.Itoa(ncpu)},
		{"CPCYCLE", strconv.Itoa(clockPS)},
		{"NBANKS", "256"},
		{"CHIPSZ", "4194304"},
		{"USRMEM", strconv.Itoa(memWords - sysMemWords)},
		{"SYSMEM", strconv.Itoa(sysMemWords)},
		{"SDS", "0"},
		{"SSD", "0"},
		{"NVHISP", "0"},
		{"IOS", "IOS_MODEL_V"},
		{"NBUF", "3000"},
		{"NDISK", "24"},
		{"NMOUNT", "40"},
		{"NPTY", "64"},
		{"NUSERS", "128"},
		{"OPEN_MAX", strconv.Itoa(openMax)},
		{"OS_HZ", "100"},
		{"AVL", "1"},
		{"BDM", "0"},
		{"BMM", "0"},
		{"EMA", "0"},
		{"HPM", "1"},
		{"SCTRACE", "0"},
		{"SECURE_SYS", "1"},
		{"SECURE_MAC", "0"},
	} {
		p.Printf("%s= %s\n", kv[0], kv[1])
	}
	return 0
}

// cmdCPU is /etc/cpu, which binds processes to processors.
func cmdCPU(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: cpu mask|-n newmask [-D] [-r] [-m mode] command [arguments]\n" +
			"       cpu [mask|-n newmask] [-D] [-r] [-m mode] -p pids\n       cpu -d\n       cpu -t ticks")
		return 1
	}
	if len(p.Args) == 2 && p.Args[1] == "-d" {
		p.Printf("No CPUs are down.\n")
		return 0
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("cpu: Not owner")
		return 1
	}
	return 0
}

// dmfFiles are the migrated files on /dmf and their DMF states.
var dmfFiles = map[string]string{
	"/dmf/mrivera/ccm3/t42_amip_1979-1988.tar":   "OFL",
	"/dmf/mrivera/ccm3/t42_amip_1989-1998.tar":   "OFL",
	"/dmf/mrivera/ccm3/t42_2xco2_spinup.tar":     "DUL",
	"/dmf/lindqvst/archive/ccm2_1994_runs.tar.Z": "OFL",
	"/dmf/hpark/m6_fine_restart.dat":             "DUL",
	"/dmf/hpark/m6_coarse_sol.dat":               "OFL",
}

func dmState(fsys *vfs.FS, abs string) string {
	state, ok := dmfFiles[abs]
	if !ok {
		state = "REG"
	}
	if fsys != nil {
		root := rootView(fsys)
		if data, err := root.ReadFileLimit(dmMigrated, 64<<10); err == nil &&
			slices.Contains(strings.Split(string(data), "\n"), abs) {
			return "OFL"
		}
		if state == "OFL" {
			if data, err := root.ReadFileLimit(dmRecalled, 64<<10); err == nil &&
				slices.Contains(strings.Split(string(data), "\n"), abs) {
				return "DUL"
			}
		}
	}
	return state
}

func removeLineFromFile(root *vfs.FS, filePath, target string) {
	data, err := root.ReadFileLimit(filePath, 64<<10)
	if err != nil {
		return
	}
	var kept []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if line != "" && line != target {
			kept = append(kept, line)
		}
	}
	var out string
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	_ = root.WriteFile(filePath, []byte(out), 0o644, false) //nolint:errcheck // best-effort DMF state update
}

// cmdDmget is dmget(1) and dmput(1): recall migrated files from tape, or
// migrate them now.
func cmdDmget(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	var files []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		p.Errorf("usage: %s [-q] [-a] file ...", name)
		return 1
	}
	rc := 0
	for _, f := range files {
		abs := p.Abs(f)
		st, err := p.Sh.FS.Stat(abs)
		switch {
		case err != nil:
			p.Errorf("%s: %s: No such file or directory", name, f)
			rc = 1
		case !strings.HasPrefix(abs, "/dmf/"):
			p.Errorf("%s: %s: file is not in a DMF-managed file system", name, f)
			rc = 1
		case name == "dmput" && st.Owner != p.Sh.FS.User && p.Sh.FS.User != "root":
			p.Errorf("%s: %s: Permission denied", name, f)
			rc = 1
		case name == "dmget" && dmState(p.Sh.FS, abs) == "OFL":
			root := rootView(p.Sh.FS)
			removeLineFromFile(root, dmMigrated, abs)
			if err := root.WriteFile(dmRecalled, []byte(abs+"\n"), 0o644, true); err != nil {
				p.Errorf("%s: %s: recall failed: %v", name, f, err)
				rc = 1
			}
		case name == "dmput" && dmState(p.Sh.FS, abs) != "OFL":
			root := rootView(p.Sh.FS)
			removeLineFromFile(root, dmRecalled, abs)
			if err := root.WriteFile(dmMigrated, []byte(abs+"\n"), 0o644, true); err != nil {
				p.Errorf("%s: %s: migration failed: %v", name, f, err)
				rc = 1
			}
		default:
		}
	}
	return rc
}

// cmdDmls is dmls(1): ls -l with each file's DMF state.
func cmdDmls(_ context.Context, p *shell.Proc) int {
	var targets []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	rc := 0
	now := time.Now()
	for _, t := range targets {
		abs := p.Abs(t)
		st, err := p.Sh.FS.Stat(abs)
		if err != nil {
			p.Errorf("dmls: %s: No such file or directory", t)
			rc = 1
			continue
		}
		entries := []string{abs}
		if st.Mode.IsDir() {
			names, err := p.Sh.FS.ReadDir(abs)
			if err != nil {
				p.Errorf("dmls: %s: Permission denied", t)
				rc = 1
				continue
			}
			entries = entries[:0]
			for _, n := range names {
				entries = append(entries, path.Join(abs, n))
			}
		}
		for _, ent := range entries {
			n, err := p.Sh.FS.Lstat(ent)
			if err != nil {
				continue
			}
			when := n.MTime.In(env.Zone(zoneName)).Format("Jan _2 15:04")
			if now.Sub(n.MTime) > 180*24*time.Hour {
				when = n.MTime.In(env.Zone(zoneName)).Format("Jan _2  2006")
			}
			state := "REG"
			if n.Mode.IsRegular() {
				state = dmState(p.Sh.FS, ent)
			}
			p.Printf("%s %3d %-8s %-8s %11d %s (%s) %s\n", modeString(n.Mode), 1, n.Owner, n.Group, n.Size, when, state, path.Base(ent))
		}
	}
	return rc
}

func modeString(m fs.FileMode) string {
	s := []byte(m.Perm().String())
	switch {
	case m.IsDir():
		s[0] = 'd'
	case m&fs.ModeSymlink != 0:
		s[0] = 'l'
	default:
	}
	return string(s)
}
