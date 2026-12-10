package os400

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// netConn is a TCP connection or listener, as NETSTAT and
// QSYS2.NETSTAT_INFO show it.
type netConn struct {
	remote, local string
	state, user   string
	idle          time.Duration
	rport, lport  int
}

// connections returns the partition's IPv4 connections: the servers'
// listeners and the established sessions, the caller's own among them.
func (j *clJob) connections() []netConn {
	var conns []netConn
	jobs := j.activeJobs()
	for i := range jobs {
		for _, p := range jobs[i].Port {
			conns = append(conns, netConn{
				remote: "0.0.0.0", local: "0.0.0.0", lport: p, state: "LISTEN", user: jobs[i].User,
				idle: time.Duration((p*7)%240)*time.Hour + time.Duration((p*13)%60)*time.Minute + time.Duration((p*31)%60)*time.Second,
			})
		}
	}
	slices.SortFunc(conns, func(a, b netConn) int { return a.lport - b.lport })
	peer, port := "10.20.4.97", 50000+j.p.Sh.PID%15000
	if v, ok := j.p.Sh.FS.Meta("session:peer"); ok {
		if h, ps, ok := strings.Cut(v, ":"); ok {
			peer = h
			if n, err := strconv.Atoi(ps); err == nil {
				port = n
			}
		}
	}
	local := j.env.Config.IPv4
	return append(conns,
		netConn{remote: peer, rport: port, local: local, lport: 22, state: "ESTABLISHED", user: "QSECOFR"},
		netConn{remote: "10.20.4.31", rport: 52811, local: local, lport: 8471, state: "ESTABLISHED", user: "QUSER", idle: 41 * time.Second},
		netConn{remote: "127.0.0.1", rport: 5432, local: "127.0.0.1", lport: 41022, state: "ESTABLISHED", user: "ERPBATCH"},
	)
}

// systemStatusInfo is QSYS2.SYSTEM_STATUS_INFO: the columns WRKSYSSTS
// and DSPSYSSTS show, plus the partition's identity, in IBM's order.
func (e *Env) systemStatusInfo(p *shell.Proc) *table {
	j := e.newJob(p)
	cols := []column{}
	row := []string{}
	add := func(name, typ, v string) {
		c := column{Name: name, Type: typ, Len: len(v), Numeric: typ != "VARCHAR" && typ != "CHAR"}
		if c.Numeric {
			c.Len = max(len(v), 8)
		}
		cols, row = append(cols, c), append(row, v)
	}
	add("TOTAL_JOBS_IN_SYSTEM", "INTEGER", strconv.Itoa(jobsInSystem(e)))
	add("MAXIMUM_JOBS_IN_SYSTEM", "INTEGER", "163520")
	add("ACTIVE_JOBS_IN_SYSTEM", "INTEGER", strconv.Itoa(len(j.activeJobs())))
	add("INTERACTIVE_JOBS_IN_SYSTEM", "DECIMAL", "0.10")
	add("JOBS_SIGNED_ON", "INTEGER", "2")
	add("JOBS_DISCONNECTED", "INTEGER", "0")
	add("JOBS_SUSPENDED_BY_SYSREQ", "INTEGER", "0")
	add("JOBS_SUSPENDED_BY_GROUP_JOB", "INTEGER", "0")
	add("JOBS_PRINT_WAITING", "INTEGER", "0")
	add("BATCH_RUNNING", "INTEGER", "3")
	add("BATCH_WAITING_TO_RUN", "INTEGER", "0")
	add("BATCH_ENDING", "INTEGER", "0")
	add("BATCH_MESSAGE_WAIT", "INTEGER", "0")
	add("BATCH_HELD_WHILE_RUNNING", "INTEGER", "0")
	add("BATCH_HELD_ON_JOBQ", "INTEGER", "0")
	add("BATCH_ON_HELD_JOBQ", "INTEGER", "0")
	add("BATCH_ON_UNASSIGNED_JOBQ", "INTEGER", "0")
	add("BATCH_PRINT_WAITING", "INTEGER", "0")
	add("ELAPSED_TIME", "INTEGER", "0")
	add("ELAPSED_CPU_USED", "DECIMAL", "3.80")
	add("ELAPSED_CPU_SHARED", "DECIMAL", "0.00")
	add("ELAPSED_CPU_UNCAPPED_CAPACITY", "DECIMAL", "0.00")
	add("CONFIGURED_CPUS", "INTEGER", "4")
	add("CPU_SHARING_ATTRIBUTE", "VARCHAR", "DEDICATED")
	add("CURRENT_CPU_CAPACITY", "DECIMAL", "4.00")
	add("AVERAGE_CPU_RATE", "DECIMAL", "100.00")
	add("AVERAGE_CPU_UTILIZATION", "DECIMAL", "3.80")
	add("MINIMUM_CPU_UTILIZATION", "DECIMAL", "1.20")
	add("MAXIMUM_CPU_UTILIZATION", "DECIMAL", "9.40")
	add("SQL_CPU_UTILIZATION", "DECIMAL", "0.40")
	add("MAIN_STORAGE_SIZE", "BIGINT", "66584576")
	add("SYSTEM_ASP_STORAGE", "BIGINT", "1921024")
	add("TOTAL_AUXILIARY_STORAGE", "BIGINT", "1921024")
	add("SYSTEM_ASP_USED", "DECIMAL", "63.41")
	add("CURRENT_TEMPORARY_STORAGE", "INTEGER", "21448")
	add("MAXIMUM_TEMPORARY_STORAGE_USED", "INTEGER", "26912")
	add("PERMANENT_ADDRESS_RATE", "DECIMAL", "0.009")
	add("TEMPORARY_ADDRESS_RATE", "DECIMAL", "0.024")
	add("HOST_NAME", "VARCHAR", strings.ToUpper(e.Config.Hostname)+"."+strings.ToUpper(e.Config.Domain))
	add("PARTITION_ID", "INTEGER", "1")
	add("NUMBER_OF_PARTITIONS", "INTEGER", "1")
	add("ACTIVE_THREADS_IN_SYSTEM", "INTEGER", "4127")
	add("RESTRICTED_STATE", "VARCHAR", "NO")
	add("MACHINE_TYPE", "CHAR", machineType)
	add("MACHINE_MODEL", "CHAR", machineModel)
	add("SERIAL_NUMBER", "CHAR", serialNumber)
	add("MACHINE_SERIAL_NUMBER", "CHAR", serialNumber)
	add("ATTENTION_LIGHT", "VARCHAR", "NO")
	add("IPL_MODE", "VARCHAR", "NORMAL")
	add("IPL_TYPE", "CHAR", "A")
	return &table{Schema: "QSYS2", Name: "SYSTEM_STATUS_INFO", Cols: cols, Rows: [][]string{row}}
}

// jobsInSystem is the WRKSYSSTS count: active jobs, jobs on job queues,
// and ended jobs whose spooled output is kept.
func jobsInSystem(e *Env) int {
	return 1873 + int(time.Since(e.BootTime).Hours())%97
}

// netstatInfo is QSYS2.NETSTAT_INFO, one row per connection.
func (e *Env) netstatInfo(p *shell.Proc) *table {
	tb := &table{Schema: "QSYS2", Name: "NETSTAT_INFO", Cols: []column{
		{Name: "CONNECTION_TYPE", Type: "VARCHAR", Len: 4},
		{Name: "REMOTE_ADDRESS", Type: "VARCHAR", Len: 15},
		{Name: "REMOTE_PORT", Type: "INTEGER", Numeric: true},
		{Name: "REMOTE_PORT_NAME", Type: "VARCHAR", Len: 14},
		{Name: "LOCAL_ADDRESS", Type: "VARCHAR", Len: 15},
		{Name: "LOCAL_PORT", Type: "INTEGER", Numeric: true},
		{Name: "LOCAL_PORT_NAME", Type: "VARCHAR", Len: 14},
		{Name: "PROTOCOL", Type: "VARCHAR", Len: 3},
		{Name: "TCP_STATE", Type: "VARCHAR", Len: 11},
		{Name: "IDLE_TIME", Type: "BIGINT", Numeric: true},
		{Name: "BIND_USER", Type: "VARCHAR", Len: 10},
	}}
	for _, c := range e.newJob(p).connections() {
		tb.Rows = append(tb.Rows, []string{
			"IPV4", c.remote, strconv.Itoa(c.rport), serviceName(c.rport), c.local, strconv.Itoa(c.lport),
			serviceName(c.lport), "TCP", c.state, strconv.Itoa(int(c.idle.Seconds())), c.user,
		})
	}
	return tb
}

// serviceName is a port's entry in the service table, or "-" for none.
func serviceName(port int) string {
	if n := services[port]; n != "" {
		return n
	}
	return "-"
}

// services are the service table entries for the ports in use.
var services = map[int]string{
	21: "ftp-control", 22: "ssh", 23: "telnet", 80: "www-http", 139: "netbios-ssn", 443: "https", 445: "cifs",
	446: "ddm", 449: "as-svrmap", 5432: "postgresql", 8470: "as-central", 8471: "as-database", 8472: "as-dtaq",
	8473: "as-file", 8475: "as-rmtcmd", 8476: "as-signon", 9470: "as-central-s", 9471: "as-database-s",
	9472: "as-dtaq-s", 9473: "as-file-s", 9475: "as-rmtcmd-s", 9476: "as-signon-s",
}

var reValues = regexp.MustCompile(`(?is)^\s*values\s*\(?\s*(.+?)\s*\)?\s*;?\s*$`)

// values evaluates VALUES over the special registers, as one row.
func (j *clJob) values(list string) (tb *table, bad string) {
	now := j.now
	tb = &table{Rows: [][]string{{}}}
	for i, f := range strings.Split(list, ",") {
		reg := strings.Join(strings.Fields(strings.ToUpper(f)), " ")
		var v, typ string
		switch reg {
		case "CURRENT SERVER", "CURRENT_SERVER":
			v, typ = strings.ToUpper(j.env.Config.Hostname), "VARCHAR"
		case "USER", "CURRENT USER", "CURRENT_USER", "SESSION_USER", "SYSTEM_USER", "CURRENT SCHEMA", "CURRENT_SCHEMA":
			v, typ = j.user, "VARCHAR"
		case "CURRENT DATE", "CURRENT_DATE":
			v, typ = now.Format("2006-01-02"), "DATE"
		case "CURRENT TIME", "CURRENT_TIME":
			v, typ = now.Format("15.04.05"), "TIME"
		case "CURRENT TIMESTAMP", "CURRENT_TIMESTAMP":
			v, typ = now.Format("2006-01-02-15.04.05.000000"), "TIMESTAMP"
		case "CURRENT TIMEZONE", "CURRENT_TIMEZONE":
			_, off := now.Zone()
			v, typ = strconv.Itoa(off/3600*10000), "DECIMAL"
		default:
			return nil, reg
		}
		tb.Cols = append(tb.Cols, column{Name: fmt.Sprintf("%05d", i+1), Type: typ, Len: len(v), Numeric: typ == "DECIMAL"})
		tb.Rows[0] = append(tb.Rows[0], v)
	}
	return tb, ""
}
