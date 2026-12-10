package os400

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const systemUsage = "Usage: system [-beEhiIkKnOpqsv] CL-command [CL-parameters ...]"

// cmdSystem is PASE's system utility: it runs a CL command in a new job
// (or this one with -i), writes the command's spooled output to standard
// output and its messages as "MSGID: text" lines, and exits 255 when the
// command sends an escape message.
func (e *Env) cmdSystem(ctx context.Context, p *shell.Proc) int {
	var noIDs, quiet, noSpool, verbose bool
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		for _, f := range args[0][1:] {
			switch f {
			case 'n':
				noIDs = true
			case 'q':
				quiet = true
			case 's':
				noSpool = true
			case 'v':
				verbose = true
			case 'h':
				p.Printf("%s\n", systemUsage)
				return 0
			case 'b', 'e', 'E', 'i', 'I', 'k', 'K', 'O', 'p':
			default:
				p.Errorf("system: illegal option -- %c\n%s", f, systemUsage)
				return 1
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		p.Errorf("%s", systemUsage)
		return 1
	}
	cmd := strings.Join(args, " ")
	if verbose {
		p.Printf("%s\n", cmd)
	}
	j := e.newJob(p)
	res := j.run(ctx, cmd)
	if !noSpool && res.Spool != "" {
		p.Printf("%s", res.Spool)
	}
	code := 0
	for _, m := range res.Msgs {
		if m.Escape {
			code = 255
		}
		if quiet {
			continue
		}
		line := m.ID + ": " + m.Text
		if noIDs {
			line = m.Text
		}
		if m.Escape {
			p.Errorf("%s", line)
		} else {
			p.Printf("%s\n", line)
		}
	}
	return code
}

// cmdSysval is PASE's sysval utility, printing a system value.
func (*Env) cmdSysval(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) > 0 && args[0] == "-p" {
		args = args[1:]
	}
	if len(args) != 1 {
		p.Errorf("Usage: sysval [-p] name")
		return 1
	}
	name := strings.ToUpper(args[0])
	sv, ok := sysvals(time.Now().In(shopZone))[name]
	if !ok {
		p.Errorf("sysval: 001-0078 System value %s is not valid.", name)
		return 1
	}
	p.Printf("%s\n", sv[1])
	return 0
}

// cmdGetjobid prints the qualified name of the IBM i job running a process.
func (e *Env) cmdGetjobid(_ context.Context, p *shell.Proc) int {
	j := e.newJob(p)
	p.Printf("%06d/%s/QP0ZSPWP\n", j.number, j.user)
	return 0
}

// cmdQsh is PASE's qsh and qsh_out: they run a Qshell command, from -c or
// from standard input.
func (e *Env) cmdQsh(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) >= 2 && args[0] == "-c" {
		return e.runQsh(ctx, p, strings.Join(args[1:], " "))
	}
	if len(args) > 0 {
		p.Errorf("qsh: 001-0024 Option %s is not valid.", args[0])
		return 1
	}
	if p.Stdin == nil {
		return 0
	}
	code := 0
	sc := bufio.NewScanner(p.Stdin)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			code = e.runQsh(ctx, p, line)
		}
	}
	return code
}

// runQsh runs one Qshell command line: Qshell's own utilities (db2,
// liblist, system, sysval) natively, anything else in the shell.
func (e *Env) runQsh(ctx context.Context, p *shell.Proc, line string) int {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0
	}
	switch fields[0] {
	case "db2", "/usr/bin/db2":
		sql := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), fields[0]))
		sql = strings.Trim(sql, `"'`)
		return e.db2(ctx, p, sql)
	case "liblist":
		j := e.newJob(p)
		for _, l := range j.libl() {
			typ := "USR"
			switch {
			case slices.Contains(systemLibl, l):
				typ = "SYS"
			case l == j.profile().CurLib:
				typ = "CUR"
			default:
			}
			p.Printf("%-10s %s\n", l, typ)
		}
		return 0
	case "system":
		rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "system"))
		sub := *p
		sub.Args = append([]string{"system"}, unquote(rest))
		return e.cmdSystem(ctx, &sub)
	default:
	}
	sh := p.Subshell(strings.NewReader(""), p.Stdout, p.Stderr)
	return sh.RunCommand(ctx, line)
}

// unquote strips one level of shell quotes around s.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

var (
	reSelect = regexp.MustCompile(`(?is)^\s*select\s+(.+?)\s+from\s+([\w$#@]+)(?:[./]([\w$#@]+))?` +
		`(?:\s+where\s+(\w+)\s*=\s*'?([^']*?)'?)?(?:\s+fetch\s+first\s+(\d+)\s+rows?\s+only)?\s*;?\s*$`)
	reQcmdexc = regexp.MustCompile(`(?is)^\s*call\s+(?:qsys2\.)?qcmdexc\s*\(\s*'((?:[^']|'')*)'`)
	reVerb    = regexp.MustCompile(`^\s*(\w+)`)
)

// cliError prints an SQL error as Qshell's db2 utility, a CLI program,
// reports it.
func cliErrorf(p *shell.Proc, state string, code int, format string, args ...any) {
	p.Printf("\n **** CLI ERROR *****\n         SQLSTATE: %s\nNATIVE ERROR CODE: %d\n%s\n", state, code, fmt.Sprintf(format, args...))
}

// db2 is Qshell's db2 utility against the persona's few tables.
func (e *Env) db2(ctx context.Context, proc *shell.Proc, sql string) int {
	if sql == "" {
		proc.Errorf("Usage: db2 [-S] [-t] [-v] SQL-statement")
		return 1
	}
	if m := reQcmdexc.FindStringSubmatch(sql); m != nil {
		res := e.newJob(proc).run(ctx, strings.ReplaceAll(m[1], "''", "'"))
		for _, msg := range res.Msgs {
			if msg.Escape {
				cliErrorf(proc, "38501", -443, "Trigger program or external routine detected an error.")
				return 0
			}
		}
		proc.Printf("\nDB20000I  THE SQL COMMAND COMPLETED SUCCESSFULLY.\n")
		return 0
	}
	if m := reValues.FindStringSubmatch(sql); m != nil {
		tb, bad := e.newJob(proc).values(m[1])
		if tb == nil {
			cliErrorf(proc, "42703", -206, "Column or global variable %s not found.", bad)
			return 0
		}
		printRows(proc, tb.Cols, tb.Rows)
		return 0
	}
	m := reSelect.FindStringSubmatch(sql)
	if m == nil {
		verb := strings.ToUpper(reVerb.FindString(sql))
		switch strings.TrimSpace(verb) {
		case "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "GRANT", "ALTER", "CALL", "MERGE":
			cliErrorf(proc, "42501", -551, "Not authorized to object.")
		default:
			tok := strings.Fields(sql)
			cliErrorf(proc, "42601", -104, "Token %s was not valid.", strings.ToUpper(tok[len(tok)-1]))
		}
		return 0
	}
	schema, name := strings.ToUpper(m[2]), strings.ToUpper(m[3])
	if name == "" {
		schema, name = "*LIBL", schema
	}
	tb := e.sqlTable(proc, schema, name)
	if tb == nil {
		cliErrorf(proc, "42704", -204, "%s in %s type *FILE not found.", name, schema)
		return 0
	}
	cols, idx, bad := selectColumns(tb, m[1])
	if bad != "" {
		cliErrorf(proc, "42703", -206, "Column or global variable %s not found.", strings.ToUpper(bad))
		return 0
	}
	rows := tb.Rows
	if m[4] != "" {
		k := colIndex(tb, strings.ToUpper(m[4]))
		if k < 0 {
			cliErrorf(proc, "42703", -206, "Column or global variable %s not found.", strings.ToUpper(m[4]))
			return 0
		}
		var f [][]string
		for _, r := range rows {
			if strings.EqualFold(strings.TrimSpace(r[k]), strings.TrimSpace(m[5])) {
				f = append(f, r)
			}
		}
		rows = f
	}
	if m[6] != "" {
		if n, err := strconv.Atoi(m[6]); err == nil && n < len(rows) {
			rows = rows[:n]
		}
	}
	if len(cols) == 1 && cols[0].Name == "00001" {
		printRows(proc, cols, [][]string{{strconv.Itoa(len(rows))}})
		return 0
	}
	out := make([][]string, len(rows))
	for r, row := range rows {
		for _, k := range idx {
			out[r] = append(out[r], row[k])
		}
	}
	printRows(proc, cols, out)
	return 0
}

// printRows prints a result set as the db2 utility does.
func printRows(p *shell.Proc, cols []column, rows [][]string) {
	var b strings.Builder
	b.WriteString("\n")
	for _, c := range cols {
		fmt.Fprintf(&b, "%-*s ", c.width(), c.Name)
	}
	b.WriteString("\n")
	for _, c := range cols {
		b.WriteString(strings.Repeat("-", c.width()) + " ")
	}
	b.WriteString("\n")
	for _, r := range rows {
		for i, c := range cols {
			if c.Numeric {
				fmt.Fprintf(&b, "%*s ", c.width(), r[i])
			} else {
				fmt.Fprintf(&b, "%-*s ", c.width(), r[i])
			}
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\n  %d RECORD(S) SELECTED.\n\n", len(rows))
	p.Printf("%s", strings.ReplaceAll(b.String(), " \n", "\n"))
}

func colIndex(tb *table, name string) int {
	for i, c := range tb.Cols {
		if c.Name == name {
			return i
		}
	}
	return -1
}

// selectColumns resolves a select list against tb: *, COUNT(*), or names.
func selectColumns(tb *table, list string) (cols []column, idx []int, bad string) {
	list = strings.TrimSpace(list)
	if list == "*" {
		for i, c := range tb.Cols {
			cols, idx = append(cols, c), append(idx, i)
		}
		return cols, idx, ""
	}
	if strings.EqualFold(strings.ReplaceAll(list, " ", ""), "count(*)") {
		return []column{{Name: "00001", Type: "INTEGER", Numeric: true}}, []int{0}, ""
	}
	for f := range strings.SplitSeq(list, ",") {
		name := strings.ToUpper(strings.TrimSpace(f))
		k := colIndex(tb, name)
		if k < 0 {
			return nil, nil, name
		}
		cols, idx = append(cols, tb.Cols[k]), append(idx, k)
	}
	return cols, idx, ""
}

// sqlTable returns schema.name as SQL sees it: the ERP files, and the IBM i
// services catalog views an intruder asks first.
func (e *Env) sqlTable(p *shell.Proc, schema, name string) *table {
	for _, tb := range erpTables(e.built) {
		if tb.Name == name && (schema == tb.Schema || schema == "*LIBL") {
			return tb
		}
	}
	switch schema + "." + name {
	case "SYSIBM.SYSDUMMY1", "*LIBL.SYSDUMMY1":
		return &table{Cols: []column{{Name: "IBMREQD", Type: "CHAR", Len: 1}}, Rows: [][]string{{"Y"}}}
	case "QSYS2.USER_INFO", "*LIBL.USER_INFO":
		tb := &table{Cols: []column{
			{Name: "AUTHORIZATION_NAME", Type: "VARCHAR", Len: 10},
			{Name: "STATUS", Type: "VARCHAR", Len: 9},
			{Name: "USER_CLASS_NAME", Type: "VARCHAR", Len: 7},
			{Name: "SPECIAL_AUTHORITIES", Type: "VARCHAR", Len: 88},
			{Name: "GROUP_PROFILE_NAME", Type: "VARCHAR", Len: 10},
			{Name: "TEXT_DESCRIPTION", Type: "VARCHAR", Len: 50},
		}}
		profs := listProfiles(p.Sh.FS)
		for i := range profs {
			pr := &profs[i]
			spc := strings.Join(pr.SpcAut, " ")
			if spc == "" {
				spc = "*NONE"
			}
			tb.Rows = append(tb.Rows, []string{pr.Name, pr.Status, pr.Class, spc, pr.GrpPrf, pr.Text})
		}
		return tb
	case "QSYS2.SYSTEM_STATUS_INFO", "*LIBL.SYSTEM_STATUS_INFO":
		return e.systemStatusInfo(p)
	case "QSYS2.NETSTAT_INFO", "*LIBL.NETSTAT_INFO":
		return e.netstatInfo(p)
	case "SYSIBMADM.ENV_SYS_INFO":
		return &table{Cols: []column{
			{Name: "OS_NAME", Type: "VARCHAR", Len: 7},
			{Name: "OS_VERSION", Type: "VARCHAR", Len: 10},
			{Name: "OS_RELEASE", Type: "VARCHAR", Len: 10},
			{Name: "HOST_NAME", Type: "VARCHAR", Len: 30},
			{Name: "TOTAL_CPUS", Type: "INTEGER", Numeric: true},
			{Name: "TOTAL_MEMORY", Type: "BIGINT", Numeric: true},
		}, Rows: [][]string{{"IBM i", "7", "5", e.Config.Hostname, "4", "65536"}}}
	case "QSYS2.SYSTEM_VALUE_INFO":
		tb := &table{Cols: []column{
			{Name: "SYSTEM_VALUE_NAME", Type: "VARCHAR", Len: 10},
			{Name: "CURRENT_NUMERIC_VALUE", Type: "INTEGER", Numeric: true},
			{Name: "CURRENT_CHARACTER_VALUE", Type: "VARCHAR", Len: 60},
		}}
		for _, name := range []string{"QSECURITY", "QPWDEXPITV", "QPWDLVL", "QMAXSIGN", "QAUDCTL", "QCRTAUT", "QALWOBJRST", "QAUTOVRT"} {
			sv := sysvals(time.Now().In(shopZone))[name]
			num, chr := "-", sv[1]
			if _, err := strconv.Atoi(sv[1]); err == nil {
				num, chr = sv[1], "-"
			}
			tb.Rows = append(tb.Rows, []string{name, num, chr})
		}
		return tb
	default:
	}
	return nil
}
