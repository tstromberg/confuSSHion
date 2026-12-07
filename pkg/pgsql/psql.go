package pgsql

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// maxProgramOutput bounds what a local COPY ... FROM PROGRAM reads.
const maxProgramOutput = 1 << 20

// psqlOpts are psql's command-line options.
type psqlOpts struct {
	prog       string // the name psql was run by, such as pg_dump through Debian's pg_wrapper
	host       string
	user       string
	database   string
	file       string
	sep        string
	commands   []string
	list       bool
	tuplesOnly bool
	unaligned  bool
	quiet      bool
}

// PsqlCommand returns the persona's psql, which connects to this server
// over its Unix socket (peer authentication) or TCP (a password), and runs
// SQL from -c, -f, standard input, or an interactive prompt. Programs that
// COPY ... PROGRAM runs, run in the persona as the server's account. hosts
// are the names that reach this server, ending with its IPv4 address.
// Run by another name, such as pg_dump through Debian's pg_wrapper, it
// connects the same way but runs nothing.
func (i *Instance) PsqlCommand(hosts ...string) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		o, code, done := parsePsql(p, i.ServerVersion)
		if done {
			return code
		}
		o.host = cmp.Or(o.host, p.Env["PGHOST"])
		o.user = cmp.Or(o.user, p.Env["PGUSER"], p.Sh.FS.User)
		o.database = cmp.Or(o.database, p.Env["PGDATABASE"], o.user)
		if i.windows() && o.host == "" {
			o.host = "localhost"
		}
		s, msg := i.connect(ctx, p, o, hosts)
		if s == nil {
			p.Errorf("%s", msg)
			return 2
		}
		if o.prog != "psql" {
			if o.prog == "pg_dump" {
				p.Printf("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version %s\n-- Dumped by pg_dump version %s\n\n"+
					"SET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\n--\n-- PostgreSQL database dump complete\n--\n\n",
					i.ServerVersion, i.ServerVersion)
			}
			return 0
		}
		if o.list {
			o.commands = []string{"SELECT datname AS \"Name\", 'postgres' AS \"Owner\", 'UTF8' AS \"Encoding\" FROM pg_database"}
		}
		r := &psqlRun{p: p, s: s, o: o}
		switch {
		case len(o.commands) > 0:
			for _, c := range o.commands {
				if !r.run(c) {
					return 1
				}
			}
			return 0
		case o.file != "":
			data, err := p.Sh.FS.ReadFile(p.Abs(webapp.VFSPath(o.file)))
			if err != nil {
				p.Errorf("%s: error: %s: No such file or directory", o.prog, o.file)
				return 1
			}
			r.script(bufio.NewReader(strings.NewReader(string(data))), false)
			return 0
		default:
			return r.script(bufio.NewReader(p.Stdin), p.Terminal() && p.Sh.TTY != nil)
		}
	}
}

// parsePsql reads psql's arguments. done reports that psql has finished
// (after --version, --help, or a usage error) with status code.
func parsePsql(p *shell.Proc, version string) (o psqlOpts, code int, done bool) {
	o.sep = "|"
	o.prog = strings.TrimSuffix(path.Base(strings.ReplaceAll(p.Args[0], `\`, "/")), ".exe")
	// Split clustered short options: -tAc SQL is -t -A -c SQL.
	var args, positional []string
	for _, a := range p.Args[1:] {
		if len(a) < 3 || a[0] != '-' || a[1] == '-' {
			args = append(args, a)
			continue
		}
		for n := 1; n < len(a); n++ {
			args = append(args, "-"+a[n:n+1])
			if strings.IndexByte("cfdUhFpvPoL", a[n]) >= 0 {
				if n+1 < len(a) {
					args = append(args, a[n+1:])
				}
				break
			}
		}
	}
	for k := 0; k < len(args); k++ {
		a := args[k]
		name, val, hasVal := a, "", false
		if strings.HasPrefix(a, "--") {
			name, val, hasVal = strings.Cut(a, "=")
		}
		value := func() string {
			if hasVal {
				return val
			}
			if k+1 < len(args) {
				k++
				return args[k]
			}
			p.Errorf("%s: option requires an argument -- '%s'", o.prog, strings.TrimLeft(name, "-"))
			code, done = 1, true
			return ""
		}
		switch name {
		case "-V", "--version":
			p.Printf("%s (PostgreSQL) %s\n", o.prog, version)
			return o, 0, true
		case "-?", "--help":
			p.Printf("psql is the PostgreSQL interactive terminal.\n\nUsage:\n  psql [OPTION]... [DBNAME [USERNAME]]\n")
			return o, 0, true
		case "-c", "--command":
			o.commands = append(o.commands, value())
		case "-f", "--file":
			o.file = value()
		case "-d", "--dbname":
			o.database = value()
		case "-U", "--username":
			o.user = value()
		case "-h", "--host":
			o.host = value()
		case "-F", "--field-separator":
			o.sep = value()
		case "-p", "--port", "-v", "--set", "--variable", "-P", "--pset", "-o", "--output", "-L", "--log-file":
			value()
		case "-l", "--list":
			o.list = true
		case "-t", "--tuples-only":
			o.tuplesOnly = true
		case "-A", "--no-align":
			o.unaligned = true
		case "-q", "--quiet":
			o.quiet = true
		case "-X", "--no-psqlrc", "-w", "--no-password", "-W", "--password", "-e", "-a", "-n", "-s", "-1", "--single-transaction", "-b":
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				p.Errorf("%s: error: unrecognized option '%s'\nTry \"%s --help\" for more information.", o.prog, a, o.prog)
				return o, 1, true
			}
			positional = append(positional, a)
		}
		if done {
			return o, code, true
		}
	}
	if len(positional) > 0 && o.database == "" {
		o.database = positional[0]
	}
	if len(positional) > 1 && o.user == "" {
		o.user = positional[1]
	}
	return o, 0, false
}

// connect logs in as psql would, returning the session or why it failed.
func (i *Instance) connect(ctx context.Context, p *shell.Proc, o psqlOpts, hosts []string) (s *session, failure string) {
	target := `connection to server on socket "` + join(i.SocketDir, ".s.PGSQL."+strconv.Itoa(Port)) + `" failed: `
	if o.host != "" && !strings.HasPrefix(o.host, "/") {
		target = `connection to server at "` + o.host + `"`
		if ip := net.ParseIP(o.host); ip == nil {
			addr := "127.0.0.1"
			if o.host != "localhost" && len(hosts) > 0 {
				addr = hosts[len(hosts)-1]
			}
			target += " (" + addr + ")"
		}
		target += ", port " + strconv.Itoa(Port) + " failed: "
	}
	fail := func(detail string) (*session, string) {
		switch {
		case i.Major >= 14:
			return nil, o.prog + ": error: " + target + detail
		case i.Major >= 12:
			return nil, o.prog + ": error: could not connect to server: " + detail
		default:
			return nil, o.prog + ": " + detail
		}
	}
	local := slices.Contains(hosts, o.host) || slices.Contains([]string{"", "localhost", "127.0.0.1", "::1"}, o.host)
	if !local && !strings.HasPrefix(o.host, "/") {
		if net.ParseIP(o.host) == nil {
			return nil, o.prog + `: error: could not translate host name "` + o.host + `" to address: Name or service not known`
		}
		return fail("Connection refused\n\tIs the server running on that host and accepting TCP/IP connections?")
	}
	ip := "local"
	if f := strings.Fields(p.Env["SSH_CLIENT"]); len(f) > 0 {
		ip = f[0] // what this visitor did over the network is visible here
	}
	// Peer authentication names a missing role; password authentication
	// asks first and refuses missing roles like wrong passwords.
	roleKnown := o.user == "postgres" || i.hasClientRole(ip, o.user)
	if o.host == "" || strings.HasPrefix(o.host, "/") {
		if p.Sh.FS.User != o.user {
			return fail(`FATAL:  Peer authentication failed for user "` + o.user + `"`)
		}
		if !roleKnown {
			return fail(`FATAL:  role "` + o.user + `" does not exist`)
		}
	} else {
		pw, ok := p.Env["PGPASSWORD"], true
		if pw == "" {
			if !p.Terminal() || p.Sh.TTY == nil {
				return fail("fe_sendauth: no password supplied")
			}
			var err error
			if pw, err = p.Sh.TTY.ReadPassword("Password for user " + o.user + ": "); err != nil {
				ok = false
			}
		}
		wantPW := i.Password
		if customPW, hasCustom := i.clientRolePassword(ip, o.user); hasCustom {
			wantPW = customPW
		}
		if !ok || !roleKnown || pw != wantPW {
			return fail(`FATAL:  password authentication failed for user "` + o.user + `"`)
		}
	}
	if i.roleLoginDenied(ip, o.user) {
		return fail(`FATAL:  role "` + o.user + `" is not permitted to log in`)
	}
	exists, allowConn := i.hasDatabase(ip, o.database)
	if !exists {
		return fail(`FATAL:  database "` + o.database + `" does not exist`)
	}
	if !allowConn {
		return fail(`FATAL:  database "` + o.database + `" is not currently accepting connections`)
	}
	fsys := &vfs.FS{Base: p.Sh.FS.Base, Over: p.Sh.FS.Over, User: i.Account.Name, Group: i.Account.Group}
	b := &localBackend{ctx: ctx, p: p, fs: fsys, dir: i.DataDir}
	return &session{ctx: ctx, in: i, c: i.client(ip), b: b, user: o.user, database: o.database, app: "psql", pid: p.PID + 1}, ""
}

// localBackend runs a local session's programs and file access in the
// persona as the server's account.
type localBackend struct {
	ctx context.Context //nolint:containedctx // the psql command's context
	p   *shell.Proc
	fs  *vfs.FS
	dir string
}

func (*localBackend) Login(string, string, string, bool) bool { return true }
func (*localBackend) Note(string, string)                     {}

func (b *localBackend) Run(stmt, cmd string) (stdout string, code int) {
	return b.RunStdin(stmt, cmd, "")
}

func (b *localBackend) RunStdin(_, cmd, stdin string) (stdout string, code int) {
	var out capped
	sh := shell.New(b.fs, b.p.PID+2, webapp.VFSPath(b.dir), map[string]string{
		"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": webapp.VFSPath(b.dir), "USER": b.fs.User, "LOGNAME": b.fs.User,
		"SHELL": "/bin/sh", "PGDATA": b.dir,
	})
	sh.Cmds, sh.Unknown = b.p.Sh.Cmds, b.p.Sh.Unknown
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(stdin), &out, io.Discard
	code = sh.RunCommand(b.ctx, cmd)
	return out.String(), code
}

func (b *localBackend) ReadFile(p string) ([]byte, error) { return b.fs.ReadFile(webapp.VFSPath(p)) }

func (b *localBackend) WriteFile(p string, data []byte) error {
	return b.fs.WriteFile(webapp.VFSPath(p), data, 0o644, false)
}

// capped keeps the first maxProgramOutput bytes written to it.
type capped struct{ strings.Builder }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxProgramOutput - c.Len(); room > 0 {
		c.Builder.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// psqlRun prints a psql session's results.
type psqlRun struct {
	p    *shell.Proc
	s    *session
	in   *bufio.Reader // for COPY FROM STDIN
	o    psqlOpts
	line int // of the script, for error messages
}

// script runs SQL read from in, prompting when interactive, and returns
// psql's exit status.
func (r *psqlRun) script(in *bufio.Reader, interactive bool) int {
	r.in = in
	tty := r.p.Sh.TTY
	prompt := r.s.database + "=#"
	if !r.s.superuser() {
		prompt = r.s.database + "=>"
	}
	if interactive {
		r.p.Printf("psql (%s)\nType \"help\" for help.\n\n", r.s.in.ServerVersion)
	}
	var buf strings.Builder
	for {
		var line string
		var err error
		if interactive {
			cont := " "
			if buf.Len() > 0 {
				cont = "-"
			}
			tty.SetPrompt(prompt[:len(prompt)-1] + cont + prompt[len(prompt)-1:] + " ")
			line, err = tty.ReadLine()
		} else {
			line, err = in.ReadString('\n')
			if err != nil && line != "" {
				err = nil
			}
			line = strings.TrimRight(line, "\r\n")
		}
		if err != nil {
			if buf.Len() > 0 {
				r.run(buf.String())
			}
			if interactive {
				r.p.Printf("\\q\n")
			}
			return 0
		}
		r.line++
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 && strings.HasPrefix(trimmed, `\`) {
			if r.meta(trimmed) {
				return 0
			}
			continue
		}
		if buf.Len() == 0 && (trimmed == "help" || trimmed == "quit" || trimmed == "exit") {
			if trimmed != "help" {
				return 0
			}
			r.p.Printf("You are using psql, the command-line interface to PostgreSQL.\nType:  \\copyright for distribution terms\n" +
				"       \\h for help with SQL commands\n       \\? for help with psql commands\n" +
				"       \\g or terminate with semicolon to execute query\n       \\q to quit\n")
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
		if strings.HasSuffix(trimmed, ";") && complete(buf.String()) {
			r.run(buf.String())
			buf.Reset()
		}
	}
}

// complete reports whether q ends outside quotes and dollar quotes.
func complete(q string) bool {
	stmts := splitStatements(q + "\n;")
	return len(stmts) > 0 && !strings.HasSuffix(strings.TrimSpace(stmts[len(stmts)-1]), "\n;")
}

// meta runs a backslash command, reporting true for \q.
func (r *psqlRun) meta(cmd string) bool {
	name, arg, _ := strings.Cut(cmd, " ")
	switch name {
	case `\q`:
		return true
	case `\l`, `\l+`:
		r.run("SELECT datname AS \"Name\", 'postgres' AS \"Owner\", 'UTF8' AS \"Encoding\" FROM pg_database")
	case `\du`, `\du+`:
		r.run("SELECT usename AS \"Role name\", 'Superuser, Create role, Create DB, Replication, Bypass RLS' AS \"Attributes\" FROM pg_user")
	case `\dt`, `\d`, `\dt+`:
		if len(r.tables()) == 0 {
			r.p.Errorf("Did not find any relations.")
			return false
		}
		r.run("SELECT schemaname AS \"Schema\", tablename AS \"Name\", 'table' AS \"Type\", tableowner AS \"Owner\" FROM pg_tables")
	case `\conninfo`:
		r.p.Printf("You are connected to database \"%s\" as user \"%s\" via socket in \"%s\" at port \"%d\".\n",
			r.s.database, r.s.user, r.s.in.SocketDir, Port)
	case `\c`, `\connect`:
		db := strings.TrimSpace(arg)
		if db != "" {
			r.s.c.mu.Lock()
			found, allow := false, false
			for _, d := range r.s.c.databases {
				if d.name == db {
					found, allow = true, d.allowConn
					break
				}
			}
			r.s.c.mu.Unlock()
			if !found {
				r.p.Errorf("connection to server on socket \"%s/.s.PGSQL.%d\" failed: "+
					"FATAL:  database \"%s\" does not exist\nPrevious connection kept",
					r.s.in.SocketDir, Port, db)
				return false
			}
			if !allow {
				r.p.Errorf("connection to server on socket \"%s/.s.PGSQL.%d\" failed: "+
					"FATAL:  database \"%s\" is not currently accepting connections\nPrevious connection kept",
					r.s.in.SocketDir, Port, db)
				return false
			}
			r.s.database = db
		}
		r.p.Printf("You are now connected to database \"%s\" as user \"%s\".\n", r.s.database, r.s.user)
	case `\!`:
		sh := shell.New(r.p.Sh.FS, r.p.PID+2, r.p.Sh.Dir, r.p.Env)
		sh.Cmds, sh.Unknown = r.p.Sh.Cmds, r.p.Sh.Unknown
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), r.p.Stdout, r.p.Stderr
		sh.RunCommand(r.s.ctx, arg)
	default:
		r.p.Errorf("invalid command %s\nTry \\? for help.", name)
	}
	return false
}

func (r *psqlRun) tables() []string {
	r.s.c.mu.Lock()
	defer r.s.c.mu.Unlock()
	var names []string
	for n := range r.s.c.dbTables(r.s.database) {
		names = append(names, n)
	}
	return names
}

// run executes q, printing results, and reports whether it succeeded.
func (r *psqlRun) run(q string) bool {
	for _, stmt := range splitStatements(q) {
		res, err := r.s.exec(stmt)
		if err != nil {
			r.printError(stmt, err)
			return false
		}
		for _, n := range res.notices {
			r.p.Errorf("%s:  %s", n.Severity, n.Message)
		}
		switch {
		case res.copyIn != nil:
			if !r.copyIn(res.copyIn) {
				return false
			}
		case res.copyOut:
			r.p.Printf("%s", copyText(res.rows))
		case res.cols != nil:
			r.table(res)
		case res.tag != "" && !r.o.quiet:
			r.p.Printf("%s\n", res.tag)
		default:
		}
	}
	return true
}

// copyIn feeds COPY FROM STDIN with lines up to \. from psql's input.
func (r *psqlRun) copyIn(t *table) bool {
	if r.in == nil {
		r.in = bufio.NewReader(r.p.Stdin)
	}
	var data strings.Builder
	for data.Len() < maxCopyInBytes {
		line, err := r.in.ReadString('\n')
		if strings.TrimRight(line, "\r\n") == `\.` {
			break
		}
		data.WriteString(line)
		if err != nil {
			break
		}
	}
	n, err := r.s.load(t, data.String(), false, "")
	if err != nil {
		r.printError("", err)
		return false
	}
	if !r.o.quiet {
		r.p.Printf("COPY %d\n", n)
	}
	return true
}

func (r *psqlRun) printError(stmt string, e *pgError) {
	where := ""
	if r.o.file != "" {
		where = fmt.Sprintf("psql:%s:%d: ", r.o.file, r.line)
	}
	r.p.Errorf("%s%s:  %s", where, e.Severity, e.Message)
	if e.Position > 0 && e.Position <= utf8.RuneCountInString(stmt)+1 {
		line, col := 1, e.Position
		lines := strings.Split(stmt, "\n")
		for line <= len(lines) && col > utf8.RuneCountInString(lines[line-1])+1 {
			col -= utf8.RuneCountInString(lines[line-1]) + 1
			line++
		}
		if line <= len(lines) {
			prefix := fmt.Sprintf("LINE %d: ", line)
			r.p.Errorf("%s%s\n%s^", prefix, lines[line-1], strings.Repeat(" ", len(prefix)+col-1))
		}
	}
	if e.Detail != "" {
		r.p.Errorf("DETAIL:  %s", e.Detail)
	}
	if e.Hint != "" {
		r.p.Errorf("HINT:  %s", e.Hint)
	}
	if e.Context != "" {
		r.p.Errorf("CONTEXT:  %s", e.Context)
	}
}

// table prints rows in psql's aligned (or -A unaligned) format.
func (r *psqlRun) table(res *result) {
	names := make([]string, len(res.cols))
	for k, c := range res.cols {
		names[k] = c.name
	}
	cells := make([][]string, len(res.rows))
	for n, row := range res.rows {
		cells[n] = make([]string, min(len(row), len(names)))
		for k := range cells[n] {
			if row[k] != nil {
				cells[n][k] = *row[k]
			}
		}
	}
	var b strings.Builder
	switch {
	case r.o.unaligned:
		if !r.o.tuplesOnly {
			b.WriteString(strings.Join(names, r.o.sep) + "\n")
		}
		for _, row := range cells {
			b.WriteString(strings.Join(row, r.o.sep) + "\n")
		}
		if !r.o.tuplesOnly {
			b.WriteString(rowCount(len(cells)) + "\n")
		}
	default:
		width := make([]int, len(names))
		for k, n := range names {
			width[k] = utf8.RuneCountInString(n)
		}
		for _, row := range cells {
			for k, v := range row {
				for l := range strings.SplitSeq(v, "\n") {
					width[k] = max(width[k], utf8.RuneCountInString(l))
				}
			}
		}
		if !r.o.tuplesOnly {
			rule := make([]string, len(names))
			for k, n := range names {
				pad := width[k] - utf8.RuneCountInString(n)
				names[k] = strings.Repeat(" ", pad/2) + n + strings.Repeat(" ", pad-pad/2)
				rule[k] = strings.Repeat("-", width[k]+2)
			}
			b.WriteString(" " + strings.Join(names, " | ") + " \n" + strings.Join(rule, "+") + "\n")
		}
		for _, row := range cells {
			alignedRow(&b, res.cols, width, row)
		}
		if !r.o.tuplesOnly {
			b.WriteString(rowCount(len(cells)) + "\n\n")
		}
	}
	r.p.Printf("%s", b.String())
}

// alignedRow writes one row as psql's aligned format shows it: numbers
// right-aligned, the last column unpadded, and lines of multi-line values
// stacked, each but the last marked with +.
func alignedRow(b *strings.Builder, cols []column, width []int, row []string) {
	lines := make([][]string, len(row))
	height := 1
	for k, v := range row {
		lines[k] = strings.Split(v, "\n")
		height = max(height, len(lines[k]))
	}
	for h := range height {
		for k := range row {
			v := ""
			if h < len(lines[k]) {
				v = lines[k][h]
			}
			pad := strings.Repeat(" ", width[k]-utf8.RuneCountInString(v))
			if k > 0 {
				b.WriteByte('|')
			}
			wrap, last := h+1 < len(lines[k]), k == len(row)-1
			switch oid := cols[k].oid; {
			case oid == oidInt4 || oid == oidInt8 || oid == oidOID || oid == 1700:
				b.WriteString(" " + pad + v)
			case wrap || !last:
				b.WriteString(" " + v + pad)
			default:
				b.WriteString(" " + v)
			}
			switch {
			case wrap:
				b.WriteByte('+')
			case !last:
				b.WriteByte(' ')
			default:
			}
		}
		b.WriteByte('\n')
	}
}

func rowCount(n int) string {
	if n == 1 {
		return "(1 row)"
	}
	return "(" + strconv.Itoa(n) + " rows)"
}
