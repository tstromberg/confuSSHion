package pgsql

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Type OIDs and their sizes, for row descriptions.
const (
	oidBool    = 16
	oidBytea   = 17
	oidName    = 19
	oidInt8    = 20
	oidInt4    = 23
	oidText    = 25
	oidOID     = 26
	oidVarchar = 1043
	oidTstz    = 1184
	oidVoid    = 2278
)

type column struct {
	name string
	oid  uint32
}

// pgError is an error or notice as PostgreSQL reports it.
type pgError struct {
	Severity string // ERROR, FATAL, NOTICE
	Code     string // SQLSTATE
	Message  string
	Detail   string
	Hint     string
	Context  string
	File     string
	Routine  string
	Line     int
	Position int // 1-based character offset into the statement, or 0
}

func (e *pgError) Error() string { return e.Severity + ": " + e.Message }

func sqlErr(code, msg string) *pgError { return &pgError{Severity: "ERROR", Code: code, Message: msg} }

func syntaxErr(t token) *pgError {
	near := t.text
	switch t.kind {
	case tokString:
		near = "'" + t.text + "'"
	case tokIdent:
		near = `"` + t.text + `"`
	default:
	}
	return &pgError{
		Severity: "ERROR", Code: "42601", Message: `syntax error at or near "` + near + `"`, Position: t.pos,
		File: "scan.l", Line: 1244, Routine: "scanner_yyerror",
	}
}

// result is what one statement returns.
type result struct {
	copyIn  *table // set when the statement awaits COPY data from the client
	tag     string
	cols    []column
	rows    [][]*string
	notices []*pgError
	copyOut bool // send rows as COPY data
}

// Backend connects one client connection to the honeypot: it decides and
// records logins, records statements, and runs commands and file access in
// the persona as the server's OS account.
type Backend interface {
	// Login records a login attempt and reports whether to accept it.
	// known reports whether the role exists.
	Login(user, password, application string, known bool) bool
	// Run runs cmd, from statement stmt, in the persona's shell, returning
	// its standard output and exit status.
	Run(stmt, cmd string) (stdout string, code int)
	// Note records each statement and its outcome: a command tag, such as
	// "SELECT 1", or an error.
	Note(stmt, outcome string)
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error
}

// session is one client connection's state.
type session struct {
	ctx        context.Context //nolint:containedctx // the connection's context, for pg_sleep
	in         *Instance
	c          *client
	b          Backend
	user       string
	database   string
	localAddr  string
	remoteAddr string
	pid        int
	inTx       bool
	failed     bool
}

// exec runs one statement.
func (s *session) exec(stmt string) (*result, *pgError) {
	toks := lex(stmt)
	if len(toks) == 0 {
		return &result{}, nil
	}
	var res *result
	var err *pgError
	switch verb := toks[0].text; {
	case s.failed && verb != "rollback" && verb != "abort" && verb != "commit" && verb != "end":
		err = sqlErr("25P02", "current transaction is aborted, commands ignored until end of transaction block")
	default:
		res, err = s.dispatch(stmt, toks)
	}
	switch {
	case err != nil:
		if s.inTx {
			s.failed = true
		}
		s.b.Note(stmt, err.Severity+":  "+err.Message+" ("+err.Code+")")
	case res.copyIn != nil:
		s.b.Note(stmt, "COPY FROM STDIN")
	default:
		s.b.Note(stmt, res.tag)
	}
	return res, err
}

func (s *session) dispatch(stmt string, toks []token) (*result, *pgError) {
	if toks[0].kind != tokWord {
		return nil, syntaxErr(toks[0])
	}
	switch toks[0].text {
	case "select", "values":
		return s.selectStmt(toks)
	case "table":
		if len(toks) < 2 {
			return nil, syntaxErr(toks[0])
		}
		return s.selectStmt(append([]token{{kind: tokWord, text: "select"}, {kind: tokPunct, text: "*"}, {kind: tokWord, text: "from"}}, toks[1:]...))
	case "show":
		return s.show(toks)
	case "create":
		return s.create(stmt, toks)
	case "drop":
		return s.drop(toks)
	case "copy":
		return s.copy(stmt, toks)
	case "alter":
		return s.alter(toks)
	case "insert":
		return s.insert(toks)
	case "do":
		return s.do(stmt, toks)
	case "set":
		return &result{tag: "SET"}, nil
	case "reset":
		return &result{tag: "RESET"}, nil
	case "begin", "start":
		s.inTx = true
		return &result{tag: "BEGIN"}, nil
	case "commit", "end", "rollback", "abort":
		tag := "COMMIT"
		if s.failed || toks[0].text == "rollback" || toks[0].text == "abort" {
			tag = "ROLLBACK"
		}
		var notices []*pgError
		if !s.inTx {
			notices = append(notices, &pgError{Severity: "WARNING", Code: "25P01", Message: "there is no transaction in progress"})
		}
		s.inTx, s.failed = false, false
		return &result{tag: tag, notices: notices}, nil
	case "delete":
		t, err := s.tableAfter(toks, "from")
		if err != nil {
			return nil, err
		}
		s.c.mu.Lock()
		n := len(t.rows)
		t.rows = nil
		s.c.recount()
		s.c.mu.Unlock()
		return &result{tag: "DELETE " + strconv.Itoa(n)}, nil
	case "truncate":
		t, err := s.tableAfter(toks, "truncate")
		if err != nil {
			return nil, err
		}
		s.c.mu.Lock()
		t.rows = nil
		s.c.recount()
		s.c.mu.Unlock()
		return &result{tag: "TRUNCATE TABLE"}, nil
	case "update":
		return &result{tag: "UPDATE 0"}, nil
	case "grant", "revoke", "vacuum", "analyze", "checkpoint", "listen", "unlisten", "notify", "discard", "deallocate":
		tag := strings.ToUpper(toks[0].text)
		if tag == "DISCARD" {
			tag = "DISCARD ALL"
		}
		return &result{tag: tag}, nil
	default:
		return nil, syntaxErr(toks[0])
	}
}

// tableAfter returns the client table named after the keyword kw.
func (s *session) tableAfter(toks []token, kw string) (*table, *pgError) {
	for k, t := range toks {
		if t.kind == tokWord && t.text == kw && k+1 < len(toks) {
			name, _, at := qualifiedName(toks, k+1)
			if name == "table" && at < len(toks) { // TRUNCATE TABLE x
				name, _, _ = qualifiedName(toks, at)
			}
			return s.lookupTable(name, toks[k+1].pos)
		}
	}
	return nil, syntaxErr(toks[len(toks)-1])
}

func (s *session) lookupTable(name string, pos int) (*table, *pgError) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if t, ok := s.c.tables[name]; ok {
		return t, nil
	}
	return nil, relationMissing(name, pos)
}

func relationMissing(name string, pos int) *pgError {
	return &pgError{
		Severity: "ERROR", Code: "42P01", Message: `relation "` + name + `" does not exist`, Position: pos,
		File: "parse_relation.c", Line: 1449, Routine: "parserOpenTable",
	}
}

// qualifiedName reads a possibly schema-qualified name at toks[k], returning
// its last part, whether it was a catalog-schema name, and the index past it.
func qualifiedName(toks []token, k int) (name string, catalog bool, next int) {
	if k >= len(toks) || (toks[k].kind != tokWord && toks[k].kind != tokIdent) {
		return "", false, k
	}
	name = toks[k].text
	next = k + 1
	for next+1 < len(toks) && toks[next].text == "." && (toks[next+1].kind == tokWord || toks[next+1].kind == tokIdent) {
		catalog = name == "pg_catalog" || name == "information_schema"
		name = toks[next+1].text
		next += 2
	}
	return name, catalog, next
}

// superuser reports whether the session's role is still a superuser.
func (s *session) superuser() bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return !s.c.demoted
}

// denied is the error for a privileged function called without superuser.
func denied(fn string) *pgError {
	return &pgError{
		Severity: "ERROR", Code: "42501", Message: "permission denied for function " + fn,
		File: "aclchk.c", Line: 2843, Routine: "aclcheck_error",
	}
}

// programDenied is the error for COPY PROGRAM without superuser.
func (s *session) programDenied() *pgError {
	if s.in.Major < 11 {
		return sqlErr("42501", "must be superuser to COPY to or from an external program")
	}
	e := sqlErr("42501", "permission denied to COPY to or from an external program")
	e.Detail = `Only roles with privileges of the "pg_execute_server_program" role may COPY to or from an external program.`
	e.Hint = "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."
	return e
}

// fileError maps a file access failure to PostgreSQL's error.
func fileError(format, p string, err error) *pgError {
	reason, code := "No such file or directory", "58P01"
	switch {
	case errors.Is(err, fs.ErrPermission):
		reason, code = "Permission denied", "42501"
	case errors.Is(err, fs.ErrNotExist):
	default:
		if strings.Contains(err.Error(), "directory") {
			reason, code = "Is a directory", "58030"
		}
	}
	return sqlErr(code, strings.Replace(format, "%s", p, 1)+": "+reason)
}

// absPath resolves p against the data directory, as server file functions do.
func (s *session) absPath(p string) string {
	if strings.HasPrefix(p, "/") || (len(p) > 2 && p[1] == ':') {
		return p
	}
	return join(s.in.DataDir, p)
}

func (s *session) create(stmt string, toks []token) (*result, *pgError) {
	k := 1
	modifiers := []string{"or", "replace", "temp", "temporary", "unlogged", "global", "local", "trusted", "procedural", "unique"}
	for k < len(toks) && toks[k].kind == tokWord && slices.Contains(modifiers, toks[k].text) {
		k++
	}
	if k >= len(toks) {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	switch toks[k].text {
	case "table":
		return s.createTable(toks, k+1)
	case "function", "procedure":
		return s.createFunction(stmt, toks, k+1)
	case "extension":
		return s.createExtension(toks, k+1)
	case "role", "user", "group":
		return &result{tag: "CREATE ROLE"}, nil
	case "database":
		return &result{tag: "CREATE DATABASE"}, nil
	case "schema", "view", "index", "sequence", "trigger", "type", "language", "server", "rule":
		return &result{tag: "CREATE " + strings.ToUpper(toks[k].text)}, nil
	default:
		return nil, syntaxErr(toks[k])
	}
}

func (s *session) createTable(toks []token, k int) (*result, *pgError) {
	ifNotExists := false
	if k+2 < len(toks) && toks[k].text == "if" && toks[k+1].text == "not" && toks[k+2].text == "exists" {
		ifNotExists, k = true, k+3
	}
	name, _, k := qualifiedName(toks, k)
	if name == "" {
		return nil, syntaxErr(toks[min(k, len(toks)-1)])
	}
	t := &table{name: name}
	if k < len(toks) && toks[k].text == "(" {
		for _, def := range splitTop(toks[k+1:], ",") {
			if len(def) == 0 || def[0].kind == tokPunct {
				continue
			}
			if def[0].kind == tokWord && slices.Contains([]string{"primary", "constraint", "unique", "foreign", "check"}, def[0].text) {
				continue
			}
			typ := ""
			if len(def) > 1 {
				typ = def[1].text
			}
			t.cols = append(t.cols, column{name: def[0].text, oid: typeOID(typ)})
		}
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if _, ok := s.c.tables[name]; ok {
		if ifNotExists {
			n := &pgError{Severity: "NOTICE", Code: "42P07", Message: `relation "` + name + `" already exists, skipping`}
			return &result{tag: "CREATE TABLE", notices: []*pgError{n}}, nil
		}
		return nil, sqlErr("42P07", `relation "`+name+`" already exists`)
	}
	if len(s.c.tables) >= 256 {
		clear(s.c.tables)
		s.c.recount()
	}
	s.c.tables[name] = t
	return &result{tag: "CREATE TABLE"}, nil
}

// typeOID maps a column type name to its OID.
func typeOID(typ string) uint32 {
	switch typ {
	case "int", "integer", "int4", "serial", "smallint", "int2":
		return oidInt4
	case "bigint", "int8", "bigserial":
		return oidInt8
	case "bool", "boolean":
		return oidBool
	case "bytea":
		return oidBytea
	case "oid":
		return oidOID
	case "varchar", "character":
		return oidVarchar
	default:
		return oidText
	}
}

// splitTop splits toks on sep at parenthesis depth 0, stopping at the
// closing parenthesis of an enclosing list.
func splitTop(toks []token, sep string) [][]token {
	var out [][]token
	depth, start := 0, 0
	for k, t := range toks {
		if t.kind != tokPunct {
			continue
		}
		switch t.text {
		case "(":
			depth++
		case ")":
			if depth == 0 {
				return append(out, toks[start:k])
			}
			depth--
		case sep:
			if depth == 0 {
				out = append(out, toks[start:k])
				start = k + 1
			}
		default:
		}
	}
	return append(out, toks[start:])
}

func (s *session) createFunction(stmt string, toks []token, k int) (*result, *pgError) {
	name, _, _ := qualifiedName(toks, k)
	lang, libs := "sql", []string{}
	for j := k; j < len(toks); j++ {
		switch {
		case toks[j].kind == tokWord && toks[j].text == "language" && j+1 < len(toks):
			lang = strings.ToLower(toks[j+1].text)
		case toks[j].kind == tokWord && toks[j].text == "as":
			for m := j + 1; m < len(toks) && (toks[m].kind == tokString || toks[m].text == ","); m++ {
				if toks[m].kind == tokString {
					libs = append(libs, toks[m].text)
				}
			}
		default:
		}
	}
	switch lang {
	case "c":
		if len(libs) == 0 {
			return nil, syntaxErr(toks[len(toks)-1])
		}
		if !s.superuser() {
			return nil, sqlErr("42501", `permission denied for language c`)
		}
		lib, sym := libs[0], name
		if len(libs) > 1 {
			sym = libs[1]
		}
		data, err := s.b.ReadFile(lib)
		if err != nil && !strings.HasSuffix(lib, ".so") {
			data, err = s.b.ReadFile(lib + ".so")
		}
		switch {
		case err != nil:
			return nil, sqlErr("58P01", `could not access file "`+lib+`": No such file or directory`)
		case !strings.Contains(string(data), "Pg_magic_func"):
			e := sqlErr("XX000", `incompatible library "`+lib+`": missing magic block`)
			e.Hint = "Extension libraries are required to use the PG_MODULE_MAGIC macro."
			return nil, e
		case !strings.Contains(string(data), sym):
			return nil, sqlErr("42883", `could not find function "`+sym+`" in file "`+lib+`"`)
		default:
		}
		s.register(name, sym)
	case "sql", "plpgsql", "internal":
		if cmds := programs(stmt, 0); len(cmds) > 0 {
			s.register(name, "program:"+cmds[0])
		}
	default:
		e := sqlErr("42704", `language "`+lang+`" does not exist`)
		e.Hint = "Use CREATE EXTENSION to load the language into the database."
		return nil, e
	}
	return &result{tag: "CREATE FUNCTION"}, nil
}

func (s *session) register(name, sym string) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if len(s.c.functions) >= 64 {
		clear(s.c.functions)
	}
	s.c.functions[name] = sym
}

// extensions are the contrib extensions a stock install can create.
var extensions = []string{
	"adminpack", "dblink", "file_fdw", "pgcrypto", "postgres_fdw", "hstore", "uuid-ossp", "pg_stat_statements", "plperl", "plperlu",
}

func (s *session) createExtension(toks []token, k int) (*result, *pgError) {
	ifNotExists := false
	if k+2 < len(toks) && toks[k].text == "if" && toks[k+1].text == "not" && toks[k+2].text == "exists" {
		ifNotExists, k = true, k+3
	}
	if k >= len(toks) {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	name := toks[k].text
	switch {
	case name == "plpgsql" && ifNotExists:
		n := &pgError{Severity: "NOTICE", Code: "42710", Message: `extension "plpgsql" already exists, skipping`}
		return &result{tag: "CREATE EXTENSION", notices: []*pgError{n}}, nil
	case name == "plpgsql":
		return nil, sqlErr("42710", `extension "plpgsql" already exists`)
	case slices.Contains(extensions, name) && (name != "adminpack" || s.in.Major < 17):
		return &result{tag: "CREATE EXTENSION"}, nil
	default:
		share := path.Join(path.Dir(strings.ReplaceAll(s.in.Bin, `\`, "/")), "share", "extension")
		if strings.Contains(s.in.Bin, "/usr/lib/postgresql/") {
			share = "/usr/share/postgresql/" + strconv.Itoa(s.in.Major) + "/extension"
		}
		e := sqlErr("0A000", `extension "`+name+`" is not available`)
		e.Detail = `Could not open extension control file "` + share + "/" + name + `.control": No such file or directory.`
		e.Hint = "The extension must first be installed on the system where PostgreSQL is running."
		if s.in.Major < 15 {
			e = sqlErr("58P01", `could not open extension control file "`+share+"/"+name+`.control": No such file or directory`)
		}
		return nil, e
	}
}

func (s *session) drop(toks []token) (*result, *pgError) {
	if len(toks) < 2 {
		return nil, syntaxErr(toks[0])
	}
	kind := toks[1].text
	if kind != "table" {
		return &result{tag: "DROP " + strings.ToUpper(kind)}, nil
	}
	k, ifExists := 2, false
	if k+1 < len(toks) && toks[k].text == "if" && toks[k+1].text == "exists" {
		ifExists, k = true, k+2
	}
	res := &result{tag: "DROP TABLE"}
	for _, part := range splitTop(toks[k:], ",") {
		name, _, _ := qualifiedName(part, 0)
		if name == "" || name == "cascade" || name == "restrict" {
			continue
		}
		s.c.mu.Lock()
		_, ok := s.c.tables[name]
		delete(s.c.tables, name)
		s.c.recount()
		s.c.mu.Unlock()
		switch {
		case ok:
		case ifExists:
			res.notices = append(res.notices, &pgError{Severity: "NOTICE", Code: "00000", Message: `table "` + name + `" does not exist, skipping`})
		default:
			e := sqlErr("42P01", `table "`+name+`" does not exist`)
			e.File, e.Line, e.Routine = "tablecmds.c", 1300, "DropErrorMsgNonExistent"
			return nil, e
		}
	}
	return res, nil
}

func (s *session) alter(toks []token) (*result, *pgError) {
	if len(toks) < 3 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	switch toks[1].text {
	case "user", "role":
	case "system":
		return &result{tag: "ALTER SYSTEM"}, nil
	default:
		return &result{tag: "ALTER " + strings.ToUpper(toks[1].text)}, nil
	}
	role := toks[2].text
	if slices.Contains([]string{"current_user", "session_user", "current_role"}, role) {
		role = s.user
	}
	if role != "postgres" {
		return nil, sqlErr("42704", `role "`+role+`" does not exist`)
	}
	for _, t := range toks[3:] {
		switch t.text {
		case "nosuperuser":
			s.c.mu.Lock()
			s.c.demoted = true
			s.c.mu.Unlock()
		case "rename":
			return nil, sqlErr("0A000", "session user cannot be renamed")
		default:
		}
	}
	return &result{tag: "ALTER ROLE"}, nil
}

func (s *session) insert(toks []token) (*result, *pgError) {
	if len(toks) < 3 || toks[1].text != "into" {
		return nil, syntaxErr(toks[min(1, len(toks)-1)])
	}
	t, err := s.lookupTable(toks[2].text, toks[2].pos)
	if err != nil {
		return nil, err
	}
	k := 3
	for k < len(toks) && toks[k].text != "values" {
		if toks[k].text == "select" {
			return &result{tag: "INSERT 0 0"}, nil
		}
		k++
	}
	n := 0
	for k++; k < len(toks); k++ {
		if toks[k].text != "(" {
			continue
		}
		var row []*string
		for _, part := range splitTop(toks[k+1:], ",") {
			v, err := s.eval(part, nil, nil)
			if err != nil {
				return nil, err
			}
			row = append(row, v.v)
		}
		if len(row) > len(t.cols) {
			return nil, sqlErr("42601", "INSERT has more expressions than target columns")
		}
		for len(row) < len(t.cols) {
			row = append(row, nil)
		}
		s.c.mu.Lock()
		fits := s.c.reserve(rowBytes(row))
		if fits {
			t.rows = append(t.rows, row)
		}
		s.c.mu.Unlock()
		if !fits {
			return nil, diskFull()
		}
		n++
		k = matching(toks, k)
	}
	return &result{tag: "INSERT 0 " + strconv.Itoa(n)}, nil
}

// do runs the COPY ... PROGRAM commands an anonymous code block executes.
func (s *session) do(stmt string, toks []token) (*result, *pgError) {
	for _, cmd := range programs(stmt, 0) {
		if !s.superuser() {
			return nil, s.programDenied()
		}
		if _, code := s.b.Run(stmt, cmd); code != 0 {
			return nil, programFailed(cmd, code)
		}
	}
	if len(toks) < 2 {
		return nil, syntaxErr(toks[0])
	}
	return &result{tag: "DO"}, nil
}

// programs returns the commands of COPY ... PROGRAM 'cmd' clauses in src,
// including inside string literals such as an EXECUTE in a code block.
func programs(src string, depth int) []string {
	if depth > 3 {
		return nil
	}
	toks := lex(src)
	var cmds []string
	for k, t := range toks {
		switch {
		case t.kind == tokWord && t.text == "program" && k+1 < len(toks) && toks[k+1].kind == tokString:
			cmds = append(cmds, toks[k+1].text)
		case t.kind == tokString && strings.Contains(strings.ToLower(t.text), "program"):
			cmds = append(cmds, programs(t.text, depth+1)...)
		default:
		}
	}
	return cmds
}

func programFailed(cmd string, code int) *pgError {
	e := sqlErr("38000", `program "`+cmd+`" failed`)
	e.Detail = "child process exited with exit code " + strconv.Itoa(code)
	e.File, e.Line, e.Routine = "copyfromparse.c", 255, "ClosePipeFromProgram"
	return e
}

func (s *session) show(toks []token) (*result, *pgError) {
	if len(toks) < 2 {
		return nil, syntaxErr(toks[0])
	}
	name := toks[1].text
	var nameSb672 strings.Builder
	for k := 2; k+1 < len(toks) && toks[k].text == "."; k += 2 {
		nameSb672.WriteString("." + toks[k+1].text)
	}
	name += nameSb672.String()
	settings := s.settings()
	if name == "all" {
		res := &result{tag: "SHOW", cols: []column{{"name", oidText}, {"setting", oidText}, {"description", oidText}}}
		for _, k := range slices.Sorted(maps.Keys(settings)) {
			res.rows = append(res.rows, []*string{new(k), new(settings[k]), new("")})
		}
		return res, nil
	}
	v, ok := settings[strings.ToLower(name)]
	if !ok {
		return nil, sqlErr("42704", `unrecognized configuration parameter "`+name+`"`)
	}
	return &result{tag: "SHOW", cols: []column{{name, oidText}}, rows: [][]*string{{new(v)}}}, nil
}

// pgTime formats t as a timestamptz in the server's time zone (UTC).
func pgTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000000-07") }

// settings are the server's settings as this session sees them.
func (s *session) settings() map[string]string {
	m := s.in.settings()
	if !s.superuser() {
		m["is_superuser"] = "off"
	}
	return m
}
