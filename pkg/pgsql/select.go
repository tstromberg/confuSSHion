package pgsql

import (
	"bytes"
	"cmp"
	"crypto/md5" //nolint:gosec // SQL md5() is MD5
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxSleep bounds pg_sleep, which time-based injection probes call.
const maxSleep = 10 * time.Second

// selectStmt runs SELECT (or VALUES) against a client table, a system
// catalog, or no table at all.
func (s *session) selectStmt(toks []token) (*result, *pgError) {
	if toks[0].text == "values" {
		var row []*string
		var cols []column
		for n, part := range splitTop(toks[2:], ",") {
			v, err := s.eval(part, nil, nil)
			if err != nil {
				return nil, err
			}
			row = append(row, v.v)
			cols = append(cols, column{"column" + strconv.Itoa(n+1), v.oid})
		}
		return &result{tag: "SELECT 1", cols: cols, rows: [][]*string{row}}, nil
	}
	list, from := splitSelect(toks)
	if len(list) == 0 {
		return &result{tag: "SELECT 1", rows: [][]*string{{}}}, nil
	}
	var src *table
	if from != nil {
		var err *pgError
		if src, err = s.source(from); err != nil {
			return nil, err
		}
	}
	items := splitTop(list, ",")
	// Aggregates over a table collapse it to one row.
	if src != nil && len(items) == 1 && len(items[0]) >= 3 && items[0][0].text == "count" && items[0][1].text == "(" {
		return &result{tag: "SELECT 1", cols: []column{{"count", oidInt8}}, rows: [][]*string{{new(strconv.Itoa(len(src.rows)))}}}, nil
	}
	if src != nil && len(src.rows) == 0 {
		return &result{tag: "SELECT 0", cols: emptyColumns(items, src)}, nil
	}
	rows := [][]*string{nil}
	if src != nil {
		s.c.mu.Lock()
		rows = slices.Clone(src.rows)
		s.c.mu.Unlock()
	}
	res := &result{}
	for r, row := range rows {
		var out []*string
		for _, item := range items {
			expr, alias := splitAlias(item)
			if len(expr) == 1 && expr[0].text == "*" {
				if src == nil {
					e := sqlErr("42601", "SELECT * with no tables specified is not valid")
					e.Position = expr[0].pos
					return nil, e
				}
				if r == 0 {
					res.cols = append(res.cols, src.cols...)
				}
				out = append(out, row...)
				continue
			}
			v, err := s.eval(expr, src, row)
			if err != nil {
				return nil, err
			}
			if r == 0 {
				res.cols = append(res.cols, column{cmp.Or(alias, v.name), v.oid})
			}
			out = append(out, v.v)
		}
		res.rows = append(res.rows, out)
	}
	res.tag = "SELECT " + strconv.Itoa(len(res.rows))
	return res, nil
}

// splitSelect returns a SELECT's output list and what follows FROM.
func splitSelect(toks []token) (list, from []token) {
	list = toks[1:]
	depth := 0
scan:
	for k, t := range toks[1:] {
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			depth--
		case depth > 0 || t.kind != tokWord:
		case t.text == "from":
			list, from = toks[1:k+1], toks[k+2:]
			break scan
		case t.text == "where" || t.text == "limit" || t.text == "order":
			list = toks[1 : k+1]
			break scan
		default:
		}
	}
	if len(list) > 0 && list[0].text == "distinct" {
		list = list[1:]
	}
	return list, from
}

// source returns the catalog or client table a FROM clause names.
func (s *session) source(from []token) (*table, *pgError) {
	name, catalog, _ := qualifiedName(from, 0)
	if name == "" {
		return nil, syntaxErr(from[0])
	}
	src := s.catalog(name)
	if src == nil && !catalog {
		s.c.mu.Lock()
		src = s.c.tables[name]
		s.c.mu.Unlock()
	}
	if src == nil {
		return nil, relationMissing(name, from[0].pos)
	}
	return src, nil
}

// emptyColumns describes the columns a SELECT from an empty table returns.
func emptyColumns(items [][]token, src *table) []column {
	var cols []column
	for _, item := range items {
		expr, alias := splitAlias(item)
		if len(expr) == 1 && expr[0].text == "*" {
			cols = append(cols, src.cols...)
			continue
		}
		name := cmp.Or(alias, colName(expr))
		cols = append(cols, column{name, columnOID(src, name)})
	}
	return cols
}

// splitAlias separates "expr AS alias" or "expr alias".
func splitAlias(item []token) (expr []token, alias string) {
	n := len(item)
	if n >= 3 && item[n-2].kind == tokWord && item[n-2].text == "as" {
		return item[:n-2], item[n-1].text
	}
	if n >= 2 && (item[n-1].kind == tokWord || item[n-1].kind == tokIdent) && item[n-2].kind != tokPunct &&
		!isKeywordValue(item[n-1].text) {
		return item[:n-1], item[n-1].text
	}
	return item, ""
}

func isKeywordValue(w string) bool {
	switch w {
	case "null", "true", "false", "current_user", "session_user", "user", "current_role", "current_catalog", "current_schema",
		"current_date", "current_timestamp", "localtimestamp":
		return true
	default:
		return false
	}
}

// colName is the column name PostgreSQL gives an unaliased expression.
func colName(expr []token) string {
	if len(expr) == 0 {
		return "?column?"
	}
	t := expr[0]
	if len(expr) >= 3 && expr[1].text == "." {
		t = expr[2]
	}
	if t.kind == tokWord || t.kind == tokIdent {
		return t.text
	}
	return "?column?"
}

func columnOID(t *table, name string) uint32 {
	for _, c := range t.cols {
		if c.name == name {
			return c.oid
		}
	}
	return oidText
}

// value is an evaluated expression: its value (nil for NULL), type, and
// the column name PostgreSQL gives it.
type value struct {
	v    *string
	name string
	oid  uint32
}

func textValue(v string) value { return value{v: &v, name: "?column?", oid: oidText} }

// eval evaluates an expression for one row of src (both may be nil).
func (s *session) eval(expr []token, src *table, row []*string) (value, *pgError) {
	// Casts change nothing here but the type a client sees.
	var cast string
	for k := 0; k < len(expr); k++ {
		if expr[k].text != "::" || k+1 == len(expr) {
			continue
		}
		cast = expr[k+1].text
		end := k + 2
		if end < len(expr) && expr[end].text == "(" {
			for end < len(expr) && expr[end].text != ")" {
				end++
			}
			end++
		}
		expr = append(expr[:k:k], expr[min(end, len(expr)):]...)
		k--
	}
	v, err := s.evalExpr(expr, src, row)
	if err == nil && cast != "" {
		v.oid = typeOID(cast)
	}
	return v, err
}

func (s *session) evalExpr(expr []token, src *table, row []*string) (value, *pgError) {
	if len(expr) == 0 {
		return value{}, sqlErr("42601", "syntax error at end of input")
	}
	if parts := splitTop(expr, "||"); len(parts) > 1 {
		var b strings.Builder
		for _, p := range parts {
			v, err := s.eval(p, src, row)
			if err != nil {
				return value{}, err
			}
			if v.v == nil {
				return value{name: "?column?", oid: oidText}, nil
			}
			b.WriteString(*v.v)
		}
		return textValue(b.String()), nil
	}
	t := expr[0]
	if len(expr) == 1 {
		switch t.kind {
		case tokString:
			return textValue(t.text), nil
		case tokNumber:
			v := textValue(t.text)
			v.oid = oidInt4
			if strings.Contains(t.text, ".") {
				v.oid = 1700
			}
			return v, nil
		case tokWord, tokIdent:
			return s.word(t, src, row)
		default:
			return value{}, syntaxErr(t)
		}
	}
	if t.text == "(" && expr[len(expr)-1].text == ")" {
		return s.eval(expr[1:len(expr)-1], src, row)
	}
	if len(expr) == 3 && expr[1].text == "." && src != nil { // table.column
		return s.word(expr[2], src, row)
	}
	name, _, k := qualifiedName(expr, 0)
	if name == "" || k == len(expr) || expr[k].text != "(" {
		return value{}, syntaxErr(expr[1])
	}
	var args []*string
	var argOIDs []uint32
	if inner := expr[k+1:]; len(inner) > 0 && inner[0].text != ")" {
		for _, a := range splitTop(inner, ",") {
			if len(a) == 1 && a[0].text == "*" {
				continue
			}
			v, err := s.eval(a, src, row)
			if err != nil {
				return value{}, err
			}
			args = append(args, v.v)
			argOIDs = append(argOIDs, v.oid)
		}
	}
	v, oid, err := s.call(name, args, argOIDs, expr[0].pos)
	return value{v: v, name: name, oid: oid}, err
}

// word evaluates a lone keyword or column reference.
func (s *session) word(t token, src *table, row []*string) (value, *pgError) {
	if t.kind == tokWord {
		named := func(v string, oid uint32) (value, *pgError) { return value{v: &v, name: t.text, oid: oid}, nil }
		switch t.text {
		case "null":
			return value{name: "?column?", oid: oidText}, nil
		case "true", "false":
			return value{v: new(t.text[:1]), name: "bool", oid: oidBool}, nil
		case "current_user", "session_user", "user", "current_role":
			return named(s.user, oidName)
		case "current_catalog":
			return named(s.database, oidName)
		case "current_schema":
			return named("public", oidName)
		case "current_timestamp", "localtimestamp":
			return named(pgTime(time.Now()), oidTstz)
		case "current_date":
			return named(time.Now().UTC().Format("2006-01-02"), 1082)
		default:
		}
	}
	if src != nil {
		for c, col := range src.cols {
			if col.name == t.text {
				v := value{name: col.name, oid: col.oid}
				if c < len(row) {
					v.v = row[c]
				}
				return v, nil
			}
		}
	}
	return value{}, &pgError{
		Severity: "ERROR", Code: "42703", Message: `column "` + t.text + `" does not exist`, Position: t.pos,
		File: "parse_relation.c", Line: 3722, Routine: "errorMissingColumn",
	}
}

// call evaluates a function call.
func (s *session) call(name string, args []*string, argOIDs []uint32, pos int) (v *string, oid uint32, err *pgError) {
	arg := func(n int) string {
		if n < len(args) && args[n] != nil {
			return *args[n]
		}
		return ""
	}
	if slices.Contains(fileFuncs, name) {
		return s.fileCall(name, args)
	}
	switch name {
	case "version":
		return new(s.in.Version), oidText, nil
	case "current_database":
		return new(s.database), oidName, nil
	case "current_schema":
		return new("public"), oidName, nil
	case "current_user", "session_user", "user":
		return new(s.user), oidName, nil
	case "pg_backend_pid":
		return new(strconv.Itoa(s.pid)), oidInt4, nil
	case "inet_server_addr", "inet_client_addr":
		addr := s.localAddr
		if name == "inet_client_addr" {
			addr = s.remoteAddr
		}
		host, _ := splitAddr(addr)
		return new(host), 869, nil
	case "inet_server_port":
		return new(strconv.Itoa(Port)), oidInt4, nil
	case "inet_client_port":
		_, port := splitAddr(s.remoteAddr)
		return new(port), oidInt4, nil
	case "now", "transaction_timestamp", "statement_timestamp", "clock_timestamp":
		return new(pgTime(time.Now())), oidTstz, nil
	case "pg_postmaster_start_time":
		return new(pgTime(s.in.Started)), oidTstz, nil
	case "pg_is_in_recovery":
		return new("f"), oidBool, nil
	case "has_database_privilege", "has_table_privilege", "has_schema_privilege", "has_function_privilege", "pg_has_role":
		return new("t"), oidBool, nil
	case "current_setting":
		if v, ok := s.settings()[strings.ToLower(arg(0))]; ok {
			return new(v), oidText, nil
		}
		return nil, oidText, sqlErr("42704", `unrecognized configuration parameter "`+arg(0)+`"`)
	case "md5":
		sum := md5.Sum([]byte(arg(0))) //nolint:gosec // SQL md5()
		return new(hex.EncodeToString(sum[:])), oidText, nil
	case "upper", "lower", "length", "chr", "concat", "substr", "substring", "replace", "trim":
		return strFunc(name, args), oidText, nil
	case "decode":
		b, err := decode(arg(0), arg(1))
		return new(string(b)), oidBytea, err
	case "encode":
		return new(encode([]byte(arg(0)), arg(1))), oidText, nil
	case "convert_from":
		return new(arg(0)), oidText, nil
	case "convert_to":
		return new(arg(0)), oidBytea, nil
	case "pg_sleep":
		d, _ := strconv.ParseFloat(arg(0), 64) //nolint:errcheck // a bad argument sleeps no time
		select {
		case <-time.After(min(time.Duration(d*float64(time.Second)), maxSleep)):
		case <-s.ctx.Done():
		}
		return new(""), oidVoid, nil
	default:
	}
	s.c.mu.Lock()
	sym, ok := s.c.functions[name]
	s.c.mu.Unlock()
	if ok {
		return s.callUser(name, sym, arg(0))
	}
	types := make([]string, len(argOIDs))
	for k, o := range argOIDs {
		types[k] = typeName(o)
	}
	e := &pgError{
		Severity: "ERROR", Code: "42883", Message: "function " + name + "(" + strings.Join(types, ", ") + ") does not exist", Position: pos,
		Hint: "No function matches the given name and argument types. You might need to add explicit type casts.",
		File: "parse_func.c", Line: 629, Routine: "ParseFuncOrColumn",
	}
	return nil, oidText, e
}

// fileFuncs read and write server files, as superusers may.
var fileFuncs = []string{
	"pg_read_file", "pg_read_binary_file", "pg_ls_dir",
	"lo_import", "lo_create", "lo_creat", "lo_from_bytea", "lo_put", "lo_get", "lo_export", "lo_unlink",
}

// fileCall evaluates one of fileFuncs.
func (s *session) fileCall(name string, args []*string) (v *string, oid uint32, err *pgError) {
	arg := func(n int) string {
		if n < len(args) && args[n] != nil {
			return *args[n]
		}
		return ""
	}
	switch name {
	case "pg_read_file", "pg_read_binary_file":
		if !s.superuser() {
			return nil, oidText, denied(name)
		}
		p := s.absPath(arg(0))
		data, err := s.b.ReadFile(p)
		if err != nil {
			return nil, oidText, fileError(`could not open file "%s" for reading`, p, err)
		}
		if len(args) >= 3 {
			off, _ := strconv.Atoi(arg(1)) //nolint:errcheck // a bad offset reads from the start
			n, _ := strconv.Atoi(arg(2))   //nolint:errcheck // a bad length reads nothing
			off = min(max(off, 0), len(data))
			data = data[off:min(off+max(n, 0), len(data))]
		}
		if name == "pg_read_binary_file" {
			return new(string(data)), oidBytea, nil
		}
		return new(string(data)), oidText, nil
	case "pg_ls_dir":
		if !s.superuser() {
			return nil, oidText, denied(name)
		}
		out, code := s.b.Run("SELECT pg_ls_dir('"+arg(0)+"')", "ls -1a "+shellQuote(s.absPath(arg(0))))
		if code != 0 {
			return nil, oidText, sqlErr("58P01", `could not open directory "`+arg(0)+`": No such file or directory`)
		}
		first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return new(first), oidText, nil
	case "lo_import":
		if !s.superuser() {
			return nil, oidOID, denied(name)
		}
		data, err := s.b.ReadFile(arg(0))
		if err != nil {
			return nil, oidOID, fileError(`could not open server file "%s"`, arg(0), err)
		}
		oid, perr := s.putObject(0, 0, data, true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_create", "lo_creat":
		want, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // 0 picks an OID
		oid, perr := s.putObject(uint32(want), 0, nil, true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_from_bytea":
		want, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // 0 picks an OID
		oid, perr := s.putObject(uint32(want), 0, []byte(arg(1)), true)
		return new(strconv.FormatUint(uint64(oid), 10)), oidOID, perr
	case "lo_put":
		id, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // a bad OID matches no object
		off, _ := strconv.Atoi(arg(1))             //nolint:errcheck // a bad offset writes at 0
		if s.object(uint32(id)) == nil {
			return nil, oidVoid, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		_, perr := s.putObject(uint32(id), off, []byte(arg(2)), false)
		return new(""), oidVoid, perr
	case "lo_get":
		id, _ := strconv.ParseUint(arg(0), 10, 32) //nolint:errcheck // a bad OID matches no object
		data := s.object(uint32(id))
		if data == nil {
			return nil, oidBytea, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		return new(string(*data)), oidBytea, nil
	case "lo_export":
		if !s.superuser() {
			return nil, oidInt4, denied(name)
		}
		data := s.object(parseOID(arg(0)))
		if data == nil {
			return nil, oidInt4, sqlErr("42704", "large object "+arg(0)+" does not exist")
		}
		if err := s.b.WriteFile(arg(1), *data); err != nil {
			return nil, oidInt4, fileError(`could not create server file "%s"`, arg(1), err)
		}
		return new("1"), oidInt4, nil
	case "lo_unlink":
		s.c.mu.Lock()
		delete(s.c.objects, parseOID(arg(0)))
		s.c.recount()
		s.c.mu.Unlock()
		return new("1"), oidInt4, nil
	default:
		return nil, oidText, nil
	}
}

// callUser runs a function the client created: a sys_eval-style C function
// from a library it dropped, or SQL that runs a program.
func (s *session) callUser(name, sym, arg string) (v *string, oid uint32, err *pgError) {
	stmt := "SELECT " + name + "('" + strings.ReplaceAll(arg, "'", "''") + "')"
	if cmd, ok := strings.CutPrefix(sym, "program:"); ok {
		if _, code := s.b.Run(stmt, cmd); code != 0 {
			return nil, oidVoid, programFailed(cmd, code)
		}
		return new(""), oidVoid, nil
	}
	out, code := s.b.Run(stmt, arg)
	switch {
	case strings.Contains(sym, "eval"):
		return new(strings.TrimRight(out, "\n")), oidText, nil
	default: // sys_exec, system: the exit status
		return new(strconv.Itoa(code)), oidInt4, nil
	}
}

func typeName(oid uint32) string {
	switch oid {
	case oidInt4:
		return "integer"
	case oidInt8:
		return "bigint"
	case oidBool:
		return "boolean"
	case oidBytea:
		return "bytea"
	case oidOID:
		return "oid"
	case 1700:
		return "numeric"
	default:
		return "unknown"
	}
}

func parseOID(s string) uint32 {
	n, _ := strconv.ParseUint(s, 10, 32) //nolint:errcheck // a bad OID matches no object
	return uint32(n)
}

// object returns a copy of large object id, or nil.
func (s *session) object(id uint32) *[]byte {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	data, ok := s.c.objects[id]
	if !ok {
		return nil
	}
	return new(bytes.Clone(data))
}

// putObject writes data at off in large object id (allocating an OID if id
// is 0), creating it if create is set, and returns its OID.
func (s *session) putObject(id uint32, off int, data []byte, create bool) (uint32, *pgError) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if id == 0 {
		id = s.c.nextOID
		s.c.nextOID++
	}
	cur, ok := s.c.objects[id]
	if !ok && !create {
		return id, nil
	}
	if off < 0 {
		off = len(cur)
	}
	grow := max(off+len(data)-len(cur), 0)
	if !ok {
		grow += objectOverhead
	}
	if len(s.c.objects) >= 256 || !s.c.reserve(grow) {
		return id, diskFull()
	}
	if need := off + len(data); need > len(cur) {
		cur = append(cur, make([]byte, need-len(cur))...)
	}
	copy(cur[off:], data)
	s.c.objects[id] = cur
	return id, nil
}

func decode(s, format string) ([]byte, *pgError) {
	switch strings.ToLower(format) {
	case "hex":
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, sqlErr("22023", "invalid hexadecimal data: odd number of digits")
		}
		return b, nil
	case "base64":
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			return nil, sqlErr("22023", "invalid symbol found while decoding base64 sequence")
		}
		return b, nil
	case "escape":
		return []byte(s), nil
	default:
		return nil, sqlErr("22023", `unrecognized encoding: "`+format+`"`)
	}
}

func encode(b []byte, format string) string {
	switch strings.ToLower(format) {
	case "hex":
		return hex.EncodeToString(b)
	case "base64":
		return base64.StdEncoding.EncodeToString(b)
	default:
		return string(b)
	}
}

// strFunc evaluates the string functions scanners use.
func strFunc(name string, args []*string) *string {
	a := make([]string, len(args))
	for k, v := range args {
		if v != nil {
			a[k] = *v
		}
	}
	at := func(n int) string {
		if n < len(a) {
			return a[n]
		}
		return ""
	}
	switch name {
	case "upper":
		return new(strings.ToUpper(at(0)))
	case "lower":
		return new(strings.ToLower(at(0)))
	case "length":
		return new(strconv.Itoa(len([]rune(at(0)))))
	case "chr":
		n, _ := strconv.ParseInt(at(0), 10, 32) //nolint:errcheck // a bad code point yields NUL
		return new(string(rune(n)))
	case "concat":
		return new(strings.Join(a, ""))
	case "replace":
		return new(strings.ReplaceAll(at(0), at(1), at(2)))
	case "trim":
		return new(strings.TrimSpace(at(0)))
	default: // substr, substring
		r := []rune(at(0))
		from, _ := strconv.Atoi(at(1)) //nolint:errcheck // a bad start reads from 1
		from = min(max(from, 1), len(r)+1)
		end := len(r) + 1
		if n, err := strconv.Atoi(at(2)); err == nil {
			end = min(from+max(n, 0), end)
		}
		return new(string(r[from-1 : end-1]))
	}
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// catalog returns the rows of a system catalog the server answers for.
func (s *session) catalog(name string) *table {
	f, t := new("f"), new("t")
	switch name {
	case "pg_user", "pg_roles", "pg_authid", "pg_shadow":
		cols := []column{{"usename", oidName}, {"usesysid", oidOID}, {"usecreatedb", oidBool}, {"usesuper", oidBool}, {"passwd", oidText}}
		if name == "pg_roles" || name == "pg_authid" {
			cols = []column{{"rolname", oidName}, {"oid", oidOID}, {"rolcreatedb", oidBool}, {"rolsuper", oidBool}, {"rolpassword", oidText}}
		}
		super, passwd := t, new("********")
		if !s.superuser() {
			super = f
		}
		if name == "pg_shadow" || name == "pg_authid" {
			passwd = new(s.in.PasswordHash())
		}
		return &table{name: name, cols: cols, rows: [][]*string{{new("postgres"), new("10"), t, super, passwd}}}
	case "pg_database":
		t := &table{name: name, cols: []column{{"datname", oidName}, {"oid", oidOID}, {"datallowconn", oidBool}}}
		for n, db := range s.in.databases() {
			t.rows = append(t.rows, []*string{new(db), new(strconv.Itoa([]int{5, 1, 4, 16_384}[min(n, 3)])), new(boolText(db != "template0"))})
		}
		return t
	case "pg_tables", "tables":
		t := &table{name: name, cols: []column{{"schemaname", oidName}, {"tablename", oidName}, {"tableowner", oidName}}}
		if name == "tables" {
			t.cols = []column{{"table_schema", oidName}, {"table_name", oidName}, {"table_type", oidText}}
		}
		s.c.mu.Lock()
		for tn := range s.c.tables {
			third := "postgres"
			if name == "tables" {
				third = "BASE TABLE"
			}
			t.rows = append(t.rows, []*string{new("public"), new(tn), new(third)})
		}
		s.c.mu.Unlock()
		return t
	case "pg_stat_activity":
		host, port := splitAddr(s.remoteAddr)
		return &table{
			name: name,
			cols: []column{
				{"datname", oidName}, {"pid", oidInt4}, {"usename", oidName}, {"client_addr", 869}, {"client_port", oidInt4}, {"state", oidText},
			},
			rows: [][]*string{{new(s.database), new(strconv.Itoa(s.pid)), new(s.user), new(host), new(port), new("active")}},
		}
	case "pg_settings":
		t := &table{name: name, cols: []column{{"name", oidText}, {"setting", oidText}}}
		for k, v := range s.settings() {
			t.rows = append(t.rows, []*string{new(k), new(v)})
		}
		return t
	default:
		return nil
	}
}

func boolText(b bool) string {
	if b {
		return "t"
	}
	return "f"
}

// databases lists the server's databases.
func (i *Instance) databases() []string {
	dbs := []string{"postgres", "template1", "template0"}
	if i.Database != "" {
		dbs = append(dbs, i.Database)
	}
	return dbs
}
