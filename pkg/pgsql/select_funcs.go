package pgsql

import (
	"bytes"
	"cmp"
	"crypto/md5" //nolint:gosec // SQL md5() is MD5
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
)

// call evaluates a function call.
func (s *session) call(name string, args []*string, argOIDs []uint32, pos int) (v *string, oid uint32, err *pgError) {
	if slices.Contains(fileFuncs, name) {
		return s.fileCall(name, args)
	}
	if val, ok, perr := s.callMetadata(name, args, argOIDs); ok {
		return val.v, val.oid, perr
	}
	if val, ok, perr := s.callScalar(name, args, argOIDs); ok {
		return val.v, val.oid, perr
	}
	s.c.mu.Lock()
	sym, ok := s.c.functions[name]
	s.c.mu.Unlock()
	if ok {
		return s.callUser(name, sym, argString(args, 0))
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

func argString(args []*string, n int) string {
	if n < len(args) && args[n] != nil {
		return *args[n]
	}
	return ""
}

func (s *session) callMetadata(name string, args []*string, argOIDs []uint32) (val value, handled bool, err *pgError) {
	switch name {
	case "version":
		return value{v: new(s.in.Version), oid: oidText}, true, nil
	case "current_database":
		return value{v: new(s.database), oid: oidName}, true, nil
	case "current_schema":
		return value{v: new("public"), oid: oidName}, true, nil
	case "current_user", "session_user", "user":
		return value{v: new(s.user), oid: oidName}, true, nil
	case "pg_backend_pid":
		return value{v: new(strconv.Itoa(s.pid)), oid: oidInt4}, true, nil
	case "inet_server_addr", "inet_client_addr":
		addr := s.localAddr
		if name == "inet_client_addr" {
			addr = s.remoteAddr
		}
		host, _ := splitAddr(addr)
		return value{v: new(host), oid: 869}, true, nil
	case "inet_server_port":
		return value{v: new(strconv.Itoa(Port)), oid: oidInt4}, true, nil
	case "inet_client_port":
		_, port := splitAddr(s.remoteAddr)
		return value{v: new(port), oid: oidInt4}, true, nil
	case "now", "transaction_timestamp", "statement_timestamp", "clock_timestamp":
		return value{v: new(pgTime(time.Now())), oid: oidTstz}, true, nil
	case "pg_postmaster_start_time":
		return value{v: new(pgTime(s.in.Started)), oid: oidTstz}, true, nil
	case "pg_typeof":
		var oid uint32 = oidText
		if len(argOIDs) > 0 && argOIDs[0] != 0 {
			oid = argOIDs[0]
		}
		return value{v: new(sqlTypeName(oid)), oid: 2206}, true, nil // regtype
	case "pg_is_in_recovery":
		return value{v: new("f"), oid: oidBool}, true, nil
	case "pg_has_role":
		user, role := s.user, argString(args, 0)
		if len(args) >= 3 {
			user, role = argString(args, 0), argString(args, 1)
		}
		s.c.mu.Lock()
		ok := s.roleHasRoleLocked(user, role)
		s.c.mu.Unlock()
		return value{v: new(boolText(ok)), oid: oidBool}, true, nil
	case "has_database_privilege", "has_table_privilege", "has_schema_privilege", "has_function_privilege",
		"pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf",
		"pg_table_is_visible", "pg_schema_is_visible", "pg_function_is_visible", "pg_type_is_visible":
		return value{v: new("t"), oid: oidBool}, true, nil
	case "current_schemas":
		var first *string
		if len(args) > 0 {
			first = args[0]
		}
		if isTruthy(first) {
			return value{v: new("{pg_catalog,public}"), oid: oidText}, true, nil
		}
		return value{v: new("{public}"), oid: oidText}, true, nil
	case "pg_database_size":
		if len(args) == 1 && args[0] == nil {
			return value{oid: oidInt8}, true, nil
		}
		v, oid, perr := s.databaseSize(argString(args, 0), len(argOIDs) > 0 && isNumericOID(argOIDs[0]))
		return value{v: v, oid: oid}, true, perr
	case "pg_relation_size", "pg_total_relation_size", "pg_table_size", "pg_indexes_size":
		return value{v: new("16384"), oid: oidInt8}, true, nil
	case "pg_size_pretty":
		n, _ := strconv.ParseInt(argString(args, 0), 10, 64) //nolint:errcheck // non-numeric formats as 0 bytes
		return value{v: new(formatSizePretty(n)), oid: oidText}, true, nil
	case "pg_encoding_to_char":
		return value{v: new("UTF8"), oid: oidName}, true, nil
	case "pg_get_userbyid":
		return value{v: new(s.roleNameByOID(parseOID(argString(args, 0)))), oid: oidName}, true, nil
	case "shobj_description", "obj_description":
		return value{oid: oidText}, true, nil
	case "current_setting":
		if v, ok := s.settings()[strings.ToLower(argString(args, 0))]; ok {
			return value{v: new(v), oid: oidText}, true, nil
		}
		return value{oid: oidText}, true, sqlErr("42704", `unrecognized configuration parameter "`+argString(args, 0)+`"`)
	default:
		return value{}, false, nil
	}
}

func (s *session) callScalar(name string, args []*string, argOIDs []uint32) (val value, handled bool, err *pgError) {
	switch name {
	case "format":
		if len(args) == 0 || !s.in.versionAtLeast(9, 1) {
			return value{}, false, nil
		}
		// Describe substitutes NULL for unbound parameters. The result
		// type is text even when those values could not be formatted.
		if s.describing || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		v, err := sqlFormat(*args[0], args[1:])
		return value{v: v, oid: oidText}, true, err
	case "quote_ident":
		return value{v: new(`"` + strings.ReplaceAll(argString(args, 0), `"`, `""`) + `"`), oid: oidText}, true, nil
	case "quote_literal":
		if len(args) == 0 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		return value{v: new("'" + strings.ReplaceAll(argString(args, 0), "'", "''") + "'"), oid: oidText}, true, nil
	case "coalesce":
		for k, a := range args {
			if a != nil {
				oid := uint32(oidText)
				if k < len(argOIDs) {
					oid = argOIDs[k]
				}
				return value{v: new(*a), oid: oid}, true, nil
			}
		}
		return value{oid: oidText}, true, nil
	case "nullif":
		if len(args) < 2 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		if args[1] != nil && *args[0] == *args[1] {
			return value{oid: oidText}, true, nil
		}
		oid := uint32(oidText)
		if len(argOIDs) > 0 {
			oid = argOIDs[0]
		}
		return value{v: new(*args[0]), oid: oid}, true, nil
	case "array_to_string":
		if len(args) == 0 || args[0] == nil {
			return value{oid: oidText}, true, nil
		}
		return value{v: new(*args[0]), oid: oidText}, true, nil
	case "md5":
		sum := md5.Sum([]byte(argString(args, 0))) //nolint:gosec // SQL md5()
		return value{v: new(hex.EncodeToString(sum[:])), oid: oidText}, true, nil
	case "upper", "lower", "length", "chr", "concat", "substr", "substring", "replace", "trim":
		return value{v: strFunc(name, args), oid: oidText}, true, nil
	case "decode":
		b, decErr := decode(argString(args, 0), argString(args, 1))
		return value{v: new(string(b)), oid: oidBytea}, true, decErr
	case "encode":
		return value{v: new(encode([]byte(argString(args, 0)), argString(args, 1))), oid: oidText}, true, nil
	case "convert_from":
		return value{v: new(argString(args, 0)), oid: oidText}, true, nil
	case "convert_to":
		return value{v: new(argString(args, 0)), oid: oidBytea}, true, nil
	case "pg_sleep":
		d, _ := strconv.ParseFloat(argString(args, 0), 64) //nolint:errcheck // a bad argument sleeps no time
		if d < float64(math.MaxInt32) {
			clock.Sleep(s.ctx, time.Duration(d*float64(time.Second)))
		} else {
			clock.Sleep(s.ctx, clock.Forever)
		}
		return value{v: new(""), oid: oidVoid}, true, nil
	default:
		return value{}, false, nil
	}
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
		if !s.canReadFiles() {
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
		if !s.canReadFiles() {
			return nil, oidText, denied(name)
		}
		out, code := s.b.Run("SELECT pg_ls_dir('"+arg(0)+"')", "ls -1a "+shellQuote(s.absPath(arg(0))))
		if code != 0 {
			return nil, oidText, sqlErr("58P01", `could not open directory "`+arg(0)+`": No such file or directory`)
		}
		first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return new(first), oidText, nil
	case "lo_import":
		if !s.canReadFiles() {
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
		if !s.canWriteFiles() {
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
	case oidFloat8:
		return "double precision"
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

// databaseSize implements pg_database_size(name | oid).
func (s *session) databaseSize(target string, byOID bool) (v *string, oid uint32, err *pgError) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	var matched *pgDB
	for _, db := range s.c.databases {
		if byOID {
			if strconv.FormatUint(uint64(db.oid), 10) == target {
				matched = db
				break
			}
		} else if db.name == target {
			matched = db
			break
		}
	}
	if matched == nil {
		if byOID {
			if s.in.Major >= 18 {
				return nil, oidInt8, sqlErr("42704", "database with OID "+target+" does not exist")
			}
			return nil, oidInt8, nil
		}
		return nil, oidInt8, sqlErr("3D000", `database "`+target+`" does not exist`)
	}
	var sz int64
	switch {
	case matched.isTemplate:
		sz = 7_782_915
	case matched.name == "postgres":
		sz = 8_241_667
	case matched.name == s.in.Database:
		sz = 18_456_576
	default:
		sz = 7_913_987
	}
	sz += int64(tableDataBytes(s.c.tables[matched.name]))
	return new(strconv.FormatInt(sz, 10)), oidInt8, nil
}

func formatSizePretty(n int64) string {
	switch {
	case n < 10*1024:
		return fmt.Sprintf("%d bytes", n)
	case n < 10*1024*1024:
		return fmt.Sprintf("%d kB", (n+512)/1024)
	case n < 10*1024*1024*1024:
		return fmt.Sprintf("%d MB", (n+512*1024)/(1024*1024))
	default:
		return fmt.Sprintf("%d GB", (n+512*1024*1024)/(1024*1024*1024))
	}
}

func (s *session) roleNameByOID(oid uint32) string {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	for _, r := range s.c.roles {
		if r.oid == oid {
			return r.name
		}
	}
	return "postgres"
}

// catalog returns the rows of a system catalog the server answers for.
func (s *session) catalog(name string) *table {
	switch name {
	case "pg_user", "pg_roles", "pg_authid", "pg_shadow":
		return s.catalogRoles(name)
	case "pg_database":
		t := &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "datname", oid: oidName},
				{name: "datdba", oid: oidOID},
				{name: "encoding", oid: oidInt4},
				{name: "datlocprovider", oid: oidText},
				{name: "datistemplate", oid: oidBool},
				{name: "datallowconn", oid: oidBool},
				{name: "datconnlimit", oid: oidInt4},
				{name: "datcollate", oid: oidText},
				{name: "datctype", oid: oidText},
				{name: "daticulocale", oid: oidText},
				{name: "daticurules", oid: oidText},
				{name: "dattablespace", oid: oidOID},
				{name: "datacl", oid: oidText},
			},
		}
		s.c.mu.Lock()
		for _, db := range s.c.databases {
			t.rows = append(t.rows, []*string{
				new(strconv.FormatUint(uint64(db.oid), 10)), new(db.name), new("10"), new("6"),
				new("c"), new(boolText(db.isTemplate)), new(boolText(db.allowConn)), new("-1"),
				new("en_US.UTF-8"), new("en_US.UTF-8"), nil, nil, new("1663"), nil,
			})
		}
		s.c.mu.Unlock()
		return t
	case "pg_tablespace":
		return &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "spcname", oid: oidName},
				{name: "spcowner", oid: oidOID},
				{name: "spcacl", oid: oidText},
				{name: "spcoptions", oid: oidText},
			},
			rows: [][]*string{
				{new("1663"), new("pg_default"), new("10"), nil, nil},
				{new("1664"), new("pg_global"), new("10"), nil, nil},
			},
		}
	case "pg_class", "columns", "pg_tables", "tables", "pg_stat_user_tables":
		return s.catalogRelations(name)
	case "pg_auth_members":
		t := &table{
			name: name,
			cols: []column{
				{name: "roleid", oid: oidOID},
				{name: "member", oid: oidOID},
				{name: "grantor", oid: oidOID},
				{name: "admin_option", oid: oidBool},
			},
		}
		s.c.mu.Lock()
		for _, m := range s.c.members {
			t.rows = append(t.rows, []*string{
				new(strconv.FormatUint(uint64(m.roleOID), 10)),
				new(strconv.FormatUint(uint64(m.memberOID), 10)),
				new(strconv.FormatUint(uint64(m.grantorOID), 10)),
				new(boolText(m.adminOption)),
			})
		}
		s.c.mu.Unlock()
		return t
	case "pg_namespace":
		return &table{
			name: name,
			cols: []column{{name: "oid", oid: oidOID}, {name: "nspname", oid: oidName}, {name: "nspowner", oid: oidOID}},
			rows: [][]*string{
				{new("2200"), new("public"), new("10")},
				{new("11"), new("pg_catalog"), new("10")},
				{new("13447"), new("information_schema"), new("10")},
			},
		}
	case "schemata":
		return &table{
			name: name,
			cols: []column{{name: "catalog_name", oid: oidName}, {name: "schema_name", oid: oidName}, {name: "schema_owner", oid: oidName}},
			rows: [][]*string{
				{new(s.database), new("public"), new("postgres")},
				{new(s.database), new("pg_catalog"), new("postgres")},
				{new(s.database), new("information_schema"), new("postgres")},
			},
		}
	case "pg_stat_activity":
		host, port := splitAddr(s.remoteAddr)
		now := pgTime(time.Now())
		datid := "5"
		s.c.mu.Lock()
		for _, db := range s.c.databases {
			if db.name == s.database {
				datid = strconv.FormatUint(uint64(db.oid), 10)
				break
			}
		}
		usesysid := "10"
		if r, ok := s.c.roles[s.user]; ok {
			usesysid = strconv.FormatUint(uint64(r.oid), 10)
		}
		s.c.mu.Unlock()
		startStr := pgTime(s.in.Started)
		actRows := [][]*string{{
			new(datid), new(s.database), new(strconv.Itoa(s.pid)), new(usesysid), new(s.user),
			new(s.app), new(host), new(port),
			new(now), new(now), new(now),
			new("active"), new(s.curStmt), new("client backend"),
		}}
		for n, w := range s.in.workers() {
			actRows = append(actRows, []*string{
				nil, nil, new(strconv.Itoa(s.in.PID + 2 + n)), nil, nil,
				new(""), nil, nil,
				new(startStr), nil, nil,
				nil, new(""), new(w),
			})
		}
		return &table{
			name: name,
			cols: []column{
				{name: "datid", oid: oidOID},
				{name: "datname", oid: oidName},
				{name: "pid", oid: oidInt4},
				{name: "usesysid", oid: oidOID},
				{name: "usename", oid: oidName},
				{name: "application_name", oid: oidText},
				{name: "client_addr", oid: 869},
				{name: "client_port", oid: oidInt4},
				{name: "backend_start", oid: oidTstz},
				{name: "query_start", oid: oidTstz},
				{name: "state_change", oid: oidTstz},
				{name: "state", oid: oidText},
				{name: "query", oid: oidText},
				{name: "backend_type", oid: oidText},
			},
			rows: actRows,
		}
	case "pg_settings":
		t := &table{
			name: name,
			cols: []column{
				{name: "name", oid: oidText},
				{name: "setting", oid: oidText},
				{name: "unit", oid: oidText},
				{name: "category", oid: oidText},
				{name: "short_desc", oid: oidText},
				{name: "context", oid: oidText},
				{name: "vartype", oid: oidText},
				{name: "source", oid: oidText},
			},
		}
		settings := s.settings()
		keys := make([]string, 0, len(settings))
		for k := range settings {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if s.in.Major == 16 {
				entry, ok := pg16Settings[k]
				if !ok {
					continue
				}
				setting := entry.raw
				if settings[k] != entry.formatted {
					setting = settings[k]
				}
				var unit *string
				if entry.unit != "" {
					unit = new(entry.unit)
				}
				t.rows = append(t.rows, []*string{
					new(entry.name), new(setting), unit, new(entry.category),
					new(entry.description), new(entry.context), new(entry.kind), new(entry.source),
				})
				continue
			}
			meta, ok := settingsMetadata[k]
			if !ok {
				continue // Some SHOW-only parameters are absent from pg_settings.
			}
			setting := settings[k]
			var unit *string
			switch k {
			case "shared_buffers":
				setting = "16384" // 128 MB in 8 kB blocks.
			case "work_mem":
				setting = "4096" // 4 MB in kB.
			}
			if meta.unit != "" {
				unit = new(meta.unit)
			}
			kind := meta.kind
			if k == "password_encryption" && s.in.Major < 10 {
				kind = "bool"
			}
			t.rows = append(t.rows, []*string{
				new(k), new(setting), unit, new(meta.category), new(meta.description), new(meta.context), new(kind), new("default"),
			})
		}
		return t
	default:
		return nil
	}
}

func (s *session) catalogRoles(name string) *table {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	roles := make([]*pgRole, 0, len(s.c.roles))
	for _, r := range s.c.roles {
		roles = append(roles, r)
	}
	slices.SortFunc(roles, func(a, b *pgRole) int { return cmp.Compare(a.oid, b.oid) })
	hasRepl := s.in.versionAtLeast(9, 1)
	hasBypassRLS := s.in.versionAtLeast(9, 5)
	hasCatUpdate := !hasBypassRLS
	if name == "pg_roles" || name == "pg_authid" {
		cols := []column{
			{name: "rolname", oid: oidName},
			{name: "rolsuper", oid: oidBool},
			{name: "rolinherit", oid: oidBool},
			{name: "rolcreaterole", oid: oidBool},
			{name: "rolcreatedb", oid: oidBool},
		}
		if hasCatUpdate {
			cols = append(cols, column{name: "rolcatupdate", oid: oidBool})
		}
		cols = append(cols, column{name: "rolcanlogin", oid: oidBool})
		if hasRepl {
			cols = append(cols, column{name: "rolreplication", oid: oidBool})
		}
		cols = append(cols,
			column{name: "rolconnlimit", oid: oidInt4},
			column{name: "rolpassword", oid: oidText},
			column{name: "rolvaliduntil", oid: oidTstz},
		)
		if hasBypassRLS {
			cols = append(cols, column{name: "rolbypassrls", oid: oidBool})
		}
		cols = append(cols,
			column{name: "rolconfig", oid: oidTextArr},
			column{name: "oid", oid: oidOID},
		)
		var rows [][]*string
		for _, r := range roles {
			var passwd *string
			if name == "pg_roles" {
				// PostgreSQL's pg_roles view unconditionally masks rolpassword as '********'.
				passwd = new("********")
			} else if r.hasPassword || r.password != "" {
				passwd = new(r.passwordHash())
			}
			row := []*string{
				new(r.name), new(boolText(r.super)), new(boolText(r.inherit)),
				new(boolText(r.createRole)), new(boolText(r.createDB)),
			}
			if hasCatUpdate {
				row = append(row, new(boolText(r.super)))
			}
			row = append(row, new(boolText(r.canLogin)))
			if hasRepl {
				row = append(row, new(boolText(r.replication)))
			}
			row = append(row, new(strconv.Itoa(r.connLimit)), passwd, r.validUntil)
			if hasBypassRLS {
				row = append(row, new(boolText(r.bypassRLS)))
			}
			row = append(row, nil, new(strconv.FormatUint(uint64(r.oid), 10)))
			rows = append(rows, row)
		}
		return &table{name: name, cols: cols, rows: rows}
	}
	cols := []column{
		{name: "usename", oid: oidName},
		{name: "usesysid", oid: oidOID},
		{name: "usecreatedb", oid: oidBool},
		{name: "usesuper", oid: oidBool},
	}
	if hasCatUpdate {
		cols = append(cols, column{name: "usecatupd", oid: oidBool})
	}
	if hasRepl {
		cols = append(cols, column{name: "userepl", oid: oidBool})
	}
	if hasBypassRLS {
		cols = append(cols, column{name: "usebypassrls", oid: oidBool})
	}
	cols = append(cols,
		column{name: "passwd", oid: oidText},
		column{name: "valuntil", oid: oidTstz},
		column{name: "useconfig", oid: oidTextArr},
	)
	var rows [][]*string
	for _, r := range roles {
		if !r.canLogin {
			continue
		}
		var passwd *string
		if name == "pg_user" {
			passwd = new("********")
		} else if r.hasPassword || r.password != "" {
			passwd = new(r.passwordHash())
		}
		row := []*string{
			new(r.name), new(strconv.FormatUint(uint64(r.oid), 10)),
			new(boolText(r.createDB)), new(boolText(r.super)),
		}
		if hasCatUpdate {
			row = append(row, new(boolText(r.super)))
		}
		if hasRepl {
			row = append(row, new(boolText(r.replication)))
		}
		if hasBypassRLS {
			row = append(row, new(boolText(r.bypassRLS)))
		}
		row = append(row, passwd, r.validUntil, nil)
		rows = append(rows, row)
	}
	return &table{name: name, cols: cols, rows: rows}
}

func (s *session) catalogRelations(name string) *table {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	tbls := s.c.dbTables(s.database)
	names := make([]string, 0, len(tbls))
	for tn := range tbls {
		names = append(names, tn)
	}
	slices.Sort(names)
	switch name {
	case "pg_stat_user_tables":
		return s.catalogUserTableStats(tbls, names)
	case "pg_class":
		t := &table{
			name: name,
			cols: []column{
				{name: "oid", oid: oidOID},
				{name: "relname", oid: oidName},
				{name: "relnamespace", oid: oidOID},
				{name: "reltype", oid: oidOID},
				{name: "relowner", oid: oidOID},
				{name: "relkind", oid: oidText},
				{name: "reltuples", oid: oidInt4},
				{name: "relpages", oid: oidInt4},
				{name: "relpersistence", oid: oidText},
				{name: "reltablespace", oid: oidOID},
			},
		}
		for idx, tn := range names {
			tbl := tbls[tn]
			oid := strconv.Itoa(firstUserTableOID + idx)
			t.rows = append(t.rows, []*string{
				new(oid), new(tn), new("2200"), new(strconv.Itoa(firstUserTableOID + 1 + idx)), new("10"),
				new("r"), new(strconv.Itoa(len(tbl.rows))), new("1"), new("p"), new("0"),
			})
		}
		return t
	case "columns":
		t := &table{
			name: name,
			cols: []column{
				{name: "table_catalog", oid: oidName},
				{name: "table_schema", oid: oidName},
				{name: "table_name", oid: oidName},
				{name: "column_name", oid: oidName},
				{name: "ordinal_position", oid: oidInt4},
				{name: "is_nullable", oid: oidText},
				{name: "data_type", oid: oidText},
			},
		}
		for _, tn := range names {
			tbl := tbls[tn]
			for ci, col := range tbl.cols {
				t.rows = append(t.rows, []*string{
					new(s.database), new("public"), new(tn), new(col.name),
					new(strconv.Itoa(ci + 1)), new("YES"), new(sqlTypeName(col.oid)),
				})
			}
		}
		return t
	case "tables":
		t := &table{
			name: name,
			cols: []column{
				{name: "table_catalog", oid: oidName},
				{name: "table_schema", oid: oidName},
				{name: "table_name", oid: oidName},
				{name: "table_type", oid: oidText},
			},
		}
		for _, tn := range names {
			t.rows = append(t.rows, []*string{new(s.database), new("public"), new(tn), new("BASE TABLE")})
		}
		return t
	default: // pg_tables
		t := &table{
			name: name,
			cols: []column{
				{name: "schemaname", oid: oidName},
				{name: "tablename", oid: oidName},
				{name: "tableowner", oid: oidName},
				{name: "tablespace", oid: oidName},
				{name: "hasindexes", oid: oidBool},
				{name: "hasrules", oid: oidBool},
				{name: "hastriggers", oid: oidBool},
			},
		}
		if s.in.versionAtLeast(9, 5) {
			t.cols = append(t.cols, column{name: "rowsecurity", oid: oidBool})
		}
		for _, tn := range names {
			row := []*string{new("public"), new(tn), new("postgres"), nil, new("f"), new("f"), new("f")}
			if len(t.cols) == 8 {
				row = append(row, new("f"))
			}
			t.rows = append(t.rows, row)
		}
		return t
	}
}

func sqlTypeName(oid uint32) string {
	switch oid {
	case oidInt4:
		return "integer"
	case oidInt8:
		return "bigint"
	case oidFloat8:
		return "double precision"
	case oidBool:
		return "boolean"
	case oidBytea:
		return "bytea"
	case oidOID:
		return "oid"
	case oidVarchar:
		return "character varying"
	case oidTextArr:
		return "text[]"
	case oidTstz:
		return "timestamp with time zone"
	case oidName:
		return "name"
	default:
		return "text"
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
