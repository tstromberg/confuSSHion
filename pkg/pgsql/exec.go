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
	oidFloat8  = 701
	oidTextArr = 1009
	oidVarchar = 1043
	oidTstz    = 1184
	oidVoid    = 2278
)

type column struct {
	name     string
	table    string // optional table/alias qualifier for JOIN resolution
	oid      uint32
	isSerial bool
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

// PasswordSetter is optionally implemented by a Backend that records
// role passwords set via CREATE ROLE or ALTER ROLE so later logins match them.
type PasswordSetter interface {
	SetRolePassword(role, password string)
}

// StdinRunner is optionally implemented by a Backend that can feed COPY TO
// PROGRAM rows to the program's standard input.
type StdinRunner interface {
	RunStdin(stmt, cmd, stdin string) (stdout string, code int)
}

// runProgram runs cmd with optional stdin, using StdinRunner when available.
func (s *session) runProgram(stmt, cmd, stdin string) (stdout string, code int) {
	if sr, ok := s.b.(StdinRunner); ok {
		return sr.RunStdin(stmt, cmd, stdin)
	}
	return s.b.Run(stmt, cmd)
}

// session is one client connection's state.
type session struct {
	ctx        context.Context //nolint:containedctx // the connection's context, for pg_sleep
	in         *Instance
	c          *client
	b          Backend
	user       string
	database   string
	app        string
	curStmt    string
	localAddr  string
	remoteAddr string
	pid        int
	ssl        bool
	inTx       bool
	failed     bool
	describing bool
}

// exec runs one statement.
func (s *session) exec(stmt string) (*result, *pgError) {
	return s.execMode(stmt, true)
}

func (s *session) execMode(stmt string, note bool) (*result, *pgError) {
	toks := lex(stmt)
	if len(toks) == 0 {
		return &result{}, nil
	}
	var res *result
	var err *pgError
	s.curStmt = stmt
	switch verb := toks[0].text; {
	case s.failed && verb != "rollback" && verb != "abort" && verb != "commit" && verb != "end":
		err = sqlErr("25P02", "current transaction is aborted, commands ignored until end of transaction block")
	default:
		res, err = s.dispatch(stmt, toks)
	}
	if !note {
		return res, err
	}
	switch {
	case err != nil:
		s.noteError(stmt, err)
	case res.copyIn != nil:
		s.b.Note(stmt, "COPY FROM STDIN")
	default:
		s.b.Note(stmt, formatNoteOutcome(res))
	}
	return res, err
}

func (s *session) describeStatement(stmt string) (*result, *pgError) {
	s.describing = true
	defer func() { s.describing = false }()
	return s.execMode(stmt, false)
}

func (s *session) noteError(stmt string, err *pgError) {
	if s.inTx {
		s.failed = true
	}
	s.b.Note(stmt, err.Severity+":  "+err.Message+" ("+err.Code+")")
}

// formatNoteOutcome formats a statement's outcome for the SQL transcript,
// including a concise preview of returned rows before the command tag so
// SELECT/SHOW/VALUES responses remain visible alongside the query.
func formatNoteOutcome(res *result) string {
	if res == nil {
		return ""
	}
	if res.cols == nil || len(res.rows) == 0 {
		return res.tag
	}
	const (
		maxNoteRows  = 8
		maxNoteBytes = 512
		maxCellBytes = 240
	)
	var lines []string
	used := 0
	shown := 0
	for _, row := range res.rows {
		if shown >= maxNoteRows || used >= maxNoteBytes {
			break
		}
		cells := make([]string, len(row))
		for k, v := range row {
			if v == nil {
				cells[k] = "NULL"
				continue
			}
			val := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(*v)
			cells[k] = truncate(val, maxCellBytes)
		}
		line := strings.Join(cells, " | ")
		if used+len(line) > maxNoteBytes && shown > 0 {
			break
		}
		lines = append(lines, line)
		used += len(line)
		shown++
	}
	if rem := len(res.rows) - shown; rem > 0 {
		lines = append(lines, "... ("+strconv.Itoa(rem)+" more rows)")
	}
	if res.tag != "" {
		lines = append(lines, res.tag)
	}
	return strings.Join(lines, "\n")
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
		if len(toks) >= 3 && toks[1].kind == tokWord && toks[1].text == "application_name" {
			valIdx := 2
			if valIdx < len(toks) && (toks[valIdx].text == "=" || toks[valIdx].text == "to") {
				valIdx++
			}
			if valIdx < len(toks) && (toks[valIdx].kind == tokString || toks[valIdx].kind == tokWord) {
				s.app = toks[valIdx].text
			}
		}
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
		t.rows, t.dataBytes = nil, 0
		s.c.recount()
		s.c.mu.Unlock()
		return &result{tag: "DELETE " + strconv.Itoa(n)}, nil
	case "truncate":
		t, err := s.tableAfter(toks, "truncate")
		if err != nil {
			return nil, err
		}
		s.c.mu.Lock()
		t.rows, t.dataBytes = nil, 0
		s.c.recount()
		s.c.mu.Unlock()
		return &result{tag: "TRUNCATE TABLE"}, nil
	case "update":
		if len(toks) < 2 {
			return nil, syntaxErr(toks[0])
		}
		name, _, _ := qualifiedName(toks, 1)
		if name == "" {
			return nil, syntaxErr(toks[1])
		}
		if _, err := s.lookupTable(name, toks[1].pos); err != nil {
			return nil, err
		}
		return &result{tag: "UPDATE 0"}, nil
	case "vacuum":
		if s.inTx {
			return nil, sqlErr("25001", "VACUUM cannot run inside a transaction block")
		}
		return &result{tag: "VACUUM"}, nil
	case "grant":
		return s.grant(toks)
	case "revoke":
		return s.revoke(toks)
	case "checkpoint":
		return s.checkpoint()
	case "discard":
		return &result{tag: discardTag(toks)}, nil
	case "deallocate":
		return &result{tag: deallocateTag(toks)}, nil
	case "analyze", "listen", "unlisten", "notify":
		return &result{tag: strings.ToUpper(toks[0].text)}, nil
	default:
		return nil, syntaxErr(toks[0])
	}
}

func (s *session) checkpoint() (*result, *pgError) {
	if !s.canCheckpoint() {
		if s.in.Major >= 15 {
			return nil, sqlErr("42501", "must be superuser or have privileges of pg_checkpoint to do CHECKPOINT")
		}
		return nil, sqlErr("42501", "must be superuser to do CHECKPOINT")
	}
	return &result{tag: "CHECKPOINT"}, nil
}

func discardTag(toks []token) string {
	if len(toks) >= 2 && toks[1].kind == tokWord {
		switch toks[1].text {
		case "plans":
			return "DISCARD PLANS"
		case "sequences":
			return "DISCARD SEQUENCES"
		case "temp", "temporary":
			return "DISCARD TEMP"
		default:
		}
	}
	return "DISCARD ALL"
}

func deallocateTag(toks []token) string {
	if (len(toks) >= 2 && toks[1].kind == tokWord && toks[1].text == "all") ||
		(len(toks) >= 3 && toks[1].kind == tokWord && toks[1].text == "prepare" && toks[2].kind == tokWord && toks[2].text == "all") {
		return "DEALLOCATE ALL"
	}
	return "DEALLOCATE"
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
	if t, ok := s.c.dbTables(s.database)[name]; ok {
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
	return s.superuserLocked()
}

func (s *session) superuserLocked() bool {
	if r, ok := s.c.roles[s.user]; ok {
		return r.super
	}
	return !s.c.demoted
}

// roleHasRole reports whether memberName has the privileges of roleName
// (directly, transitively via inherit, or as a superuser). Call with c.mu held.
func (s *session) roleHasRoleLocked(memberName, roleName string) bool {
	member, ok := s.c.roles[memberName]
	if !ok {
		return memberName == s.user && !s.c.demoted
	}
	if member.super || member.name == roleName {
		return true
	}
	target, ok := s.c.roles[roleName]
	if !ok {
		return false
	}
	visited := map[uint32]bool{member.oid: true}
	queue := []uint32{member.oid}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, m := range s.c.members {
			if m.memberOID != cur {
				continue
			}
			if m.roleOID == target.oid {
				return true
			}
			if !visited[m.roleOID] {
				visited[m.roleOID] = true
				queue = append(queue, m.roleOID)
			}
		}
	}
	return false
}

func (s *session) hasRole(roleName string) bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.roleHasRoleLocked(s.user, roleName)
}

func (s *session) canExecProgram() bool {
	return s.superuser() || (s.in.Major >= 11 && s.hasRole("pg_execute_server_program"))
}

func (s *session) canReadFiles() bool {
	return s.superuser() || (s.in.Major >= 11 && s.hasRole("pg_read_server_files"))
}

func (s *session) canWriteFiles() bool {
	return s.superuser() || (s.in.Major >= 11 && s.hasRole("pg_write_server_files"))
}

func (s *session) canCheckpoint() bool {
	return s.superuser() || (s.in.Major >= 15 && s.hasRole("pg_checkpoint"))
}

// grant handles GRANT <privileges> ON ... TO ... (tag "GRANT") and
// GRANT <role> [, ...] TO <member> [, ...] (tag "GRANT ROLE").
func (s *session) grant(toks []token) (*result, *pgError) {
	if len(toks) < 4 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	toIdx := -1
	for k := 1; k < len(toks); k++ {
		if toks[k].kind != tokWord {
			continue
		}
		if toks[k].text == "on" {
			return &result{tag: "GRANT"}, nil
		}
		if toks[k].text == "to" {
			toIdx = k
			break
		}
	}
	if toIdx <= 1 || toIdx+1 >= len(toks) {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	roles := parseRoleList(toks[1:toIdx])
	memberEnd := len(toks)
	adminOpt := false
	for k := toIdx + 1; k < len(toks); k++ {
		if toks[k].kind == tokWord && (toks[k].text == "with" || toks[k].text == "granted") {
			memberEnd = k
			for j := k; j < len(toks); j++ {
				if toks[j].kind == tokWord && toks[j].text == "admin" {
					adminOpt = true
				}
			}
			break
		}
	}
	members := parseRoleList(toks[toIdx+1 : memberEnd])
	if len(roles) == 0 || len(members) == 0 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	grantorOID := uint32(10)
	if gr, ok := s.c.roles[s.user]; ok {
		grantorOID = gr.oid
	}
	var resolvedRoles []*pgRole
	for _, rname := range roles {
		r, ok := s.c.roles[s.resolveRoleName(rname)]
		if !ok {
			return nil, sqlErr("42704", `role "`+rname+`" does not exist`)
		}
		resolvedRoles = append(resolvedRoles, r)
	}
	var resolvedMembers []*pgRole
	for _, mname := range members {
		m, ok := s.c.roles[s.resolveRoleName(mname)]
		if !ok {
			return nil, sqlErr("42704", `role "`+mname+`" does not exist`)
		}
		resolvedMembers = append(resolvedMembers, m)
	}
	if !s.superuserLocked() {
		return nil, sqlErr("42501", `permission denied to grant role "`+resolvedRoles[0].name+`"`)
	}
	res := &result{tag: "GRANT ROLE"}
	for _, r := range resolvedRoles {
		for _, m := range resolvedMembers {
			if r.oid == m.oid {
				return nil, sqlErr("0LP01", `role "`+m.name+`" cannot be a member of itself`)
			}
			updated := false
			for idx := range s.c.members {
				if s.c.members[idx].roleOID == r.oid && s.c.members[idx].memberOID == m.oid {
					if adminOpt && !s.c.members[idx].adminOption {
						s.c.members[idx].adminOption = true
					} else {
						msg := `role "` + m.name + `" is already a member of role "` + r.name + `"`
						if s.in.versionAtLeast(16, 0) {
							msg = `role "` + m.name + `" has already been granted membership in role "` + r.name + `" by role "` + s.user + `"`
						}
						res.notices = append(res.notices, &pgError{Severity: "NOTICE", Code: "00000", Message: msg})
					}
					updated = true
					break
				}
			}
			if !updated {
				s.c.members = append(s.c.members, pgRoleMember{
					roleOID:     r.oid,
					memberOID:   m.oid,
					grantorOID:  grantorOID,
					adminOption: adminOpt,
				})
			}
		}
	}
	return res, nil
}

// revoke handles REVOKE <privileges> ON ... FROM ... (tag "REVOKE") and
// REVOKE [ADMIN OPTION FOR] <role> [, ...] FROM <member> [, ...] (tag "REVOKE ROLE").
func (s *session) revoke(toks []token) (*result, *pgError) {
	if len(toks) < 4 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	start := 1
	adminOnly := false
	if start+2 < len(toks) && toks[start].kind == tokWord &&
		(toks[start].text == "admin" || toks[start].text == "inherit" || toks[start].text == "set") &&
		toks[start+1].text == "option" && toks[start+2].text == "for" {
		adminOnly = toks[start].text == "admin"
		start += 3
	}
	fromIdx := -1
	for k := start; k < len(toks); k++ {
		if toks[k].kind != tokWord {
			continue
		}
		if toks[k].text == "on" {
			return &result{tag: "REVOKE"}, nil
		}
		if toks[k].text == "from" {
			fromIdx = k
			break
		}
	}
	if fromIdx <= start || fromIdx+1 >= len(toks) {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	roles := parseRoleList(toks[start:fromIdx])
	memberEnd := len(toks)
	for k := fromIdx + 1; k < len(toks); k++ {
		if toks[k].kind == tokWord && (toks[k].text == "granted" || toks[k].text == "cascade" || toks[k].text == "restrict") {
			memberEnd = k
			break
		}
	}
	members := parseRoleList(toks[fromIdx+1 : memberEnd])
	if len(roles) == 0 || len(members) == 0 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	var resolvedRoles []*pgRole
	for _, rname := range roles {
		r, ok := s.c.roles[s.resolveRoleName(rname)]
		if !ok {
			return nil, sqlErr("42704", `role "`+rname+`" does not exist`)
		}
		resolvedRoles = append(resolvedRoles, r)
	}
	var resolvedMembers []*pgRole
	for _, mname := range members {
		m, ok := s.c.roles[s.resolveRoleName(mname)]
		if !ok {
			return nil, sqlErr("42704", `role "`+mname+`" does not exist`)
		}
		resolvedMembers = append(resolvedMembers, m)
	}
	if !s.superuserLocked() {
		return nil, sqlErr("42501", `permission denied to revoke role "`+resolvedRoles[0].name+`"`)
	}
	for _, r := range resolvedRoles {
		for _, m := range resolvedMembers {
			if adminOnly {
				for idx := range s.c.members {
					if s.c.members[idx].roleOID == r.oid && s.c.members[idx].memberOID == m.oid {
						s.c.members[idx].adminOption = false
					}
				}
				continue
			}
			s.c.members = slices.DeleteFunc(s.c.members, func(e pgRoleMember) bool {
				return e.roleOID == r.oid && e.memberOID == m.oid
			})
		}
	}
	return &result{tag: "REVOKE ROLE"}, nil
}

func (s *session) resolveRoleName(name string) string {
	switch name {
	case "current_user", "session_user", "current_role":
		return s.user
	default:
		return name
	}
}

func parseRoleList(toks []token) []string {
	var names []string
	for _, part := range splitTop(toks, ",") {
		if len(part) == 0 {
			continue
		}
		if part[0].kind == tokWord || part[0].kind == tokIdent {
			names = append(names, part[0].text)
		}
	}
	return names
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
		return s.createRole(toks, k)
	case "database":
		return s.createDatabase(toks, k+1)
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
			isSerial := typ == "serial" || typ == "bigserial" || typ == "smallserial"
			t.cols = append(t.cols, column{name: def[0].text, oid: typeOID(typ), isSerial: isSerial})
		}
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	tbls := s.c.dbTables(s.database)
	if _, ok := tbls[name]; ok {
		if ifNotExists {
			n := &pgError{Severity: "NOTICE", Code: "42P07", Message: `relation "` + name + `" already exists, skipping`}
			return &result{tag: "CREATE TABLE", notices: []*pgError{n}}, nil
		}
		return nil, sqlErr("42P07", `relation "`+name+`" already exists`)
	}
	if len(tbls) >= 256 {
		clear(tbls)
		s.c.recount()
	}
	tbls[name] = t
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
	switch kind {
	case "table":
	case "role", "user", "group":
		return s.dropRole(toks)
	case "database":
		return s.dropDatabase(toks)
	default:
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
		tbls := s.c.dbTables(s.database)
		_, ok := tbls[name]
		delete(tbls, name)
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

func (s *session) createRole(toks []token, k int) (*result, *pgError) {
	kind := toks[k].text
	k++
	if k >= len(toks) || (toks[k].kind != tokWord && toks[k].kind != tokIdent) {
		return nil, syntaxErr(toks[min(k, len(toks)-1)])
	}
	name := toks[k].text
	r := &pgRole{
		name:      name,
		connLimit: -1,
		inherit:   true,
		canLogin:  kind == "user",
	}
	pwChanged, optChanges, err := applyRoleOptions(r, toks[k+1:], s.in)
	if err != nil {
		return nil, err
	}
	s.c.mu.Lock()
	caller := s.c.roles[s.user]
	isSuper := s.superuserLocked()
	canCreateRole := isSuper || (caller != nil && caller.createRole)
	if !canCreateRole {
		s.c.mu.Unlock()
		e := sqlErr("42501", "permission denied to create role")
		e.Detail = "Only roles with the CREATEROLE attribute may create roles."
		return nil, e
	}
	if !isSuper {
		switch {
		case optChanges.super:
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to create superusers")
		case optChanges.replication:
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to create replication users")
		case optChanges.bypassRLS:
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to create bypassrls users")
		default:
		}
	}
	if _, ok := s.c.roles[name]; ok {
		s.c.mu.Unlock()
		return nil, sqlErr("42710", `role "`+name+`" already exists`)
	}
	if len(s.c.roles) >= 96 {
		for rk, existing := range s.c.roles {
			if existing.oid >= 16_384 {
				delete(s.c.roles, rk)
			}
		}
	}
	r.oid = s.c.nextOID
	s.c.nextOID++
	s.c.roles[name] = r
	pw := r.password
	s.c.mu.Unlock()
	if pwChanged {
		if ps, ok := s.b.(PasswordSetter); ok {
			ps.SetRolePassword(name, pw)
		}
	}
	return &result{tag: "CREATE ROLE"}, nil
}

func (s *session) dropRole(toks []token) (*result, *pgError) {
	k, ifExists := 2, false
	if k+1 < len(toks) && toks[k].text == "if" && toks[k+1].text == "exists" {
		ifExists, k = true, k+2
	}
	if k >= len(toks) {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	s.c.mu.Lock()
	caller := s.c.roles[s.user]
	isSuper := s.superuserLocked()
	canDropRole := isSuper || (caller != nil && caller.createRole)
	s.c.mu.Unlock()
	if !canDropRole {
		e := sqlErr("42501", "permission denied to drop role")
		e.Detail = "Only roles with the CREATEROLE attribute and the ADMIN option on the target roles may drop roles."
		return nil, e
	}
	res := &result{tag: "DROP ROLE"}
	for _, part := range splitTop(toks[k:], ",") {
		if len(part) == 0 || (part[0].kind != tokWord && part[0].kind != tokIdent) {
			continue
		}
		name := part[0].text
		if name == s.user {
			return nil, sqlErr("55006", "current user cannot be dropped")
		}
		s.c.mu.Lock()
		r, ok := s.c.roles[name]
		if ok && r.super && !s.superuserLocked() {
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to drop superusers")
		}
		if ok && r.oid < 16_384 {
			s.c.mu.Unlock()
			return nil, sqlErr("2BP01", `cannot drop role "`+name+`" because it is required by the database system`)
		}
		if ok {
			delete(s.c.roles, name)
			s.c.members = slices.DeleteFunc(s.c.members, func(m pgRoleMember) bool {
				return m.roleOID == r.oid || m.memberOID == r.oid
			})
		}
		s.c.mu.Unlock()
		switch {
		case ok:
		case ifExists:
			res.notices = append(res.notices, &pgError{Severity: "NOTICE", Code: "00000", Message: `role "` + name + `" does not exist, skipping`})
		default:
			return nil, sqlErr("42704", `role "`+name+`" does not exist`)
		}
	}
	return res, nil
}

func (s *session) createDatabase(toks []token, k int) (*result, *pgError) {
	if s.inTx {
		return nil, sqlErr("25001", "CREATE DATABASE cannot run inside a transaction block")
	}
	if k >= len(toks) || (toks[k].kind != tokWord && toks[k].kind != tokIdent) {
		return nil, syntaxErr(toks[min(k, len(toks)-1)])
	}
	name := toks[k].text
	isTemplate, allowConn := false, true
	for j := k + 1; j < len(toks); j++ {
		if toks[j].kind != tokWord {
			continue
		}
		nextVal := func() string {
			n := j + 1
			if n < len(toks) && toks[n].text == "=" {
				n++
			}
			if n < len(toks) {
				j = n
				return strings.ToLower(toks[n].text)
			}
			return ""
		}
		switch toks[j].text {
		case "is_template":
			v := nextVal()
			isTemplate = v == "true" || v == "t" || v == "1"
		case "allow_connections":
			v := nextVal()
			allowConn = v != "false" && v != "f" && v != "0"
		default:
		}
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	for _, db := range s.c.databases {
		if db.name == name {
			return nil, sqlErr("42P04", `database "`+name+`" already exists`)
		}
	}
	if len(s.c.databases) >= 64 {
		var keep []*pgDB
		for _, db := range s.c.databases {
			if db.name == "postgres" || db.isTemplate {
				keep = append(keep, db)
			}
		}
		s.c.databases = keep
	}
	s.c.databases = append(s.c.databases, &pgDB{
		name:       name,
		oid:        s.c.nextOID,
		isTemplate: isTemplate,
		allowConn:  allowConn,
	})
	s.c.nextOID++
	return &result{tag: "CREATE DATABASE"}, nil
}

func (s *session) dropDatabase(toks []token) (*result, *pgError) {
	if s.inTx {
		return nil, sqlErr("25001", "DROP DATABASE cannot run inside a transaction block")
	}
	k, ifExists := 2, false
	if k+1 < len(toks) && toks[k].text == "if" && toks[k+1].text == "exists" {
		ifExists, k = true, k+2
	}
	if k >= len(toks) || (toks[k].kind != tokWord && toks[k].kind != tokIdent) {
		return nil, syntaxErr(toks[min(k, len(toks)-1)])
	}
	name := toks[k].text
	if name == s.database {
		return nil, sqlErr("55006", "cannot drop the currently open database")
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	idx := -1
	for i, db := range s.c.databases {
		if db.name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		if ifExists {
			n := &pgError{Severity: "NOTICE", Code: "00000", Message: `database "` + name + `" does not exist, skipping`}
			return &result{tag: "DROP DATABASE", notices: []*pgError{n}}, nil
		}
		return nil, sqlErr("3D000", `database "`+name+`" does not exist`)
	}
	if s.c.databases[idx].isTemplate {
		return nil, sqlErr("55000", "cannot drop a template database")
	}
	s.c.databases = slices.Delete(s.c.databases, idx, idx+1)
	delete(s.c.tables, name)
	s.c.recount()
	return &result{tag: "DROP DATABASE"}, nil
}

type roleOptionFlags struct {
	super       bool
	replication bool
	bypassRLS   bool
	nonPassAttr bool
}

func applyRoleOptions(r *pgRole, opts []token, in *Instance) (pwChanged bool, flags roleOptionFlags, err *pgError) {
	for j := 0; j < len(opts); j++ {
		if opts[j].kind != tokWord {
			continue
		}
		switch opts[j].text {
		case "superuser":
			r.super = true
			flags.super = true
			flags.nonPassAttr = true
		case "nosuperuser":
			r.super = false
			flags.super = true
			flags.nonPassAttr = true
		case "createdb":
			r.createDB = true
			flags.nonPassAttr = true
		case "nocreatedb":
			r.createDB = false
			flags.nonPassAttr = true
		case "createrole":
			r.createRole = true
			flags.nonPassAttr = true
		case "nocreaterole":
			r.createRole = false
			flags.nonPassAttr = true
		case "inherit":
			r.inherit = true
			flags.nonPassAttr = true
		case "noinherit":
			r.inherit = false
			flags.nonPassAttr = true
		case "login":
			r.canLogin = true
			flags.nonPassAttr = true
		case "nologin":
			r.canLogin = false
			flags.nonPassAttr = true
		case "replication", "noreplication":
			if in != nil && !in.versionAtLeast(9, 1) {
				return false, flags, syntaxErr(opts[j])
			}
			r.replication = opts[j].text == "replication"
			flags.replication = true
			flags.nonPassAttr = true
		case "bypassrls", "nobypassrls":
			if in != nil && !in.versionAtLeast(9, 5) {
				return false, flags, syntaxErr(opts[j])
			}
			r.bypassRLS = opts[j].text == "bypassrls"
			flags.bypassRLS = true
			flags.nonPassAttr = true
		case "password":
			if j+1 >= len(opts) {
				return false, flags, syntaxErr(opts[j])
			}
			j++
			switch {
			case opts[j].kind == tokWord && opts[j].text == "null":
				r.password = ""
				r.hasPassword = false
			case opts[j].kind == tokString:
				r.password = opts[j].text
				r.hasPassword = true
				pwChanged = true
			default:
				return false, flags, syntaxErr(opts[j])
			}
		case "connection":
			if j+2 < len(opts) && opts[j+1].text == "limit" {
				j += 2
				flags.nonPassAttr = true
				sign := 1
				if opts[j].text == "-" && j+1 < len(opts) {
					sign = -1
					j++
				}
				if n, convErr := strconv.Atoi(opts[j].text); convErr == nil {
					r.connLimit = sign * n
				}
			}
		case "valid":
			if j+2 < len(opts) && opts[j+1].text == "until" {
				j += 2
				flags.nonPassAttr = true
				if opts[j].kind == tokString {
					v := opts[j].text
					r.validUntil = &v
				}
			}
		default:
		}
	}
	return pwChanged, flags, nil
}

func (s *session) alter(toks []token) (*result, *pgError) {
	if len(toks) < 3 {
		return nil, syntaxErr(toks[len(toks)-1])
	}
	switch toks[1].text {
	case "user", "role", "group":
	case "system":
		return &result{tag: "ALTER SYSTEM"}, nil
	default:
		return &result{tag: "ALTER " + strings.ToUpper(toks[1].text)}, nil
	}
	role := toks[2].text
	if toks[2].kind == tokWord && slices.Contains([]string{"current_user", "session_user", "current_role"}, role) {
		role = s.user
	}
	s.c.mu.Lock()
	r, ok := s.c.roles[role]
	if !ok {
		s.c.mu.Unlock()
		return nil, sqlErr("42704", `role "`+role+`" does not exist`)
	}
	if len(toks) >= 4 && toks[3].kind == tokWord && (toks[3].text == "set" || toks[3].text == "reset") {
		s.c.mu.Unlock()
		return &result{tag: "ALTER ROLE"}, nil
	}
	for j, t := range toks[3:] {
		if t.kind != tokWord || t.text != "rename" {
			continue
		}
		if role == s.user {
			s.c.mu.Unlock()
			return nil, sqlErr("0A000", "session user cannot be renamed")
		}
		targetIdx := 3 + j + 1
		if targetIdx < len(toks) && toks[targetIdx].text == "to" {
			targetIdx++
		}
		if targetIdx >= len(toks) || (toks[targetIdx].kind != tokWord && toks[targetIdx].kind != tokIdent) {
			s.c.mu.Unlock()
			return nil, syntaxErr(toks[len(toks)-1])
		}
		newName := toks[targetIdx].text
		if _, exists := s.c.roles[newName]; exists {
			s.c.mu.Unlock()
			return nil, sqlErr("42710", `role "`+newName+`" already exists`)
		}
		delete(s.c.roles, role)
		r.name = newName
		s.c.roles[newName] = r
		s.c.mu.Unlock()
		return &result{tag: "ALTER ROLE"}, nil
	}
	candidate := *r
	pwChanged, optFlags, err := applyRoleOptions(&candidate, toks[3:], s.in)
	if err != nil {
		s.c.mu.Unlock()
		return nil, err
	}
	if !s.superuserLocked() {
		caller := s.c.roles[s.user]
		canAlterOther := caller != nil && caller.createRole
		switch {
		case r.super || optFlags.super:
			s.c.mu.Unlock()
			e := sqlErr("42501", "permission denied to alter role")
			e.Detail = "Only roles with the SUPERUSER attribute may alter roles with the SUPERUSER attribute."
			return nil, e
		case optFlags.replication:
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to alter replication users")
		case optFlags.bypassRLS:
			s.c.mu.Unlock()
			return nil, sqlErr("42501", "must be superuser to alter bypassrls users")
		case role != s.user && !canAlterOther:
			s.c.mu.Unlock()
			e := sqlErr("42501", "permission denied to alter role")
			e.Detail = "Only roles with the CREATEROLE attribute and the ADMIN option on the target role may alter this role."
			return nil, e
		case role == s.user && optFlags.nonPassAttr && !canAlterOther:
			s.c.mu.Unlock()
			e := sqlErr("42501", "permission denied to alter role")
			e.Detail = "Only roles with the CREATEROLE attribute may alter role attributes."
			return nil, e
		default:
		}
	}
	*r = candidate
	if role == "postgres" {
		s.c.demoted = !r.super
	}
	pw := r.password
	s.c.mu.Unlock()
	if pwChanged {
		if ps, ok := s.b.(PasswordSetter); ok {
			ps.SetRolePassword(role, pw)
		}
	}
	return &result{tag: "ALTER ROLE"}, nil
}

func (s *session) insert(toks []token) (*result, *pgError) {
	if len(toks) < 3 || toks[1].text != "into" {
		return nil, syntaxErr(toks[min(1, len(toks)-1)])
	}
	tname, _, idx := qualifiedName(toks, 2)
	if tname == "" {
		return nil, syntaxErr(toks[2])
	}
	t, err := s.lookupTable(tname, toks[2].pos)
	if err != nil {
		return nil, err
	}
	var targetCols []int
	if idx < len(toks) && toks[idx].text == "(" {
		targetCols, idx, err = parseInsertCols(t, toks, idx)
		if err != nil {
			return nil, err
		}
	}
	for idx < len(toks) && toks[idx].text != "values" {
		if toks[idx].text == "select" {
			return &result{tag: "INSERT 0 0"}, nil
		}
		idx++
	}
	n := 0
	for idx++; idx < len(toks); idx++ {
		if toks[idx].text != "(" {
			continue
		}
		var vals []*string
		for _, part := range splitTop(toks[idx+1:], ",") {
			v, evalErr := s.eval(part, nil, nil)
			if evalErr != nil {
				return nil, evalErr
			}
			vals = append(vals, v.v)
		}
		if rowErr := s.insertRow(t, targetCols, vals); rowErr != nil {
			return nil, rowErr
		}
		n++
		idx = matching(toks, idx)
	}
	return &result{tag: "INSERT 0 " + strconv.Itoa(n)}, nil
}

func parseInsertCols(t *table, toks []token, start int) (cols []int, next int, err *pgError) {
	end := matching(toks, start)
	var targetCols []int
	for _, part := range splitTop(toks[start+1:end], ",") {
		if len(part) == 0 {
			continue
		}
		cname := part[0].text
		colIdx := -1
		for ci, c := range t.cols {
			if c.name == cname {
				colIdx = ci
				break
			}
		}
		if colIdx < 0 {
			return nil, 0, sqlErr("42703", `column "`+cname+`" of relation "`+t.name+`" does not exist`)
		}
		targetCols = append(targetCols, colIdx)
	}
	return targetCols, min(end+1, len(toks)), nil
}

func (s *session) insertRow(t *table, targetCols []int, vals []*string) *pgError {
	limit := len(t.cols)
	if len(targetCols) > 0 {
		limit = len(targetCols)
	}
	if len(vals) > limit {
		return sqlErr("42601", "INSERT has more expressions than target columns")
	}
	row := make([]*string, len(t.cols))
	assigned := make([]bool, len(t.cols))
	for vi, v := range vals {
		ci := vi
		if len(targetCols) > 0 {
			ci = targetCols[vi]
		}
		row[ci] = v
		assigned[ci] = true
	}
	s.c.mu.Lock()
	for ci, col := range t.cols {
		if !assigned[ci] && col.isSerial {
			t.nextSeq++
			row[ci] = new(strconv.FormatInt(t.nextSeq, 10))
		}
	}
	size := rowBytes(row)
	fits := s.c.reserve(size)
	if fits {
		t.appendRows(size, row)
	}
	s.c.mu.Unlock()
	if !fits {
		return diskFull()
	}
	return nil
}

// do runs the COPY ... PROGRAM commands an anonymous code block executes.
func (s *session) do(stmt string, toks []token) (*result, *pgError) {
	for _, cmd := range programs(stmt, 0) {
		if !s.canExecProgram() {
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
		res := &result{
			tag: "SHOW",
			cols: []column{
				{name: "name", oid: oidText},
				{name: "setting", oid: oidText},
				{name: "description", oid: oidText},
			},
		}
		for _, k := range slices.Sorted(maps.Keys(settings)) {
			name, description := k, ""
			if s.in.Major == 16 {
				entry, ok := pg16Settings[k]
				if !ok {
					continue
				}
				name, description = entry.name, entry.description
			}
			res.rows = append(res.rows, []*string{new(name), new(settings[k]), new(description)})
		}
		return res, nil
	}
	v, ok := settings[strings.ToLower(name)]
	if !ok {
		return nil, sqlErr("42704", `unrecognized configuration parameter "`+name+`"`)
	}
	return &result{tag: "SHOW", cols: []column{{name: name, oid: oidText}}, rows: [][]*string{{new(v)}}}, nil
}

// pgTime formats t as a timestamptz in the server's time zone (UTC).
func pgTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000000-07") }

// settings are the server's settings as this session sees them.
func (s *session) settings() map[string]string {
	m := s.in.settings()
	if s.in.Major == 16 {
		for key, entry := range pg16Settings {
			if _, ok := m[key]; !ok {
				m[key] = entry.formatted
			}
		}
		m["ident_file"] = join(s.in.ConfigDir, "pg_ident.conf")
		m["log_timezone"] = s.in.TimeZone
		m["application_name"] = s.app
	}
	if s.ssl {
		m["ssl"] = "on"
	}
	if !s.superuser() {
		m["is_superuser"] = "off"
	}
	return m
}
