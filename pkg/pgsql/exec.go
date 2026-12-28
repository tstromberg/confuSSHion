package pgsql

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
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
