package solaris11

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdAwk handles common real-world awk one-liners natively (field extraction,
// printf, string concatenation, field assignment + sub/gsub, and compound
// numeric/string/regex predicates) and delegates general awk programs to
// p.Delegate(ctx).
func cmdAwk(ctx context.Context, p *shell.Proc) int {
	fsSep := ""
	vars := make(map[string]string)
	var prog string
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-F" && i+1 < len(p.Args):
			i++
			fsSep = p.Args[i]
		case strings.HasPrefix(arg, "-F") && len(arg) > 2:
			fsSep = arg[2:]
		case arg == "-v" && i+1 < len(p.Args):
			i++
			k, v, ok := strings.Cut(p.Args[i], "=")
			if !ok {
				return p.Delegate(ctx)
			}
			vars[k] = v
		case strings.HasPrefix(arg, "-v") && len(arg) > 2:
			k, v, ok := strings.Cut(arg[2:], "=")
			if !ok {
				return p.Delegate(ctx)
			}
			vars[k] = v
		case prog == "" && !strings.HasPrefix(arg, "-"):
			prog = arg
		case prog == "":
			return p.Delegate(ctx)
		default:
			files = append(files, arg)
		}
	}
	if prog == "" {
		p.Errorf("awk: no program given")
		return 2
	}
	parsed, ok := parseSimpleAwk(prog)
	if !ok {
		return p.Delegate(ctx)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}

	var fsRe *regexp.Regexp
	if len(fsSep) > 1 {
		re, err := regexp.Compile(fsSep)
		if err != nil {
			return p.Delegate(ctx)
		}
		fsRe = re
	}

	status := 0
	nr := 0
	for _, name := range files {
		data, err := readInput(p, name)
		if err != nil {
			p.Errorf("awk: can't open %s", name)
			status = 2
			continue
		}
		fnr := 0
		for raw := range strings.Lines(string(data)) {
			nr++
			fnr++
			line := strings.TrimSuffix(raw, "\n")
			st := &awkRecord{
				line:   line,
				fields: splitAwkFields(line, fsSep, fsRe),
				nr:     nr,
				fnr:    fnr,
				vars:   vars,
			}
			if parsed.pred != nil && !parsed.pred.eval(st) {
				continue
			}
			exited, exitCode := parsed.exec(p, st, fsSep, fsRe)
			if exited {
				return exitCode
			}
		}
	}
	return status
}

func splitAwkFields(line, fsSep string, fsRe *regexp.Regexp) []string {
	switch {
	case fsSep == "":
		return strings.Fields(line)
	case fsRe != nil:
		return fsRe.Split(line, -1)
	default:
		return strings.Split(line, fsSep)
	}
}

type awkRecord struct {
	line   string
	fields []string
	nr     int
	fnr    int
	vars   map[string]string
}

func (r *awkRecord) getField(idx int) string {
	if idx == 0 {
		return r.line
	}
	if idx < 1 || idx > len(r.fields) {
		return ""
	}
	return r.fields[idx-1]
}

func (r *awkRecord) setField(idx int, val string) {
	if idx == 0 {
		r.line = val
		return
	}
	if idx < 1 {
		return
	}
	for len(r.fields) < idx {
		r.fields = append(r.fields, "")
	}
	r.fields[idx-1] = val
	r.line = strings.Join(r.fields, " ")
}

type simpleAwkProg struct {
	pred  awkPred
	stmts []awkStmt
}

func (prog *simpleAwkProg) exec(p *shell.Proc, st *awkRecord, fsSep string, fsRe *regexp.Regexp) (exited bool, code int) {
	for _, stmt := range prog.stmts {
		switch stmt.kind {
		case awkStmtPrint:
			if len(stmt.args) == 0 {
				p.Printf("%s\n", st.line)
				continue
			}
			cols := make([]string, len(stmt.args))
			for i, expr := range stmt.args {
				cols[i] = expr.evalString(st)
			}
			p.Printf("%s\n", strings.Join(cols, " "))
		case awkStmtPrintf:
			if len(stmt.args) == 0 {
				continue
			}
			if len(stmt.args) == 1 {
				p.Printf("%s", stmt.args[0].evalString(st))
				continue
			}
			fmtStr := stmt.args[0].evalString(st)
			vals := make([]string, len(stmt.args)-1)
			for i, a := range stmt.args[1:] {
				vals[i] = a.evalString(st)
			}
			p.Printf("%s", formatAwkPrintf(fmtStr, vals))
		case awkStmtAssignField:
			val := stmt.rhs.evalString(st)
			for _, fIdx := range stmt.targets {
				st.setField(fIdx, val)
			}
		case awkStmtSub, awkStmtGsub:
			targetVal := st.getField(stmt.subTarget)
			repl := stmt.rhs.evalString(st)
			var updated string
			if stmt.kind == awkStmtGsub {
				updated = stmt.subRe.ReplaceAllString(targetVal, repl)
			} else {
				loc := stmt.subRe.FindStringIndex(targetVal)
				if loc != nil {
					updated = targetVal[:loc[0]] + repl + targetVal[loc[1]:]
				} else {
					updated = targetVal
				}
			}
			if stmt.subTarget == 0 {
				st.line = updated
				st.fields = splitAwkFields(updated, fsSep, fsRe)
			} else {
				st.setField(stmt.subTarget, updated)
			}
		case awkStmtNext:
			return false, 0
		case awkStmtExit:
			return true, stmt.exitCode
		}
	}
	return false, 0
}

type awkStmtKind int

const (
	awkStmtPrint awkStmtKind = iota
	awkStmtPrintf
	awkStmtAssignField
	awkStmtSub
	awkStmtGsub
	awkStmtNext
	awkStmtExit
)

type awkStmt struct {
	kind      awkStmtKind
	args      []awkExpr
	targets   []int // field indices for chained assignment ($1=$2=$3="")
	rhs       awkExpr
	subRe     *regexp.Regexp
	subTarget int // 0 for $0, N for $N
	exitCode  int
}

// awkExpr is a concatenation of primary awk terms (e.g. $2" "$3).
type awkExpr struct {
	terms []awkTerm
}

type awkTermKind int

const (
	awkTermStr awkTermKind = iota
	awkTermNum
	awkTermField // $0, $1, ...
	awkTermNF
	awkTermDollarNF // $NF or $(NF-k)
	awkTermNR
	awkTermFNR
	awkTermVar
)

type awkTerm struct {
	kind     awkTermKind
	strVal   string
	numVal   float64
	fieldIdx int
	nfOffset int // for $(NF-1) => -1
}

func (e awkExpr) evalString(st *awkRecord) string {
	if len(e.terms) == 1 {
		return e.terms[0].evalString(st)
	}
	var b strings.Builder
	for _, t := range e.terms {
		b.WriteString(t.evalString(st))
	}
	return b.String()
}

func (e awkExpr) isNumericLiteral() (float64, bool) {
	if len(e.terms) == 1 && e.terms[0].kind == awkTermNum {
		return e.terms[0].numVal, true
	}
	return 0, false
}

func (e awkExpr) isPureNumber(st *awkRecord) (float64, bool) {
	if len(e.terms) != 1 {
		return 0, false
	}
	switch e.terms[0].kind {
	case awkTermNum:
		return e.terms[0].numVal, true
	case awkTermNR:
		return float64(st.nr), true
	case awkTermFNR:
		return float64(st.fnr), true
	case awkTermNF:
		return float64(len(st.fields)), true
	default:
		return 0, false
	}
}

func (t awkTerm) evalString(st *awkRecord) string {
	switch t.kind {
	case awkTermStr:
		return t.strVal
	case awkTermNum:
		return strconv.FormatFloat(t.numVal, 'f', -1, 64)
	case awkTermField:
		return st.getField(t.fieldIdx)
	case awkTermNR:
		return strconv.Itoa(st.nr)
	case awkTermFNR:
		return strconv.Itoa(st.fnr)
	case awkTermNF:
		return strconv.Itoa(len(st.fields))
	case awkTermDollarNF:
		idx := len(st.fields) + t.nfOffset
		if idx < 1 || idx > len(st.fields) {
			return ""
		}
		return st.fields[idx-1]
	case awkTermVar:
		return st.vars[t.strVal]
	default:
		return ""
	}
}

type awkPred interface {
	eval(st *awkRecord) bool
}

type awkOrPred struct{ left, right awkPred }

func (p awkOrPred) eval(st *awkRecord) bool { return p.left.eval(st) || p.right.eval(st) }

type awkAndPred struct{ left, right awkPred }

func (p awkAndPred) eval(st *awkRecord) bool { return p.left.eval(st) && p.right.eval(st) }

type awkRegexPred struct {
	target *awkExpr // nil means $0
	re     *regexp.Regexp
	negate bool
}

func (p awkRegexPred) eval(st *awkRecord) bool {
	s := st.line
	if p.target != nil {
		s = p.target.evalString(st)
	}
	matched := p.re.MatchString(s)
	if p.negate {
		return !matched
	}
	return matched
}

type awkCmpPred struct {
	lhs awkExpr
	op  string
	rhs awkExpr
}

func (p awkCmpPred) eval(st *awkRecord) bool {
	ls := p.lhs.evalString(st)
	rs := p.rhs.evalString(st)

	// POSIX awk: compare numerically if both operands are numeric or numeric strings.
	lf, lNum := p.lhs.isPureNumber(st)
	if !lNum {
		lf, lNum = parseAwkNumericString(ls)
	}
	rf, rNum := p.rhs.isPureNumber(st)
	if !rNum {
		rf, rNum = parseAwkNumericString(rs)
	}
	if lNum && rNum {
		switch p.op {
		case "==":
			return lf == rf
		case "!=":
			return lf != rf
		case ">":
			return lf > rf
		case ">=":
			return lf >= rf
		case "<":
			return lf < rf
		case "<=":
			return lf <= rf
		}
	}
	// If comparing a non-numeric string (e.g. "%CPU" header) against a numeric
	// literal with > / < / >= / <=, fall back to string comparison just like awk.
	_ = lNum
	switch p.op {
	case "==":
		return ls == rs
	case "!=":
		return ls != rs
	case ">":
		return ls > rs
	case ">=":
		return ls >= rs
	case "<":
		return ls < rs
	case "<=":
		return ls <= rs
	default:
		return false
	}
}

func parseAwkNumericString(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseSimpleAwk(prog string) (simpleAwkProg, bool) {
	var out simpleAwkProg
	rest := strings.TrimSpace(prog)
	if rest == "" {
		return out, false
	}

	// Reject BEGIN / END blocks and multi-rule programs (delegate to LLM).
	predStr, blockStr, hasBlock, ok := splitAwkRule(rest)
	if !ok {
		return out, false
	}
	if predStr != "" {
		upper := strings.TrimSpace(predStr)
		if upper == "BEGIN" || upper == "END" {
			return out, false
		}
		pred, pOK := parseAwkPred(predStr)
		if !pOK {
			return out, false
		}
		out.pred = pred
	}
	if !hasBlock {
		out.stmts = []awkStmt{{kind: awkStmtPrint}}
		return out, true
	}
	stmts, sOK := parseAwkStmts(blockStr)
	if !sOK {
		return out, false
	}
	out.stmts = stmts
	return out, true
}

// splitAwkRule splits a single `predicate { action }` rule, respecting quotes
// and /regex/ literals. Returns ok=false if braces are unbalanced or trailing
// rules exist.
func splitAwkRule(s string) (pred, block string, hasBlock, ok bool) {
	inQuote := false
	inRegex := false
	braceStart := -1
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '/':
			inRegex = true
		case '{':
			if depth == 0 {
				if braceStart >= 0 {
					return "", "", false, false // multiple rules
				}
				braceStart = i
			}
			depth++
		case '}':
			depth--
			if depth < 0 {
				return "", "", false, false
			}
			if depth == 0 {
				if strings.TrimSpace(s[i+1:]) != "" {
					return "", "", false, false // trailing tokens / second rule
				}
				return strings.TrimSpace(s[:braceStart]), strings.TrimSpace(s[braceStart+1 : i]), true, true
			}
		}
	}
	if inQuote || inRegex || depth != 0 {
		return "", "", false, false
	}
	return strings.TrimSpace(s), "", false, true
}

func parseAwkPred(s string) (awkPred, bool) {
	parts := splitAwkTopLevel(s, "||")
	if len(parts) > 1 {
		cur, ok := parseAwkAndPred(parts[0])
		if !ok {
			return nil, false
		}
		for _, part := range parts[1:] {
			rhs, ok := parseAwkAndPred(part)
			if !ok {
				return nil, false
			}
			cur = awkOrPred{left: cur, right: rhs}
		}
		return cur, true
	}
	return parseAwkAndPred(s)
}

func parseAwkAndPred(s string) (awkPred, bool) {
	parts := splitAwkTopLevel(s, "&&")
	if len(parts) > 1 {
		cur, ok := parseAwkAtomPred(parts[0])
		if !ok {
			return nil, false
		}
		for _, part := range parts[1:] {
			rhs, ok := parseAwkAtomPred(part)
			if !ok {
				return nil, false
			}
			cur = awkAndPred{left: cur, right: rhs}
		}
		return cur, true
	}
	return parseAwkAtomPred(s)
}

func parseAwkAtomPred(s string) (awkPred, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	// Strip outer matching parens if they wrap the whole atom.
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && wrapsWholeExpr(s) {
		return parseAwkPred(s[1 : len(s)-1])
	}
	// Standalone /regex/ or !/regex/
	if strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") && len(s) >= 2 && findAwkRegexEnd(s, 0) == len(s)-1 {
		re, err := regexp.Compile(s[1 : len(s)-1])
		if err != nil {
			return nil, false
		}
		return awkRegexPred{re: re}, true
	}
	if strings.HasPrefix(s, "!") {
		rest := strings.TrimSpace(s[1:])
		if strings.HasPrefix(rest, "/") && strings.HasSuffix(rest, "/") && len(rest) >= 2 && findAwkRegexEnd(rest, 0) == len(rest)-1 {
			re, err := regexp.Compile(rest[1 : len(rest)-1])
			if err != nil {
				return nil, false
			}
			return awkRegexPred{re: re, negate: true}, true
		}
	}
	// Regex match operators: expr !~ /re/ or expr ~ /re/
	for _, op := range []string{"!~", "~"} {
		if lhsStr, rhsStr, ok := splitAwkBinaryOp(s, op); ok {
			lhs, lOK := parseAwkExpr(lhsStr)
			if !lOK {
				return nil, false
			}
			rhsStr = strings.TrimSpace(rhsStr)
			if !strings.HasPrefix(rhsStr, "/") || !strings.HasSuffix(rhsStr, "/") || len(rhsStr) < 2 || findAwkRegexEnd(rhsStr, 0) != len(rhsStr)-1 {
				return nil, false
			}
			re, err := regexp.Compile(rhsStr[1 : len(rhsStr)-1])
			if err != nil {
				return nil, false
			}
			return awkRegexPred{target: &lhs, re: re, negate: op == "!~"}, true
		}
	}
	// Comparison operators
	for _, op := range []string{"==", "!=", ">=", "<=", ">", "<"} {
		if lhsStr, rhsStr, ok := splitAwkBinaryOp(s, op); ok {
			lhs, lOK := parseAwkExpr(lhsStr)
			rhs, rOK := parseAwkExpr(rhsStr)
			if !lOK || !rOK {
				return nil, false
			}
			return awkCmpPred{lhs: lhs, op: op, rhs: rhs}, true
		}
	}
	return nil, false
}

func parseAwkStmts(block string) ([]awkStmt, bool) {
	rawStmts := splitAwkStmtList(block)
	var out []awkStmt
	for _, raw := range rawStmts {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		stmt, ok := parseAwkStmt(s)
		if !ok {
			return nil, false
		}
		out = append(out, stmt)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func parseAwkStmt(s string) (awkStmt, bool) {
	switch {
	case s == "print":
		return awkStmt{kind: awkStmtPrint}, true
	case s == "next":
		return awkStmt{kind: awkStmtNext}, true
	case s == "exit":
		return awkStmt{kind: awkStmtExit}, true
	case strings.HasPrefix(s, "exit ") || strings.HasPrefix(s, "exit\t"):
		n, err := strconv.Atoi(strings.TrimSpace(s[4:]))
		if err != nil {
			return awkStmt{}, false
		}
		return awkStmt{kind: awkStmtExit, exitCode: n}, true
	case strings.HasPrefix(s, "printf ") || strings.HasPrefix(s, "printf\t") || strings.HasPrefix(s, "printf("):
		rest := strings.TrimSpace(s[len("printf"):])
		if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") && wrapsWholeExpr(rest) {
			rest = strings.TrimSpace(rest[1 : len(rest)-1])
		}
		if hasAwkRedirectOrPipe(rest) {
			return awkStmt{}, false
		}
		args, ok := parseAwkArgList(rest)
		if !ok || len(args) == 0 {
			return awkStmt{}, false
		}
		return awkStmt{kind: awkStmtPrintf, args: args}, true
	case strings.HasPrefix(s, "print ") || strings.HasPrefix(s, "print\t") || strings.HasPrefix(s, "print("):
		rest := strings.TrimSpace(s[len("print"):])
		if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") && wrapsWholeExpr(rest) {
			rest = strings.TrimSpace(rest[1 : len(rest)-1])
		}
		if hasAwkRedirectOrPipe(rest) {
			return awkStmt{}, false
		}
		args, ok := parseAwkArgList(rest)
		if !ok || len(args) == 0 {
			return awkStmt{}, false
		}
		return awkStmt{kind: awkStmtPrint, args: args}, true
	case strings.HasPrefix(s, "sub(") || strings.HasPrefix(s, "gsub("):
		return parseAwkSubStmt(s)
	case strings.HasPrefix(s, "$") && strings.Contains(s, "="):
		return parseAwkFieldAssign(s)
	default:
		return awkStmt{}, false
	}
}

func parseAwkSubStmt(s string) (awkStmt, bool) {
	kind := awkStmtSub
	prefix := "sub("
	if strings.HasPrefix(s, "gsub(") {
		kind = awkStmtGsub
		prefix = "gsub("
	}
	if !strings.HasSuffix(s, ")") {
		return awkStmt{}, false
	}
	inner := s[len(prefix) : len(s)-1]
	parts := splitAwkCommas(inner)
	if len(parts) < 2 || len(parts) > 3 {
		return awkStmt{}, false
	}
	pat := strings.TrimSpace(parts[0])
	var reStr string
	switch {
	case strings.HasPrefix(pat, "/") && strings.HasSuffix(pat, "/") && len(pat) >= 2 && findAwkRegexEnd(pat, 0) == len(pat)-1:
		reStr = pat[1 : len(pat)-1]
	case strings.HasPrefix(pat, "\"") && strings.HasSuffix(pat, "\"") && len(pat) >= 2:
		u, ok := unquoteAwkString(pat)
		if !ok {
			return awkStmt{}, false
		}
		reStr = u
	default:
		return awkStmt{}, false
	}
	re, err := regexp.Compile(reStr)
	if err != nil {
		return awkStmt{}, false
	}
	repl, ok := parseAwkExpr(parts[1])
	if !ok {
		return awkStmt{}, false
	}
	target := 0
	if len(parts) == 3 {
		t := strings.TrimSpace(parts[2])
		if !strings.HasPrefix(t, "$") {
			return awkStmt{}, false
		}
		idx, err := strconv.Atoi(t[1:])
		if err != nil || idx < 0 {
			return awkStmt{}, false
		}
		target = idx
	}
	return awkStmt{kind: kind, subRe: re, rhs: repl, subTarget: target}, true
}

// parseAwkFieldAssign parses `$1=$2=$3=""` or `$1 = "foo"`.
func parseAwkFieldAssign(s string) (awkStmt, bool) {
	parts := splitAwkTopLevel(s, "=")
	if len(parts) < 2 {
		return awkStmt{}, false
	}
	targets := make([]int, 0, len(parts)-1)
	for _, lhs := range parts[:len(parts)-1] {
		lhs = strings.TrimSpace(lhs)
		if !strings.HasPrefix(lhs, "$") {
			return awkStmt{}, false
		}
		idx, err := strconv.Atoi(lhs[1:])
		if err != nil || idx < 0 {
			return awkStmt{}, false
		}
		targets = append(targets, idx)
	}
	rhs, ok := parseAwkExpr(parts[len(parts)-1])
	if !ok {
		return awkStmt{}, false
	}
	return awkStmt{kind: awkStmtAssignField, targets: targets, rhs: rhs}, true
}

func parseAwkArgList(s string) ([]awkExpr, bool) {
	parts := splitAwkCommas(s)
	out := make([]awkExpr, 0, len(parts))
	for _, part := range parts {
		expr, ok := parseAwkExpr(part)
		if !ok {
			return nil, false
		}
		out = append(out, expr)
	}
	return out, true
}

// parseAwkExpr parses a concatenation of primary terms like `$2" "$3` or `NR`.
func parseAwkExpr(s string) (awkExpr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return awkExpr{}, false
	}
	var terms []awkTerm
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		switch {
		case s[i] == '"':
			end := findAwkQuoteEnd(s, i)
			if end < 0 {
				return awkExpr{}, false
			}
			val, ok := unquoteAwkString(s[i : end+1])
			if !ok {
				return awkExpr{}, false
			}
			terms = append(terms, awkTerm{kind: awkTermStr, strVal: val})
			i = end + 1
		case s[i] == '$':
			i++
			if i >= len(s) {
				return awkExpr{}, false
			}
			if strings.HasPrefix(s[i:], "NF") && (i+2 == len(s) || !isAwkIdentChar(s[i+2])) {
				terms = append(terms, awkTerm{kind: awkTermDollarNF})
				i += 2
				continue
			}
			if s[i] == '(' {
				closeIdx := strings.IndexByte(s[i:], ')')
				if closeIdx < 0 {
					return awkExpr{}, false
				}
				inner := strings.ReplaceAll(s[i+1:i+closeIdx], " ", "")
				if rest, ok := strings.CutPrefix(inner, "NF-"); ok {
					off, err := strconv.Atoi(rest)
					if err != nil {
						return awkExpr{}, false
					}
					terms = append(terms, awkTerm{kind: awkTermDollarNF, nfOffset: -off})
					i += closeIdx + 1
					continue
				}
				return awkExpr{}, false
			}
			start := i
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			if i == start {
				return awkExpr{}, false
			}
			idx, err := strconv.Atoi(s[start:i])
			if err != nil {
				return awkExpr{}, false
			}
			terms = append(terms, awkTerm{kind: awkTermField, fieldIdx: idx})
		case (s[i] >= '0' && s[i] <= '9') || (s[i] == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'):
			start := i
			for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
				i++
			}
			v, err := strconv.ParseFloat(s[start:i], 64)
			if err != nil {
				return awkExpr{}, false
			}
			terms = append(terms, awkTerm{kind: awkTermNum, numVal: v})
		case isAwkIdentStart(s[i]):
			start := i
			for i < len(s) && isAwkIdentChar(s[i]) {
				i++
			}
			ident := s[start:i]
			switch ident {
			case "NR":
				terms = append(terms, awkTerm{kind: awkTermNR})
			case "FNR":
				terms = append(terms, awkTerm{kind: awkTermFNR})
			case "NF":
				terms = append(terms, awkTerm{kind: awkTermNF})
			default:
				// If followed by '(' it's an unsupported function call; delegate.
				if i < len(s) && s[i] == '(' {
					return awkExpr{}, false
				}
				terms = append(terms, awkTerm{kind: awkTermVar, strVal: ident})
			}
		default:
			return awkExpr{}, false
		}
	}
	if len(terms) == 0 {
		return awkExpr{}, false
	}
	return awkExpr{terms: terms}, true
}

func isAwkIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isAwkIdentChar(c byte) bool {
	return isAwkIdentStart(c) || (c >= '0' && c <= '9')
}

func findAwkQuoteEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func findAwkRegexEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func unquoteAwkString(tok string) (string, bool) {
	if len(tok) < 2 || tok[0] != '"' || tok[len(tok)-1] != '"' {
		return "", false
	}
	var b strings.Builder
	inner := tok[1 : len(tok)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
			switch inner[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(inner[i])
			}
			continue
		}
		b.WriteByte(inner[i])
	}
	return b.String(), true
}

func splitAwkStmtList(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote, inRegex := false, false
	parens := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
			cur.WriteByte(c)
		case '/':
			inRegex = true
			cur.WriteByte(c)
		case '(':
			parens++
			cur.WriteByte(c)
		case ')':
			parens--
			cur.WriteByte(c)
		case ';', '\n':
			if parens == 0 {
				out = append(out, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func splitAwkCommas(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote, inRegex := false, false
	parens := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
			cur.WriteByte(c)
		case '/':
			inRegex = true
			cur.WriteByte(c)
		case '(':
			parens++
			cur.WriteByte(c)
		case ')':
			parens--
			cur.WriteByte(c)
		case ',':
			if parens == 0 {
				out = append(out, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

func splitAwkTopLevel(s, sep string) []string {
	var out []string
	inQuote, inRegex := false, false
	parens := 0
	last := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '/':
			inRegex = true
		case '(':
			parens++
		case ')':
			parens--
		default:
			if parens == 0 && strings.HasPrefix(s[i:], sep) {
				// Avoid splitting `==`, `!=`, `>=`, `<=` when sep is `=`.
				if sep == "=" && ((i > 0 && (s[i-1] == '=' || s[i-1] == '!' || s[i-1] == '>' || s[i-1] == '<')) || (i+1 < len(s) && s[i+1] == '=')) {
					continue
				}
				out = append(out, s[last:i])
				i += len(sep) - 1
				last = i + 1
			}
		}
	}
	out = append(out, s[last:])
	return out
}

func splitAwkBinaryOp(s, op string) (lhs, rhs string, ok bool) {
	inQuote, inRegex := false, false
	parens := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '/':
			inRegex = true
		case '(':
			parens++
		case ')':
			parens--
		default:
			if parens != 0 || !strings.HasPrefix(s[i:], op) {
				continue
			}
			// Do not match `>` inside `>=`, `<` inside `<=`, or `~` inside `!~`.
			if (op == ">" || op == "<") && i+1 < len(s) && s[i+1] == '=' {
				continue
			}
			if op == "~" && i > 0 && s[i-1] == '!' {
				continue
			}
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+len(op):]), true
		}
	}
	return "", "", false
}

func hasAwkRedirectOrPipe(s string) bool {
	inQuote, inRegex := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '/':
			inRegex = true
		case '>', '|':
			return true
		}
	}
	return false
}

func wrapsWholeExpr(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	inQuote, inRegex := false, false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '/' {
				inRegex = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '/':
			inRegex = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func formatAwkPrintf(format string, vals []string) string {
	var out strings.Builder
	argIdx := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' || i+1 >= len(format) {
			out.WriteByte(format[i])
			continue
		}
		if format[i+1] == '%' {
			out.WriteByte('%')
			i++
			continue
		}
		j := i + 1
		for j < len(format) && strings.ContainsRune("-+ 0#123456789.", rune(format[j])) {
			j++
		}
		if j >= len(format) {
			out.WriteByte(format[i])
			continue
		}
		spec := format[i : j+1]
		verb := format[j]
		val := ""
		if argIdx < len(vals) {
			val = vals[argIdx]
			argIdx++
		}
		switch verb {
		case 's':
			fmt.Fprintf(&out, spec, val)
		case 'd', 'i', 'u', 'x', 'X', 'o':
			n, _ := strconv.ParseFloat(strings.TrimSpace(val), 64)
			fmt.Fprintf(&out, spec, int64(n))
		case 'f', 'F', 'e', 'E', 'g', 'G':
			f, _ := strconv.ParseFloat(strings.TrimSpace(val), 64)
			fmt.Fprintf(&out, spec, f)
		case 'c':
			if len(val) > 0 {
				out.WriteByte(val[0])
			}
		default:
			out.WriteString(val)
		}
		i = j
	}
	return out.String()
}
