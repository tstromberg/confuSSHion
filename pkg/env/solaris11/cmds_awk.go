package solaris11

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdAwk handles common real-world awk one-liners natively (field extraction,
// printf, string concatenation, field assignment + sub/gsub, and compound
// numeric/string/regex predicates) and delegates general awk programs to
// p.Delegate(ctx).
func cmdAwk(ctx context.Context, proc *shell.Proc) int {
	fsSep := ""
	vars := make(map[string]string)
	var prog string
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-F" && i+1 < len(proc.Args):
			i++
			fsSep = proc.Args[i]
		case strings.HasPrefix(arg, "-F") && len(arg) > 2:
			fsSep = arg[2:]
		case arg == "-v" && i+1 < len(proc.Args):
			i++
			k, v, ok := strings.Cut(proc.Args[i], "=")
			if !ok {
				return proc.Delegate(ctx)
			}
			vars[k] = v
		case strings.HasPrefix(arg, "-v") && len(arg) > 2:
			k, v, ok := strings.Cut(arg[2:], "=")
			if !ok {
				return proc.Delegate(ctx)
			}
			vars[k] = v
		case prog == "" && !strings.HasPrefix(arg, "-"):
			prog = arg
		case prog == "":
			return proc.Delegate(ctx)
		default:
			files = append(files, arg)
		}
	}
	if prog == "" {
		proc.Errorf("awk: no program given")
		return 2
	}
	parsed, ok := parseSimpleAwk(prog)
	if !ok {
		return proc.Delegate(ctx)
	}
	if len(files) == 0 && (len(parsed.mainRules) > 0 || len(parsed.endRules) > 0) {
		files = []string{"-"}
	}

	compileFS := func(sep string) (*regexp.Regexp, bool) {
		if len(sep) <= 1 {
			return nil, true
		}
		re, err := regexp.Compile(sep)
		if err != nil {
			return nil, false
		}
		return re, true
	}

	fsRe, ok := compileFS(fsSep)
	if !ok {
		return proc.Delegate(ctx)
	}

	status := 0
	nr := 0
	lastFNR := 0
	var lastLine string
	var lastFields []string
	exited := false
	exitCode := 0

	// Execute BEGIN rules.
	for _, stmts := range parsed.beginRules {
		st := &awkRecord{vars: vars}
		ex, code := execAwkStmts(proc, stmts, st, fsSep, fsRe)
		if v, hasFS := vars["FS"]; hasFS && fsSep == "" {
			fsSep = v
			fsRe, ok = compileFS(fsSep)
			if !ok {
				return proc.Delegate(ctx)
			}
		}
		if ex {
			exited = true
			exitCode = code
			break
		}
	}

	if !exited && (len(parsed.mainRules) > 0 || len(parsed.endRules) > 0) {
		for _, name := range files {
			data, err := readInput(proc, name)
			if err != nil {
				proc.Errorf("awk: can't open %s", name)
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
				for _, rule := range parsed.mainRules {
					if rule.pred != nil && !rule.pred.eval(st) {
						continue
					}
					ex, code := execAwkStmts(proc, rule.stmts, st, fsSep, fsRe)
					if ex {
						exited = true
						exitCode = code
						break
					}
				}
				lastLine = st.line
				lastFields = st.fields
				lastFNR = fnr
				if exited {
					break
				}
			}
			if exited {
				break
			}
		}
	}

	// Execute END rules (in POSIX awk, exit from BEGIN/main still runs END).
	for _, stmts := range parsed.endRules {
		st := &awkRecord{
			line:   lastLine,
			fields: lastFields,
			nr:     nr,
			fnr:    lastFNR,
			vars:   vars,
		}
		ex, code := execAwkStmts(proc, stmts, st, fsSep, fsRe)
		if ex {
			return code
		}
	}
	if exited {
		return exitCode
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
	vars   map[string]string
	line   string
	fields []string
	nr     int
	fnr    int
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

type simpleAwkRule struct {
	pred  awkPred
	stmts []awkStmt
}

type simpleAwkProg struct {
	beginRules [][]awkStmt
	mainRules  []simpleAwkRule
	endRules   [][]awkStmt
}

func execAwkStmts(p *shell.Proc, stmts []awkStmt, st *awkRecord, fsSep string, fsRe *regexp.Regexp) (exited bool, code int) {
	for i := range stmts {
		stmt := &stmts[i]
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
		case awkStmtAssignVar:
			switch stmt.assignOp {
			case "=":
				st.vars[stmt.varName] = stmt.rhs.evalString(st)
			case "+=":
				cur := awkStringToFloat(st.vars[stmt.varName])
				st.vars[stmt.varName] = formatAwkNumber(cur + stmt.rhs.evalFloat(st))
			case "-=":
				cur := awkStringToFloat(st.vars[stmt.varName])
				st.vars[stmt.varName] = formatAwkNumber(cur - stmt.rhs.evalFloat(st))
			case "*=":
				cur := awkStringToFloat(st.vars[stmt.varName])
				st.vars[stmt.varName] = formatAwkNumber(cur * stmt.rhs.evalFloat(st))
			case "/=":
				cur := awkStringToFloat(st.vars[stmt.varName])
				rhs := stmt.rhs.evalFloat(st)
				if rhs != 0 {
					st.vars[stmt.varName] = formatAwkNumber(cur / rhs)
				}
			default:
			}
		case awkStmtIncDec:
			cur := awkStringToFloat(st.vars[stmt.varName])
			st.vars[stmt.varName] = formatAwkNumber(cur + stmt.delta)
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
		default:
		}
	}
	return false, 0
}

type awkStmtKind int

const (
	awkStmtPrint awkStmtKind = iota
	awkStmtPrintf
	awkStmtAssignField
	awkStmtAssignVar
	awkStmtIncDec
	awkStmtSub
	awkStmtGsub
	awkStmtNext
	awkStmtExit
)

type awkStmt struct {
	subRe     *regexp.Regexp
	rhs       awkExpr
	args      []awkExpr
	targets   []int // field indices for chained assignment ($1=$2=$3="")
	varName   string
	assignOp  string
	delta     float64
	kind      awkStmtKind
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
	awkTermBinOp
	awkTermLength // length or length(term); left is nil for $0
	awkTermInt    // int(left)
	awkTermGroup  // (left), which may concatenate
)

type awkTerm struct {
	strVal   string
	binOp    string
	left     *awkExpr
	right    *awkExpr
	kind     awkTermKind
	numVal   float64
	fieldIdx int
	nfOffset int // for $(NF-1) => -1
}

// formatAwkNumber converts v to a string as awk does: an integer as one,
// anything else by CONVFMT and OFMT, "%.6g".
func formatAwkNumber(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e16 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'g', 6, 64)
}

func awkStringToFloat(s string) float64 {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0
	}
	// Parse leading numeric prefix as POSIX awk does.
	end := 0
	if trimmed[0] == '+' || trimmed[0] == '-' {
		end++
	}
	seenDot := false
	for end < len(trimmed) {
		c := trimmed[end]
		if c >= '0' && c <= '9' {
			end++
			continue
		}
		if c == '.' && !seenDot {
			seenDot = true
			end++
			continue
		}
		break
	}
	if end == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(trimmed[:end], 64)
	if err != nil {
		return 0
	}
	return v
}

func (e awkExpr) evalFloat(st *awkRecord) float64 {
	if v, ok := e.isPureNumber(st); ok {
		return v
	}
	return awkStringToFloat(e.evalString(st))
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
	case awkTermBinOp:
		return e.terms[0].evalBinOp(st), true
	case awkTermLength:
		return float64(e.terms[0].length(st)), true
	case awkTermInt:
		return math.Trunc(e.terms[0].left.evalFloat(st)), true
	case awkTermGroup:
		return e.terms[0].left.isPureNumber(st)
	default:
		return 0, false
	}
}

func (t awkTerm) evalBinOp(st *awkRecord) float64 {
	l := t.left.evalFloat(st)
	r := t.right.evalFloat(st)
	switch t.binOp {
	case "+":
		return l + r
	case "-":
		return l - r
	case "*":
		return l * r
	case "/":
		if r == 0 {
			return 0
		}
		return l / r
	case "%":
		if r == 0 {
			return 0
		}
		return math.Mod(l, r)
	default:
		return 0
	}
}

func (t awkTerm) evalString(st *awkRecord) string {
	switch t.kind {
	case awkTermStr:
		return t.strVal
	case awkTermNum:
		return formatAwkNumber(t.numVal)
	case awkTermBinOp:
		return formatAwkNumber(t.evalBinOp(st))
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
	case awkTermLength:
		return strconv.Itoa(t.length(st))
	case awkTermInt:
		return formatAwkNumber(math.Trunc(t.left.evalFloat(st)))
	case awkTermGroup:
		return t.left.evalString(st)
	default:
		return ""
	}
}

// length counts characters, as POSIX awk does, in its argument or in $0.
func (t awkTerm) length(st *awkRecord) int {
	if t.left == nil {
		return utf8.RuneCountInString(st.getField(0))
	}
	return utf8.RuneCountInString(t.left.evalString(st))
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

	rules, ok := splitAwkRules(rest)
	if !ok || len(rules) == 0 {
		return out, false
	}
	for _, rule := range rules {
		predStr, blockStr, hasBlock := rule.pred, rule.block, rule.hasBlock
		upper := strings.TrimSpace(predStr)
		if upper == "BEGIN" || upper == "END" {
			if !hasBlock {
				return out, false
			}
			stmts, sOK := parseAwkStmts(blockStr)
			if !sOK {
				return out, false
			}
			if upper == "BEGIN" {
				out.beginRules = append(out.beginRules, stmts)
			} else {
				out.endRules = append(out.endRules, stmts)
			}
			continue
		}

		var r simpleAwkRule
		if predStr != "" {
			pred, pOK := parseAwkPred(predStr)
			if !pOK {
				return out, false
			}
			r.pred = pred
		}
		if !hasBlock {
			r.stmts = []awkStmt{{kind: awkStmtPrint}}
		} else {
			stmts, sOK := parseAwkStmts(blockStr)
			if !sOK {
				return out, false
			}
			r.stmts = stmts
		}
		out.mainRules = append(out.mainRules, r)
	}
	return out, true
}

// awkRule is a single `predicate { action }` awk rule.
type awkRule struct {
	pred, block string
	hasBlock    bool
}

// isAwkRegexStart reports whether a '/' at s[idx] starts a regex literal rather
// than a division operator.
func isAwkRegexStart(s string, idx int) bool {
	j := idx - 1
	for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
		j--
	}
	if j < 0 {
		return true
	}
	prev := s[j]
	if isAwkIdentChar(prev) || prev == ')' || prev == ']' || prev == '"' {
		return false
	}
	return true
}

// splitAwkRules splits one or more `predicate { action }` awk rules (or a
// single predicate-only rule), respecting quotes and /regex/ literals.
func splitAwkRules(s string) ([]awkRule, bool) {
	var rules []awkRule
	inQuote := false
	inRegex := false
	ruleStart := 0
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
			if isAwkRegexStart(s, i) {
				inRegex = true
			}
		case '{':
			if depth == 0 {
				braceStart = i
			}
			depth++
		case '}':
			depth--
			if depth < 0 {
				return nil, false
			}
			if depth == 0 {
				pred := strings.TrimSpace(strings.TrimLeft(s[ruleStart:braceStart], ";\n\r\t "))
				block := strings.TrimSpace(s[braceStart+1 : i])
				rules = append(rules, awkRule{pred: pred, block: block, hasBlock: true})
				ruleStart = i + 1
				braceStart = -1
			}
		default:
		}
	}
	if inQuote || inRegex || depth != 0 {
		return nil, false
	}
	tail := strings.TrimSpace(strings.TrimLeft(s[ruleStart:], ";\n\r\t "))
	if tail != "" {
		rules = append(rules, awkRule{pred: tail})
	}
	return rules, len(rules) > 0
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
	if strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") && len(s) >= 2 && findAwkRegexEnd(s) == len(s)-1 {
		re, err := regexp.Compile(s[1 : len(s)-1])
		if err != nil {
			return nil, false
		}
		return awkRegexPred{re: re}, true
	}
	if strings.HasPrefix(s, "!") {
		rest := strings.TrimSpace(s[1:])
		if strings.HasPrefix(rest, "/") && strings.HasSuffix(rest, "/") && len(rest) >= 2 && findAwkRegexEnd(rest) == len(rest)-1 {
			re, err := regexp.Compile(rest[1 : len(rest)-1])
			if err != nil {
				return nil, false
			}
			return awkRegexPred{re: re, negate: true}, true
		}
	}
	// Regex match operators: expr !~ /re/ or expr ~ /re/
	for _, op := range []string{"!~", "~"} {
		lhsStr, rhsStr, ok := splitAwkBinaryOp(s, op)
		if !ok {
			continue
		}
		lhs, lOK := parseAwkExpr(lhsStr)
		if !lOK {
			return nil, false
		}
		rhsStr = strings.TrimSpace(rhsStr)
		if !strings.HasPrefix(rhsStr, "/") || !strings.HasSuffix(rhsStr, "/") || len(rhsStr) < 2 || findAwkRegexEnd(rhsStr) != len(rhsStr)-1 {
			return nil, false
		}
		re, err := regexp.Compile(rhsStr[1 : len(rhsStr)-1])
		if err != nil {
			return nil, false
		}
		return awkRegexPred{target: &lhs, re: re, negate: op == "!~"}, true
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
		return parseAwkVarStmt(s)
	}
}

func isValidAwkVarName(s string) bool {
	if s == "" || !isAwkIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isAwkIdentChar(s[i]) {
			return false
		}
	}
	switch s {
	case "if", "else", "for", "while", "do", "in", "delete", "break", "continue",
		"return", "function", "getline", "print", "printf", "next", "exit",
		"BEGIN", "END", "NR", "FNR", "NF":
		return false
	default:
		return true
	}
}

// parseAwkVarStmt parses `c++`, `++c`, `c--`, `--c`, `c = expr`, `c += expr`, etc.
func parseAwkVarStmt(s string) (awkStmt, bool) {
	switch {
	case strings.HasSuffix(s, "++"):
		name := strings.TrimSpace(s[:len(s)-2])
		if isValidAwkVarName(name) {
			return awkStmt{kind: awkStmtIncDec, varName: name, delta: 1}, true
		}
	case strings.HasPrefix(s, "++"):
		name := strings.TrimSpace(s[2:])
		if isValidAwkVarName(name) {
			return awkStmt{kind: awkStmtIncDec, varName: name, delta: 1}, true
		}
	case strings.HasSuffix(s, "--"):
		name := strings.TrimSpace(s[:len(s)-2])
		if isValidAwkVarName(name) {
			return awkStmt{kind: awkStmtIncDec, varName: name, delta: -1}, true
		}
	case strings.HasPrefix(s, "--"):
		name := strings.TrimSpace(s[2:])
		if isValidAwkVarName(name) {
			return awkStmt{kind: awkStmtIncDec, varName: name, delta: -1}, true
		}
	default:
	}
	for _, op := range []string{"+=", "-=", "*=", "/=", "="} {
		lhsStr, rhsStr, ok := splitAwkBinaryOp(s, op)
		if !ok {
			continue
		}
		name := strings.TrimSpace(lhsStr)
		if !isValidAwkVarName(name) {
			return awkStmt{}, false
		}
		rhs, rOK := parseAwkExpr(rhsStr)
		if !rOK {
			return awkStmt{}, false
		}
		return awkStmt{kind: awkStmtAssignVar, varName: name, assignOp: op, rhs: rhs}, true
	}
	return awkStmt{}, false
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
	case strings.HasPrefix(pat, "/") && strings.HasSuffix(pat, "/") && len(pat) >= 2 && findAwkRegexEnd(pat) == len(pat)-1:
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

// parseAwkExpr parses an awk expression made of strings, numbers, fields,
// variables, int() and length(), with awk's precedence: concatenation binds
// looser than + and -, which bind looser than *, / and %, and then unary
// signs, so `s%60 "s"` is (s%60)"s". Anything else, such as an assignment
// or another function, is left to the delegate.
func parseAwkExpr(s string) (awkExpr, bool) {
	p := awkParser{s: strings.TrimSpace(s)}
	e, ok := p.concat()
	return e, ok && p.pos == len(p.s)
}

// awkParser reads an expression from s, starting at pos.
type awkParser struct {
	s   string
	pos int
}

func (p *awkParser) skipSpace() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

// concat reads additive expressions side by side, up to a ')' or the end.
func (p *awkParser) concat() (awkExpr, bool) {
	var e awkExpr
	for p.skipSpace(); p.pos < len(p.s) && p.s[p.pos] != ')'; p.skipSpace() {
		t, ok := p.binary("+-", func() (awkTerm, bool) { return p.binary("*/%", p.unary) })
		if !ok {
			return awkExpr{}, false
		}
		e.terms = append(e.terms, t)
	}
	return e, len(e.terms) > 0
}

// binary reads operands joined, left to right, by any of the operators ops.
func (p *awkParser) binary(ops string, operand func() (awkTerm, bool)) (awkTerm, bool) {
	l, ok := operand()
	for ok {
		p.skipSpace()
		if p.pos+1 >= len(p.s) || !strings.ContainsRune(ops, rune(p.s[p.pos])) {
			break
		}
		op := p.s[p.pos]
		if p.s[p.pos+1] == '=' || (op == '+' || op == '-') && p.s[p.pos+1] == op {
			return awkTerm{}, false // an assignment, ++ or --
		}
		p.pos++
		var r awkTerm
		r, ok = operand()
		l = awkTerm{kind: awkTermBinOp, binOp: string(op), left: &awkExpr{terms: []awkTerm{l}}, right: &awkExpr{terms: []awkTerm{r}}}
	}
	return l, ok
}

// unary reads a primary, which a + or - may precede.
func (p *awkParser) unary() (awkTerm, bool) {
	p.skipSpace()
	if p.pos < len(p.s) && (p.s[p.pos] == '-' || p.s[p.pos] == '+') {
		op := p.s[p.pos]
		p.pos++
		t, ok := p.unary()
		zero := awkExpr{terms: []awkTerm{{kind: awkTermNum}}}
		return awkTerm{kind: awkTermBinOp, binOp: string(op), left: &zero, right: &awkExpr{terms: []awkTerm{t}}}, ok
	}
	return p.primary()
}

// primary reads a parenthesized expression, int() or length(), or a term.
func (p *awkParser) primary() (awkTerm, bool) {
	if p.pos >= len(p.s) {
		return awkTerm{}, false
	}
	kind := awkTermGroup
	open := p.pos
	if isAwkIdentStart(p.s[p.pos]) {
		end := p.pos
		for end < len(p.s) && isAwkIdentChar(p.s[end]) {
			end++
		}
		switch name := p.s[p.pos:end]; {
		case end == len(p.s) || p.s[end] != '(':
			open = -1
		case name == "int":
			kind, open = awkTermInt, end
		case name == "length":
			kind, open = awkTermLength, end
		default:
			return awkTerm{}, false
		}
	} else if p.s[p.pos] != '(' {
		open = -1
	}
	if open < 0 {
		t, next, ok := parseAwkTerm(p.s, p.pos)
		p.pos = next
		return t, ok
	}
	p.pos = open + 1
	p.skipSpace()
	if kind == awkTermLength && p.pos < len(p.s) && p.s[p.pos] == ')' {
		p.pos++
		return awkTerm{kind: awkTermLength}, true // length() is length($0)
	}
	e, ok := p.concat()
	if !ok || p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return awkTerm{}, false
	}
	p.pos++
	return awkTerm{kind: kind, left: &e}, true
}

// parseAwkTerm parses the primary term starting at s[pos], returning it and
// the position after it.
func parseAwkTerm(s string, pos int) (term awkTerm, next int, ok bool) {
	switch c := s[pos]; {
	case c == '"':
		end := findAwkQuoteEnd(s, pos)
		if end < 0 {
			return awkTerm{}, 0, false
		}
		val, ok := unquoteAwkString(s[pos : end+1])
		if !ok {
			return awkTerm{}, 0, false
		}
		return awkTerm{kind: awkTermStr, strVal: val}, end + 1, true
	case c == '$':
		return parseAwkField(s, pos+1)
	case (c >= '0' && c <= '9') || (c == '.' && pos+1 < len(s) && s[pos+1] >= '0' && s[pos+1] <= '9'):
		end := pos
		for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == '.') {
			end++
		}
		v, err := strconv.ParseFloat(s[pos:end], 64)
		if err != nil {
			return awkTerm{}, 0, false
		}
		return awkTerm{kind: awkTermNum, numVal: v}, end, true
	case isAwkIdentStart(c):
		return parseAwkIdent(s, pos)
	default:
		return awkTerm{}, 0, false
	}
}

// parseAwkField parses the field reference after a '$' at s[pos]: $N, $NF,
// or $(NF-k).
func parseAwkField(s string, pos int) (term awkTerm, next int, ok bool) {
	if pos >= len(s) {
		return awkTerm{}, 0, false
	}
	if strings.HasPrefix(s[pos:], "NF") && (pos+2 == len(s) || !isAwkIdentChar(s[pos+2])) {
		return awkTerm{kind: awkTermDollarNF}, pos + 2, true
	}
	if s[pos] == '(' {
		closeIdx := strings.IndexByte(s[pos:], ')')
		if closeIdx < 0 {
			return awkTerm{}, 0, false
		}
		inner := strings.ReplaceAll(s[pos+1:pos+closeIdx], " ", "")
		rest, ok := strings.CutPrefix(inner, "NF-")
		if !ok {
			return awkTerm{}, 0, false
		}
		off, err := strconv.Atoi(rest)
		if err != nil {
			return awkTerm{}, 0, false
		}
		return awkTerm{kind: awkTermDollarNF, nfOffset: -off}, pos + closeIdx + 1, true
	}
	end := pos
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == pos {
		return awkTerm{}, 0, false
	}
	idx, err := strconv.Atoi(s[pos:end])
	if err != nil {
		return awkTerm{}, 0, false
	}
	return awkTerm{kind: awkTermField, fieldIdx: idx}, end, true
}

// parseAwkIdent parses a built-in variable (NR, FNR, NF) or user variable at
// s[pos]. A function call is unsupported and left to the delegate.
func parseAwkIdent(s string, pos int) (term awkTerm, next int, ok bool) {
	end := pos
	for end < len(s) && isAwkIdentChar(s[end]) {
		end++
	}
	switch ident := s[pos:end]; ident {
	case "NR":
		return awkTerm{kind: awkTermNR}, end, true
	case "FNR":
		return awkTerm{kind: awkTermFNR}, end, true
	case "NF":
		return awkTerm{kind: awkTermNF}, end, true
	case "length":
		// POSIX lets length stand alone for length($0).
		if end < len(s) && s[end] == '(' {
			return awkTerm{}, 0, false
		}
		return awkTerm{kind: awkTermLength}, end, true
	default:
		if end < len(s) && s[end] == '(' {
			return awkTerm{}, 0, false
		}
		return awkTerm{kind: awkTermVar, strVal: ident}, end, true
	}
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

// findAwkRegexEnd returns the index of the slash closing the /regex/ that
// starts s, or -1.
func findAwkRegexEnd(s string) int {
	for i := 1; i < len(s); i++ {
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
			if isAwkRegexStart(s, i) {
				inRegex = true
			}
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
			if isAwkRegexStart(s, i) {
				inRegex = true
			}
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
		default:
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
		default:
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
			fmt.Fprintf(&out, spec, int64(awkNumber(val)))
		case 'f', 'F', 'e', 'E', 'g', 'G':
			fmt.Fprintf(&out, spec, awkNumber(val))
		case 'c':
			if val != "" {
				out.WriteByte(val[0])
			}
		default:
			out.WriteString(val)
		}
		i = j
	}
	return out.String()
}

// awkNumber converts s as awk printf does: text that is not a number is 0,
// and a number too large for a float64 is infinite.
func awkNumber(s string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	return v
}
