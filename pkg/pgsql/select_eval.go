package pgsql

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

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
	// Casts at paren depth 0 change nothing here but the type a client sees.
	var cast string
	depth := 0
	for k := 0; k < len(expr); k++ {
		switch expr[k].text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		default:
		}
		if depth > 0 || expr[k].text != "::" || k+1 == len(expr) {
			continue
		}
		end := k + 2
		cast = expr[k+1].text
		// Schema-qualified type name, e.g. ::pg_catalog.regclass.
		if end+1 < len(expr) && expr[end].text == "." && (expr[end+1].kind == tokWord || expr[end+1].kind == tokIdent) {
			cast = expr[end+1].text
			end += 2
		}
		// Multi-word SQL type names like "character varying", "double precision", "timestamp with time zone".
		typeWords := []string{"varying", "precision", "with", "without", "time", "zone"}
		for end < len(expr) && expr[end].kind == tokWord && slices.Contains(typeWords, expr[end].text) {
			end++
		}
		if end < len(expr) && expr[end].text == "(" {
			for end < len(expr) && expr[end].text != ")" {
				end++
			}
			end++
		}
		// Array suffix [].
		for end+1 < len(expr) && expr[end].text == "[" && expr[end+1].text == "]" {
			end += 2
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
	if expr[0].text == "(" && matching(expr, 0) == len(expr)-1 {
		return s.eval(expr[1:len(expr)-1], src, row)
	}
	if expr[0].kind == tokWord && expr[0].text == "case" && matchingCase(expr, 0) == len(expr)-1 {
		return s.evalCase(expr[1:len(expr)-1], src, row)
	}
	if hasTopBoolOp(expr) {
		ok, err := s.evalBool(expr, src, row)
		if err != nil {
			return value{}, err
		}
		return value{v: new(boolText(ok)), name: "?column?", oid: oidBool}, nil
	}
	if parts := splitTop(expr, "||"); len(parts) > 1 {
		return s.evalConcat(parts, src, row)
	}
	if v, handled, err := s.evalArith(expr, src, row); handled {
		return v, err
	}
	t := expr[0]
	if len(expr) == 1 {
		return s.evalSingle(t, src, row)
	}
	if (t.text == "-" || t.text == "+") && t.kind == tokPunct {
		return s.evalUnarySign(t.text, expr[1:], src, row)
	}
	if t.kind == tokWord && t.text == "cast" && len(expr) >= 5 && expr[1].text == "(" && matching(expr, 1) == len(expr)-1 {
		if v, handled, err := s.evalCast(expr[2:len(expr)-1], src, row); handled {
			return v, err
		}
	}
	if len(expr) == 3 && expr[1].text == "." && src != nil { // table.column
		return s.qualifiedWord(expr[0].text, expr[2], src, row)
	}
	return s.evalCallExpr(expr, src, row)
}

func matchingCase(expr []token, start int) int {
	depth := 0
	for k := start; k < len(expr); k++ {
		if expr[k].kind != tokWord {
			continue
		}
		switch expr[k].text {
		case "case":
			depth++
		case "end":
			depth--
			if depth == 0 {
				return k
			}
		default:
		}
	}
	return len(expr)
}

func (s *session) evalCase(inner []token, src *table, row []*string) (value, *pgError) {
	// Split inner into optional base expr, WHEN/THEN pairs, and optional ELSE.
	type branch struct {
		when []token
		then []token
	}
	var baseExpr, elseExpr []token
	var branches []branch
	depth, caseDepth := 0, 0
	state := "base" // base, when, then, else
	segStart := 0
	var curWhen []token
	flush := func(end int) {
		seg := inner[segStart:end]
		switch state {
		case "base":
			baseExpr = seg
		case "when":
			curWhen = seg
		case "then":
			branches = append(branches, branch{when: curWhen, then: seg})
		case "else":
			elseExpr = seg
		default:
		}
	}
	for k, tok := range inner {
		switch {
		case tok.text == "(":
			depth++
		case tok.text == ")":
			if depth > 0 {
				depth--
			}
		case tok.kind == tokWord && tok.text == "case":
			caseDepth++
		case tok.kind == tokWord && tok.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth == 0 && caseDepth == 0 && tok.kind == tokWord && (tok.text == "when" || tok.text == "then" || tok.text == "else"):
			flush(k)
			state = tok.text
			segStart = k + 1
		default:
		}
	}
	flush(len(inner))

	var baseVal value
	hasBase := len(baseExpr) > 0
	if hasBase {
		var err *pgError
		if baseVal, err = s.eval(baseExpr, src, row); err != nil {
			return value{}, err
		}
	}
	for _, br := range branches {
		var matched bool
		if hasBase {
			wv, err := s.eval(br.when, src, row)
			if err != nil {
				return value{}, err
			}
			matched = baseVal.v != nil && wv.v != nil && compareValues(*baseVal.v, baseVal.oid, *wv.v, wv.oid) == 0
		} else {
			var err *pgError
			if matched, err = s.evalBool(br.when, src, row); err != nil {
				return value{}, err
			}
		}
		if matched {
			v, err := s.eval(br.then, src, row)
			if err != nil {
				return value{}, err
			}
			v.name = "case"
			return v, nil
		}
	}
	if len(elseExpr) > 0 {
		v, err := s.eval(elseExpr, src, row)
		if err != nil {
			return value{}, err
		}
		v.name = "case"
		return v, nil
	}
	return value{name: "case", oid: oidText}, nil
}

func (s *session) evalArith(expr []token, src *table, row []*string) (value, bool, *pgError) {
	// Scan right-to-left for lowest precedence (+, -), then (*, /), skipping
	// unary signs and tokens inside parens or CASE...END.
	for _, ops := range [][]string{{"+", "-"}, {"*", "/"}} {
		idx := findArithOp(expr, ops)
		if idx < 0 {
			continue
		}
		lv, err := s.eval(expr[:idx], src, row)
		if err != nil {
			return value{}, true, err
		}
		rv, err := s.eval(expr[idx+1:], src, row)
		if err != nil {
			return value{}, true, err
		}
		val, err := applyArith(expr[idx].text, lv, rv)
		return val, true, err
	}
	return value{}, false, nil
}

func findArithOp(expr []token, ops []string) int {
	depth, caseDepth := 0, 0
	for k := len(expr) - 1; k >= 1; k-- {
		tok := expr[k]
		switch {
		case tok.text == ")":
			depth++
		case tok.text == "(":
			if depth > 0 {
				depth--
			}
		case tok.kind == tokWord && tok.text == "end":
			caseDepth++
		case tok.kind == tokWord && tok.text == "case":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0 || tok.kind != tokPunct:
		case !slices.Contains(ops, tok.text):
		case expr[k-1].kind == tokPunct && expr[k-1].text != ")":
			// unary sign after an operator
		default:
			return k
		}
	}
	return -1
}

func applyArith(op string, lv, rv value) (value, *pgError) {
	if lv.v == nil || rv.v == nil {
		return value{name: "?column?", oid: oidInt4}, nil
	}
	li, lIntErr := strconv.ParseInt(*lv.v, 10, 64)
	ri, rIntErr := strconv.ParseInt(*rv.v, 10, 64)
	if lIntErr == nil && rIntErr == nil {
		if op == "/" && ri == 0 {
			return value{}, sqlErr("22012", "division by zero")
		}
		var out int64
		switch op {
		case "+":
			out = li + ri
		case "-":
			out = li - ri
		case "*":
			out = li * ri
		case "/":
			out = li / ri
		default:
		}
		oid := uint32(oidInt4)
		if lv.oid == oidInt8 || rv.oid == oidInt8 {
			oid = oidInt8
		}
		return value{v: new(strconv.FormatInt(out, 10)), name: "?column?", oid: oid}, nil
	}
	lf, lErr := strconv.ParseFloat(*lv.v, 64)
	rf, rErr := strconv.ParseFloat(*rv.v, 64)
	if lErr != nil || rErr != nil {
		return value{}, sqlErr("22P02", "invalid input syntax for type numeric")
	}
	if op == "/" && rf == 0 {
		return value{}, sqlErr("22012", "division by zero")
	}
	var out float64
	switch op {
	case "+":
		out = lf + rf
	case "-":
		out = lf - rf
	case "*":
		out = lf * rf
	case "/":
		out = lf / rf
	default:
	}
	return value{v: new(strconv.FormatFloat(out, 'f', -1, 64)), name: "?column?", oid: 1700}, nil
}

func (s *session) evalConcat(parts [][]token, src *table, row []*string) (value, *pgError) {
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

func (s *session) evalSingle(t token, src *table, row []*string) (value, *pgError) {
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

func (s *session) evalUnarySign(op string, rest []token, src *table, row []*string) (value, *pgError) {
	v, err := s.eval(rest, src, row)
	if err != nil {
		return value{}, err
	}
	if v.v != nil && op == "-" {
		if after, ok := strings.CutPrefix(*v.v, "-"); ok {
			v.v = new(after)
		} else {
			v.v = new("-" + *v.v)
		}
	}
	return v, nil
}

func (s *session) evalCast(inner []token, src *table, row []*string) (value, bool, *pgError) {
	depth := 0
	for k, tok := range slices.Backward(inner) {
		switch tok.text {
		case ")":
			depth++
		case "(":
			depth--
		default:
		}
		if depth == 0 && tok.kind == tokWord && tok.text == "as" && k+1 < len(inner) {
			v, err := s.eval(inner[:k], src, row)
			if err != nil {
				return value{}, true, err
			}
			v.oid = typeOID(inner[k+1].text)
			return v, true, nil
		}
	}
	return value{}, false, nil
}

func (s *session) evalCallExpr(expr []token, src *table, row []*string) (value, *pgError) {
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

// hasTopBoolOp reports whether expr contains a top-level boolean or comparison operator.
func hasTopBoolOp(expr []token) bool {
	if len(expr) > 1 && expr[0].kind == tokWord && expr[0].text == "not" {
		return true
	}
	depth, caseDepth := 0, 0
	for _, t := range expr {
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			if depth > 0 {
				depth--
			}
		case t.kind == tokWord && t.text == "case":
			caseDepth++
		case t.kind == tokWord && t.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0:
		case t.kind == tokPunct && slices.Contains([]string{"=", "<>", "!=", "<", "<=", ">", ">=", "~", "!~", "~*", "!~*"}, t.text):
			return true
		case t.kind == tokWord && slices.Contains([]string{"and", "or", "is", "in", "like", "ilike"}, t.text):
			return true
		default:
		}
	}
	return false
}

// evalBool evaluates a SQL boolean expression (WHERE clause or predicate).
func (s *session) evalBool(expr []token, src *table, row []*string) (bool, *pgError) {
	for len(expr) >= 2 && expr[0].text == "(" && matching(expr, 0) == len(expr)-1 {
		expr = expr[1 : len(expr)-1]
	}
	if len(expr) == 0 {
		return false, sqlErr("42601", "syntax error at end of input")
	}
	if parts := splitTopWord(expr, "or"); len(parts) > 1 {
		return s.evalBoolList(parts, false, src, row)
	}
	if parts := splitTopWord(expr, "and"); len(parts) > 1 {
		return s.evalBoolList(parts, true, src, row)
	}
	if expr[0].kind == tokWord && expr[0].text == "not" && len(expr) > 1 {
		ok, err := s.evalBool(expr[1:], src, row)
		return !ok, err
	}
	if ok, handled, err := s.evalIsPredicate(expr, src, row); handled {
		return ok, err
	}
	if ok, handled, err := s.evalBinaryPred(expr, src, row); handled {
		return ok, err
	}
	v, err := s.eval(expr, src, row)
	if err != nil {
		return false, err
	}
	return isTruthy(v.v), nil
}

func (s *session) evalBoolList(parts [][]token, requireAll bool, src *table, row []*string) (bool, *pgError) {
	for _, p := range parts {
		ok, err := s.evalBool(p, src, row)
		if err != nil {
			return false, err
		}
		if requireAll && !ok {
			return false, nil
		}
		if !requireAll && ok {
			return true, nil
		}
	}
	return requireAll, nil
}

func (s *session) evalIsPredicate(expr []token, src *table, row []*string) (ok, handled bool, err *pgError) {
	n := len(expr)
	if n < 3 {
		return false, false, nil
	}
	neg, kwIdx := false, n-2
	if n >= 4 && expr[n-2].kind == tokWord && expr[n-2].text == "not" && expr[n-3].kind == tokWord && expr[n-3].text == "is" {
		neg, kwIdx = true, n-3
	}
	if expr[kwIdx].kind != tokWord || expr[kwIdx].text != "is" || expr[n-1].kind != tokWord {
		return false, false, nil
	}
	v, evalErr := s.eval(expr[:kwIdx], src, row)
	if evalErr != nil {
		return false, true, evalErr
	}
	var match bool
	switch expr[n-1].text {
	case "null":
		match = v.v == nil
	case "true":
		match = isTruthy(v.v)
	case "false":
		match = v.v != nil && !isTruthy(v.v)
	default:
		return false, true, syntaxErr(expr[n-1])
	}
	if neg {
		return !match, true, nil
	}
	return match, true, nil
}

func (s *session) evalBinaryPred(expr []token, src *table, row []*string) (ok, handled bool, err *pgError) {
	depth, caseDepth := 0, 0
	for k, tok := range expr {
		switch {
		case tok.text == "(":
			depth++
			continue
		case tok.text == ")":
			if depth > 0 {
				depth--
			}
			continue
		case tok.kind == tokWord && tok.text == "case":
			caseDepth++
			continue
		case tok.kind == tokWord && tok.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
			continue
		case depth > 0 || caseDepth > 0:
			continue
		default:
		}
		if tok.kind == tokWord && tok.text == "not" && k+1 < len(expr) && expr[k+1].kind == tokWord {
			switch expr[k+1].text {
			case "in":
				res, predErr := s.evalIn(expr[:k], expr[k+2:], true, src, row)
				return res, true, predErr
			case "like":
				res, predErr := s.evalLike(expr[:k], expr[k+2:], false, true, src, row)
				return res, true, predErr
			case "ilike":
				res, predErr := s.evalLike(expr[:k], expr[k+2:], true, true, src, row)
				return res, true, predErr
			default:
			}
		}
		if tok.kind == tokWord {
			switch tok.text {
			case "in":
				res, predErr := s.evalIn(expr[:k], expr[k+1:], false, src, row)
				return res, true, predErr
			case "like":
				res, predErr := s.evalLike(expr[:k], expr[k+1:], false, false, src, row)
				return res, true, predErr
			case "ilike":
				res, predErr := s.evalLike(expr[:k], expr[k+1:], true, false, src, row)
				return res, true, predErr
			default:
			}
		}
		if tok.kind == tokPunct {
			switch tok.text {
			case "=", "<>", "!=", "<", "<=", ">", ">=":
				res, predErr := s.evalCompare(tok.text, expr[:k], expr[k+1:], src, row)
				return res, true, predErr
			case "~", "!~", "~*", "!~*":
				res, predErr := s.evalRegex(tok.text, expr[:k], expr[k+1:], src, row)
				return res, true, predErr
			default:
			}
		}
	}
	return false, false, nil
}

func (s *session) evalCompare(op string, lhsExpr, rhsExpr []token, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	c := compareValues(*lhs.v, lhs.oid, *rhs.v, rhs.oid)
	switch op {
	case "=":
		return c == 0, nil
	case "<>", "!=":
		return c != 0, nil
	case "<":
		return c < 0, nil
	case "<=":
		return c <= 0, nil
	case ">":
		return c > 0, nil
	case ">=":
		return c >= 0, nil
	default:
		return false, nil
	}
}

func (s *session) evalRegex(op string, lhsExpr, rhsExpr []token, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	pat := *rhs.v
	if op == "~*" || op == "!~*" {
		pat = "(?i)" + pat
	}
	re, reErr := regexp.Compile(pat)
	if reErr != nil {
		return false, sqlErr("2201B", "invalid regular expression: "+reErr.Error())
	}
	matched := re.MatchString(*lhs.v)
	if op == "!~" || op == "!~*" {
		return !matched, nil
	}
	return matched, nil
}

func (s *session) evalIn(lhsExpr, rhsExpr []token, negate bool, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if len(rhsExpr) == 0 {
		return false, sqlErr("42601", "syntax error at end of input")
	}
	if len(rhsExpr) < 2 || rhsExpr[0].text != "(" {
		return false, syntaxErr(rhsExpr[0])
	}
	if lhs.v == nil {
		return false, nil
	}
	matched, sawNull := false, false
	for _, item := range splitTop(rhsExpr[1:], ",") {
		if len(item) == 0 {
			continue
		}
		v, err := s.eval(item, src, row)
		if err != nil {
			return false, err
		}
		if v.v == nil {
			sawNull = true
			continue
		}
		if compareValues(*lhs.v, lhs.oid, *v.v, v.oid) == 0 {
			matched = true
		}
	}
	if negate {
		return !matched && !sawNull, nil
	}
	return matched, nil
}

func (s *session) evalLike(lhsExpr, rhsExpr []token, foldCase, negate bool, src *table, row []*string) (bool, *pgError) {
	lhs, err := s.eval(lhsExpr, src, row)
	if err != nil {
		return false, err
	}
	rhs, err := s.eval(rhsExpr, src, row)
	if err != nil {
		return false, err
	}
	if lhs.v == nil || rhs.v == nil {
		return false, nil
	}
	matched := matchLike(*lhs.v, *rhs.v, foldCase)
	if negate {
		return !matched, nil
	}
	return matched, nil
}

func matchLike(s, pat string, foldCase bool) bool {
	var b strings.Builder
	b.WriteString("(?s")
	if foldCase {
		b.WriteByte('i')
	}
	b.WriteString(")^")
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			if i+1 < len(pat) {
				i++
				b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
			}
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

func splitTopWord(toks []token, kw string) [][]token {
	var out [][]token
	depth, caseDepth, start := 0, 0, 0
	between := false
	for k, t := range toks {
		switch {
		case t.text == "(":
			depth++
		case t.text == ")":
			if depth > 0 {
				depth--
			}
		case t.kind == tokWord && t.text == "case":
			caseDepth++
		case t.kind == tokWord && t.text == "end":
			if caseDepth > 0 {
				caseDepth--
			}
		case depth > 0 || caseDepth > 0 || t.kind != tokWord:
		case kw == "and" && t.text == "between":
			between = true
		case kw == "and" && between && t.text == "and":
			between = false
		case t.text == kw:
			out = append(out, toks[start:k])
			start = k + 1
		default:
		}
	}
	return append(out, toks[start:])
}

func isTruthy(v *string) bool {
	if v == nil {
		return false
	}
	switch strings.ToLower(*v) {
	case "t", "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

func isNumericOID(oid uint32) bool {
	return oid == oidInt4 || oid == oidInt8 || oid == oidOID || oid == oidFloat8 || oid == 1700
}

func compareValues(a string, aOID uint32, b string, bOID uint32) int {
	if isNumericOID(aOID) || isNumericOID(bOID) {
		af, aErr := strconv.ParseFloat(a, 64)
		bf, bErr := strconv.ParseFloat(b, 64)
		if aErr == nil && bErr == nil {
			return cmp.Compare(af, bf)
		}
	}
	if aOID == oidBool || bOID == oidBool {
		ab, bb := isTruthy(&a), isTruthy(&b)
		if ab == bb {
			return 0
		}
		if !ab {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// qualifiedWord resolves alias.column against src, preferring columns tagged
// with alias when a JOIN combined multiple tables.
func (s *session) qualifiedWord(alias string, t token, src *table, row []*string) (value, *pgError) {
	if src != nil {
		for c, col := range src.cols {
			if col.table == alias && col.name == t.text {
				v := value{name: col.name, oid: col.oid}
				if c < len(row) {
					v.v = row[c]
				}
				return v, nil
			}
		}
	}
	return s.word(t, src, row)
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
