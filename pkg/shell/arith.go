package shell

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var (
	errDivZero    = errors.New("division by 0")
	errBadArith   = errors.New("arithmetic syntax error")
	errExponent   = errors.New("exponent less than 0")
	errArithDepth = errors.New("expression recursion level exceeded")
	errConversion = errors.New("variable conversion error") // as FreeBSD's shell has it,
	errNotSet     = errors.New("variable not set")          // and this
)

// An arithError is an error in arithmetic, worded as the shell does.
type arithError struct{ error }

func (e *arithError) Unwrap() error { return e.error }

// A zeroDivisionError is a division by y, which is 0.
type zeroDivisionError struct{ y syntax.ArithmExpr }

func (*zeroDivisionError) Error() string { return errDivZero.Error() }

func (*zeroDivisionError) Unwrap() error { return errDivZero }

// arith evaluates an arithmetic expression to a 64-bit signed integer.
func (s *Shell) arith(ctx context.Context, expr syntax.ArithmExpr) (int64, error) {
	return s.arithSource(ctx, expr, arithText(expr), -1)
}

// arithBetween is arith for an expression in parentheses, from left, skip
// characters of which open it, to right. Errors quote it as written.
func (s *Shell) arithBetween(ctx context.Context, expr syntax.ArithmExpr, left, right syntax.Pos, skip int) (int64, error) {
	raw, at := s.written(expr, left, right, skip)
	return s.arithSource(ctx, expr, raw, at)
}

// written returns expr as the script has it, blanks and all, and the offset
// it is at, or what it can make of it and -1.
func (s *Shell) written(expr syntax.ArithmExpr, left, right syntax.Pos, skip int) (text string, at int) {
	text = arithText(expr)
	from, to := int(left.Offset())+skip, int(right.Offset())
	if from > to || to > len(s.text) {
		return text, -1
	}
	// A function may come from a script other than the one running.
	bare := func(t string) string { return strings.Join(strings.Fields(t), "") }
	if raw := s.text[from:to]; bare(raw) == bare(text) {
		return raw, from
	}
	return text, -1
}

// evaluate evaluates raw, the text of an expression.
func (s *Shell) evaluate(ctx context.Context, raw string) (int64, error) {
	return s.arithValue(ctx, raw, 0)
}

func (s *Shell) arithSource(ctx context.Context, expr syntax.ArithmExpr, raw string, at int) (int64, error) {
	if expands(expr) { // into text, which is what gets evaluated: $a*3 is 1+2*3 if a is 1+2
		return s.expandArith(ctx, strings.ReplaceAll(raw, `"`, ""))
	}
	val, err := s.arithDepth(ctx, expr, 0)
	if err == nil {
		return val, nil
	}
	return 0, s.arithError(err, raw, at)
}

// arithError words err, which the expression raw leads to. It is at the
// offset at in its script, if that is not negative.
func (s *Shell) arithError(err error, raw string, at int) error {
	if _, done := errors.AsType[*arithError](err); done {
		return err
	}
	if _, fatal := errors.AsType[*fatalError](err); fatal {
		return err
	}
	shown := strings.TrimLeft(raw, " \t\n")
	fault := func(format string, args ...any) error { return &arithError{fmt.Errorf(format, args...)} }
	if div, ok := errors.AsType[*zeroDivisionError](err); ok {
		token := arithText(div.y)
		if off := int(div.y.Pos().Offset()) - at; at >= 0 && off > 0 && off < len(raw) {
			token = raw[off:]
		}
		switch {
		case s.Dialect == DialectBash:
			return fault("%s: %w (error token is \"%s\")", shown, err, token)
		case s.Dialect == DialectKsh:
			return fault("%s: divide by zero", raw)
		case s.Dialect == DialectBusyBox:
			return fault("divide by zero")
		case s.almquist():
			return fault("arithmetic expression: division by zero: \"%s\"", raw)
		default:
			return fault("%w", err)
		}
	}
	if errors.Is(err, errConversion) || errors.Is(err, errNotSet) {
		return fault("arithmetic expression: %w: \"%s\"", err, raw)
	}
	if !errors.Is(err, errBadArith) {
		switch {
		case s.Dialect == DialectBash && errors.Is(err, errExponent):
			return fault("%s: %w (error token is \"%s\")", shown, err, shown[strings.LastIndexAny(shown, "-*")+1:])
		default:
			return &arithError{err}
		}
	}
	switch {
	case s.Dialect == DialectAsh:
		shown = strings.ReplaceAll(shown, "**", "* *")
	case s.almquist():
		shown = almquistSigns(shown)
	default:
	}
	what, token, upTo := arithProblem(shown)
	switch {
	case s.Dialect == DialectBash:
		shown = shown[:upTo]
		if !s.Bash.atLeast(5, 3) {
			what = strings.TrimPrefix(what, "arithmetic ")
		}
		return fault("%s: %s (error token is \"%s\")", shown, what, token)
	case s.Dialect == DialectBusyBox:
		return fault("arithmetic syntax error")
	case s.almquist():
		wanted := map[string]string{badOperand: "primary", badColon: "':'", badParen: "')'"}[what]
		if found := strings.Contains(raw, "++"); s.Dialect == DialectAsh && found && !postfix.MatchString(raw) {
			wanted = "primary"
		} else if wanted == "" || found && s.Dialect == DialectAsh {
			wanted = "EOF"
		}
		if s.netbsd && wanted == "EOF" {
			wanted = "end of expression"
		}
		return fault("arithmetic expression: expecting %s: \"%s\"", wanted, raw)
	case what == badOperand && strings.Trim(token, " \t\n+-*/%<>=&|^!~?:(,") == "" && strings.TrimSpace(token) != strings.TrimSpace(shown):
		return fault("%s: more tokens expected", raw)
	case what == badAssignment && s.ksh93:
		return fault("%s: assignment requires lvalue", raw)
	case what == badColon && s.ksh93:
		return fault("%s: ':' expected for '?' operator", raw)
	default:
		return fault("%s: arithmetic syntax error", raw)
	}
}

// What bash calls the mistakes in expressions, by what it comes upon.
const (
	badOperand    = "arithmetic syntax error: operand expected"
	badOperator   = "arithmetic syntax error: invalid arithmetic operator"
	badExpression = "arithmetic syntax error in expression"
	badNumber     = "value too great for base"
	badColon      = "`:' expected for conditional expression"
	badParen      = "missing `)'"
	badAssignment = "attempted assignment to non-variable"
)

// arithProblem finds the first mistake in expr as bash's evaluator would: it
// returns what it is, the rest of the expression from there and how much of
// the expression was still whole.
func arithProblem(expr string) (what, rest string, upTo int) {
	operand, variable := true, false // wanted next; came last
	last := 0                        // where the last token starts
	var open []byte
	i := 0
	for {
		for i < len(expr) && strings.IndexByte(" \t\n", expr[i]) >= 0 {
			i++
		}
		if i >= len(expr) {
			break
		}
		c := expr[i]
		start := i
		switch {
		case operand && strings.IndexByte("+-!~", c) >= 0:
			i++
		case operand && c == '(':
			open = append(open, c)
			i++
		case operand && (isDigit(c) || isLetter(c)):
			for i < len(expr) && (isDigit(expr[i]) || isLetter(expr[i]) || isDigit(c) && strings.IndexByte("#@", expr[i]) >= 0) {
				i++
			}
			variable = !isDigit(c)
			if !variable {
				if _, err := parseShellInt(expr[start:i]); err != nil {
					return badNumber, expr[start:i], i
				}
			} else if i < len(expr) && expr[i] == '[' {
				if end := strings.IndexByte(expr[i:], ']'); end > 0 {
					i += end + 1
				}
			}
			operand = false
		case operand:
			return badOperand, expr[i:], len(expr)
		case c == ')' && len(open) > 0 && open[len(open)-1] == '(':
			open = open[:len(open)-1]
			variable = false
			i++
		case strings.HasPrefix(expr[i:], "++") || strings.HasPrefix(expr[i:], "--"):
			i += 2
		case c == ':' && len(open) > 0 && open[len(open)-1] == '?':
			open = open[:len(open)-1]
			operand = true
			i++
		case strings.IndexByte("+-*/%<>=&|^!?,", c) >= 0:
			for _, op := range []string{
				"<<=", ">>=", "**", "&&", "||", "==", "!=", "<=", ">=", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", expr[i : i+1],
			} {
				if strings.HasPrefix(expr[i:], op) {
					i += len(op)
					if strings.HasSuffix(op, "=") && !slices.Contains([]string{"==", "!=", "<=", ">="}, op) && !variable {
						return badAssignment, expr[start:], len(expr)
					}
					break
				}
			}
			if c == '?' {
				open = append(open, c)
			}
			operand = true
		case isDigit(c) || isLetter(c):
			return badExpression, expr[i:], len(expr)
		default:
			return badOperator, expr[i:], len(expr)
		}
		last = start
	}
	switch {
	case operand:
		return badOperand, expr[last:], len(expr)
	case len(open) > 0 && open[len(open)-1] == '?':
		return badColon, expr[last:], len(expr)
	case len(open) > 0:
		return badParen, expr[last:], len(expr)
	default:
		return badExpression, expr[last:], len(expr)
	}
}

// arithText renders an expression as source does other nodes.
func arithText(expr syntax.ArithmExpr) string {
	return strings.TrimSuffix(strings.TrimPrefix(source(&syntax.ArithmCmd{X: expr}), "(("), "))")
}

// expands reports whether expr has parameters or commands to expand.
func expands(expr syntax.ArithmExpr) bool {
	found := false
	if expr == nil {
		return false
	}
	syntax.Walk(expr, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.ParamExp:
			found = found || n.Dollar.IsValid()
		case *syntax.CmdSubst, *syntax.ArithmExp:
			found = true
		default:
		}
		return !found
	})
	return found
}

// postfix matches an expression whose first ++ follows an operand.
var postfix = regexp.MustCompile(`^[^+]*(\+[^+]+)*[\w)]\s*\+\+`)

// almquistSigns separates the signs in expr, which has no ++, -- or **.
func almquistSigns(expr string) string {
	r := strings.NewReplacer("++", "+ +", "--", "- -", "**", "* *")
	return r.Replace(r.Replace(expr)) // twice for three in a row
}

// expandArith expands raw as in double quotes and evaluates what comes of it.
// It is for expressions that the parser cannot make sense of beforehand.
func (s *Shell) expandArith(ctx context.Context, raw string) (int64, error) {
	text := raw
	if strings.ContainsAny(raw, "$`") {
		word, err := syntax.NewParser().Document(strings.NewReader(raw))
		if err != nil {
			return 0, s.arithError(errBadArith, raw, -1)
		}
		if text, err = s.literal(ctx, &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: word.Parts}}}); err != nil {
			return 0, err
		}
	}
	if s.Dialect != DialectDash && s.Dialect != DialectAsh {
		return s.arithValue(ctx, text, 0)
	}
	signs := text
	if s.Dialect == DialectDash { // in FreeBSD's, ++ is a token of no use
		signs = almquistSigns(text)
	}
	parsed, err := syntax.NewParser().Arithmetic(strings.NewReader(signs))
	if err != nil || almquistArith(parsed) {
		return 0, s.arithError(errBadArith, text, -1)
	}
	val, err := s.arithDepth(ctx, parsed, 0)
	if err != nil {
		return 0, s.arithError(err, text, -1)
	}
	return val, nil
}

// almquistArith reports whether expr uses what dash's and FreeBSD's
// expressions do not have.
func almquistArith(expr syntax.ArithmExpr) bool {
	if expr == nil {
		return true
	}
	found := false
	syntax.Walk(&syntax.ArithmCmd{X: expr}, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.UnaryArithm:
			found = found || n.Post || n.Op == syntax.Inc || n.Op == syntax.Dec
		case *syntax.BinaryArithm:
			found = found || n.Op == syntax.Pow || n.Op == syntax.Comma
		case *syntax.CmdSubst:
			return false
		default:
		}
		return !found
	})
	return found
}

func (s *Shell) arithDepth(ctx context.Context, expr syntax.ArithmExpr, depth int) (int64, error) {
	if depth > maxDepth {
		return 0, errArithDepth
	}
	switch ex := expr.(type) {
	case nil:
		return 0, nil
	case *syntax.Word:
		if name, index, ok := arithVar(ex); ok {
			if coded, bad := strings.CutPrefix(name, badArith); bad {
				raw, _ := hex.DecodeString(coded) //nolint:errcheck // as parse encoded it
				return s.expandArith(ctx, string(raw))
			}
			val, err := s.arithLoad(ctx, name, index)
			if err != nil {
				return 0, err
			}
			if s.plainAsh() { // where it has to be a number
				n, err := parseShellInt(strings.TrimSpace(val))
				switch {
				case val == "" || err == nil && !strings.Contains(val, "#"):
					return n, nil
				case s.Dialect == DialectDash:
					return 0, &arithError{fmt.Errorf("Illegal number: %s", val)} //nolint:staticcheck // as dash says it
				default:
					return 0, errConversion
				}
			}
			return s.arithValue(ctx, val, depth+1)
		}
		if lit := ex.Lit(); lit != "" {
			if coded, bad := strings.CutPrefix(lit, badArith); bad {
				raw, _ := hex.DecodeString(coded) //nolint:errcheck // as parse encoded it
				return s.expandArith(ctx, string(raw))
			}
			if s.plainAsh() && strings.Contains(lit, "#") {
				return 0, errBadArith
			}
			if s.ksh93 && len(lit) > 1 && strings.Trim(lit, "0123456789") == "" && strings.ContainsAny(lit, "89") {
				lit = strings.TrimLeft(lit, "0") // for it is not octal then
			}
			n, err := parseShellInt(lit)
			if _, big := strconv.ParseInt(lit, 0, 64); err == nil && s.almquist() && errors.Is(big, strconv.ErrRange) {
				n = math.MaxInt64 // like strtoimax
			}
			return n, err
		}
		raw, err := s.literal(ctx, ex)
		if err != nil {
			return 0, err
		}
		return s.arithValue(ctx, raw, depth+1)
	case *syntax.ParenArithm:
		return s.arithDepth(ctx, ex.X, depth+1)
	case *syntax.UnaryArithm:
		return s.arithUnary(ctx, ex, depth+1)
	case *syntax.BinaryArithm:
		return s.arithBinary(ctx, ex, depth+1)
	default:
		s.unsupported("arith_expr", fmt.Sprintf("%T", expr))
		return 0, errBadArith
	}
}

// arithValue evaluates raw, such as the value of a variable, which may be an
// expression itself.
func (s *Shell) arithValue(ctx context.Context, raw string, depth int) (int64, error) {
	if depth > maxDepth {
		return 0, errArithDepth
	}
	text := strings.TrimSpace(raw)
	if text == "" {
		return 0, nil
	}
	if val, err := parseShellInt(text); err == nil {
		return val, nil
	}
	parsed, err := syntax.NewParser().Arithmetic(strings.NewReader(text))
	if w, ok := parsed.(*syntax.Word); err == nil && ok {
		if _, _, named := arithVar(w); !named {
			err = errBadArith
		}
	}
	if err != nil {
		return 0, s.arithError(errBadArith, raw, -1)
	}
	val, err := s.arithDepth(ctx, parsed, depth+1)
	if err != nil {
		return 0, s.arithError(err, text, 0)
	}
	return val, nil
}

// arithVar returns the variable that expr is, and the subscript if it is an
// element of an array.
func arithVar(expr syntax.ArithmExpr) (name string, index syntax.ArithmExpr, ok bool) {
	word, ok := expr.(*syntax.Word)
	if !ok {
		return "", nil, false
	}
	if lit := word.Lit(); syntax.ValidName(lit) {
		return lit, nil, true
	}
	if len(word.Parts) == 1 {
		if p, ok := word.Parts[0].(*syntax.ParamExp); ok && p.Short && p.Index != nil && p.Param != nil {
			return p.Param.Value, p.Index, true
		}
	}
	return "", nil, false
}

func (s *Shell) arithLoad(ctx context.Context, name string, index syntax.ArithmExpr) (string, error) {
	if a := s.array(name); index != nil && a != nil {
		key, err := s.key(ctx, name, a, index)
		return a.elems[key], err
	}
	if index != nil {
		if key, err := s.key(ctx, name, newArray(false), index); err != nil || key != "0" {
			return "", err
		}
	}
	val, set := s.param(name)
	if !set {
		if err := s.unbound(name); err != nil && s.Dialect != DialectDash {
			if s.Dialect == DialectAsh {
				return "", errNotSet
			}
			return "", err
		}
	}
	return val, nil
}

func (s *Shell) arithStore(ctx context.Context, name string, index syntax.ArithmExpr, val int64) error {
	text := strconv.FormatInt(val, 10)
	if s.readonly[name] {
		return &arithError{fmt.Errorf("%s: %s", name, s.readonlyWords())}
	}
	if index != nil {
		return s.assignElem(ctx, name, index, text, false)
	}
	s.setVar(name, text)
	return nil
}

// parseShellInt reads a number: decimal, 0 and octal, 0x and hexadecimal, or
// BASE#DIGITS. One too large wraps around.
func parseShellInt(raw string) (int64, error) {
	digits, base := raw, 10
	before, after, based := strings.Cut(raw, "#")
	switch {
	case based:
		n, err := strconv.Atoi(before)
		if err != nil || n < 2 || n > 64 {
			return 0, errBadArith
		}
		digits, base = after, n
	case strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X"):
		digits, base = raw[2:], 16
	case len(raw) > 1 && raw[0] == '0':
		base = 8
	default:
	}
	if based && base > 36 {
		return parseBase64ShellInt(digits, int64(base))
	}
	if digits == "" && (based || base == 16) {
		return 0, nil
	}
	if strings.ContainsAny(digits, "+-_") {
		return 0, errBadArith
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if errors.Is(err, strconv.ErrRange) {
		n = 0
		for _, c := range strings.ToLower(digits) {
			d := uint64(c - '0') //nolint:gosec // a digit or a letter
			if c >= 'a' {
				d = uint64(c-'a') + 10
			}
			n = n*uint64(base) + d
		}
		err = nil
	}
	if err != nil {
		return 0, errBadArith
	}
	return int64(n), nil //nolint:gosec // as the shells' own arithmetic wraps
}

func parseBase64ShellInt(digits string, base int64) (int64, error) {
	if digits == "" {
		return 0, errBadArith
	}
	var acc int64
	for i := range len(digits) {
		c := digits[i]
		var d int64
		switch {
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'z':
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = int64(c-'A') + 36
		case c == '@':
			d = 62
		case c == '_':
			d = 63
		default:
			return 0, errBadArith
		}
		if d >= base {
			return 0, errBadArith
		}
		acc = acc*base + d
	}
	return acc, nil
}

func (s *Shell) arithUnary(ctx context.Context, ex *syntax.UnaryArithm, depth int) (int64, error) {
	switch ex.Op {
	case syntax.Inc, syntax.Dec:
		name, index, ok := arithVar(ex.X)
		if !ok {
			return 0, errBadArith
		}
		raw, err := s.arithLoad(ctx, name, index)
		if err != nil {
			return 0, err
		}
		cur, err := s.arithValue(ctx, raw, depth+1)
		if err != nil {
			return 0, err
		}
		next := cur + 1
		if ex.Op == syntax.Dec {
			next = cur - 1
		}
		if err := s.arithStore(ctx, name, index, next); err != nil {
			return 0, err
		}
		if ex.Post {
			return cur, nil
		}
		return next, nil
	default:
	}

	val, err := s.arithDepth(ctx, ex.X, depth)
	if err != nil {
		return 0, err
	}
	switch ex.Op {
	case syntax.Plus:
		return val, nil
	case syntax.Minus:
		return -val, nil
	case syntax.Not:
		if val == 0 {
			return 1, nil
		}
		return 0, nil
	case syntax.BitNegation:
		return ^val, nil
	default:
		s.unsupported("arith_unary", ex.Op.String())
		return 0, errBadArith
	}
}

func (s *Shell) arithBinary(ctx context.Context, ex *syntax.BinaryArithm, depth int) (int64, error) {
	switch ex.Op {
	case syntax.AndArit:
		lhs, err := s.arithDepth(ctx, ex.X, depth)
		if err != nil || lhs == 0 {
			return 0, err
		}
		rhs, err := s.arithDepth(ctx, ex.Y, depth)
		if err != nil {
			return 0, err
		}
		return boolInt(rhs != 0), nil
	case syntax.OrArit:
		lhs, err := s.arithDepth(ctx, ex.X, depth)
		if err != nil {
			return 0, err
		}
		if lhs != 0 {
			return 1, nil
		}
		rhs, err := s.arithDepth(ctx, ex.Y, depth)
		if err != nil {
			return 0, err
		}
		return boolInt(rhs != 0), nil
	case syntax.TernQuest:
		branch, ok := ex.Y.(*syntax.BinaryArithm)
		if !ok || branch.Op != syntax.TernColon {
			return 0, errBadArith
		}
		cond, err := s.arithDepth(ctx, ex.X, depth)
		if err != nil {
			return 0, err
		}
		if cond != 0 {
			return s.arithDepth(ctx, branch.X, depth)
		}
		return s.arithDepth(ctx, branch.Y, depth)
	case syntax.Comma:
		if _, err := s.arithDepth(ctx, ex.X, depth); err != nil {
			return 0, err
		}
		return s.arithDepth(ctx, ex.Y, depth)
	case syntax.Assgn, syntax.AddAssgn, syntax.SubAssgn, syntax.MulAssgn,
		syntax.QuoAssgn, syntax.RemAssgn, syntax.AndAssgn, syntax.OrAssgn,
		syntax.XorAssgn, syntax.ShlAssgn, syntax.ShrAssgn, syntax.PowAssgn:
		return s.arithAssign(ctx, ex, depth)
	default:
	}

	lhs, err := s.arithDepth(ctx, ex.X, depth)
	if err != nil {
		return 0, err
	}
	rhs, err := s.arithDepth(ctx, ex.Y, depth)
	if err != nil {
		return 0, err
	}
	if rhs == 0 && (ex.Op == syntax.Quo || ex.Op == syntax.Rem) {
		return 0, &zeroDivisionError{ex.Y}
	}
	return evalArithBinOp(ex.Op, lhs, rhs, s)
}

func (s *Shell) arithAssign(ctx context.Context, ex *syntax.BinaryArithm, depth int) (int64, error) {
	name, index, ok := arithVar(ex.X)
	if !ok {
		return 0, errBadArith
	}
	rhs, err := s.arithDepth(ctx, ex.Y, depth)
	if err != nil {
		return 0, err
	}
	var res int64
	if ex.Op == syntax.Assgn {
		res = rhs
	} else {
		raw, err := s.arithLoad(ctx, name, index)
		if err != nil {
			return 0, err
		}
		cur, err := s.arithValue(ctx, raw, depth+1)
		if err != nil {
			return 0, err
		}
		op := compoundToBaseOp(ex.Op)
		if rhs == 0 && (op == syntax.Quo || op == syntax.Rem) {
			return 0, &zeroDivisionError{ex.Y}
		}
		res, err = evalArithBinOp(op, cur, rhs, s)
		if err != nil {
			return 0, err
		}
	}
	return res, s.arithStore(ctx, name, index, res)
}

func compoundToBaseOp(op syntax.BinAritOperator) syntax.BinAritOperator {
	switch op {
	case syntax.AddAssgn:
		return syntax.Add
	case syntax.SubAssgn:
		return syntax.Sub
	case syntax.MulAssgn:
		return syntax.Mul
	case syntax.QuoAssgn:
		return syntax.Quo
	case syntax.RemAssgn:
		return syntax.Rem
	case syntax.AndAssgn:
		return syntax.And
	case syntax.OrAssgn:
		return syntax.Or
	case syntax.XorAssgn:
		return syntax.Xor
	case syntax.ShlAssgn:
		return syntax.Shl
	case syntax.ShrAssgn:
		return syntax.Shr
	case syntax.PowAssgn:
		return syntax.Pow
	default:
		return op
	}
}

func evalArithBinOp(op syntax.BinAritOperator, lhs, rhs int64, sh *Shell) (int64, error) {
	switch op {
	case syntax.Add:
		return lhs + rhs, nil
	case syntax.Sub:
		return lhs - rhs, nil
	case syntax.Mul:
		return lhs * rhs, nil
	case syntax.Quo: // the caller has seen to it that rhs is not 0
		return lhs / rhs, nil
	case syntax.Rem:
		return lhs % rhs, nil
	case syntax.Pow:
		if rhs < 0 {
			return 0, errExponent
		}
		return intPow(lhs, rhs), nil
	case syntax.Shl:
		return lhs << uint(rhs&63), nil // as the hardware does
	case syntax.Shr:
		if rhs < 0 || rhs >= 64 {
			return 0, nil
		}
		return lhs >> uint(rhs), nil
	case syntax.And:
		return lhs & rhs, nil
	case syntax.Or:
		return lhs | rhs, nil
	case syntax.Xor:
		return lhs ^ rhs, nil
	case syntax.Eql:
		return boolInt(lhs == rhs), nil
	case syntax.Neq:
		return boolInt(lhs != rhs), nil
	case syntax.Lss:
		return boolInt(lhs < rhs), nil
	case syntax.Leq:
		return boolInt(lhs <= rhs), nil
	case syntax.Gtr:
		return boolInt(lhs > rhs), nil
	case syntax.Geq:
		return boolInt(lhs >= rhs), nil
	default:
		sh.unsupported("arith_op", op.String())
		return 0, errBadArith
	}
}

func intPow(base, exp int64) int64 {
	res := int64(1)
	for exp > 0 {
		if exp&1 == 1 {
			res *= base
		}
		base *= base
		exp >>= 1
	}
	return res
}

func boolInt(ok bool) int64 {
	if ok {
		return 1
	}
	return 0
}
