package shell

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var (
	errDivZero    = errors.New("division by 0")
	errBadArith   = errors.New("arithmetic syntax error")
	errArithDepth = errors.New("expression recursion level exceeded")
)

// arith evaluates an arithmetic expression to a 64-bit signed integer.
func (s *Shell) arith(ctx context.Context, expr syntax.ArithmExpr) (int64, error) {
	return s.arithDepth(ctx, expr, 0)
}

func (s *Shell) arithDepth(ctx context.Context, expr syntax.ArithmExpr, depth int) (int64, error) {
	if depth > maxDepth {
		return 0, errArithDepth
	}
	switch ex := expr.(type) {
	case nil:
		return 0, nil
	case *syntax.Word:
		return s.arithWord(ctx, ex, depth)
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

func (s *Shell) arithWord(ctx context.Context, word *syntax.Word, depth int) (int64, error) {
	raw, err := s.literal(ctx, word)
	if err != nil {
		return 0, err
	}
	return s.parseArithValue(ctx, strings.TrimSpace(raw), depth)
}

func (s *Shell) parseArithValue(ctx context.Context, raw string, depth int) (int64, error) {
	if depth > maxDepth {
		return 0, errArithDepth
	}
	if raw == "" {
		return 0, nil
	}
	if val, err := parseShellInt(raw); err == nil {
		return val, nil
	}
	if syntax.ValidName(raw) {
		val, ok := s.param(raw)
		if !ok || strings.TrimSpace(val) == "" {
			return 0, nil
		}
		return s.parseArithValue(ctx, strings.TrimSpace(val), depth+1)
	}
	// Support variables holding full arithmetic expressions (e.g. x="2+3"; echo $((x*4))).
	if parsed, err := syntax.NewParser().Arithmetic(strings.NewReader(raw)); err == nil && parsed != nil {
		if _, isWord := parsed.(*syntax.Word); !isWord {
			return s.arithDepth(ctx, parsed, depth+1)
		}
	}
	return 0, fmt.Errorf("%s: %w", raw, errBadArith)
}

func parseShellInt(raw string) (int64, error) {
	if baseStr, digits, ok := strings.Cut(raw, "#"); ok {
		base, err := strconv.Atoi(baseStr)
		if err != nil || base < 2 || base > 64 {
			return 0, errBadArith
		}
		if base <= 36 {
			return strconv.ParseInt(digits, base, 64)
		}
		return parseBase64ShellInt(digits, int64(base))
	}
	return strconv.ParseInt(raw, 0, 64)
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

func arithVarName(expr syntax.ArithmExpr) (string, bool) {
	word, ok := expr.(*syntax.Word)
	if !ok {
		return "", false
	}
	lit := word.Lit()
	if !syntax.ValidName(lit) {
		return "", false
	}
	return lit, true
}

func (s *Shell) arithUnary(ctx context.Context, ex *syntax.UnaryArithm, depth int) (int64, error) {
	switch ex.Op {
	case syntax.Inc, syntax.Dec:
		name, ok := arithVarName(ex.X)
		if !ok {
			return 0, errBadArith
		}
		cur, err := s.parseArithValue(ctx, strings.TrimSpace(s.Vars[name]), depth+1)
		if err != nil {
			return 0, err
		}
		next := cur + 1
		if ex.Op == syntax.Dec {
			next = cur - 1
		}
		s.Vars[name] = strconv.FormatInt(next, 10)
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
	return evalArithBinOp(ex.Op, lhs, rhs, s)
}

func (s *Shell) arithAssign(ctx context.Context, ex *syntax.BinaryArithm, depth int) (int64, error) {
	name, ok := arithVarName(ex.X)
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
		cur, err := s.parseArithValue(ctx, strings.TrimSpace(s.Vars[name]), depth+1)
		if err != nil {
			return 0, err
		}
		op := compoundToBaseOp(ex.Op)
		res, err = evalArithBinOp(op, cur, rhs, s)
		if err != nil {
			return 0, err
		}
	}
	s.Vars[name] = strconv.FormatInt(res, 10)
	return res, nil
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
	case syntax.Quo:
		if rhs == 0 {
			return 0, errDivZero
		}
		return lhs / rhs, nil
	case syntax.Rem:
		if rhs == 0 {
			return 0, errDivZero
		}
		return lhs % rhs, nil
	case syntax.Pow:
		if rhs < 0 {
			return 0, errors.New("exponent less than 0")
		}
		return intPow(lhs, rhs), nil
	case syntax.Shl:
		if rhs < 0 || rhs >= 64 {
			return 0, nil
		}
		return lhs << uint(rhs), nil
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
