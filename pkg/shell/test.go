package shell

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var errArgExpected = errors.New("argument expected")

// Test is test(1), also known as "[".
func Test(_ context.Context, p *Proc) int {
	args := p.Args[1:]
	cmdName := path.Base(p.Args[0])
	if cmdName == "[" {
		if len(args) == 0 || args[len(args)-1] != "]" {
			switch p.Sh.Dialect {
			case DialectBash:
				p.Warnf("[: missing `]'")
			case DialectDash:
				p.Warnf("[: missing ]")
			case DialectAsh:
				p.Warnf("[: missing ']'")
			default:
				p.Warnf("test: ] missing")
			}
			return 2
		}
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return 1
	}
	tt := &tester{p: p, args: args}
	ok, err := tt.or()
	if err == nil && tt.idx < len(args) {
		err = errors.New("too many arguments")
	}
	if err != nil {
		p.Warnf("%s: %v", cmdName, err)
		return 2
	}
	if ok {
		return 0
	}
	return 1
}

// testClause evaluates a bash/ksh [[ ... ]] conditional expression.
func (s *Shell) testClause(ctx context.Context, tc *syntax.TestClause, f fds) int {
	ok, err := s.evalTestExpr(ctx, tc.X, f)
	if err != nil {
		s.errorf(f.err, "%v", err)
		return 2
	}
	if ok {
		return 0
	}
	return 1
}

func (s *Shell) evalTestExpr(ctx context.Context, expr syntax.TestExpr, f fds) (bool, error) {
	switch ex := expr.(type) {
	case *syntax.Word:
		val, err := s.literal(ctx, ex)
		return val != "", err
	case *syntax.ParenTest:
		return s.evalTestExpr(ctx, ex.X, f)
	case *syntax.UnaryTest:
		return s.evalUnaryTest(ctx, ex, f)
	case *syntax.BinaryTest:
		return s.evalBinaryTest(ctx, ex, f)
	default:
		s.unsupported("test_expr", fmt.Sprintf("%T", expr))
		return false, errors.New("unsupported conditional expression")
	}
}

func (s *Shell) evalUnaryTest(ctx context.Context, ex *syntax.UnaryTest, f fds) (bool, error) {
	if ex.Op == syntax.TsNot {
		ok, err := s.evalTestExpr(ctx, ex.X, f)
		return !ok, err
	}
	word, ok := ex.X.(*syntax.Word)
	if !ok {
		return false, errArgExpected
	}
	arg, err := s.literal(ctx, word)
	if err != nil {
		return false, err
	}
	if ex.Op == syntax.TsVarSet {
		_, set := s.param(arg)
		return set, nil
	}
	return s.evalUnaryOp(ex.Op.String(), arg, f.out == s.Stdout)
}

func (s *Shell) evalBinaryTest(ctx context.Context, ex *syntax.BinaryTest, f fds) (bool, error) {
	switch ex.Op {
	case syntax.AndTest:
		lhs, err := s.evalTestExpr(ctx, ex.X, f)
		if err != nil || !lhs {
			return false, err
		}
		return s.evalTestExpr(ctx, ex.Y, f)
	case syntax.OrTest:
		lhs, err := s.evalTestExpr(ctx, ex.X, f)
		if err != nil || lhs {
			return lhs, err
		}
		return s.evalTestExpr(ctx, ex.Y, f)
	default:
	}

	lw, ok1 := ex.X.(*syntax.Word)
	rw, ok2 := ex.Y.(*syntax.Word)
	if !ok1 || !ok2 {
		return false, errArgExpected
	}
	lhs, err := s.literal(ctx, lw)
	if err != nil {
		return false, err
	}

	switch ex.Op {
	case syntax.TsMatch, syntax.TsMatchShort:
		pat, err := s.pattern(ctx, rw)
		if err != nil {
			return false, err
		}
		return match(pat, lhs), nil
	case syntax.TsNoMatch:
		pat, err := s.pattern(ctx, rw)
		if err != nil {
			return false, err
		}
		return !match(pat, lhs), nil
	case syntax.TsReMatch:
		rhs, err := s.literal(ctx, rw)
		if err != nil {
			return false, err
		}
		re, err := regexp.Compile(rhs)
		if err != nil {
			return false, fmt.Errorf("invalid regular expression: %w", err)
		}
		return re.MatchString(lhs), nil
	default:
	}

	rhs, err := s.literal(ctx, rw)
	if err != nil {
		return false, err
	}
	return s.evalBinaryOp(lhs, ex.Op.String(), rhs)
}

// tester evaluates a [ / test expression by recursive descent. -o binds more
// loosely than -a, which binds more loosely than !.
type tester struct {
	p    *Proc
	args []string
	idx  int
}

func (t *tester) next() (string, bool) {
	if t.idx >= len(t.args) {
		return "", false
	}
	t.idx++
	return t.args[t.idx-1], true
}

func (t *tester) peek(off int) string {
	if t.idx+off >= len(t.args) {
		return ""
	}
	return t.args[t.idx+off]
}

func (t *tester) or() (bool, error) {
	ok, err := t.and()
	for err == nil && t.peek(0) == "-o" {
		t.idx++
		var rhs bool
		rhs, err = t.and()
		ok = ok || rhs
	}
	return ok, err
}

func (t *tester) and() (bool, error) {
	ok, err := t.not()
	for err == nil && t.peek(0) == "-a" {
		t.idx++
		var rhs bool
		rhs, err = t.not()
		ok = ok && rhs
	}
	return ok, err
}

func (t *tester) not() (bool, error) {
	if t.peek(0) == "!" && t.peek(1) != "" {
		t.idx++
		ok, err := t.not()
		return !ok, err
	}
	return t.primary()
}

func (t *tester) primary() (bool, error) {
	arg, ok := t.next()
	if !ok {
		return false, errArgExpected
	}
	if arg == "(" {
		res, err := t.or()
		if err != nil {
			return false, err
		}
		if closeParen, _ := t.next(); closeParen != ")" {
			return false, errors.New(") expected")
		}
		return res, nil
	}

	if op := t.peek(0); isBinaryTest(op) && t.idx+1 < len(t.args) {
		t.idx++
		rhs, _ := t.next()
		return t.p.Sh.evalBinaryOp(arg, op, rhs)
	}
	if len(arg) == 2 && arg[0] == '-' && t.idx < len(t.args) {
		rhs, _ := t.next()
		return t.p.Sh.evalUnaryOp(arg, rhs, t.p.Terminal())
	}
	if len(arg) == 2 && arg[0] == '-' && strings.ContainsRune("earwxfdcbpugkszhtnLSOGv", rune(arg[1])) {
		return false, errArgExpected
	}
	return arg != "", nil
}

func isBinaryTest(op string) bool {
	switch op {
	case "=", "==", "!=", "<", ">", "-eq", "-ne", "-gt", "-ge", "-lt", "-le", "-nt", "-ot", "-ef":
		return true
	default:
		return false
	}
}

func (s *Shell) evalBinaryOp(lhs, op, rhs string) (bool, error) {
	switch op {
	case "=", "==":
		return lhs == rhs, nil
	case "!=":
		return lhs != rhs, nil
	case "<":
		return lhs < rhs, nil
	case ">":
		return lhs > rhs, nil
	case "-nt", "-ot", "-ef":
		return s.evalFileBinary(lhs, op, rhs)
	default:
	}

	left, err1 := strconv.ParseInt(strings.TrimSpace(lhs), 10, 64)
	right, err2 := strconv.ParseInt(strings.TrimSpace(rhs), 10, 64)
	if err1 != nil || err2 != nil {
		bad := lhs
		if err1 == nil {
			bad = rhs
		}
		switch s.Dialect {
		case DialectBash:
			return false, fmt.Errorf("%s: integer expression expected", bad)
		case DialectDash:
			return false, fmt.Errorf("Illegal number: %s", bad) //nolint:staticcheck // dash's wording
		case DialectAsh:
			return false, fmt.Errorf("%s: bad number", bad)
		default:
			return false, errors.New("bad number")
		}
	}
	switch op {
	case "-eq":
		return left == right, nil
	case "-ne":
		return left != right, nil
	case "-gt":
		return left > right, nil
	case "-ge":
		return left >= right, nil
	case "-lt":
		return left < right, nil
	case "-le":
		return left <= right, nil
	default:
		s.unsupported("test_binary", op)
		return false, errArgExpected
	}
}

func (s *Shell) evalFileBinary(lhs, op, rhs string) (bool, error) {
	lp, rp := s.abs(lhs), s.abs(rhs)
	ln, err1 := s.FS.Stat(lp)
	rn, err2 := s.FS.Stat(rp)
	lOk, rOk := err1 == nil, err2 == nil
	switch op {
	case "-ef":
		if !lOk || !rOk {
			return false, nil
		}
		rl, errL := s.FS.Real(lp)
		rr, errR := s.FS.Real(rp)
		return errL == nil && errR == nil && rl == rr, nil
	case "-nt":
		if !lOk {
			return false, nil
		}
		if !rOk {
			return true, nil
		}
		return ln.MTime.After(rn.MTime), nil
	case "-ot":
		if !rOk {
			return false, nil
		}
		if !lOk {
			return true, nil
		}
		return ln.MTime.Before(rn.MTime), nil
	default:
		return false, errArgExpected
	}
}

func (s *Shell) evalUnaryOp(op, arg string, isTerm bool) (bool, error) {
	fsys := s.FS
	absPath := s.abs(arg)
	switch op {
	case "-z":
		return arg == "", nil
	case "-n":
		return arg != "", nil
	case "-v":
		_, set := s.param(arg)
		return set, nil
	case "-t":
		return (arg == "1" && isTerm && s.TTY != nil) || (arg == "0" && s.TTY != nil), nil
	case "-r":
		return fsys.Access(absPath, 4) == nil, nil
	case "-w":
		return fsys.Access(absPath, 2) == nil, nil
	case "-x":
		return fsys.Access(absPath, 1) == nil, nil
	case "-h", "-L":
		node, err := fsys.Lstat(absPath)
		return err == nil && node.Mode&fs.ModeSymlink != 0, nil
	default:
	}

	node, err := fsys.Stat(absPath)
	if err != nil {
		return false, nil //nolint:nilerr // a missing file makes the test false, not an error
	}
	switch op {
	case "-e", "-a":
		return true, nil
	case "-f":
		return node.Mode.IsRegular(), nil
	case "-d":
		return node.Mode.IsDir(), nil
	case "-c":
		return node.Mode&fs.ModeCharDevice != 0, nil
	case "-b":
		return node.Mode&fs.ModeDevice != 0 && node.Mode&fs.ModeCharDevice == 0, nil
	case "-p":
		return node.Mode&fs.ModeNamedPipe != 0, nil
	case "-S":
		return node.Mode&fs.ModeSocket != 0, nil
	case "-u":
		return node.Mode&fs.ModeSetuid != 0, nil
	case "-g":
		return node.Mode&fs.ModeSetgid != 0, nil
	case "-k":
		return node.Mode&fs.ModeSticky != 0, nil
	case "-s":
		return node.Size > 0, nil
	case "-O":
		return node.Owner == fsys.User, nil
	case "-G":
		return node.Group == fsys.Group, nil
	default:
		s.unsupported("test_unary", op)
		return false, errArgExpected
	}
}
