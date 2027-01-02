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
	if p.Sh.bourne() {
		return v7Test(p)
	}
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
				if p.Sh.netbsd {
					p.Warnf("[: missing ]")
					break
				}
				p.Warnf("[: missing ']'")
			case DialectBusyBox:
				p.Warnf("[: missing ]")
			case DialectKsh:
				p.Warnf("[: ']' missing")
			default:
				p.Warnf("[: missing ]")
			}
			return 2
		}
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return 1
	}
	tt := &tester{p: p, args: args}
	ok, err := tt.run()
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
		if err == nil && s.option("xtrace", false) {
			s.printTracef("[[ -n %s ]]", s.traceWord(val))
		}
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
	if s.option("xtrace", false) {
		s.printTracef("[[ %s %s ]]", ex.Op, s.traceWord(arg))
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

	if s.option("xtrace", false) {
		op := ex.Op.String()
		if op == "=" && s.Dialect == DialectKsh {
			op = "=="
		}
		rhs, err := s.pattern(ctx, rw)
		if err != nil {
			return false, err
		}
		s.printTracef("[[ %s %s %s ]]", s.traceWord(lhs), op, rhs)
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

// run evaluates the expression, where POSIX says what up to three arguments
// mean whatever they look like.
func (t *tester) run() (bool, error) {
	a := t.args
	sh := t.p.Sh
	switch {
	case len(a) == 1:
		return a[0] != "", nil
	case len(a) == 2 && a[0] == "!":
		return a[1] == "", nil
	case len(a) == 2 && !isUnaryTest(a[0]):
		switch {
		case sh.Dialect == DialectBash:
			return false, fmt.Errorf("%s: unary operator expected", a[0])
		case sh.Dialect == DialectBusyBox:
			return false, fmt.Errorf("%s: unknown operand", a[0])
		case sh.almquist():
			return false, fmt.Errorf("%s: unexpected operator", a[0])
		case sh.ksh93 && len(a[0]) == 2 && a[0][0] == '-':
			return false, fmt.Errorf("%s: unknown operator", a[0])
		default:
			return false, errArgExpected
		}
	case len(a) == 3 && !isBinaryTest(a[1]) && a[1] != "-a" && a[1] != "-o" && a[0] != "!" && (a[0] != "(" || a[2] != ")"),
		len(a) == 3 && a[1] == "==" && sh.Dialect == DialectDash:
		switch {
		case sh.Dialect == DialectBash:
			return false, fmt.Errorf("%s: binary operator expected", a[1])
		case sh.Dialect == DialectBusyBox:
			return false, fmt.Errorf("%s: unknown operand", a[1])
		case sh.almquist():
			return false, fmt.Errorf("%s: unexpected operator", a[0])
		default:
			return false, fmt.Errorf("%s: unknown operator", a[1])
		}
	default:
	}
	ok, err := t.or()
	if err == nil && t.idx < len(a) {
		if sh.almquist() {
			if sh.Dialect != DialectBusyBox {
				t.idx-- // which has not got past the last
			}
			return false, fmt.Errorf("%s: unexpected operator", a[t.idx])
		}
		if sh.ksh93 {
			return false, nil
		}
		err = errors.New("too many arguments")
	}
	return ok, err
}

// isUnaryTest reports whether op is a test of one operand.
func isUnaryTest(op string) bool {
	return len(op) == 2 && op[0] == '-' && strings.ContainsRune("earwxfdcbpugkszhtnLSOGvoNR", rune(op[1]))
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
			if s.Bash.atLeast(5, 3) {
				return false, fmt.Errorf("%s: integer expected", bad)
			}
			return false, fmt.Errorf("%s: integer expression expected", bad)
		case DialectDash:
			return false, fmt.Errorf("Illegal number: %s", bad) //nolint:staticcheck // dash's wording
		case DialectAsh:
			if s.netbsd {
				return false, fmt.Errorf("'%s': bad number", bad)
			}
			return false, fmt.Errorf("%s: bad number", bad)
		case DialectBusyBox:
			return false, fmt.Errorf("%s: bad number", bad)
		case DialectKsh: // which takes the operands for expressions
		default:
			return false, fmt.Errorf("%s: bad number", bad)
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
			return s.Dialect != DialectAsh, nil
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
