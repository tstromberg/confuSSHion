package shell

import (
	"errors"
	"fmt"
	"io"
)

// A fatalError is an error in an expansion that ends a shell nobody types at.
type fatalError struct {
	error

	unset bool // the parameter is not set, for which bash -c has a status of its own
}

func (e *fatalError) Unwrap() error { return e.error }

// specialBuiltins are those that POSIX has assignments outlast and errors end
// the shell.
var specialBuiltins = map[string]bool{
	".": true, ":": true, "break": true, "continue": true, "eval": true, "exec": true, "exit": true, "export": true,
	"readonly": true, "return": true, "set": true, "shift": true, "times": true, "trap": true, "unset": true,
}

// strict reports whether errors in special builtins are fatal, as in any shell
// but bash and csh.
func (s *Shell) strict() bool {
	return !s.viaCommand && s.Dialect != DialectCsh && (s.Dialect != DialectBash || s.posixMode())
}

// almquist reports whether s is one of the Almquist shells.
func (s *Shell) almquist() bool {
	return s.Dialect == DialectDash || s.Dialect == DialectAsh || s.Dialect == DialectBusyBox
}

// plainAsh reports whether s is an Almquist shell but not BusyBox's, which has
// gone furthest from the others.
func (s *Shell) plainAsh() bool {
	return s.Dialect == DialectDash || s.Dialect == DialectAsh
}

// endsShell reports whether status, which the special builtin name returned,
// stands for an error in its use, and so the end of a strict shell.
func (s *Shell) endsShell(name string, status int) bool {
	switch {
	case s.Exited || status == 0:
		return false
	case s.almquist():
		if name == "exit" {
			return true
		}
		return status == 2 && (name == "export" || name == "readonly" || name == "set" || name == "shift" || name == "unset" || name == "trap")
	case s.Dialect == DialectBash:
		return name == "export" || name == "readonly" || name == "set" || name == "unset"
	default:
		return name == "export" || name == "readonly" || name == "set" || name == "shift" || (name == "trap" || name == "unset") && status == 2
	}
}

// A bareError is one that the shell reports without saying who it is.
type bareError struct{ msg string }

func (e *bareError) Error() string { return e.msg }

// unbound returns the error set -u makes of the parameter name, which is not
// set, or nil.
func (s *Shell) unbound(name string) error {
	if name == "@" || name == "*" || !s.option("nounset", false) {
		return nil
	}
	switch {
	case s.Dialect == DialectBash && isDigit(name[0]):
		return &fatalError{fmt.Errorf("$%s: unbound variable", name), true}
	case s.Dialect == DialectBash:
		return &fatalError{fmt.Errorf("%s: unbound variable", name), true}
	case s.Dialect == DialectKsh && isDigit(name[0]):
		return nil // ksh93 lets these pass
	default:
		return &fatalError{fmt.Errorf("%s: parameter not set", name), true}
	}
}

// arithFailed reports err, which a (( )) or the head of a for loop has come
// to, and returns the status.
func (s *Shell) arithFailed(w io.Writer, err error) int {
	if s.Dialect == DialectBash {
		if _, ok := errors.AsType[*arithError](err); ok {
			s.errorf(w, "((: %v", err)
			return 1
		}
	}
	_, faulty := errors.AsType[*arithError](err)
	if _, zero := errors.AsType[*zeroDivisionError](err); faulty && !zero && s.ksh93 {
		return s.failed(w, &fatalError{err, false})
	}
	return s.failed(w, err)
}

// fatal ends a shell that nobody types at, or the command line of one that
// somebody does, after err, and returns the status.
func (s *Shell) fatal(err error) int {
	status := 1
	_, trapped := s.traps["EXIT"]
	switch bad, ok := errors.AsType[*fatalError](err); {
	case s.almquist():
		status = 2
	case s.Dialect == DialectBash && !s.interactive && s.cmdString && !s.forked && !trapped && (ok && bad.unset || s.posixMode()):
		status = 127
	default:
	}
	s.abandon(status)
	return status
}
