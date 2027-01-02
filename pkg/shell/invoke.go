package shell

import (
	"slices"
	"strings"
)

// An invocation is what the arguments of a shell ask for.
type invocation struct {
	args        []string // the command string or script, and what follows it
	command     bool     // -c
	stdin       bool     // -s: the script is stdin, and the operands its arguments
	interactive bool     // -i
}

// The option letters each shell takes when started.
const (
	bashLetters = "abcefhiklmnoprstuvxBCDEHOPT"
	dashLetters = "abcCefilmnopqsuvxEIV"
)

// invoked reads the options of p, which runs s, and applies those that set
// has too. If they are wrong or need no shell, it returns the exit status
// and false.
func (s *Shell) invoked(p *Proc) (invocation, int, bool) {
	var inv invocation
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') {
		opt := args[0]
		args = args[1:]
		if opt == "--" {
			break
		}
		if strings.HasPrefix(opt, "--") {
			switch {
			case opt == "--version" && s.Dialect == DialectBash && s.Bash.Version != "":
				printf(p.Stdout, "%s", s.Bash.versionText())
				return inv, 0, false
			case opt == "--rcfile" || opt == "--init-file":
				args = args[min(1, len(args)):]
			case s.Dialect == DialectBash && !slices.Contains(strings.Fields(bashLongOptions), opt[2:]):
				s.badOption(p, opt)
				return inv, 2, false
			case s.Dialect == DialectDash:
				s.badOption(p, "--")
				return inv, 2, false
			case opt == "--verbose":
				s.setOption("verbose", true)
			default:
			}
			continue
		}
		on := opt[0] == '-'
		for _, c := range []byte(opt[1:]) {
			switch name := optionLetters[c]; {
			case s.Dialect == DialectBash && strings.IndexByte(bashLetters, c) < 0,
				s.Dialect == DialectDash && strings.IndexByte(dashLetters, c) < 0:
				s.badOption(p, opt[:1]+string(rune(c)))
				return inv, 2, false
			case s.Dialect == DialectV7 && strings.IndexByte("xnvtsierkuc", c) < 0,
				s.Dialect == DialectSVR4 && strings.IndexByte("xnvtsierkuhfampc", c) < 0:
				return inv, s.failed(p.Stderr, failure(opt, "bad option(s)")), false
			case s.bourne() && strings.IndexByte("csi", c) < 0:
				s.setOption(bourneOption(c), on)
			case name != "":
				s.setOption(name, on)
			case c == 'c':
				inv.command = true
			case c == 's':
				inv.stdin = true
			case c == 'i':
				inv.interactive = true
			case c == 'o' && len(args) > 0:
				s.setOption(args[0], on)
				args = args[1:]
			default: // of no consequence here
			}
		}
	}
	if len(args) > 0 && args[0] == "-" {
		args = args[1:]
	}
	inv.args = args
	if inv.command && len(args) == 0 {
		switch s.Dialect {
		case DialectDash:
			printf(p.Stderr, "%s: 0: -c requires an argument\n", s.Params[0])
		case DialectKsh:
			printf(p.Stderr, "%s: -c requires argument\nUsage: %[1]s [-cilrsDEabefhkmnprtuvxBCGH] [-R file] [-o[option]] [arg ...]\n", s.Params[0])
		case DialectV7, DialectSVR4: // which read stdin then
			inv.command = false
			return inv, 0, true
		default:
			printf(p.Stderr, "%s: -c: option requires an argument\n", s.Params[0])
		}
		return inv, 2, false
	}
	return inv, 0, true
}

// bashLongOptions are the long options of bash, without the two dashes.
const bashLongOptions = `debug debugger dump-po-strings dump-strings help init-file login noediting noprofile norc
	posix pretty-print protected rcfile restricted verbose version wordexp`

// badOption reports an option the shell does not have.
func (s *Shell) badOption(p *Proc, opt string) {
	if s.Dialect == DialectDash {
		printf(p.Stderr, "%s: 0: Illegal option %s\n", s.Params[0], opt)
		return
	}
	long := slices.DeleteFunc(strings.Fields(bashLongOptions), func(name string) bool {
		if s.Bash.atLeast(4, 0) {
			return name == "protected" || name == "wordexp"
		}
		return name == "pretty-print"
	})
	letters, settable := "ilrsD", "abefhkmnptuvxBCEHPT"
	if !s.Bash.atLeast(4, 0) {
		letters, settable = "irsD", "abefhkmnptuvxBCHP"
	}
	printf(p.Stderr, `%s: %s: invalid option
Usage:	%[1]s [GNU long option] [option] ...
	%[1]s [GNU long option] [option] script-file ...
GNU long options:
	--%s
Shell options:
	-%s or -c command or -O shopt_option		(invocation only)
	-%s or -o option
`, s.Params[0], opt, strings.Join(long, "\n\t--"), letters, settable)
}

// cannotOpen reports that the script name cannot be read and returns the
// shell's exit status.
func (s *Shell) cannotOpen(name string) int {
	const missing = "No such file or directory"
	sh := s.Params[0]
	switch s.Dialect {
	case DialectV7, DialectSVR4:
		return s.failed(s.Stderr, failure(name, "cannot open"))
	case DialectDash:
		printf(s.Stderr, "%s: 0: cannot open %s: No such file\n", sh, name)
		return 2
	case DialectAsh:
		printf(s.Stderr, "%s: cannot open %s: %s\n", sh, name, missing)
	case DialectBusyBox:
		if s.busyBoxBefore(1, 28) {
			printf(s.Stderr, "%s: can't open '%s'\n", sh, name)
			return 2
		}
		printf(s.Stderr, "%s: can't open '%s': %s\n", sh, name, missing)
	case DialectKsh:
		printf(s.Stderr, "%s: %s: not found\n", sh, name)
	default:
		printf(s.Stderr, "%s: %s: %s\n", sh, name, missing)
	}
	return 127
}
