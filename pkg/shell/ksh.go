package shell

import (
	"context"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The Korn shell of 1993, version 93u+, as Solaris 11 has it.

// A frame is an eval, a file read with a dot or a function that the Korn
// shell is running, and the line that started it.
type frame struct {
	name string
	line int
}

// ksh93Aliases are the aliases that come with the shell.
var ksh93Aliases = map[string]string{
	"2d": "set -f;_2d", "autoload": "typeset -fu", "command": "command ", "compound": "typeset -C", "fc": "hist",
	"float": "typeset -lE", "functions": "typeset -f", "hash": "alias -t --", "history": "hist -l",
	"integer": "typeset -li", "nameref": "typeset -n", "nohup": "nohup ", "r": "hist -s", "redirect": "command exec",
	"source": "command .", "stop": "kill -s STOP", "suspend": "kill -s STOP $$", "times": "{ { time;} 2>&1;}",
	"type": "whence -v",
}

// ksh93Prefix starts an error message: with the shell, the lines at which it
// went into evals, files and functions, and the line it is at, unless that is
// the first and nobody could mistake it.
func (s *Shell) ksh93Prefix(builtin bool) string {
	var b strings.Builder
	b.WriteString(s.arg0())
	at := func(line int, script bool) {
		if script && !s.interactive || line > 1 {
			b.WriteString("[" + strconv.Itoa(line) + "]")
		}
	}
	script := !s.cmdString
	for _, f := range s.frames {
		at(f.line, script)
		b.WriteString(": " + f.name)
		script = false
	}
	line := max(s.lineno, 1)
	if builtin {
		at(line, script)
		return b.String() + ": "
	}
	if line > 1 || script && !s.interactive || len(s.frames) > 0 {
		b.WriteString(": line " + strconv.Itoa(line))
	}
	return b.String() + ": "
}

// arg0 is the name the shell itself goes by, whatever a function makes of $0.
func (s *Shell) arg0() string {
	if s.shellName != "" {
		return s.shellName
	}
	return s.Params[0]
}

// whence says what names stand for.
func whence(_ context.Context, p *Proc) int {
	s := p.Sh
	const usage = "Usage: whence [-afpqv] name  ...\n"
	var all, verbose, files, quiet bool
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, c := range args[0][1:] {
			switch c {
			case 'a':
				all, verbose = true, true
			case 'v':
				verbose = true
			case 'p':
				files = true
			case 'q':
				quiet = true
			case 'f':
			default:
				p.Warnf("whence: -%c: unknown option", c)
				printf(p.Stderr, usage)
				return 2
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		printf(p.Stderr, usage)
		return 2
	}
	status := 0
	for _, name := range args {
		found := false
		say := func(short, long string) {
			found = true
			switch {
			case quiet:
			case verbose:
				p.Printf("%s is %s\n", name, long)
			default:
				p.Printf("%s\n", short)
			}
		}
		value, aliased := s.Aliases[name]
		if aliased && !files {
			say(value, "an alias for "+s.traceWord(value))
		}
		if syntax.IsKeyword(name) && !files && (!found || all) {
			say(name, "a keyword")
		}
		if s.funcs[name] != nil && !files && (!found || all) {
			say(name, "a function")
		}
		if s.builtin(name) != nil && !files && (!found || all) {
			say(name, "a shell builtin")
		}
		if file, err := s.lookPath(name); err == nil && (!found || all) {
			long := file
			if _, hashed := s.hashed[name]; hashed && !found {
				long = "a tracked alias for " + file
			}
			if files && !verbose {
				long = file
			}
			say(file, long)
		}
		if !found {
			if verbose && !quiet {
				p.Warnf("whence: %s: not found", name)
			}
			status = 1
		}
	}
	return status
}

// identifyAliases gives a Korn shell the aliases it starts with.
func (s *Shell) identifyAliases() {
	if s.Aliases == nil {
		s.Aliases = make(map[string]string)
	}
	given := maps.Clone(s.Aliases)
	maps.Copy(s.Aliases, ksh93Aliases)
	maps.Copy(s.Aliases, given)
}

// ksh93Options is set -o's output, or set +o's if on is false.
func (s *Shell) ksh93Options(w io.Writer, on bool) {
	// Those named for what they turn on are off under the names POSIX has.
	negative := map[string]string{"clobber": "noclobber", "exec": "noexec", "glob": "noglob", "log": "nolog", "unset": "nounset"}
	started := []string{"braceexpand", "multiline", "trackall", "viraw"}
	if on {
		printf(w, "Current option settings\n")
	} else {
		printf(w, "set --default")
	}
	for name := range strings.FieldsSeq("allexport bgnice braceexpand clobber emacs errexit exec glob globstar gmacs histexpand " +
		"ignoreeof interactive keyword letoctal log login_shell markdirs monitor multiline notify pipefail privileged rc restricted " +
		"showme trackall unset verbose vi viraw xtrace") {
		var state bool
		if opposite := negative[name]; opposite != "" {
			state = !s.option(opposite, false)
			if !state && !on {
				printf(w, " --no%s", name)
			}
		} else if state = s.option(name, slices.Contains(started, name)); state && !on {
			printf(w, " --%s", name)
		}
		if on {
			word := "off"
			if state {
				word = "on"
			}
			printf(w, "%-24s %s\n", name, word)
		}
	}
	if !on {
		printf(w, "\n")
	}
}

// kshPrint is print.
func kshPrint(ctx context.Context, p *Proc) int {
	raw, newline, out := false, true, p.Stdout
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		opts := args[0][1:]
		args = args[1:]
		if opts == "-" {
			break
		}
		for i := 0; i < len(opts); i++ {
			switch c := opts[i]; c {
			case 'n':
				newline = false
			case 'r', 'R':
				raw = true
			case 'e':
				raw = false
			case 's', 'v', 'C':
			case 'p':
				p.Warnf("print: no query process")
				return 1
			case 'u', 'f':
				val := opts[i+1:]
				if val == "" && len(args) > 0 {
					val, args = args[0], args[1:]
				}
				i = len(opts)
				if c == 'f' {
					q := *p
					q.Args = append([]string{"printf", val}, args...)
					return printfBuiltin(ctx, &q)
				}
				n, err := strconv.Atoi(val)
				d := p.Sh.descs[n]
				switch {
				case err == nil && n == 1:
				case err == nil && n == 2:
					out = p.Stderr
				case d != nil && d.out != nil:
					out = d.out
				default:
					p.Warnf("print: %s: bad file unit number", val)
					return 1
				}
			default:
				p.Warnf("print: -%c: unknown option", c)
				printf(p.Stderr, "Usage: print [-enprsvC] [-f format] [-u fd] [string ...]\n")
				return 2
			}
		}
	}
	text := strings.Join(args, " ")
	if !raw {
		var b strings.Builder
		for i := 0; i < len(text); i++ {
			if text[i] != '\\' {
				b.WriteByte(text[i])
				continue
			}
			var stop bool
			if i, stop = writePrintfEscape(&b, text, i, DialectKsh, true); stop {
				newline = false
				break
			}
		}
		text = b.String()
	}
	if newline {
		text += "\n"
	}
	printf(out, "%s", text)
	return 0
}
