package shell

import (
	"io"
	"maps"
	"slices"
	"strings"
)

// assignReadonly reports an attempt by cmd (empty for a plain assignment)
// to assign the readonly variable name, and returns the resulting status. A
// non-interactive shell exits, except that bash goes on when the variable
// was only being set for a command or by a builtin.
func (s *Shell) assignReadonly(w io.Writer, cmd, name string, prefixOnly bool) int {
	builtin := cmd != ""
	if builtin {
		cmd += ": "
	}
	if s.Dialect == DialectBash {
		if cmd == "readonly: " || cmd == "export: " {
			cmd = "" // bash names only the variable
		}
		printf(w, "%s%s%s: readonly variable\n", s.prefix(builtin), cmd, name)
		if builtin || prefixOnly || s.interactive {
			return 1
		}
		s.Exited = true
		if s.posixMode() {
			return 127
		}
		return 1
	}
	printf(w, "%s%s%s: is read only\n", s.prefix(builtin), cmd, name)
	if !s.interactive {
		s.Exited = true
	}
	return 2
}

// markReadonly makes name readonly.
func (s *Shell) markReadonly(name string) {
	if s.readonly == nil {
		s.readonly = make(map[string]bool)
	}
	s.readonly[name] = true
}

// localOutsideFunction reports local used outside a function.
func (s *Shell) localOutsideFunction(w io.Writer) int {
	switch s.Dialect {
	case DialectBash:
		printf(w, "%slocal: can only be used in a function\n", s.prefix(true))
		return 1
	case DialectAsh:
		printf(w, "%slocal: Not in a function\n", s.prefix(true))
	default:
		printf(w, "%slocal: not in a function\n", s.prefix(true))
	}
	return 2
}

// printVars lists the exported (kind "export") or readonly variables as
// export -p and readonly -p do, in a form the shell could read back.
func (s *Shell) printVars(w io.Writer, kind string) {
	set := s.Export
	if kind == "readonly" {
		set = s.readonly
	}
	for _, k := range slices.Sorted(maps.Keys(set)) {
		val, hasVal := s.Vars[k]
		switch {
		case s.Dialect == DialectBash && !s.posixMode():
			flags := ""
			if s.readonly[k] {
				flags += "r"
			}
			if s.Export[k] {
				flags += "x"
			}
			printf(w, "declare -%s %s", flags, k)
			if hasVal {
				printf(w, "=%s", bashQuote(val))
			}
		case s.Dialect == DialectBash:
			printf(w, "%s %s", kind, k)
			if hasVal {
				printf(w, "=%s", bashQuote(val))
			}
		case s.Dialect == DialectAsh:
			printf(w, "%s %s", kind, k)
			if hasVal {
				printf(w, "=%s", ashQuote(val))
			}
		case s.Dialect == DialectDash || s.Dialect == DialectBusyBox:
			printf(w, "%s %s", kind, k)
			if hasVal {
				printf(w, "='%s'", strings.ReplaceAll(val, "'", `'"'"'`))
			}
		default:
			printf(w, "%s %s", kind, k)
			if hasVal {
				printf(w, "=%s", shellQuote(val))
			}
		}
		printf(w, "\n")
	}
}

// bashQuote double-quotes v as bash's declare -p does.
func bashQuote(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		if strings.ContainsRune("\"\\$`", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// ashQuote quotes v as the FreeBSD shell's export -p does: bare when no
// character is special, in $'...' when it holds a single quote, otherwise
// in single quotes.
func ashQuote(v string) string {
	switch {
	case v == "":
		return "''"
	case !strings.ContainsAny(v, "|&;<>()$`\\\"' \t\n*?[~#=%"):
		return v
	case strings.Contains(v, "'"):
		r := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
		return "$'" + r.Replace(v) + "'"
	default:
		return "'" + v + "'"
	}
}

// bashOptions are bash's set -o options; the values are those of a
// non-interactive shell.
var bashOptions = []struct {
	name string
	on   bool
}{
	{"allexport", false},
	{"braceexpand", true},
	{"emacs", false},
	{"errexit", false},
	{"errtrace", false},
	{"functrace", false},
	{"hashall", true},
	{"histexpand", false},
	{"history", false},
	{"ignoreeof", false},
	{"interactive-comments", true},
	{"keyword", false},
	{"monitor", false},
	{"noclobber", false},
	{"noexec", false},
	{"noglob", false},
	{"nolog", false},
	{"notify", false},
	{"nounset", false},
	{"onecmd", false},
	{"physical", false},
	{"pipefail", false},
	{"posix", false},
	{"privileged", false},
	{"verbose", false},
	{"vi", false},
	{"xtrace", false},
}

// Almquist shell options, in the order set -o lists them.
const (
	dashOptions = "errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose vi emacs " +
		"noclobber allexport notify nounset nolog debug"
	ashOptions = "errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose vi emacs " +
		"noclobber allexport notify nounset privileged trapsasync physical trackall nolog pipefail verify"
)

// optionLetters maps set's single-letter flags to their option names.
var optionLetters = map[byte]string{
	'a': "allexport", 'b': "notify", 'C': "noclobber", 'e': "errexit", 'f': "noglob",
	'm': "monitor", 'n': "noexec", 'u': "nounset", 'v': "verbose", 'x': "xtrace",
}

// setOption turns the named set -o option on or off.
func (s *Shell) setOption(name string, on bool) {
	if s.opts == nil {
		s.opts = make(map[string]bool)
	}
	s.opts[name] = on
}

// option reports whether the named set -o option is on.
func (s *Shell) option(name string, on bool) bool {
	if v, ok := s.opts[name]; ok {
		return v
	}
	switch name {
	case "interactive":
		return s.interactive
	case "emacs", "monitor", "history", "histexpand":
		return s.interactive || on
	case "stdin":
		return s.interactive || s.fromStdin
	case "posix":
		return s.posixMode()
	default:
		return on
	}
}

// bashFlags and almquistFlags are the options $- shows, in its order.
var (
	bashFlags = []struct{ letter, name string }{
		{"a", "allexport"},
		{"b", "notify"},
		{"e", "errexit"},
		{"f", "noglob"},
		{"h", "hashall"},
		{"i", "interactive"},
		{"k", "keyword"},
		{"m", "monitor"},
		{"n", "noexec"},
		{"p", "privileged"},
		{"t", "onecmd"},
		{"u", "nounset"},
		{"v", "verbose"},
		{"x", "xtrace"},
		{"B", "braceexpand"},
		{"C", "noclobber"},
		{"E", "errtrace"},
		{"H", "histexpand"},
		{"P", "physical"},
		{"T", "functrace"},
	}
	almquistFlags = []struct{ letter, name string }{
		{"e", "errexit"},
		{"f", "noglob"},
		{"I", "ignoreeof"},
		{"i", "interactive"},
		{"m", "monitor"},
		{"n", "noexec"},
		{"s", "stdin"},
		{"x", "xtrace"},
		{"v", "verbose"},
		{"C", "noclobber"},
		{"a", "allexport"},
		{"b", "notify"},
		{"u", "nounset"},
	}
)

// flags returns the value of $-. Only Bash says c for a -c string.
func (s *Shell) flags() string {
	var letters strings.Builder
	switch s.Dialect {
	case DialectBash:
		for _, f := range bashFlags {
			if s.option(f.name, f.name == "hashall" || f.name == "braceexpand") {
				letters.WriteString(f.letter)
			}
		}
		switch {
		case s.cmdString:
			letters.WriteString("c")
		case s.option("stdin", false):
			letters.WriteString("s")
		default:
		}
	case DialectDash, DialectAsh, DialectBusyBox:
		for _, f := range almquistFlags {
			if s.option(f.name, false) {
				letters.WriteString(f.letter)
			}
		}
	default:
	}
	return letters.String()
}

// printOptions is set -o's output, or set +o's (as commands) if on is false.
func (s *Shell) printOptions(w io.Writer, on bool) {
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	if s.Dialect == DialectBash {
		for _, o := range bashOptions {
			switch {
			case on:
				printf(w, "%-15s\t%s\n", o.name, onOff(s.option(o.name, o.on)))
			case s.option(o.name, o.on):
				printf(w, "set -o %s\n", o.name)
			default:
				printf(w, "set +o %s\n", o.name)
			}
		}
		return
	}
	if !on {
		return
	}
	names := dashOptions
	if s.Dialect == DialectAsh {
		names = ashOptions
	}
	printf(w, "Current option settings\n")
	for name := range strings.FieldsSeq(names) {
		printf(w, "%-16s%s\n", name, onOff(s.option(name, false)))
	}
}
