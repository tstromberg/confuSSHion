package shell

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func printfBuiltin(_ context.Context, proc *Proc) int {
	args := proc.Args[1:]
	var targetVar string
	for len(args) > 0 {
		switch {
		case args[0] == "--":
			args = args[1:]
			goto parsedOpts
		case args[0] == "-v" && len(args) >= 2:
			targetVar = args[1]
			args = args[2:]
		default:
			goto parsedOpts
		}
	}
parsedOpts:
	if len(args) == 0 || len(args[0]) > 1 && args[0][0] == '-' && proc.Args[1] != "--" {
		if len(args) > 0 {
			switch {
			case proc.Sh.Dialect == DialectBash:
				return proc.usage(args[0][:2], "printf [-v var] format [arguments]")
			case proc.Sh.plainAsh():
				return proc.usage(args[0][:2], "")
			default:
			}
		}
		if len(args) == 0 {
			switch proc.Sh.Dialect {
			case DialectBash:
				proc.Errorf("printf: usage: printf [-v var] format [arguments]")
			case DialectAsh:
				printf(proc.Stderr, "usage: printf format [arguments ...]\n")
				return 1
			case DialectDash:
				proc.Warnf("printf: usage: printf format [arg ...]")
			case DialectBusyBox:
				proc.Errorf("printf: usage: printf FORMAT [ARG]...")
				return 1
			default:
				proc.Errorf("Usage: printf [ options ] format [string ...]")
			}
			return 2
		}
	}
	format := args[0]
	vals := args[1:]
	valIdx := 0
	nextVal := func() string {
		if valIdx < len(vals) {
			v := vals[valIdx]
			valIdx++
			return v
		}
		return ""
	}
	var bad []string // arguments that are not the numbers their conversions need
	num := func() int64 {
		v := nextVal()
		if proc.Sh.ksh93 && len(v) > 1 && v[0] == '0' && isDigit(v[1]) {
			v = strings.TrimLeft(v[:len(v)-1], "0") + v[len(v)-1:] // no octal there
		}
		n, ok := parsePrintfInt(v)
		if !ok {
			bad = append(bad, v)
			if proc.Sh.Dialect == DialectBash && !proc.Sh.Bash.atLeast(4, 0) {
				return 0
			}
		}
		return n
	}
	var out strings.Builder
	// POSIX printf repeats the format string until all arguments are consumed.
	for range 1024 {
		startIdx := valIdx
		stopped, unknown := runPrintfFormat(&out, format, nextVal, num, proc.Sh.Dialect)
		if unknown != "" {
			proc.Printf("%s", out.String())
			if proc.Sh.Dialect == DialectBash {
				proc.Warnf("printf: `%s': invalid format character", unknown[len(unknown)-1:])
				return 1
			}
			if proc.Sh.Dialect == DialectAsh {
				proc.Warnf("printf: illegal format character %s", unknown[len(unknown)-1:])
				return 1
			}
			if proc.Sh.ksh93 {
				proc.Warnf("printf: %s: unknown format specifier", unknown[len(unknown)-1:])
				return 1
			}
			proc.Warnf("printf: %s: invalid directive", unknown)
			if proc.Sh.Dialect == DialectDash {
				return 2
			}
			return 1
		}
		if stopped || valIdx >= len(vals) || valIdx == startIdx {
			break
		}
	}
	status := proc.warnNumbers(bad)
	if targetVar != "" {
		proc.Sh.Vars[targetVar] = out.String()
		return status
	}
	proc.Printf("%s", out.String())
	return status
}

// warnNumbers reports the arguments of printf that are not the numbers they
// should be, and returns its status.
func (p *Proc) warnNumbers(bad []string) int {
	status := 0
	for _, v := range bad {
		switch {
		case p.Sh.Dialect == DialectBash:
			base := ""
			switch {
			case !p.Sh.Bash.atLeast(4, 0) || len(v) < 2 || v[0] != '0':
			case isDigit(v[1]):
				base = "octal "
			case v[1] == 'x':
				base = "hex "
			default:
			}
			p.Warnf("printf: %s: invalid %snumber", v, base)
		case p.Sh.Dialect == DialectKsh: // which takes them for variables
			continue
		case v != "" && isDigit(v[0]) && p.Sh.almquist():
			p.Warnf("printf: %s: not completely converted", v)
		default:
			p.Warnf("printf: %s: expected numeric value", v)
		}
		status = 1
	}
	return status
}

// runPrintfFormat writes format once to out, taking string arguments from
// nextVal and numeric ones from num.
// It reports whether \c ended the output, and a conversion that d's printf
// does not have.
func runPrintfFormat(out *strings.Builder, format string, nextVal func() string, num func() int64, d Dialect) (stopped bool, unknown string) {
	for idx := 0; idx < len(format); idx++ {
		switch format[idx] {
		case '\\':
			var stopped bool
			idx, stopped = writePrintfEscape(out, format, idx, d, false)
			if stopped {
				return true, ""
			}
		case '%':
			if idx+1 >= len(format) {
				out.WriteByte('%')
				continue
			}
			if format[idx+1] == '%' {
				out.WriteByte('%')
				idx++
				continue
			}
			var stopped bool
			verb := idx + 1
			for verb < len(format) && (strings.IndexByte("-+ #0123456789.*'", format[verb]) >= 0 ||
				(d == DialectBash || d == DialectKsh) && strings.IndexByte("hlLjzt", format[verb]) >= 0) {
				verb++
			}
			if verb < len(format) && strings.IndexByte("sbdiuxXofFeEgGcaA", format[verb]) < 0 &&
				(d != DialectBash && d != DialectKsh || strings.IndexByte("qQT(", format[verb]) < 0) {
				return false, format[idx : verb+1]
			}
			idx, stopped = writePrintfSpec(out, format, idx, nextVal, num, d)
			if stopped {
				return true, ""
			}
		default:
			out.WriteByte(format[idx])
		}
	}
	return false, ""
}

// writePrintfEscape writes what the backslash at idx stands for, in a format
// or an argument to %b.
func writePrintfEscape(out *strings.Builder, format string, idx int, d Dialect, arg bool) (nextIdx int, stopped bool) {
	if idx+1 >= len(format) {
		out.WriteByte('\\')
		return idx, false
	}
	idx++
	if d == DialectDash && (format[idx] == 'x' || format[idx] == 'E') || d == DialectKsh && arg && (format[idx] == 'x' || format[idx] == 'e') ||
		(d == DialectDash || d == DialectBash) && format[idx] == 'c' && !arg {
		out.WriteString(format[idx-1 : idx+1]) // which it does not have
		return idx, false
	}
	if d == DialectAsh && (strings.IndexByte("abfnrtv\\01234567", format[idx]) < 0 && (format[idx] != 'c' || !arg)) {
		out.WriteByte(format[idx])
		return idx, false
	}
	if d == DialectKsh && !arg && format[idx] == 'c' && idx+1 < len(format) {
		out.WriteByte(format[idx+1] ^ 0x40) // a control character
		return idx + 1, false
	}
	if d == DialectKsh && arg && '1' <= format[idx] && format[idx] <= '7' {
		out.WriteString(format[idx-1 : idx+1])
		return idx, false
	}
	switch format[idx] {
	case 'a':
		out.WriteByte('\a')
	case 'b':
		out.WriteByte('\b')
	case 'c':
		return idx, true
	case 'e', 'E':
		out.WriteByte(0x1b)
	case 'f':
		out.WriteByte('\f')
	case 'n':
		out.WriteByte('\n')
	case 'r':
		out.WriteByte('\r')
	case 't':
		out.WriteByte('\t')
	case 'v':
		out.WriteByte('\v')
	case '\\', '"', '\'':
		out.WriteByte(format[idx])
	case 'x':
		end := idx + 1
		for end < len(format) && end < idx+3 && isHex(format[end]) {
			end++
		}
		if end > idx+1 {
			if val, err := strconv.ParseUint(format[idx+1:end], 16, 8); err == nil {
				out.WriteByte(byte(val))
				return end - 1, false
			}
		}
		out.WriteString(`\x`)
	case 'u', 'U':
		end, wide := idx+1, 5
		if format[idx] == 'U' {
			wide = 9
		}
		for end < len(format) && end < idx+wide && isHex(format[end]) {
			end++
		}
		if n, err := strconv.ParseUint(format[idx+1:end], 16, 32); err == nil && (d == DialectBash || d == DialectKsh) {
			out.WriteRune(rune(n)) //nolint:gosec // an invalid one prints as such
			return end - 1, false
		}
		out.WriteString(format[idx-1 : idx+1])
	case '0', '1', '2', '3', '4', '5', '6', '7':
		end := idx + 1
		maxEnd := idx + 3
		if format[idx] == '0' && arg {
			maxEnd = idx + 4
		}
		for end < len(format) && end < maxEnd && format[end] >= '0' && format[end] <= '7' {
			end++
		}
		if val, err := strconv.ParseUint(format[idx:end], 8, 8); err == nil {
			out.WriteByte(byte(val))
			return end - 1, false
		}
	default:
		out.WriteByte('\\')
		out.WriteByte(format[idx])
	}
	return idx, false
}

func writePrintfSpec(out *strings.Builder, format string, start int, nextVal func() string, num func() int64, d Dialect) (nextIdx int, stopped bool) {
	idx := start + 1
	var specBuf strings.Builder
	specBuf.WriteByte('%')
	for idx < len(format) && strings.ContainsRune("-+ #0123456789.*'hlLjzt", rune(format[idx])) {
		if strings.ContainsRune("'hlLjzt", rune(format[idx])) { // sizes, which change nothing
			idx++
			continue
		}
		if format[idx] == '*' {
			w := num()
			w = max(-4096, min(4096, w))
			specBuf.WriteString(strconv.FormatInt(w, 10))
		} else {
			specBuf.WriteByte(format[idx])
		}
		idx++
	}
	if idx >= len(format) {
		out.WriteString(format[start:])
		return idx, false
	}
	verb := format[idx]
	specBuf.WriteByte(verb)
	spec := sanitizePrintfSpec(specBuf.String())
	switch verb {
	case 's':
		fmt.Fprintf(out, spec, nextVal())
	case 'b':
		val := nextVal()
		var sub strings.Builder
		for j := 0; j < len(val); j++ {
			if val[j] == '\\' {
				var stop bool
				j, stop = writePrintfEscape(&sub, val, j, d, true)
				if stop {
					out.WriteString(sub.String())
					return idx, true
				}
			} else {
				sub.WriteByte(val[j])
			}
		}
		out.WriteString(sub.String())
	case 'q':
		if d == DialectBash {
			out.WriteString(backslashed(nextVal()))
		} else {
			out.WriteString(shellQuote(nextVal()))
		}
	case '(': // %(FORMAT)T, a time
		end := strings.Index(format[idx:], ")T")
		if end < 0 {
			out.WriteString(format[start:])
			return len(format), false
		}
		when := time.Now().UTC()
		if n := num(); n > 0 {
			when = time.Unix(n, 0).UTC()
		}
		out.WriteString(strftime(format[idx+1:idx+end], when))
		return idx + end + 1, false
	case 'd', 'i':
		goSpec := spec[:len(spec)-1] + "d"
		fmt.Fprintf(out, goSpec, num())
	case 'u':
		goSpec := spec[:len(spec)-1] + "d"
		fmt.Fprintf(out, goSpec, uint64(num())) //nolint:gosec // POSIX %u formats two's-complement unsigned
	case 'x', 'X', 'o':
		fmt.Fprintf(out, spec, uint64(num())) //nolint:gosec // POSIX hex/octal formats unsigned
	case 'f', 'F', 'e', 'E', 'g', 'G':
		f, _ := strconv.ParseFloat(strings.TrimSpace(nextVal()), 64) //nolint:errcheck // non-numeric formats as 0 in shell printf
		fmt.Fprintf(out, spec, f)
	case 'c':
		v := nextVal()
		if v != "" {
			out.WriteByte(v[0])
		}
	default: // the caller reports it
	}
	return idx, false
}

// leadingNumber matches what strtoimax would read.
var leadingNumber = regexp.MustCompile(`^[-+]?(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)?`)

// parsePrintfInt reads a printf numeric argument, reporting whether it was
// one. A missing argument counts as 0.
func parsePrintfInt(raw string) (int64, bool) {
	// POSIX printf: leading ' or " evaluates to the ASCII/Unicode code point of the following char.
	if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"') {
		r, _ := utf8.DecodeRuneInString(raw[1:])
		return int64(r), true
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	if digits := leadingNumber.FindString(s); digits != s {
		n, _ := parsePrintfInt(digits) // as far as it is one
		return n, false
	}
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, true
	}
	if u, err := strconv.ParseUint(s, 0, 64); err == nil {
		return int64(u), true //nolint:gosec // POSIX wraps large unsigned constants into 64-bit int
	}
	return 0, false
}

func isShellSafeRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("@%+=:,./-_", r)
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !isShellSafeRune(r) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sanitizePrintfSpec rejects excessive field widths or precisions so an
// attacker cannot exhaust memory with e.g. printf '%999999999s' a.
func sanitizePrintfSpec(spec string) string {
	if len(spec) <= 2 {
		return spec
	}
	inner := spec[1 : len(spec)-1]
	for part := range strings.SplitSeq(inner, ".") {
		digits := strings.TrimLeft(part, "-+ #0")
		if len(digits) > 4 {
			return "%" + spec[len(spec)-1:]
		}
	}
	return spec
}

var bashBuiltinNames = []string{
	".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd",
	"command", "compgen", "complete", "compopt", "continue", "declare", "dirs",
	"disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc",
	"fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local",
	"logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray",
	"readonly", "return", "set", "shift", "shopt", "source", "suspend", "test",
	"times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias",
	"unset", "wait",
}
