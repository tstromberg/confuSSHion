package metabase

import (
	"strings"
)

// Command returns, as a shell command line, the OS command that an H2
// connection string would start through java.lang.Runtime.exec or
// java.lang.ProcessBuilder inside a trigger or alias body, or "" if it
// starts none. The honeypot runs the result in the persona's simulated shell,
// never on the host.
func Command(db string) string {
	for _, marker := range []string{".exec(", "ProcessBuilder"} {
		_, args, ok := strings.Cut(db, marker)
		if !ok {
			continue
		}
		if argv := argvAt(args); len(argv) > 0 {
			return shellCommand(argv)
		}
	}
	return ""
}

// argvAt parses the first argument list in s: either one string, split on
// whitespace as Runtime.exec(String) does, or several strings or an array.
// Empty brackets, as in new String[]{...}, and an array holding only an
// overload signature, as in JavaScript's ProcessBuilder["(java.lang.String[])"],
// are skipped.
func argvAt(s string) []string {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			list, _ := literals(s[i:])
			if len(list) == 1 {
				return strings.Fields(list[0])
			}
			return list
		case '[', '{':
			list, n := literals(s[i+1:])
			if len(list) == 0 || len(list) == 1 && strings.HasPrefix(list[0], "(") {
				i += n // String[] before {...}, or a signature
				continue
			}
			return list
		case ')', ';', '$':
			return nil
		default:
		}
	}
	return nil
}

// literals parses comma-separated string literals up to a closing ], }, or
// ), returning them and the number of bytes consumed.
func literals(s string) (list []string, n int) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			lit, size, ok := literal(s[i:])
			if !ok {
				return list, i
			}
			list = append(list, lit)
			i += size - 1
		case ']', '}', ')':
			return list, i + 1
		default:
		}
	}
	return list, len(s)
}

// literal decodes the Java or JavaScript string literal at the start of s,
// returning its value and length; ok is false if it is unterminated.
func literal(s string) (val string, n int, ok bool) {
	quote := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == quote:
			return b.String(), i + 1, true
		case c == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, false
}

// shellCommand turns an argv into a command line for the simulated shell.
// "sh -c SCRIPT" and "cmd /c LINE" become the script itself.
func shellCommand(argv []string) string {
	name := strings.ToLower(argv[0])
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	if len(argv) >= 3 {
		switch name {
		case "sh", "bash", "dash", "ash", "ksh", "ksh93", "zsh":
			if argv[1] == "-c" {
				return argv[2]
			}
		case "cmd", "cmd.exe":
			if strings.EqualFold(argv[1], "/c") {
				return strings.Join(argv[2:], " ")
			}
		default:
		}
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " ")
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`|&;<>(){}*?[]#~!") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
