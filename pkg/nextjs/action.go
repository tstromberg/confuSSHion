package nextjs

import (
	"encoding/json"
	"slices"
	"strings"
)

// unescapeJS undoes the JSON and JavaScript string escaping that wraps code
// in a Flight body, so quotes around a command can be found.
func unescapeJS(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `'`, `'`, `"`, `"`, `\x27`, `'`).Replace(s)
}

// nodeCommand returns, as a shell command line, the command the JavaScript in
// src would start through child_process, or "" if it starts none.
func nodeCommand(src string) string {
	for _, call := range []string{"execSync(", "exec(", "spawnSync(", "spawn(", "execFileSync(", "execFile("} {
		for rest := src; ; {
			_, after, ok := strings.Cut(rest, call)
			if !ok {
				break
			}
			rest = after
			argv := jsArgs(after)
			if len(argv) == 0 {
				continue
			}
			if call == "exec(" || call == "execSync(" {
				return argv[0] // run by a shell, as given
			}
			return argvCommand(argv)
		}
	}
	return ""
}

// jsArgs reads the leading string literals of a call's argument list: a
// first string, then optionally an array of strings, as in
// spawn("sh", ["-c", "id"]).
func jsArgs(s string) []string {
	s = strings.TrimLeft(s, " \t\n")
	first, n, ok := jsString(s)
	if !ok {
		return nil
	}
	argv := []string{first}
	rest := strings.TrimLeft(s[n:], " \t\n")
	if rest, ok = strings.CutPrefix(rest, ","); !ok {
		return argv
	}
	rest = strings.TrimLeft(rest, " \t\n")
	if rest, ok = strings.CutPrefix(rest, "["); !ok {
		return argv
	}
	for {
		rest = strings.TrimLeft(rest, " \t\n,")
		arg, n, ok := jsString(rest)
		if !ok {
			return argv
		}
		argv = append(argv, arg)
		rest = rest[n:]
	}
}

// jsString decodes the quoted or template string literal at the start of s.
// A template literal is taken as written; its ${} expressions are not run.
func jsString(s string) (val string, n int, ok bool) {
	if s == "" || !strings.ContainsRune(`'"`+"`", rune(s[0])) {
		return "", 0, false
	}
	end := strings.IndexByte(s[1:], s[0])
	if end < 0 {
		return "", 0, false
	}
	return s[1 : end+1], end + 2, true
}

// argvCommand turns an argv into a command line, unwrapping "sh -c SCRIPT".
func argvCommand(argv []string) string {
	name := argv[0][strings.LastIndexByte(argv[0], '/')+1:]
	if len(argv) >= 3 && argv[1] == "-c" && slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh"}, name) {
		return argv[2]
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`|&;<>(){}*?[]#~!") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		quoted[i] = a
	}
	return strings.Join(quoted, " ")
}

// redirectDigest returns the payload's NEXT_REDIRECT digest with each ${...}
// expression replaced by the command output, as Node would render it.
func redirectDigest(src, out string) (string, bool) {
	i := strings.Index(src, "NEXT_REDIRECT;")
	if i < 0 {
		return "", false
	}
	tmpl := src[i:]
	if end := strings.IndexAny(tmpl, "'\"`"); end >= 0 {
		tmpl = tmpl[:end]
	}
	var b strings.Builder
	for {
		pre, expr, ok := strings.Cut(tmpl, "${")
		b.WriteString(pre)
		if !ok {
			break
		}
		_, tmpl, ok = strings.Cut(expr, "}")
		if !ok {
			break
		}
		b.WriteString(out)
	}
	return b.String(), true
}

// jsonString quotes s as a JSON string.
func jsonString(s string) string {
	raw, _ := json.Marshal(s) //nolint:errcheck,errchkjson // a string always marshals
	return string(raw)
}
