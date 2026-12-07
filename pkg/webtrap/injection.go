package webtrap

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Exploits are sprayed at every listener, so many land on a persona whose
// application has no such route: an OpenWrt webapi call on a Metabase port,
// say. The application's answer stands, but the commands such a request
// plants are still worth recording, and running them in the persona's
// shell fetches the next stage the way the target device would.

const (
	maxInjected      = 4    // commands taken from one request
	maxInjectedBytes = 4096 // longest command taken
	maxScanBytes     = 1 << 16
	injectedUser     = "root" // the embedded devices these exploits target run their CGIs as root
)

// commandWord is a word that starts the commands exploits plant.
const commandWord = `(?:cd|wget|curl|tftp|ftpget|busybox|sh|bash|echo|chmod|rm|nc|ncat|mkdir|perl|python3?)`

var (
	// dropper matches what an injected command does when it is an
	// intrusion and not a probe for one: fetch, decode, or run a payload.
	dropper = regexp.MustCompile(`\b(?:wget|curl|tftp|ftpget|busybox|nc|ncat|base64)\b|/dev/tcp/|\|\s*(?:ba)?sh\b|\bchmod\b`)

	// systemCall matches a system() call with a string literal, as awk and
	// Python's os module spell it.
	systemCall = regexp.MustCompile(`system\(\s*"((?:[^"\\]|\\.)*)"\s*\)`)

	// shellArgs matches the argument array of a shell run with -c, as
	// Java's Runtime.exec, Python's subprocess, or a JSON Cmd spells it.
	shellArgs = regexp.MustCompile(`"(?:/bin/)?(?:ba)?sh"\s*,\s*"-c"\s*,\s*"((?:[^"\\]|\\.)*)"`)

	// unquote decodes the escapes of the string literals above that matter
	// to a command.
	unquote = strings.NewReplacer(`\"`, `"`, `\\`, `\`)

	// commandLine matches a value that is a command line itself, as a cmd
	// parameter or an exec's argument is: a command word and its arguments.
	commandLine = regexp.MustCompile(`^[({\s]*` + commandWord + `\s+\S`)

	// separated matches a command spliced after a shell separator.
	separated = regexp.MustCompile(`(?:;|&&|\|\||\||\n)\s*(` + commandWord + `(?:\s.*|$))`)

	// shellshock matches a function definition in a header and what follows.
	shellshock = regexp.MustCompile(`^\(\)\s*\{[^}]*\};\s*(.+)`)

	// comment ends a spliced command at a shell comment: "# " or a trailing "#".
	comment = regexp.MustCompile(`\s#(?:\s.*)?$|;\s*#.*$`)
)

// injectedCommands returns the shell commands r plants in its target,
// query, headers, or body, if any of them fetches or runs a payload.
func injectedCommands(r *http.Request, body []byte) []string {
	var cmds []string
	for _, v := range requestValues(r, body) {
		for _, c := range commandsIn(v) {
			if len(c) > maxInjectedBytes || overlaps(cmds, c) {
				continue
			}
			if cmds = append(cmds, c); len(cmds) == maxInjected {
				return cmds
			}
		}
	}
	return cmds
}

// overlaps reports whether c is already among cmds, or holds or is held by
// one of them, as the inner command of a substitution is.
func overlaps(cmds []string, c string) bool {
	for _, have := range cmds {
		if strings.Contains(have, c) || strings.Contains(c, have) {
			return true
		}
	}
	return false
}

// requestValues returns the strings of r an exploit could put a command in,
// decoded: path, query values, header values, and the body's form values,
// JSON strings, or text.
func requestValues(r *http.Request, body []byte) []string {
	vals := append([]string{r.URL.Path}, formValues(r.URL.RawQuery)...)
	for _, vs := range r.Header {
		vals = append(vals, vs...)
	}
	body = body[:min(len(body), maxScanBytes)]
	var doc any
	if json.Unmarshal(body, &doc) == nil {
		return jsonStrings(doc, vals)
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return append(vals, formValues(string(body))...)
	}
	return append(vals, string(body))
}

// formValues returns the values of a query string or form body. Unlike
// url.ParseQuery, it keeps a pair holding a semicolon, as spliced commands
// often do.
func formValues(q string) []string {
	var vals []string
	for pair := range strings.SplitSeq(q, "&") {
		_, v, _ := strings.Cut(pair, "=")
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		if v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// jsonStrings appends the string values in a decoded JSON document.
func jsonStrings(doc any, vals []string) []string {
	switch v := doc.(type) {
	case string:
		return append(vals, v)
	case []any:
		for _, e := range v {
			vals = jsonStrings(e, vals)
		}
	case map[string]any:
		for _, e := range v {
			vals = jsonStrings(e, vals)
		}
	default:
	}
	return vals
}

// commandsIn returns the payload commands v would run if spliced into a
// shell command line, an awk program, or a Python one, or uploaded in a web
// shell: system() calls, sh -c argument arrays, a shellshock function's
// trailer, and $( ) and backquote substitutions; or,
// as those mark where a command starts and ends, v whole when it is a
// command line, or else what follows a separator.
func commandsIn(v string) []string {
	var found []string
	for _, re := range []*regexp.Regexp{systemCall, shellArgs} {
		for _, m := range re.FindAllStringSubmatch(v, -1) {
			found = append(found, unquote.Replace(m[1]))
		}
	}
	if m := shellshock.FindStringSubmatch(v); m != nil {
		found = append(found, m[1])
	}
	found = append(found, substitutions(v)...)
	var cmds []string
	for _, c := range found {
		if c = strings.TrimSpace(c); dropper.MatchString(c) {
			cmds = append(cmds, c)
		}
	}
	if len(cmds) > 0 {
		return cmds
	}
	c := v
	if !commandLine.MatchString(v) {
		m := separated.FindStringSubmatch(v)
		if m == nil {
			return nil
		}
		c = m[1]
	}
	c = strings.TrimRight(comment.ReplaceAllString(strings.TrimSpace(c), ""), `'"; `)
	if !dropper.MatchString(c) {
		return nil
	}
	return []string{c}
}

// substitutions returns the commands in v's $( ) and backquote
// substitutions.
func substitutions(v string) []string {
	var cmds []string
	for i := strings.Index(v, "$("); i >= 0; {
		depth, end := 0, -1
		for j := i + 1; j < len(v) && end < 0; j++ {
			switch v[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = j
				}
			default:
			}
		}
		if end < 0 {
			break
		}
		cmds = append(cmds, v[i+2:end])
		next := strings.Index(v[end:], "$(")
		if next < 0 {
			break
		}
		i = end + next
	}
	for rest := v; ; {
		_, after, ok := strings.Cut(rest, "`")
		inner, tail, closed := strings.Cut(after, "`")
		if !ok || !closed {
			break
		}
		cmds = append(cmds, inner)
		rest = tail
	}
	return cmds
}
