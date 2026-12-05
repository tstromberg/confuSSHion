package webtrap

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"k8s.io/klog/v2"
)

// nextBuildID is the build the decoy's Flight responses claim to be from.
const nextBuildID = "qX3m9vL2kTzR8wYpN4cHd"

// handleNextJSRSC answers React Server Function calls (any POST carrying a
// Next-Action header), the entry point of React2Shell (CVE-2025-55182,
// CVE-2025-66478). Exploits smuggle server-side JavaScript in the Flight
// form body that runs child_process; the command is read out as text, never
// evaluated, and run in the persona's simulated shell. When the payload
// reports its result through a NEXT_REDIRECT digest, as scanners use to
// confirm the bug, the answer carries the output the same way.
func handleNextJSRSC(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	if r.Method != http.MethodPost || r.Header.Get("Next-Action") == "" {
		return Response{}, false
	}
	src := unescapeJS(string(body))
	cmd := nodeCommand(src)
	klog.Infof("nextjs server action from=%s path=%s action=%q cmd=%q", r.RemoteAddr, r.URL.Path, r.Header.Get("Next-Action"), cmd)

	var out string
	if run != nil {
		res := run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			AuthMethod:    "http/nextjs-rsc",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.RequestURI(),
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
		out = strings.TrimSpace(res.Stdout)
	}

	headers := map[string]string{
		"Server":        "", // Next.js sends none
		"X-Powered-By":  "Next.js",
		"Vary":          "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Accept-Encoding",
		"Cache-Control": "no-store, must-revalidate",
	}
	if digest, ok := redirectDigest(src, out); ok {
		// NEXT_REDIRECT;<type>;<url>;<status>;
		parts := strings.Split(digest, ";")
		if len(parts) >= 3 {
			headers["X-Action-Redirect"] = parts[2] + ";" + parts[1]
		}
		return Response{
			Status:      http.StatusSeeOther,
			ContentType: "text/x-component",
			Headers:     headers,
			Body:        `0:{"a":"$@1","f":"","b":"` + nextBuildID + `"}` + "\n" + `1:E{"digest":` + jsonString(digest) + "}\n",
		}, true
	}
	// Production builds hide server errors behind an opaque digest.
	return Response{
		Status:      http.StatusInternalServerError,
		ContentType: "text/x-component",
		Headers:     headers,
		Body:        `0:{"a":"$@1","f":"","b":"` + nextBuildID + `"}` + "\n" + `1:E{"digest":"2971658870"}` + "\n",
	}, true
}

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
