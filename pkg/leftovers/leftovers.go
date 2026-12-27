// Package leftovers answers the paths scanners try on any web server, as if
// old PHP had been left beside the application serving it: PHPUnit's
// eval-stdin.php (CVE-2017-9841) and a WordPress login.
package leftovers

import (
	"crypto/md5" //nolint:gosec // emulates PHP md5()
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// maxCalls bounds the expressions evaluated from one PHP payload.
const maxCalls = 8

const (
	evalStdin    = "/phpunit/phpunit/src/Util/PHP/eval-stdin.php" // scanners try many prefixes
	singleQuoted = `'(?:[^'\\]|\\.)*'`
	doubleQuoted = `"(?:[^"\\]|\\.)*"`
	quoted       = singleQuoted + "|" + doubleQuoted
	concatPart   = `\s*\.\s*(?:` + quoted + `)`
)

var (
	// phpCall matches a literal that is echoed or given to a function:
	// echo or print, then the function, then base64_decode, then the literal.
	// Keep a quoted literal's concatenation in the same match.
	phpCall = regexp.MustCompile(`(?:\b(echo|print)\b[\s(]*)?(?:\b(system|passthru|shell_exec|exec|popen|proc_open|md5)\s*\(\s*)?` +
		`(base64_decode\s*\(\s*)?(?:(` + quoted + `)((?:` + concatPart + `)*)|` + "`([^`]+)`)")
	phpConcatPart = regexp.MustCompile(`\s*\.\s*(` + quoted + `)`)
	// phpWrapped matches a whole payload hidden in eval(base64_decode(...)).
	phpWrapped = regexp.MustCompile(`\beval\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]+)['"]`)
	phpEscapes = strings.NewReplacer(`\\`, `\`, `\'`, `'`, `\"`, `"`)
)

// Respond answers r if it asks for one of the leftover PHP pages, recording
// payloads and logins through run and running a payload's commands as user.
func Respond(r *http.Request, body []byte, user string, run webapp.Runner) (webapp.Response, bool) {
	p := path.Clean("/" + r.URL.Path)
	switch {
	case strings.HasSuffix(p, evalStdin):
		var out string
		if (r.Method == http.MethodPost || r.Method == http.MethodGet) && strings.Contains(string(body), "<?") {
			out = eval(r, "phpunit-eval-stdin", "eval-stdin", string(body), user, run)
		}
		return page(out), true
	case IsPHPCGI(r, body):
		return page(eval(r, "php-cgi-inject", "php-cgi", string(body), user, run)), true
	case p == "/wp-login.php":
		var msg string
		if r.Method == http.MethodPost {
			name := webapp.FormValue(r, body, "log")
			if run != nil {
				run("wordpress-login", name, "")
			}
			msg = `<div id="login_error" class="notice notice-error"><p><strong>Error:</strong> The password you entered for the username <strong>` +
				html.EscapeString(name) + "</strong> is incorrect.</p></div>\n"
		}
		return page(strings.Replace(wpLogin, "<!--error-->", msg, 1)), true
	default:
		return webapp.Response{}, false
	}
}

// IsPHPCGI reports whether r injects php-cgi arguments that run its body
// as PHP (CVE-2012-1823, CVE-2024-4577).
func IsPHPCGI(r *http.Request, body []byte) bool {
	return (r.Method == http.MethodPost || r.Method == http.MethodGet) &&
		isPHPCGIInput(r.URL.RawQuery) && strings.Contains(string(body), "<?")
}

// isPHPCGIInput reports whether rawQuery carries PHP-CGI argument injection
// flags (CVE-2024-4577 / CVE-2012-1823) prepending php://input.
func isPHPCGIInput(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	q := strings.ToLower(rawQuery)
	for range 2 {
		if u, err := url.QueryUnescape(q); err == nil {
			q = u
		}
	}
	return strings.Contains(q, "auto_prepend_file") && strings.Contains(q, "php://input") &&
		(strings.Contains(q, "-d") || strings.Contains(q, "\xadd") || strings.Contains(q, "allow_url_include"))
}

// eval returns what the PHP in src would print: its echoed literals and
// hashes, and the output of the commands it hands to the shell.
func eval(r *http.Request, method, stem, src, user string, run webapp.Runner) string {
	if m := phpWrapped.FindStringSubmatch(src); m != nil {
		if decoded := decode(m[1]); decoded != "" {
			if len(strings.TrimSpace(src))-len(m[0]) < 32 {
				webapp.RecordScript(r, stem+"-decoded.php", []byte(decoded))
			} else {
				webapp.RecordScript(r, stem+".php", []byte(src))
			}
			src = decoded
		} else {
			webapp.RecordScript(r, stem+".php", []byte(src))
		}
	} else {
		webapp.RecordScript(r, stem+".php", []byte(src))
	}
	var out strings.Builder
	ran := false
	for _, m := range phpCall.FindAllStringSubmatch(src, maxCalls) {
		echoed, fn := m[1] != "", m[2]
		var arg string
		if m[6] != "" { // backticks
			fn, arg = "shell_exec", m[6]
		} else {
			arg = unquotePHP(m[4])
		}
		if m[3] != "" {
			arg = decode(arg)
		}
		switch {
		case fn == "md5":
			sum := md5.Sum([]byte(arg)) //nolint:gosec // emulates PHP md5()
			if echoed {
				out.WriteString(hex.EncodeToString(sum[:]))
			}
		case fn == "":
			if echoed {
				out.WriteString(arg)
				for _, part := range phpConcatPart.FindAllStringSubmatch(m[5], -1) {
					out.WriteString(unquotePHP(part[1]))
				}
			}
		case run != nil:
			ran = true
			stdout, _ := run(method, user, arg)
			if echoed || fn == "system" || fn == "passthru" {
				out.WriteString(stdout)
			}
		default:
		}
	}
	if !ran && run != nil { // record the payload even if nothing in it runs
		run(method, user, "")
	}
	return out.String()
}

func unquotePHP(s string) string {
	return phpEscapes.Replace(s[1 : len(s)-1])
}

func decode(s string) string {
	clean := strings.Join(strings.Fields(s), "")
	dec, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		dec, err = base64.RawStdEncoding.DecodeString(clean)
	}
	if err != nil {
		klog.Infof("leftovers: undecodable base64 in PHP payload: %v", err)
	}
	return string(dec)
}

func page(body string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Body: []byte(body), Header: http.Header{
		"Content-Type": {"text/html; charset=UTF-8"},
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
	}}
}

const wpLogin = `<!DOCTYPE html>
<html lang="en-US">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<title>Log In &lsaquo; Blog &#8212; WordPress</title>
<meta name='robots' content='max-image-preview:large, noindex, noarchive' />
</head>
<body class="login no-js login-action-login wp-core-ui locale-en-us">
<div id="login">
<h1 class="wp-login-logo"><a href="https://wordpress.org/">Powered by WordPress</a></h1>
<!--error--><form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" required="required" /></p>
<div class="user-pass-wrap"><label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20"
 autocomplete="current-password" required="required" /></div>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In" />
<input type="hidden" name="redirect_to" value="/wp-admin/" /><input type="hidden" name="testcookie" value="1" /></p>
</form>
<p id="nav"><a class="wp-login-lost-password" href="/wp-login.php?action=lostpassword">Lost your password?</a></p>
</div>
</body>
</html>
`
