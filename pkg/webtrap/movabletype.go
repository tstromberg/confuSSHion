package webtrap

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"k8s.io/klog/v2"
)

const (
	mtServerHeader = "Apache/2.4.62 (Unix)"
	mtVersion      = "8.4.1"
)

// handleMovableTypeWizard simulates a Movable Type install left with its
// setup wizard reachable (mt-wizard.cgi, under any directory). The wizard's
// mail step pipes a test message to the configured sendmail_path through a
// shell, so shell syntax in that parameter runs commands as the web server
// user. The decoy runs them in the persona's simulated shell, and the output
// precedes the page, as a child sharing the CGI's stdout would produce.
func handleMovableTypeWizard(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	if path.Base(r.URL.Path) != "mt-wizard.cgi" {
		return Response{}, false
	}
	headers := map[string]string{"Server": mtServerHeader}
	sendmail := extractFormParam(r, body, "sendmail_path")
	mode := extractFormParam(r, body, "__mode")
	if sendmail == "" && r.Method != http.MethodPost {
		return Response{Status: http.StatusOK, Headers: headers, Body: mtWizardPage(r.URL.Path, mode)}, true
	}

	cmd := ""
	if strings.ContainsAny(sendmail, ";|&`$\n<>") {
		cmd = sendmail + " -oi -t"
	}
	klog.Infof("movabletype wizard from=%s path=%s mode=%q sendmail_path=%q", r.RemoteAddr, r.URL.Path, mode, sendmail)
	var out string
	if run != nil {
		res := run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			AuthMethod:    "http/movabletype-wizard",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.RequestURI(),
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
		out = res.Stdout
	}
	return Response{Status: http.StatusOK, Headers: headers, Body: out + mtMailPage(r.URL.Path, sendmail)}, true
}

func mtWizardPage(script, mode string) string {
	step := "Welcome to Movable Type"
	if mode != "" {
		step = "Mail Configuration"
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%[1]s | Movable Type</title>
<link rel="stylesheet" href="/mt-static/css/simple.css?v=%[2]s">
</head>
<body id="wizard">
<div id="container"><div id="ctl"><h1 id="brand">Movable Type</h1></div>
<div id="content"><h2>%[1]s</h2>
<p>Before you can begin blogging, you must configure your Movable Type installation.</p>
<form method="post" action="%[3]s">
<input type="hidden" name="__mode" value="cfg_email">
<label for="mail_transfer">Mail Delivery</label>
<select id="mail_transfer" name="mail_transfer"><option value="sendmail" selected>Sendmail</option><option value="smtp">SMTP Server</option></select>
<label for="sendmail_path">Sendmail Path</label>
<input type="text" id="sendmail_path" name="sendmail_path" value="/usr/sbin/sendmail">
<label for="test_mail_address">Send email to</label>
<input type="text" id="test_mail_address" name="test_mail_address" value="">
<button type="submit" name="test" value="1">Send Test Email</button>
<button type="submit" name="continue" value="1">Continue</button>
</form></div>
<div id="footer">Movable Type %[2]s</div></div>
</body>
</html>
`, step, mtVersion, html.EscapeString(script))
}

func mtMailPage(script, sendmail string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Mail Configuration | Movable Type</title></head>
<body id="wizard">
<div id="content"><h2>Mail Configuration</h2>
<p class="msg msg-success">Your email configuration is complete. A test message was sent using %s.</p>
<form method="post" action="%s"><input type="hidden" name="__mode" value="optional">
<button type="submit">Continue</button></form></div>
<div id="footer">Movable Type %s</div>
</body>
</html>
`, html.EscapeString(sendmail), html.EscapeString(script), mtVersion)
}
