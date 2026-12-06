package web

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type parsedHTTPRequest struct {
	method  string
	target  string
	body    string
	headers []httpHeaderPair
}

type httpHeaderPair struct {
	name  string
	value string
}

// clientPrompt returns a shell prompt representing the remote HTTP client,
// visually separating attacker requests from commands run on the honeypot.
func clientPrompt(sess *store.Session, full bool) string {
	if !full {
		return "client$ "
	}
	if sess != nil {
		if ip := sanitizeOneLine(sess.RemoteIP, 64); ip != "" {
			return fmt.Sprintf("client@%s:~$ ", ip)
		}
	}
	return "client:~$ "
}

// formatHTTPCurl renders an HTTP request event as a curl invocation from a
// client prompt, preserving method, target URL, headers, and request body.
// Legacy "that ran nothing" visit summaries return ok=false so they keep
// rendering as plain output.
func formatHTTPCurl(sess *store.Session, ev *ingest.Event, multiline bool) (prompt, cmd string, ok bool) {
	if ev == nil || ev.Kind != "http" {
		return "", "", false
	}
	if strings.Contains(ev.Output, " that ran nothing, ") {
		return "", "", false
	}
	req, parsed := parseHTTPRequestEvent(sess, ev)
	if !parsed {
		return "", "", false
	}

	scheme := "http"
	if sess != nil && (sess.AuthMethod == "https" || strings.HasPrefix(sess.AuthMethod, "https/")) {
		scheme = "https"
	}

	reqURL, hostConsumed := buildCurlURL(scheme, sess, req)

	var lead strings.Builder
	lead.WriteString("curl")
	if scheme == "https" {
		lead.WriteString(" -k")
	}
	if req.method != "GET" || req.body != "" {
		lead.WriteString(" -X ")
		lead.WriteString(req.method)
	}
	lead.WriteByte(' ')
	lead.WriteString(shellQuoteCurl(reqURL))

	parts := []string{lead.String()}
	for _, hdr := range req.headers {
		if hostConsumed && strings.EqualFold(hdr.name, "Host") {
			hostConsumed = false
			continue
		}
		if req.body != "" && strings.EqualFold(hdr.name, "Content-Length") {
			continue
		}
		parts = append(parts, "-H "+shellQuoteCurl(hdr.name+": "+hdr.value))
	}
	if req.body != "" {
		body := req.body
		if !multiline {
			body = sanitizeOneLine(body, 0)
		}
		parts = append(parts, "--data-raw "+shellQuoteCurl(body))
	}

	sep := " "
	if multiline {
		sep = " \\\n  "
	}
	return clientPrompt(sess, multiline), strings.Join(parts, sep), true
}

func parseHTTPRequestEvent(sess *store.Session, ev *ingest.Event) (parsedHTTPRequest, bool) {
	if req, ok := parseHTTPExchange(ev.Output); ok {
		return req, true
	}
	method, target, hasSpace := strings.Cut(strings.TrimSpace(sanitizeTerminal(ev.Input)), " ")
	target = strings.TrimSpace(target)
	if !hasSpace || !isHTTPMethod(method) || target == "" {
		return parsedHTTPRequest{}, false
	}
	req := parsedHTTPRequest{method: method, target: target}
	if sess != nil && len(sess.Logins) <= 1 {
		for i := range sess.SSHRequests {
			sr := sess.SSHRequests[i]
			if sr.Type != "http-header" {
				continue
			}
			name, val, hasColon := strings.Cut(sanitizeTerminal(sr.Value), ":")
			name = strings.TrimSpace(name)
			if !hasColon || name == "" {
				continue
			}
			req.headers = append(req.headers, httpHeaderPair{name: name, value: strings.TrimSpace(val)})
		}
	}
	return req, true
}

func parseHTTPExchange(raw string) (parsedHTTPRequest, bool) {
	clean := sanitizeTerminal(raw)
	if clean == "" {
		return parsedHTTPRequest{}, false
	}
	head, body, hasBody := strings.Cut(clean, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return parsedHTTPRequest{}, false
	}
	method, target, ok := parseHTTPRequestLine(lines[0])
	if !ok {
		return parsedHTTPRequest{}, false
	}
	req := parsedHTTPRequest{method: method, target: target}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, val, hasColon := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !hasColon || name == "" {
			continue
		}
		req.headers = append(req.headers, httpHeaderPair{name: name, value: strings.TrimSpace(val)})
	}
	if hasBody {
		req.body = strings.TrimSuffix(body, "\n")
	}
	return req, true
}

func parseHTTPRequestLine(line string) (method, target string, ok bool) {
	firstSpace := strings.IndexByte(line, ' ')
	lastSpace := strings.LastIndexByte(line, ' ')
	if firstSpace <= 0 || lastSpace <= firstSpace {
		return "", "", false
	}
	method = line[:firstSpace]
	target = strings.TrimSpace(line[firstSpace+1 : lastSpace])
	proto := strings.TrimSpace(line[lastSpace+1:])
	if !isHTTPMethod(method) || target == "" || !strings.HasPrefix(proto, "HTTP/") {
		return "", "", false
	}
	return method, target, true
}

func isHTTPMethod(method string) bool {
	if method == "" || len(method) > 16 {
		return false
	}
	for i := range len(method) {
		ch := method[i]
		if ch < 'A' || ch > 'Z' {
			return false
		}
	}
	return true
}

func buildCurlURL(scheme string, sess *store.Session, req parsedHTTPRequest) (reqURL string, hostConsumed bool) {
	hostHdr := ""
	for _, hdr := range req.headers {
		if strings.EqualFold(hdr.name, "Host") {
			hostHdr = hdr.value
			break
		}
	}
	if strings.HasPrefix(req.target, "http://") || strings.HasPrefix(req.target, "https://") {
		if u, err := url.Parse(req.target); err == nil && u.Host != "" && strings.EqualFold(u.Host, hostHdr) {
			return req.target, true
		}
		return req.target, false
	}

	var authority string
	if isSafeAuthority(hostHdr) {
		authority = hostHdr
		hostConsumed = true
	} else {
		authority = fallbackAuthority(sess)
	}

	target := req.target
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	return scheme + "://" + authority + target, hostConsumed
}

func isSafeAuthority(host string) bool {
	if host == "" {
		return false
	}
	return !strings.ContainsAny(host, " \t\r\n/?#@'\"\\")
}

func fallbackAuthority(sess *store.Session) string {
	if sess != nil {
		if addr := sanitizeOneLine(sess.LocalAddr, 128); addr != "" && !strings.HasPrefix(addr, ":") && isSafeAuthority(addr) {
			return addr
		}
		if host := sanitizeOneLine(sess.Hostname, 128); host != "" && isSafeAuthority(host) {
			return host
		}
	}
	return "localhost"
}

func shellQuoteCurl(src string) string {
	return "'" + strings.ReplaceAll(src, "'", `'\''`) + "'"
}
