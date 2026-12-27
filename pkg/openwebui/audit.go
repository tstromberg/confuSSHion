package openwebui

import (
	"encoding/json"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const auditRedaction = "[redacted]"

// AuditRoute tells collectors which Open WebUI requests carry credentials in
// their bodies and which endpoints use its bearer sessions.
func AuditRoute(target string) (auth, protected bool) {
	p, _, _ := strings.Cut(target, "?")
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	switch path.Clean("/" + p) {
	case signupPath, signinPath:
		return true, true
	case functionCreatePath:
		return false, true
	default:
		return false, false
	}
}

// AuditHeader hides credential values without modifying the HTTP request.
func AuditHeader(name, value string) string {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return auditRedaction
	default:
		return value
	}
}

// AuditAuthResponse preserves the session response fields with its token masked.
// An incomplete legacy body is omitted because it could contain part of a token.
func AuditAuthResponse(body string) string {
	if body == "" {
		return ""
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil || fields == nil {
		return auditRedaction
	}
	if _, ok := fields["token"]; ok {
		fields["token"] = json.RawMessage(`"[redacted]"`)
	}
	data, _ := json.Marshal(fields)
	return string(data)
}

// AuditHeaderBlock masks credentials in older stored HTTP header previews.
func AuditHeaderBlock(block string) string {
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if ok {
			if masked := AuditHeader(name, strings.TrimSpace(value)); masked == auditRedaction {
				lines[i] = name + ": " + masked
				if strings.HasSuffix(line, "\r") {
					lines[i] += "\r"
				}
			}
		}
	}
	return strings.Join(lines, "\n")
}

// AuditSessionKind matches the simulator's HTTP and HTTPS session labels.
func AuditSessionKind(method string) (auth, protected bool) {
	_, kind, _ := strings.Cut(method, "/")
	switch kind {
	case "openwebui-signup", "openwebui-signin":
		return true, true
	case "openwebui-function":
		return false, true
	default:
		return false, false
	}
}

// AuditEvent masks historical session transcripts before public display.
func AuditEvent(method, kind, output string) string {
	auth, protected := AuditSessionKind(method)
	if !protected {
		return output
	}
	switch kind {
	case "http":
		headers, rest, separated := strings.Cut(output, "\n\n")
		headers = AuditHeaderBlock(headers)
		if auth && separated {
			return headers + "\n\n" + auditRedaction
		}
		if separated {
			return headers + "\n\n" + rest
		}
		return headers
	case "http-submission":
		if auth {
			before, _, _ := strings.Cut(output, " password ")
			return before
		}
	case "http-response":
		headers, quoted, ok := strings.Cut(output, "\n\nbody=")
		if !ok {
			if auth {
				return auditRedaction
			}
			return output
		}
		headers = AuditHeaderBlock(headers)
		if auth {
			body, err := strconv.Unquote(quoted)
			if err != nil {
				body = auditRedaction
			}
			quoted = strconv.Quote(AuditAuthResponse(body))
		}
		return headers + "\n\nbody=" + quoted
	}
	return output
}
