package webtrap

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const maxResponsePreview = 4096

// responseAudit describes what the application generated. It does not count
// network framing or claim that the client received the response.
type responseAudit struct {
	headers, preview  string
	status, bodyBytes int
	streamed          bool
}

func summarizeResponse(r *http.Request, resp webapp.Response) responseAudit {
	a := responseAudit{status: resp.Status, streamed: resp.Stream != nil}
	if a.status == 0 {
		a.status = http.StatusOK
	}
	body := resp.Body
	if resp.Raw != nil {
		if head, payload, ok := bytes.Cut(resp.Raw, []byte("\r\n\r\n")); ok {
			_, fields, _ := bytes.Cut(head, []byte("\r\n"))
			a.headers = formatBodyPreview(fields, maxResponsePreview)
			body = payload
		} else {
			body = resp.Raw
		}
	} else {
		var head strings.Builder
	fields:
		for _, k := range slices.Sorted(maps.Keys(resp.Header)) {
			for _, val := range resp.Header[k] {
				if head.Len()+len(k)+len(val)+4 > maxResponsePreview {
					head.WriteString("...(truncated)")
					break fields
				}
				fmt.Fprintf(&head, "%s: %s\r\n", k, val)
			}
		}
		a.headers = head.String()
		if r.Method == http.MethodHead || a.status < 200 ||
			a.status == http.StatusNoContent || a.status == http.StatusNotModified {
			body = nil
		}
	}
	a.bodyBytes = len(body)
	a.preview = formatBodyPreview(body, maxResponsePreview)
	return a
}

func (a responseAudit) transcript() string {
	return fmt.Sprintf("status=%d body_bytes=%d streamed=%t\n%s\nbody=%q",
		a.status, a.bodyBytes, a.streamed, a.headers, a.preview)
}
