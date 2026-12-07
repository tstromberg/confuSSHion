package webtrap

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// hnapInjection handles the observed SOAPAction command substitution. A
// complete SOAP envelope is required even when the sender closes a body
// shorter than its declared Content-Length. Other read errors stay errors.
func hnapInjection(r *http.Request, body []byte, readErr error, run webapp.Runner) (webapp.Response, bool) {
	if r.Method != http.MethodPost || r.URL.Path != "/HNAP1/" || (readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF)) {
		return webapp.Response{}, false
	}
	action := strings.Trim(strings.TrimSpace(r.Header.Get("SOAPAction")), `"`)
	const prefix = "http://purenetworks.com/HNAP1/"
	if !strings.HasPrefix(action, prefix+"`") || !strings.HasSuffix(action, "`") {
		return webapp.Response{}, false
	}
	cmd := strings.TrimSuffix(strings.TrimPrefix(action, prefix+"`"), "`")
	if strings.TrimSpace(cmd) == "" || strings.Contains(cmd, "`") {
		return webapp.Response{}, false
	}
	var envelope struct {
		XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
		Body    struct {
			Action xml.Name `xml:",any"`
		} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&envelope); err != nil || envelope.Body.Action.Space != prefix || envelope.Body.Action.Local != "AddPortMapping" {
		return webapp.Response{}, false
	}
	// Reject any additional XML document or non-whitespace following it.
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return webapp.Response{}, false
		}
		if chars, ok := tok.(xml.CharData); !ok || strings.TrimSpace(string(chars)) != "" {
			return webapp.Response{}, false
		}
	}
	webapp.RunResult(r, run, "hnap-soapaction", "root", cmd)
	return deviceReply(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><AddPortMappingResponse xmlns="http://purenetworks.com/HNAP1/"><AddPortMappingResult>OK</AddPortMappingResult></AddPortMappingResponse></soap:Body></soap:Envelope>`), true
}
