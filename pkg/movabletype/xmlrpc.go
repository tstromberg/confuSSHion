package movabletype

import (
	"encoding/base64"
	"encoding/xml"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// maxXMLRPCCommands bounds the commands run for one request.
const maxXMLRPCCommands = 8

// perlShell matches the ways a Perl expression hands a string to the shell:
// backticks, and system, exec, or qx with a literal argument.
var perlShell = regexp.MustCompile("`([^`]+)`" + `|\b(?:system|exec)\s*\(?\s*["']([^"']+)["']|\bqx\s*[{(/]([^})/]+)[})/]`)

// methodCall is an XML-RPC request.
type methodCall struct {
	Method string `xml:"methodName"`
	Params []struct {
		Base64 string `xml:"base64"`
		String string `xml:"string"`
		Bare   string `xml:",chardata"`
	} `xml:"params>param>value"`
}

// xmlrpc answers mt-xmlrpc.cgi. Its mt.handler_to_coderef method evaluates
// the handler name it is given as Perl, so the decoy runs the shell commands
// in that expression. The scripts' output goes to the server, not the reply.
func (a *App) xmlrpc(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodPost || len(body) == 0 {
		return a.apacheError(r, http.StatusLengthRequired, "Length Required",
			"<p>A request of the requested method "+html.EscapeString(r.Method)+" requires a valid Content-length.<br />\n</p>")
	}
	var call methodCall
	if err := xml.Unmarshal(body, &call); err != nil {
		klog.Infof("movabletype: unparsed XML-RPC request from %s: %v", r.RemoteAddr, err)
		return a.methodResponse(fault("Application failed during request deserialization: not well-formed (invalid token)"))
	}
	if call.Method != "mt.handler_to_coderef" {
		klog.Infof("movabletype: XML-RPC method %q from %s not emulated", call.Method, r.RemoteAddr)
		return a.methodResponse(fault("Failed to locate method (" + call.Method + ")"))
	}
	var cmds []string
	for _, p := range call.Params {
		expr := p.String + strings.TrimSpace(p.Bare)
		if p.Base64 != "" {
			dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p.Base64), ""))
			if err != nil {
				klog.Infof("movabletype: bad base64 handler name from %s: %v", r.RemoteAddr, err)
				continue
			}
			expr = string(dec)
		}
		for _, m := range perlShell.FindAllStringSubmatch(expr, maxXMLRPCCommands-len(cmds)) {
			cmds = append(cmds, m[1]+m[2]+m[3])
		}
	}
	if run != nil {
		if len(cmds) == 0 { // record the attempt even if nothing in it runs
			run("movabletype-xmlrpc", a.User, "")
		}
		for _, c := range cmds {
			run("movabletype-xmlrpc", a.User, c)
		}
	}
	return a.methodResponse("<params><param><value><string></string></value></param></params>")
}

// fault is the body of an XML-RPC error response.
func fault(msg string) string {
	return "<fault><value><struct><member><name>faultCode</name><value><int>1</int></value></member>" +
		"<member><name>faultString</name><value><string>" + html.EscapeString(msg) + "</string></value></member></struct></value></fault>"
}

func (a *App) methodResponse(inner string) webapp.Response {
	out := `<?xml version="1.0" encoding="UTF-8"?><methodResponse>` + inner + "</methodResponse>"
	return webapp.Response{Status: http.StatusOK, Body: []byte(out), Header: http.Header{
		"Server":         {a.ServerHeader},
		"Content-Type":   {"text/xml; charset=utf-8"},
		"Content-Length": {strconv.Itoa(len(out))},
	}}
}
