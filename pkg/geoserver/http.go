package geoserver

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

var runtimeExec = regexp.MustCompile(`(?i)exec\s*\(\s*java\.lang\.Runtime\.getRuntime\s*\(\s*\)\s*,`)

// Command extracts common Runtime.exec and ProcessBuilder payloads without
// evaluating XPath, Java, or JavaScript. Runtime.exec(String) is tokenized
// by the existing Java parser, preserving shell metacharacters as arguments.
func Command(s string) string {
	s = runtimeExec.ReplaceAllString(s, ".exec(")
	return metabase.Command(s)
}

func response(status int, kind, body string) webapp.Response {
	return webapp.Response{Status: status, Header: http.Header{"Content-Type": {kind}, "Server": {"Jetty(9.4.54.v20240208)"}}, Body: []byte(body)}
}

func exception(msg string) webapp.Response {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(msg)) //nolint:errcheck // bytes.Buffer writes never fail
	return response(400, "application/xml", `<?xml version="1.0" encoding="UTF-8"?>
<ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0">
<ows:Exception exceptionCode="NoApplicableCode">
<ows:ExceptionText>`+b.String()+`</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`)
}

// Respond serves global and workspace OGC endpoints, capability discovery,
// and the map-preview page used by scanners to discover a feature type.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean(r.URL.Path)
	if p != "/geoserver" && !strings.HasPrefix(p, "/geoserver/") {
		return response(404, "text/html", "<h1>Not Found</h1>")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		return response(405, "text/plain", "Method Not Allowed")
	}
	if len(body) > webapp.MaxBody {
		return exception("Request too large")
	}
	values := url.Values{}
	for k, v := range r.URL.Query() {
		values[strings.ToLower(k)] = v
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return exception("Could not parse request")
		}
		for k, v := range form {
			values[strings.ToLower(k)] = v
		}
	}
	op := values.Get("request")
	var expressions []string
	for _, k := range []string{"valuereference", "propertyname", "filter", "cql_filter", "sld_body"} {
		expressions = append(expressions, values.Get(k))
	}
	if len(bytes.TrimSpace(body)) > 0 && bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
		dec := xml.NewDecoder(bytes.NewReader(body))
		var text strings.Builder
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return exception("Could not parse XML request")
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if op == "" {
					op = t.Name.Local
				}
				for _, attr := range t.Attr {
					expressions = append(expressions, attr.Value)
				}
			case xml.CharData:
				text.Write(t)
			case xml.EndElement:
				expressions = append(expressions, text.String())
				text.Reset()
			default:
			}
		}
	}
	switch strings.ToLower(path.Base(p)) {
	case "wfs", "wms", "ows", "wps":
	default:
		if r.Method == http.MethodPost {
			return response(404, "text/plain", "Not Found")
		}
		return response(200, "text/html;charset=UTF-8", `<!DOCTYPE html>
<html><head><title>GeoServer: Welcome</title></head>
<body><h1>GeoServer</h1><p>Version `+Version+`</p>
<a href="/geoserver/wfs?service=WFS&amp;request=GetCapabilities">WFS capabilities</a>
<a href="/geoserver/topp/wfs?service=WFS&amp;request=GetFeature&amp;typeName=topp:states">typeName=topp:states</a>
</body>
</html>`)
	}
	switch strings.ToLower(op) {
	case "getpropertyvalue", "getfeature", "getmap", "getfeatureinfo", "getlegendgraphic", "execute":
		for _, expr := range expressions {
			if cmd := Command(expr); cmd != "" {
				if run != nil {
					run("geoserver-exploit", a.User, cmd)
				}
				return exception("java.lang.ClassCastException: java.lang.ProcessImpl cannot be cast to org.opengis.feature.type.AttributeDescriptor")
			}
		}
		if run != nil {
			run("geoserver-probe", a.User, "")
		}
		if strings.EqualFold(op, "GetFeature") {
			return response(200, "application/xml", `<wfs:FeatureCollection xmlns:wfs="http://www.opengis.net/wfs/2.0"
 numberMatched="0" numberReturned="0"/>`)
		}
		return exception("No such attribute: " + values.Get("valuereference"))
	case "getcapabilities":
		if run != nil {
			run("geoserver-probe", a.User, "")
		}
		return response(200, "application/xml", `<?xml version="1.0"?>
<wfs:WFS_Capabilities xmlns:wfs="http://www.opengis.net/wfs/2.0" xmlns:ows="http://www.opengis.net/ows/1.1"
 xmlns:topp="http://www.openplans.org/topp" version="2.0.0">
<ows:ServiceIdentification>
<ows:Title>GeoServer WFS</ows:Title>
<ows:ServiceType>WFS</ows:ServiceType>
<ows:ServiceTypeVersion>2.0.0</ows:ServiceTypeVersion>
</ows:ServiceIdentification>
<wfs:FeatureTypeList>
<wfs:FeatureType>
<wfs:Name>topp:states</wfs:Name>
<wfs:Title>USA Population</wfs:Title>
<wfs:DefaultCRS>urn:ogc:def:crs:EPSG::4326</wfs:DefaultCRS>
</wfs:FeatureType>
</wfs:FeatureTypeList>
</wfs:WFS_Capabilities>`)
	case "describefeaturetype":
		return response(200, "application/xml", `<xsd:schema xmlns:xsd="http://www.w3.org/2001/XMLSchema"
 targetNamespace="http://www.openplans.org/topp">
<xsd:element name="states" type="xsd:string"/>
</xsd:schema>`)
	default:
		return exception("Could not determine geoserver request from http request")
	}
}
