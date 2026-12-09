package geoserver

import (
	"bytes"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/aiapi"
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

func jettyError(status int, message, reqPath string) webapp.Response {
	if reqPath == "" {
		reqPath = "/"
	}
	escaped := html.EscapeString(reqPath)
	code := strconv.Itoa(status)
	body := "<html>\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html;charset=utf-8\"/>\n" +
		"<title>Error " + code + " " + message + "</title>\n</head>\n<body><h2>HTTP ERROR " + code + " " + message + "</h2>\n" +
		"<table>\n<tr><th>URI:</th><td>" + escaped + "</td></tr>\n" +
		"<tr><th>STATUS:</th><td>" + code + "</td></tr>\n" +
		"<tr><th>MESSAGE:</th><td>" + message + "</td></tr>\n" +
		"<tr><th>SERVLET:</th><td>-</td></tr>\n</table>\n" +
		"<hr/><a href=\"https://eclipse.org/jetty\">Powered by Jetty:// 9.4.54.v20240208</a><hr/>\n\n</body>\n</html>\n"
	return webapp.Response{
		Status: status,
		Header: http.Header{
			"Cache-Control": {"must-revalidate,no-cache,no-store"},
			"Content-Type":  {"text/html;charset=iso-8859-1"},
			"Server":        {"Jetty(9.4.54.v20240208)"},
		},
		Body: []byte(body),
	}
}

func jettyNotFound(reqPath string) webapp.Response {
	return jettyError(http.StatusNotFound, "Not Found", reqPath)
}

// nonPageExtensions are asset, config, or script extensions under /geoserver/
// that should return Jetty 404 rather than the GeoServer welcome HTML page.
var nonPageExtensions = map[string]bool{
	".bak": true, ".cfg": true, ".conf": true, ".css": true, ".env": true,
	".gif": true, ".ico": true, ".ini": true, ".jpeg": true, ".jpg": true,
	".js": true, ".json": true, ".jsp": true, ".log": true, ".map": true,
	".mjs": true, ".php": true, ".png": true, ".svg": true, ".txt": true,
	".woff": true, ".woff2": true, ".xml": true, ".yaml": true, ".yml": true,
	".zip": true,
}

func isStaticOrHiddenPath(p string) bool {
	if strings.Contains(p, "/.") {
		return true
	}
	ext := strings.ToLower(path.Ext(path.Base(p)))
	return ext != "" && nonPageExtensions[ext]
}

// Respond serves global and workspace OGC endpoints, capability discovery,
// and the map-preview page used by scanners to discover a feature type.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method == http.MethodConnect {
		uri := r.URL.Path
		if uri == "" {
			uri = r.Host
		}
		return jettyError(http.StatusMethodNotAllowed, "Method Not Allowed", uri)
	}
	cleanPath := path.Clean(r.URL.Path)
	if cleanPath == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		resp := response(http.StatusFound, "text/plain", "")
		resp.Header.Set("Location", "/geoserver/web/")
		return resp
	}
	if cleanPath != "/geoserver" && !strings.HasPrefix(cleanPath, "/geoserver/") {
		if resp, ok := aiapi.Respond(r, body, a.User, run); ok {
			return resp
		}
		return jettyNotFound(r.URL.Path)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		return response(405, "text/plain", "Method Not Allowed")
	}
	if len(body) > webapp.MaxBody {
		return exception("Request too large")
	}
	values, err := parameters(r.URL.RawQuery)
	if err != nil {
		return exception("Could not parse request")
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")) //nolint:errcheck // unmatched types use the query parameters
	if mediaType == "application/x-www-form-urlencoded" {
		form, err := parameters(string(body))
		if err != nil {
			return exception("Could not parse request")
		}
		maps.Copy(values, form)
	}
	op := values.Get("request")
	storedQueryID := values.Get("storedquery_id")
	var expressions []string
	for _, k := range []string{"valuereference", "propertyname", "filter", "cql_filter", "sld_body"} {
		expressions = append(expressions, values.Get(k))
	}
	if len(bytes.TrimSpace(body)) > 0 && bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
		xmlReq, xmlErr := parseXMLRequest(body, op)
		if xmlErr != nil {
			return exception("Could not parse XML request")
		}
		op = xmlReq.op
		if storedQueryID == "" && xmlReq.storedQueryID != "" {
			storedQueryID = xmlReq.storedQueryID
		}
		expressions = append(expressions, xmlReq.expressions...)
	}
	if strings.HasSuffix(cleanPath, "/org.geoserver.web.AboutGeoServerPage") {
		return response(200, "text/html;charset=UTF-8", `<!DOCTYPE html><html><head><title>GeoServer: About</title></head>
<body><h1>About GeoServer</h1><h2>GeoServer Version</h2><span id="version">`+Version+`</span></body></html>`)
	}
	endpoint := strings.ToLower(path.Base(cleanPath))
	if op != "" && cleanPath == "/geoserver" {
		endpoint = "ows"
	}
	switch endpoint {
	case "wfs", "wms", "ows", "wps":
	default:
		if r.Method == http.MethodPost {
			return response(404, "text/plain", "Not Found")
		}
		if isStaticOrHiddenPath(cleanPath) {
			return jettyNotFound(r.URL.Path)
		}
		return response(200, "text/html;charset=UTF-8", `<!DOCTYPE html>
<html><head><title>GeoServer: Welcome</title></head>
<body><h1>GeoServer</h1><p>Version `+Version+`</p>
<a href="/geoserver/wfs?service=WFS&amp;request=GetCapabilities">WFS capabilities</a>
<a href="/geoserver/topp/wfs?service=WFS&amp;request=GetFeature&amp;typeName=topp:states&amp;outputFormat=application/openlayers">OpenLayers</a>
</body>
</html>`)
	}
	return a.handleOGCRequest(op, storedQueryID, values, expressions, run)
}

func (a *App) handleOGCRequest(op, storedQueryID string, values url.Values, expressions []string, run webapp.Runner) webapp.Response {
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
			if storedQueryID != "" && storedQueryID != knownStoredQueryID {
				label := storedQueryID
				if len(label) > 128 {
					label = label[:128] + "..."
				}
				return exception("Unknown stored query: " + label)
			}
			return response(200, "application/xml", `<wfs:FeatureCollection xmlns:wfs="http://www.opengis.net/wfs/2.0"
 numberMatched="0" numberReturned="0"/>`)
		}
		return exception("No such attribute: " + values.Get("valuereference"))
	case "liststoredqueries":
		return response(200, "application/xml", storedQueries)
	case "describestoredqueries":
		return response(200, "application/xml", describedQueries)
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

const knownStoredQueryID = "urn:ogc:def:query:OGC-WFS::GetFeatureById"

type xmlRequestInfo struct {
	op            string
	storedQueryID string
	expressions   []string
}

// parseXMLRequest extracts the OGC operation name, optional StoredQuery ID,
// and candidate expressions from an XML request body.
func parseXMLRequest(body []byte, op string) (xmlRequestInfo, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	info := xmlRequestInfo{op: op}
	var text strings.Builder
	for {
		tok, tokErr := dec.Token()
		if errors.Is(tokErr, io.EOF) {
			return info, nil
		}
		if tokErr != nil {
			return info, tokErr
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if info.op == "" {
				info.op = t.Name.Local
			}
			isStoredQuery := strings.EqualFold(t.Name.Local, "StoredQuery")
			for _, attr := range t.Attr {
				info.expressions = append(info.expressions, attr.Value)
				if isStoredQuery && strings.EqualFold(attr.Name.Local, "id") && info.storedQueryID == "" {
					info.storedQueryID = attr.Value
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			info.expressions = append(info.expressions, text.String())
			text.Reset()
		default:
		}
	}
}

// parameters follows servlet query parsing: semicolons inside an XPath
// expression are data, and decoding happens exactly once.
func parameters(raw string) (url.Values, error) {
	values := url.Values{}
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(key)
		if err != nil {
			return nil, err
		}
		value, err = url.QueryUnescape(value)
		if err != nil {
			return nil, err
		}
		values.Add(strings.ToLower(key), value)
	}
	return values, nil
}

const storedQueries = `<?xml version="1.0" encoding="UTF-8"?>
<wfs:ListStoredQueriesResponse xmlns:wfs="http://www.opengis.net/wfs/2.0"
 xmlns:topp="http://www.openplans.org/topp">
<wfs:StoredQuery id="urn:ogc:def:query:OGC-WFS::GetFeatureById">
<wfs:Title>Get feature by identifier</wfs:Title>
<wfs:ReturnFeatureType>topp:states</wfs:ReturnFeatureType>
</wfs:StoredQuery></wfs:ListStoredQueriesResponse>`

const describedQueries = `<?xml version="1.0" encoding="UTF-8"?>
<wfs:DescribeStoredQueriesResponse xmlns:wfs="http://www.opengis.net/wfs/2.0"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:topp="http://www.openplans.org/topp">
<wfs:StoredQueryDescription id="urn:ogc:def:query:OGC-WFS::GetFeatureById">
<wfs:Title>Get feature by identifier</wfs:Title><wfs:Parameter name="ID" type="xsd:string"/>
<wfs:QueryExpressionText returnFeatureTypes="topp:states" language="urn:ogc:def:queryLanguage:OGC-WFS::WFS_QueryExpression"
 isPrivate="true"/></wfs:StoredQueryDescription></wfs:DescribeStoredQueriesResponse>`
