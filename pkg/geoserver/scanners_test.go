package geoserver

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// These sequences exercise the discovery gates in public scanners before
// they submit a command, rather than only testing an isolated payload.
func TestScannerDiscovery(t *testing.T) {
	a := New(Install{User: "geoserver"})
	get := func(target string) webapp.Response {
		return a.Respond(httptest.NewRequest(http.MethodGet, target, http.NoBody), nil, nil)
	}
	t.Run("nuclei", func(t *testing.T) {
		page := get("/geoserver/web/wicket/bookmarkable/org.geoserver.web.demo.MapPreviewPage")
		feature := regexp.MustCompile(`typeName=([^&\]]+)`).FindSubmatch(page.Body)
		if page.Status != 200 || len(feature) != 2 || string(feature[1]) != "topp:states" {
			t.Fatalf("feature extraction: %q", feature)
		}
		target := "/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=" + string(feature[1]) + "&valueReference=" + url.QueryEscape(`exec(java.lang.Runtime.getRuntime(),'echo scanner-canary')`)
		var command string
		resp := a.Respond(httptest.NewRequest(http.MethodGet, target, http.NoBody), nil, func(_, _, cmd string) (string, string) { command = cmd; return "", "" })
		if command != "echo scanner-canary" || resp.Status != 400 {
			t.Fatalf("command %q status %d", command, resp.Status)
		}
	})
	t.Run("metasploit", func(t *testing.T) {
		page := get("/geoserver/web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage")
		if page.Status != 200 || !strings.Contains(string(page.Body), "GeoServer Version") || !strings.Contains(string(page.Body), `<span id="version">`+Version+`</span>`) {
			t.Fatalf("version discovery: %s", page.Body)
		}
		resp := get("/geoserver/wfs?request=ListStoredQueries&service=wfs")
		var queries struct {
			Queries []struct {
				Types []string `xml:"ReturnFeatureType"`
			} `xml:"StoredQuery"`
		}
		if err := xml.Unmarshal(resp.Body, &queries); err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 || len(queries.Queries) != 1 || len(queries.Queries[0].Types) != 1 {
			t.Fatalf("feature discovery: %s", resp.Body)
		}
		body := `<wfs:GetPropertyValue service='WFS' version='2.0.0' xmlns:wfs='http://www.opengis.net/wfs/2.0'>
<wfs:Query typeNames="` + queries.Queries[0].Types[0] + `"/>
<wfs:valueReference>exec(java.lang.Runtime.getRuntime(), "sh -c echo${IFS}d2hvYW1p|base64${IFS}-d|sh")</wfs:valueReference>
</wfs:GetPropertyValue>`
		var command string
		resp = a.Respond(httptest.NewRequest(http.MethodPost, "/geoserver/wfs", http.NoBody), []byte(body), func(_, _, cmd string) (string, string) { command = cmd; return "", "" })
		if resp.Status != 400 || !strings.Contains(string(resp.Body), "ClassCastException") || command != "echo${IFS}d2hvYW1p|base64${IFS}-d|sh" {
			t.Fatalf("status %d command %q response %s", resp.Status, command, resp.Body)
		}
	})
}

func TestServletParameters(t *testing.T) {
	a := New(Install{})
	expr := `exec(java.lang.Runtime.getRuntime(),'echo a;b')`
	for _, form := range []bool{false, true} {
		raw := "service=WFS&request=GetPropertyValue&valueReference=" + strings.ReplaceAll(url.QueryEscape(expr), "%3B", ";")
		target := "/geoserver?" + raw
		var body []byte
		if form {
			target = "/geoserver/ows"
			body = []byte(raw)
		}
		req := httptest.NewRequest(http.MethodPost, target, http.NoBody)
		if form {
			req.Header.Set("Content-Type", "Application/X-Www-Form-Urlencoded; charset=UTF-8")
		}
		var command string
		resp := a.Respond(req, body, func(_, _, cmd string) (string, string) { command = cmd; return "", "" })
		if command != "echo 'a;b'" || resp.Status != 400 {
			t.Errorf("form %t: command %q status %d", form, command, resp.Status)
		}
	}
}

func TestFrontDoorContexts(t *testing.T) {
	a := New(Install{})
	sites := a.WithSites([]webapp.Site{{Port: 80, App: otherApp{}}, {Port: 443, TLS: true, App: otherApp{}}, {Port: 8080, App: otherApp{}}})
	if len(sites) != 3 {
		t.Fatalf("listener count %d", len(sites))
	}
	for _, site := range sites {
		resp := site.App.Respond(httptest.NewRequest(http.MethodGet, "/geoserver/wfs?service=WFS&request=ListStoredQueries", http.NoBody), nil, nil)
		if resp.Status != 200 || !strings.Contains(string(resp.Body), "ReturnFeatureType") {
			t.Errorf("port %d: %d %s", site.Port, resp.Status, resp.Body)
		}
		resp = site.App.Respond(httptest.NewRequest(http.MethodGet, "/", http.NoBody), nil, nil)
		if string(resp.Body) != "Kestra" {
			t.Errorf("root app replaced on port %d", site.Port)
		}
	}
	if !sites[1].TLS {
		t.Fatal("HTTPS listener lost TLS")
	}
}
