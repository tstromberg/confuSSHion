package windows11

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func legacyApp(t *testing.T, newEnv func(map[string]*vfs.Node, Config) (*Env, error)) webapp.App {
	t.Helper()
	e, err := newEnv(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	return e.WebSites()[0].App
}

func TestLegacyWebMethods(t *testing.T) {
	nt4 := legacyApp(t, NewNT40)
	nt351 := legacyApp(t, NewNT351)
	for _, tt := range []struct {
		name   string
		app    webapp.App
		method string
		status int
		want   string
	}{
		{"IIS 4.0 POST static", nt4, http.MethodPost, http.StatusMethodNotAllowed, "405 Method Not Allowed"},
		{"IIS 4.0 CONNECT", nt4, http.MethodConnect, http.StatusNotImplemented, "501 Not Implemented"},
		{"IIS 4.0 unknown verb", nt4, "ZDAY", http.StatusNotImplemented, "501 Not Implemented"},
		{"IIS 4.0 TRACE", nt4, http.MethodTrace, http.StatusOK, "TRACE / HTTP/1.1"},
		{"IIS 4.0 OPTIONS", nt4, http.MethodOptions, http.StatusOK, ""},
		{"IIS 4.0 HEAD", nt4, http.MethodHead, http.StatusOK, "Under Construction"},
		{"IIS 1.0 POST static", nt351, http.MethodPost, http.StatusNotImplemented, "501 Not Implemented"},
		{"IIS 1.0 OPTIONS", nt351, http.MethodOptions, http.StatusNotImplemented, "501 Not Implemented"},
	} {
		req := httptest.NewRequest(tt.method, "/", http.NoBody)
		if tt.method == http.MethodConnect {
			req = httptest.NewRequest(tt.method, "cloudflare.com:443", http.NoBody)
		}
		resp := tt.app.Respond(req, nil, nil)
		if resp.Status != tt.status || !strings.Contains(string(resp.Body), tt.want) {
			t.Errorf("%s => %d %q, want %d containing %q", tt.name, resp.Status, resp.Body, tt.status, tt.want)
		}
	}
	post := nt4.Respond(httptest.NewRequest(http.MethodPost, "/", http.NoBody), nil, nil)
	if got := post.Header.Get("Allow"); got != "OPTIONS, TRACE, GET, HEAD" {
		t.Errorf("IIS 4.0 405 Allow = %q", got)
	}
	opt := nt4.Respond(httptest.NewRequest(http.MethodOptions, "/", http.NoBody), nil, nil)
	if !strings.Contains(opt.Header.Get("Public"), "PUT") {
		t.Errorf("IIS 4.0 OPTIONS Public = %q", opt.Header.Get("Public"))
	}
	get := nt4.Respond(httptest.NewRequest(http.MethodGet, "/", http.NoBody), nil, nil)
	if etag := strings.Join(map[string][]string(get.Header)["ETag"], ""); !strings.HasPrefix(etag, `"`) || !strings.Contains(etag, ":") || len(etag) < 16 {
		t.Errorf("IIS 4.0 ETag = %q, want FILETIME:change", etag)
	}
}

func TestLegacyWebDirectories(t *testing.T) {
	nt4 := legacyApp(t, NewNT40)
	get := func(target string) webapp.Response {
		req := webapp.WithFileReader(httptest.NewRequest(http.MethodGet, target, http.NoBody), func(_, p string) ([]byte, error) {
			switch p {
			case "/C/Inetpub/wwwroot/images", "/C/Inetpub/wwwroot/site":
				return nil, vfs.ErrIsDir
			case "/C/Inetpub/wwwroot/site/Default.htm":
				return []byte("<p>site</p>"), nil
			}
			return nil, vfs.ErrNotExist
		})
		return nt4.Respond(req, nil, nil)
	}
	for _, tt := range []struct {
		target string
		status int
		want   string
	}{
		{"/images/", http.StatusForbidden, "Directory Listing Denied"},
		{"/site/", http.StatusOK, "<p>site</p>"},
		{"/owa/", http.StatusNotFound, "404 Object Not Found"},
		{"/geoserver/web/", http.StatusNotFound, "404 Object Not Found"},
	} {
		resp := get(tt.target)
		if resp.Status != tt.status || !strings.Contains(string(resp.Body), tt.want) {
			t.Errorf("GET %s => %d %q, want %d containing %q", tt.target, resp.Status, resp.Body, tt.status, tt.want)
		}
	}
}
