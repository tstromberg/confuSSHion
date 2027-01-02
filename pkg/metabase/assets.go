package metabase

import (
	"embed"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

//go:embed frontend/favicon.ico frontend/apple-touch-icon.png frontend/site.webmanifest frontend/browserconfig.xml
var icons embed.FS

// dist are the bundles the page loads. Their bodies are stand-ins of the
// right type, as the real ones take tens of megabytes: enough for scanners
// and crawlers that fetch them, not a working frontend.
var dist = map[string]string{
	"runtime.62364c75fef26cec.js": `(()=>{"use strict";var e={},t={};function r(n){var o=t[n];if(void 0!==o)return o.exports;` +
		`var a=t[n]={id:n,loaded:!1,exports:{}};return e[n].call(a.exports,a,a.exports,r),a.loaded=!0,a.exports}r.m=e})();`,
	"vendor-styles.2969cad631c0daca.js": vendorChunk, "styles.9d1a2c7c0edb340b.js": vendorChunk, "vendor.9a25d6fd9e4f4497.js": vendorChunk,
	"app-main.11fa44071da7be4a.js": appChunk, "app-embed.ab7d4974dd5b41dd.js": appChunk, "app-public.095ee0237a8ff70e.js": appChunk,
	"vendor-styles.558717e701f73e5f.css": styles, "styles.77c80dc5001658ca.css": styles, "vendor.6eaeb9128bab7ca3.css": styles,
	"app-main.088ac4c34266d18a.css": styles, "app-embed.69d95cde4cf1ad84.css": styles, "app-public.bf6112686f624c63.css": styles,
}

const (
	vendorChunk = `"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[736],{87363:(e,t,n)=>{e.exports=n(52541)}}]);`
	appChunk    = `"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[792],{34190:(e,t,n)=>{n.r(t);var r=n(87363)}},` +
		`e=>{e.O(0,[736],()=>e(e.s=34190)),e.O()}]);`
	styles = `:root{--mb-color-brand:#509ee3;--mb-color-text-primary:#4c5773;--mb-color-background-light:#f9fbfc}` +
		`html,body{height:100%;margin:0}body{font-family:Lato,"Helvetica Neue",Helvetica,sans-serif;color:var(--mb-color-text-primary)}` +
		`#root{height:100%}`
)

// bundles replace the main page's bundles in those that may be framed.
var bundles = map[string]*strings.Replacer{
	"embed": strings.NewReplacer("app-main.11fa44071da7be4a.js", "app-embed.ab7d4974dd5b41dd.js",
		"app-main.088ac4c34266d18a.css", "app-embed.69d95cde4cf1ad84.css"),
	"public": strings.NewReplacer("app-main.11fa44071da7be4a.js", "app-public.095ee0237a8ff70e.js",
		"app-main.088ac4c34266d18a.css", "app-public.bf6112686f624c63.css"),
}

var assetTypes = map[string]string{
	".css": "text/css", ".ico": "image/x-icon", ".js": "text/javascript", ".png": "image/png", ".xml": "text/xml",
}

// asset serves the bundled frontend resource at p, or Metabase's 404.
func asset(p string) webapp.Response {
	dir, name := path.Split(p)
	body, ok := dist[name]
	ok = ok && dir == "/app/dist/"
	if dir == "/app/assets/img/" {
		data, err := icons.ReadFile("frontend/" + name)
		body, ok = string(data), err == nil
	}
	if !ok {
		return webapp.Response{Status: http.StatusNotFound, Header: headers(""), Body: []byte("Not found.")}
	}
	h := headers(assetTypes[path.Ext(name)])
	h["Last-Modified"] = []string{jarBuilt.Format(http.TimeFormat)}
	h["Content-Length"] = []string{strconv.Itoa(len(body))}
	if dir == "/app/dist/" {
		h["Cache-Control"] = []string{"public, max-age=31536000"}
		delete(h, "Expires")
	}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: []byte(body)}
}
