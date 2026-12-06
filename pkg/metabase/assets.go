package metabase

import (
	"net/http"
	"strconv"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// buildTime is when the v0.46.6 jar was built; its bundled resources carry it.
var buildTime = time.Date(2023, 6, 29, 21, 27, 41, 0, time.UTC)

// assets are the frontend resources index.html references. Their bodies are
// stand-ins of the right type: enough for scanners and crawlers that fetch
// them, not a working frontend.
var assets = map[string]struct{ contentType, body string }{
	"/app/dist/vendor.bundle.js": {"application/javascript", "/*! For license information please see vendor.bundle.js.LICENSE.txt */\n" +
		`(self.webpackChunkmetabase=self.webpackChunkmetabase||[]).push([[736],{87363:(e,t,n)=>{"use strict";e.exports=n(52541)}}]);` + "\n"},
	"/app/dist/app-main.bundle.js": {"application/javascript", "/*! For license information please see app-main.bundle.js.LICENSE.txt */\n" +
		`(()=>{var e,t={34190:(e,t,n)=>{"use strict";n.r(t);var r=n(87363);window.MetabaseBootstrap=window._metabaseBootstrap||{};` +
		`window.MetabaseRoot="/";window.MetabaseLocalization={headers:{language:"en",` +
		`"plural-forms":"nplurals=2; plural=(n != 1);"},translations:{"":{}}}}},` +
		`n={};function r(e){var o=n[e];if(void 0!==o)return o.exports;var a=n[e]={exports:{}};` +
		`return t[e](a,a.exports,r),a.exports}r(34190)})();` + "\n"},
	"/app/dist/styles.bundle.css": {"text/css", `:root{--color-brand:#509ee3;--color-text-dark:#4c5773;--color-bg-light:#f9fbfc}` +
		`html,body{height:100%;margin:0}body{font-family:Lato,"Helvetica Neue",Helvetica,sans-serif;color:var(--color-text-dark)}` +
		`#root{height:100%}` + "\n"},
	"/app/assets/img/site.webmanifest": {"application/manifest+json", `{"name":"Metabase","short_name":"Metabase",` +
		`"icons":[{"src":"/app/assets/img/android-chrome-192x192.png","sizes":"192x192","type":"image/png"}],` +
		`"theme_color":"#509ee3","background_color":"#ffffff","display":"standalone"}` + "\n"},
	"/app/assets/img/favicon.ico": {"image/x-icon", "\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00" +
		"\x20\x00\x68\x04\x00\x00\x16\x00\x00\x00"},
	"/app/assets/img/apple-touch-icon.png": {"image/png", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\xb4\x00\x00\x00\xb4\x08\x06\x00\x00\x00"},
}

// asset serves a bundled frontend resource, or Metabase's 404.
func asset(p string, tls bool) webapp.Response {
	a, ok := assets[p]
	if !ok {
		return textResponse(http.StatusNotFound, "Not found.", tls)
	}
	return webapp.Response{
		Status: http.StatusOK,
		Header: http.Header{
			"Content-Type":   {a.contentType},
			"Content-Length": {strconv.Itoa(len(a.body))},
			"Last-Modified":  {buildTime.Format(http.TimeFormat)},
			"Cache-Control":  {"public, max-age=31536000"},
		},
		Body: []byte(a.body),
	}
}
