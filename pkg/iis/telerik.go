package iis

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// telerikPath is where Telerik UI for ASP.NET AJAX registers its handler,
// lowercased.
const telerikPath = "/telerik.web.ui.webresource.axd"

// telerikRegistered is what the handler answers a GET for its RadAsyncUpload
// endpoint with; scanners match it, misspelling included.
//
//nolint:misspell // Telerik's own text
const telerikRegistered = `{ "message" : "RadAsyncUpload handler is registered succesfully, ` +
	`however, it may not be accessed directly." }`

// maxTelerikParts bounds the multipart parts read from one upload.
const maxTelerikParts = 16

// handleTelerik answers Telerik.Web.UI.WebResource.axd when the site still
// registers it. Its RadAsyncUpload endpoint (?type=rau) is how
// CVE-2017-11317 and CVE-2019-18935 deliver their payload: the uploaded
// file is kept as a sample and acknowledged as Telerik does, and nothing
// in it is loaded. Without type it is the handler's combined script
// resource, which needs parameters the way WebResource.axd does.
func (a *App) handleTelerik(r *http.Request, body []byte) webapp.Response {
	if !strings.EqualFold(r.URL.Query().Get("type"), "rau") {
		return a.errorPage(http.StatusNotFound, "404.0", "Not Found",
			"The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.", r)
	}
	h := a.baseHeaders("application/json; charset=utf-8", true)
	if r.Method != http.MethodPost {
		return webapp.Response{Status: http.StatusOK, Header: h, Body: []byte(telerikRegistered)}
	}
	name, ctype, data := telerikUpload(r, body)
	if len(data) == 0 {
		return webapp.Response{Status: http.StatusOK, Header: h, Body: []byte(telerikRegistered)}
	}
	slog.Info("telerik RadAsyncUpload kept", "file", name, "bytes", len(data), "remote", r.RemoteAddr)
	webapp.RecordArtifact(r, "telerik-rau-"+name, data)
	// metaData is the encrypted upload record Telerik returns; its digest
	// stands in for one, the same for the same file.
	sum := sha256.Sum256(data)
	out, _ := json.Marshal(map[string]any{ //nolint:errcheck,errchkjson // marshalable literals
		"fileInfo": map[string]any{
			"FileName": name, "ContentType": ctype, "ContentLength": len(data),
			"DateJson": "1970-01-01T00:00:00.000Z", "Index": 0,
		},
		"metaData": base64.StdEncoding.EncodeToString(sum[:]),
	})
	return webapp.Response{Status: http.StatusOK, Header: h, Body: out}
}

// telerikUpload returns the name, content type and bytes of the file part
// of a RadAsyncUpload POST, or no bytes when it has none.
func telerikUpload(r *http.Request, body []byte) (name, ctype string, data []byte) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return "", "", nil
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for range maxTelerikParts {
		p, err := mr.NextPart()
		if err != nil {
			return "", "", nil
		}
		if p.FileName() == "" {
			continue
		}
		data, err := io.ReadAll(p)
		if err != nil {
			return "", "", nil
		}
		name := path.Base(strings.ReplaceAll(p.FileName(), `\`, "/"))
		return name, p.Header.Get("Content-Type"), data
	}
	return "", "", nil
}
