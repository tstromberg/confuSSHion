package webtrap

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Uploads have a separate evidence budget. Ordinary application requests
// continue to use the smaller parser budget.
const (
	maxUploadBody  = 1 << 20
	maxUploadParts = 16
)

func uploadFormat(r *http.Request) (kind, boundary string) {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return "", ""
	}
	mediaType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mediaType {
	case "multipart/form-data":
		return "multipart", params["boundary"]
	case "application/octet-stream", "application/x-tar", "application/zip",
		"application/gzip", "application/x-gzip", "application/pdf", "application/wasm":
		return "raw", ""
	}
	if disposition, params, _ := mime.ParseMediaType(r.Header.Get("Content-Disposition")); disposition == "attachment" || params["filename"] != "" {
		return "raw", ""
	}
	if _, p, ok := strings.Cut(r.URL.Path, "/containers/"); ok && r.Method == http.MethodPut &&
		strings.HasSuffix(p, "/archive") {
		return "raw", ""
	}
	return "", ""
}

func readRequest(w http.ResponseWriter, r *http.Request) ([]byte, []holodeck.HTTPArtifact, string, error) {
	kind, boundary := uploadFormat(r)
	limit := int64(webapp.MaxBody)
	if kind != "" {
		limit = maxUploadBody
	}
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	switch kind {
	case "raw":
		if len(body) != 0 || readErr == nil {
			_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Disposition"))
			name := params["filename"]
			if name == "" {
				name = path.Base(r.URL.Path)
			}
			return body, []holodeck.HTTPArtifact{{Name: uploadName(name), Data: body, Partial: readErr != nil}}, "", readErr
		}
	case "multipart":
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		var files []holodeck.HTTPArtifact
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return body, files, fmt.Sprintf("multipart read: %v", err), readErr
			}
			if part.FileName() == "" {
				continue
			}
			if len(files) == maxUploadParts {
				return body, files, "multipart file capture limit reached", readErr
			}
			data, err := io.ReadAll(part)
			files = append(files, holodeck.HTTPArtifact{Name: uploadName(part.FileName()), Data: data, Partial: err != nil})
			if err != nil {
				return body, files, fmt.Sprintf("multipart file read: %v", err), readErr
			}
		}
		return body, files, "", readErr
	}
	return body, nil, "", readErr
}

func uploadName(name string) string {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '_'
		}
		return r
	}, name)
	if name == "." || name == ".." || name == "/" || name == "" {
		return "upload"
	}
	return strings.ToValidUTF8(name[:min(len(name), 255)], "_")
}
