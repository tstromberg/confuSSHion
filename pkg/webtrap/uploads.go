package webtrap

import (
	"bytes"
	"errors"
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
	mediaType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type")) //nolint:errcheck // an unparsable type is not an upload
	switch mediaType {
	case "multipart/form-data":
		return "multipart", params["boundary"]
	case "application/octet-stream", "application/x-tar", "application/zip",
		"application/gzip", "application/x-gzip", "application/pdf", "application/wasm":
		return "raw", ""
	}
	disposition, params, _ := mime.ParseMediaType(r.Header.Get("Content-Disposition")) //nolint:errcheck // an unparsable header names no file
	if disposition == "attachment" || params["filename"] != "" {
		return "raw", ""
	}
	if _, p, ok := strings.Cut(r.URL.Path, "/containers/"); ok && r.Method == http.MethodPut &&
		strings.HasSuffix(p, "/archive") {
		return "raw", ""
	}
	return "", ""
}

// readRequest reads r's body, up to the limit its content type allows.
func readRequest(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	limit := int64(webapp.MaxBody)
	if kind, _ := uploadFormat(r); kind != "" {
		limit = maxUploadBody
	}
	return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
}

// uploadArtifacts returns the files carried by r's body, which is partial if
// reading it failed, and a note when capture stopped early.
func uploadArtifacts(r *http.Request, body []byte, partial bool) (files []holodeck.HTTPArtifact, note string) {
	kind, boundary := uploadFormat(r)
	switch kind {
	case "raw":
		if len(body) == 0 && partial {
			return nil, ""
		}
		_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Disposition")) //nolint:errcheck // no filename falls back to the URL path
		name := params["filename"]
		if name == "" {
			name = path.Base(r.URL.Path)
		}
		return []holodeck.HTTPArtifact{{Name: uploadName(name), Data: body, Partial: partial}}, ""
	case "multipart":
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				return files, ""
			}
			if err != nil {
				return files, fmt.Sprintf("multipart read: %v", err)
			}
			if part.FileName() == "" {
				continue
			}
			if len(files) == maxUploadParts {
				return files, "multipart file capture limit reached"
			}
			data, err := io.ReadAll(part)
			files = append(files, holodeck.HTTPArtifact{Name: uploadName(part.FileName()), Data: data, Partial: err != nil})
			if err != nil {
				return files, fmt.Sprintf("multipart file read: %v", err)
			}
		}
	default:
		return nil, ""
	}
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
