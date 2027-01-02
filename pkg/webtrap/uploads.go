package webtrap

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	// maxBody is the most of a request that is read. The servers simulated take
	// more, so a longer body is answered as well, unseen.
	maxBody        = 8 << 20
	maxUploadParts = 16
	maxNativeBody  = 3 << 20 // the Kubernetes API server's limit
	// maxRecordedBody is the most of a body a request record keeps: the master
	// takes no record larger than ingest.MaxPayloadBytes once encoded.
	maxRecordedBody = 1 << 20
	// maxScannedBody is how much of a body is searched for injections.
	maxScannedBody = 1 << 20
)

// largeBodies holds a token for each request whose body may go over smallBody,
// which bounds the memory they take together.
var largeBodies = make(chan struct{}, 16)

const smallBody = 1 << 20

// base64Run matches base64 long enough to be a file, in a form, where some of
// it may be percent-encoded, or in JSON, which may escape slashes.
var base64Run = regexp.MustCompile(`(?:[A-Za-z0-9+/_-]|%2[BbFf]|\\/){256,}(?:=|%3[Dd]){0,2}`)

var base64Unescape = strings.NewReplacer("%2B", "+", "%2b", "+", "%2F", "/", "%2f", "/", "%3D", "=", "%3d", "=", `\/`, "/")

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

// readRequest reads r's body, up to maxBody or what a webapp.TLSServer takes,
// and less while many others are large. The caller calls done when through with
// the body.
func readRequest(w http.ResponseWriter, r *http.Request, native bool) (body []byte, done func(), err error) {
	limit, done := int64(maxBody), func() {}
	if native {
		limit = maxNativeBody
	}
	if r.ContentLength < 0 || r.ContentLength > smallBody {
		select {
		case largeBodies <- struct{}{}:
			done = func() { <-largeBodies }
		default:
			limit = smallBody
		}
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	return body, done, err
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
		return expandUploadArtifacts([]holodeck.HTTPArtifact{{Name: uploadName(name), Data: body, Partial: partial}}), ""
	case "multipart":
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				return expandUploadArtifacts(files), ""
			}
			if err != nil {
				return expandUploadArtifacts(files), fmt.Sprintf("multipart read: %v", err)
			}
			if part.FileName() == "" {
				continue
			}
			if len(files) == maxUploadParts {
				return expandUploadArtifacts(files), "multipart file capture limit reached"
			}
			data, err := io.ReadAll(part)
			files = append(files, holodeck.HTTPArtifact{Name: uploadName(part.FileName()), Data: data, Partial: err != nil})
			if err != nil {
				return expandUploadArtifacts(files), fmt.Sprintf("multipart file read: %v", err)
			}
		}
	default:
		for _, run := range base64Run.FindAll(body, maxUploadParts) {
			blob, ok := webapp.DecodeBase64Blob("upload", []byte(base64Unescape.Replace(string(run))))
			if ok && (webapp.LooksLikeScript(blob.Data) || path.Ext(blob.Name) != ".txt") {
				files = append(files, holodeck.HTTPArtifact{Name: blob.Name, Data: blob.Data, Partial: partial})
			}
		}
		return expandUploadArtifacts(files), ""
	}
}

// expandUploadArtifacts decodes pure-base64 blobs before upload, appends
// opportunistically decompressed script bodies (e.g. raw-deflated/gzipped JS
// uploads when no graft is active), and extracts embedded sub-scripts,
// deduplicated by SHA-256.
func expandUploadArtifacts(files []holodeck.HTTPArtifact) []holodeck.HTTPArtifact {
	if len(files) == 0 {
		return files
	}
	seen := make(map[[32]byte]bool, len(files))
	out := make([]holodeck.HTTPArtifact, 0, len(files))
	appendUnique := func(file holodeck.HTTPArtifact) {
		sum := sha256.Sum256(file.Data)
		if seen[sum] {
			return
		}
		seen[sum] = true
		out = append(out, file)
	}
	for _, f := range files {
		if decoded, ok := webapp.DecodeBase64Blob(f.Name, f.Data); ok {
			appendUnique(holodeck.HTTPArtifact{Name: uploadName(decoded.Name), Data: decoded.Data, Partial: f.Partial})
			if webapp.LooksLikeScript(decoded.Data) {
				for _, sub := range webapp.ExtractEmbeddedScripts(decoded.Name, decoded.Data) {
					appendUnique(holodeck.HTTPArtifact{Name: uploadName(sub.Name), Data: sub.Data})
				}
			}
			continue
		}
		appendUnique(f)
		if decoded, ok := webapp.DecompressScript(f.Name, f.Data); ok {
			appendUnique(holodeck.HTTPArtifact{Name: uploadName(decoded.Name), Data: decoded.Data})
			for _, sub := range webapp.ExtractEmbeddedScripts(decoded.Name, decoded.Data) {
				appendUnique(holodeck.HTTPArtifact{Name: uploadName(sub.Name), Data: sub.Data})
			}
			continue
		}
		if webapp.LooksLikeScript(f.Data) {
			for _, sub := range webapp.ExtractEmbeddedScripts(f.Name, f.Data) {
				appendUnique(holodeck.HTTPArtifact{Name: uploadName(sub.Name), Data: sub.Data})
			}
		}
	}
	return out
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
