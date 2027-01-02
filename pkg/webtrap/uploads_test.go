package webtrap

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

func TestCaptureUploadsEvenWhenHandlerRejects(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "tiny.bin")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte{0, 0xff, 0x7f}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPut, "/missing", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	resp := httptest.NewRecorder()
	srv.ServeHTTP(resp, req)
	if resp.Code != http.StatusNotFound {
		t.Fatalf("upload changed the route response: %d", resp.Code)
	}
	sessions, err := st.ListSessions(t.Context(), 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %d, %v", len(sessions), err)
	}
	if want := int64(resp.Body.Len()); want == 0 || sessions[0].TXBytes != want {
		t.Fatalf("session TXBytes = %d, response body = %d bytes", sessions[0].TXBytes, want)
	}
	ref := soleSample(t, st, sessions[0].SID)
	blob, err := st.GetBlob(t.Context(), ref.SHA256)
	if err != nil || ref.Op != "http-upload" || ref.Path != "tiny.bin" || !bytes.Equal(blob.Data, data) {
		t.Fatalf("ref = %+v, blob = %+v, error = %v", ref, blob, err)
	}
	events, err := st.ListEvents(t.Context(), sessions[0].SID)
	if err != nil || len(events) != 3 || events[1].Kind != "http-upload" || events[2].Kind != "http-response" {
		t.Fatalf("events = %+v, %v", events, err)
	}
}

func TestOversizedBodiesDoNotReachApplication(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	post := func(size int) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", size)))
		req.Header.Set("Next-Action", "placeholder")
		resp := httptest.NewRecorder()
		srv.ServeHTTP(resp, req)
		return resp
	}
	if resp := post(maxBody + 1); strings.Contains(resp.Body.String(), "Request Entity") ||
		!sessionAs(t, st, "http/request-evidence", "www-data") || sessionAs(t, st, "http/nextjs-action", "portal") {
		t.Fatalf("partial upload reached application or was not audited: %d %s", resp.Code, resp.Body)
	}
	recs, err := st.ListUnsyncedRequestRecords(t.Context(), 2)
	if err != nil || len(recs) != 1 || len(recs[0].Body) != maxRecordedBody || recs[0].BodyBytes != maxBody || recs[0].BodyComplete {
		t.Errorf("records = %d, %v, want one of %d bytes that says the body had more", len(recs), err, maxRecordedBody)
	}
}

// TestBase64FormIsSampled posts a program as FreeBSD's Metabase was sent one:
// several times over in a form, to a page that takes none.
func TestBase64FormIsSampled(t *testing.T) {
	program := append([]byte("MZ\x90\x00"), bytes.Repeat([]byte{0xfb, 0xff, 7, 0, 'x'}, 12_000)...)
	text := base64.StdEncoding.EncodeToString(program)
	for name, tc := range map[string]struct{ kind, body string }{
		"raw":     {"application/x-www-form-urlencoded", strings.Repeat("d="+text+"&", 4)},
		"escaped": {"application/x-www-form-urlencoded", "a=1&d=" + url.QueryEscape(text)},
		"json":    {"application/json", `{"n":1,"d":"` + strings.ReplaceAll(text, "/", `\/`) + `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := freebsdamd64.New(nil, freebsdamd64.Config{})
			if err != nil {
				t.Fatal(err)
			}
			srv, st := newPersonaServer(t, p, metabase.HTTPPort)
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.kind)
			if resp := serve(srv, req); resp.Code != http.StatusOK || resp.Body.Len() != 0 {
				t.Errorf("answered %d %q, want Metabase's empty 200", resp.Code, resp.Body)
			}
			sessions, err := st.ListSessions(t.Context(), 10)
			if err != nil || len(sessions) != 1 {
				t.Fatalf("sessions = %d, %v", len(sessions), err)
			}
			ref := soleSample(t, st, sessions[0].SID)
			blob, err := st.GetBlob(t.Context(), ref.SHA256)
			if err != nil || !bytes.Equal(blob.Data, program) || ref.Path != "upload.exe" {
				t.Errorf("sample %q is not the program (%v)", ref.Path, err)
			}
		})
	}
}

func TestHTTPWritesUseTheirOwnSession(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	results := make(chan holodeck.ExecResult, 2)
	const payload = "0123456789abcdef0123456789abcdef0123456789"
	for _, target := range []string{"/tmp/first.txt", "/tmp/second.txt"} {
		go func() {
			results <- srv.Runner.Exec(t.Context(), &holodeck.ExecRequest{
				RemoteAddr: "203.0.113.1:4200", AuthMethod: "http/test", User: "root",
				Cmd: "printf " + payload + " > " + target,
			})
		}()
	}
	seen := map[string]bool{}
	for range 2 {
		res := <-results
		if res.ExitCode != 0 {
			t.Fatalf("simulated command failed: %+v", res)
		}
		ref := soleSample(t, st, res.SID)
		if ref.Command != "printf "+payload+" > "+ref.Path || seen[ref.Path] {
			t.Fatalf("incorrectly attributed write: %+v", ref)
		}
		seen[ref.Path] = true
	}
}

func soleSample(t *testing.T, st *store.Store, sid string) store.SampleRef {
	t.Helper()
	refs, err := st.ListSampleRefsBySession(t.Context(), sid)
	if err != nil || len(refs) != 1 {
		t.Fatalf("session %s samples = %+v, %v", sid, refs, err)
	}
	return refs[0]
}
