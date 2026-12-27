package webtrap

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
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
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", webapp.MaxBody+1)))
	req.Header.Set("Next-Action", "placeholder")
	resp := httptest.NewRecorder()
	srv.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge || !sessionAs(t, st, "http/request-evidence", "www-data") ||
		sessionAs(t, st, "http/nextjs-action", "portal") {
		t.Fatalf("partial upload reached application or was not audited: %d", resp.Code)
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
