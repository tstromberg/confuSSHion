package web

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestHTTPRequestEvidenceSeparatesNextStageUploadAndShell(t *testing.T) {
	sess := &store.Session{
		AuthMethod: "http/nextjs-action",
		Events: []ingest.Event{
			{Kind: "http", LoginSID: "one", Output: "POST /login?token=hidden HTTP/1.1\n\nInert fixture labels: _prefix __proto__ constructor prototype.emit"},
			{Kind: "http-upload", LoginSID: "one", Output: `filename="fixture.bin" captured_bytes=154 sha256=example partial=true stored=true`},
			{Kind: "http-response", LoginSID: "one", Output: "status=303 body_bytes=10 streamed=false\nbody=hidden"},
			{Kind: "http", LoginSID: "two", Input: "POST /login?token=other"},
			{Kind: "cmd", LoginSID: "two", Input: "printf 'hello'", Output: "hello"},
		},
	}
	blocks := transcriptBlocks(sess)
	if len(blocks) != 2 {
		t.Fatalf("got %d blocks, want 2", len(blocks))
	}
	first, second := blocks[0], blocks[1]
	if first.Request == nil || first.Request.CVE != "CVE-2025-55182" || first.Request.Path != "/login" ||
		first.Request.Status != 303 || first.Term != nil || len(first.Request.Actions) != 2 {
		t.Fatalf("first block = %+v / %+v", first.Request, first.Term)
	}
	if upload, stage := first.Request.Actions[0], first.Request.Actions[1]; upload.Code != "fixture.bin" ||
		upload.Detail != "154 bytes captured (partial upload)" || stage.Label != "Next stage" {
		t.Fatalf("actions = %+v", first.Request.Actions)
	}
	if second.Request == nil || second.Request.CVE != "" || second.Term == nil || len(second.Term.Lines) != 2 ||
		second.Term.Lines[0].Text != "printf 'hello'" || second.Term.Lines[1].Text != "hello" {
		t.Fatalf("second block = %+v / %+v", second.Request, second.Term)
	}
	thumb := thumbTerm(sess, sess.Events[:1])
	if len(thumb.Lines) != 1 || thumb.Lines[0].Text != "POST /login · CVE-2025-55182" {
		t.Fatalf("thumbnail = %+v", thumb.Lines)
	}
}

func TestHTTPRequestEvidenceDoesNotAttachAnUnmatchedShellEvent(t *testing.T) {
	sess := &store.Session{AuthMethod: "https/geoserver-exploit", Events: []ingest.Event{
		{Kind: "http", LoginSID: "one", Input: "POST https://sample.invalid/a%2Fb?omit=token"},
		{Kind: "cmd", LoginSID: "other", Input: "echo separate"},
	}}
	blocks := transcriptBlocks(sess)
	if len(blocks) != 2 || blocks[0].Request == nil || blocks[0].Request.Path != "/a%2Fb" ||
		blocks[0].Term != nil || blocks[1].Request != nil || blocks[1].Term == nil {
		t.Fatalf("blocks = %+v", blocks)
	}
	if lines := blocks[1].Term.Lines; len(lines) != 1 || !strings.Contains(lines[0].Text, "echo separate") {
		t.Fatalf("standalone terminal = %+v", lines)
	}
}

func TestHTTPRequestEvidenceLabelsNemesIIS(t *testing.T) {
	sess := &store.Session{
		AuthMethod: "http/iis-nemesiis",
		Events: []ingest.Event{
			{Kind: "http", LoginSID: "one", Input: "GET /(X(A))/test/default.aspx"},
			{Kind: "cmd", LoginSID: "one", Input: "whoami", Output: `iis apppool\defaultapppool`},
		},
	}
	blocks := transcriptBlocks(sess)
	if len(blocks) != 1 || blocks[0].Request == nil {
		t.Fatalf("blocks = %+v", blocks)
	}
	if blocks[0].Request.CVE != "CVE-2026-142748" || blocks[0].Request.Name != "NemesIIS ASP.NET code injection" {
		t.Errorf("request = %+v", blocks[0].Request)
	}
}
