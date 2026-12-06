package web

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestFormatHTTPCurlFullRequest(t *testing.T) {
	sess := &store.Session{
		RemoteIP:   "23.94.145.35",
		AuthMethod: "http/kestra-execution",
		Hostname:   "msk-astra-01",
		LocalAddr:  "74.214.173.184:8080",
	}
	ev := &ingest.Event{
		Kind:  "http",
		Input: "POST /api/v1/main/executions/mold/configs",
		Output: "POST /api/v1/main/executions/mold/configs HTTP/1.1\n" +
			"Host: 74.214.173.184:8080\n" +
			"Accept-Encoding: gzip\n" +
			"Content-Length: 0\n" +
			"User-Agent: Mozilla/5.0\n",
	}

	prompt, cmd, ok := formatHTTPCurl(sess, ev, true)
	if !ok {
		t.Fatal("formatHTTPCurl returned ok=false")
	}
	if prompt != "client@23.94.145.35:~$ " {
		t.Errorf("prompt = %q, want %q", prompt, "client@23.94.145.35:~$ ")
	}
	want := "curl -X POST 'http://74.214.173.184:8080/api/v1/main/executions/mold/configs' \\\n" +
		"  -H 'Accept-Encoding: gzip' \\\n" +
		"  -H 'Content-Length: 0' \\\n" +
		"  -H 'User-Agent: Mozilla/5.0'"
	if cmd != want {
		t.Errorf("cmd mismatch:\ngot:\n%s\nwant:\n%s", cmd, want)
	}
}

func TestFormatHTTPCurlWithHTTPSBodyAndQuotes(t *testing.T) {
	sess := &store.Session{
		RemoteIP:   "140.83.34.64",
		AuthMethod: "https/nextjs-action",
		Hostname:   "ml-node-01",
	}
	ev := &ingest.Event{
		Kind:  "http",
		Input: "POST /login",
		Output: "POST /login HTTP/1.1\n" +
			"Host: 74.214.173.184:3000\n" +
			"Content-Length: 42\n" +
			"Content-Type: application/json\n" +
			"Next-Action: x\n" +
			"\n" +
			`{"cmd":"echo 'hi'"}` + "\n",
	}

	prompt, cmd, ok := formatHTTPCurl(sess, ev, true)
	if !ok {
		t.Fatal("formatHTTPCurl returned ok=false")
	}
	if prompt != "client@140.83.34.64:~$ " {
		t.Errorf("prompt = %q", prompt)
	}
	want := "curl -k -X POST 'https://74.214.173.184:3000/login' \\\n" +
		"  -H 'Content-Type: application/json' \\\n" +
		"  -H 'Next-Action: x' \\\n" +
		`  --data-raw '{"cmd":"echo '\''hi'\''"}'`
	if cmd != want {
		t.Errorf("cmd mismatch:\ngot:\n%s\nwant:\n%s", cmd, want)
	}
	if strings.Contains(cmd, "Content-Length:") {
		t.Errorf("expected Content-Length to be omitted when body is present: %s", cmd)
	}
}

func TestFormatHTTPCurlSingleLineAndGET(t *testing.T) {
	sess := &store.Session{
		RemoteIP:   "198.51.100.1",
		AuthMethod: "http/probe",
		Hostname:   "web-01",
		LocalAddr:  "10.0.0.1:8080",
	}
	ev := &ingest.Event{
		Kind:   "http",
		Input:  "GET /api/v1/configs?all=1",
		Output: "GET /api/v1/configs?all=1 HTTP/1.1\nUser-Agent: curl/8.0\n",
	}

	prompt, cmd, ok := formatHTTPCurl(sess, ev, false)
	if !ok {
		t.Fatal("formatHTTPCurl returned ok=false")
	}
	if prompt != "client$ " {
		t.Errorf("prompt = %q, want %q", prompt, "client$ ")
	}
	want := "curl 'http://10.0.0.1:8080/api/v1/configs?all=1' -H 'User-Agent: curl/8.0'"
	if cmd != want {
		t.Errorf("cmd = %q, want %q", cmd, want)
	}
}

func TestFormatHTTPCurlSkipsVisitSummaryAndNonHTTP(t *testing.T) {
	sess := &store.Session{RemoteIP: "198.51.100.1", AuthMethod: "http/visit"}
	visitEv := &ingest.Event{
		Kind:   "http",
		Input:  "GET /robots.txt",
		Output: "2 request(s) to port 80 that ran nothing, 2026-12-05 00:00:00 to 00:00:01 UTC\n",
	}
	if _, _, ok := formatHTTPCurl(sess, visitEv, true); ok {
		t.Error("expected visit summary to return ok=false")
	}
	cmdEv := &ingest.Event{Kind: "cmd", Input: "id", Output: "uid=0(root)\n"}
	if _, _, ok := formatHTTPCurl(sess, cmdEv, true); ok {
		t.Error("expected cmd event to return ok=false")
	}
}

func TestFormatHTTPCurlFallbackWithoutOutput(t *testing.T) {
	sess := &store.Session{
		RemoteIP:   "198.51.100.9",
		AuthMethod: "http/nextjs-action",
		Hostname:   "ml-node-01",
		SSHRequests: []ingest.SSHRequest{
			{Type: "http-header", Value: "Host: ml-node-01:3000"},
			{Type: "http-header", Value: "Next-Action: deadbeef"},
		},
	}
	ev := &ingest.Event{Kind: "http", Input: "POST /login"}
	prompt, cmd, ok := formatHTTPCurl(sess, ev, true)
	if !ok {
		t.Fatal("expected fallback curl formatting to succeed")
	}
	if prompt != "client@198.51.100.9:~$ " {
		t.Errorf("prompt = %q", prompt)
	}
	want := "curl -X POST 'http://ml-node-01:3000/login' \\\n  -H 'Next-Action: deadbeef'"
	if cmd != want {
		t.Errorf("cmd = %q, want %q", cmd, want)
	}
}
