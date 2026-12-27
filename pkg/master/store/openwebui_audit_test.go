package store

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestOpenWebUIAuditRedactsHistoricalCredentials(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	now := time.Now().UTC()
	const password = "legacy-test-password"
	const token = "legacy-test-token"
	const target = "/api/v1/auths/signup"
	requestBody := `{"email":"demo@example.test","password":"` + password + `"}`
	responseBody := `{"role":"admin","token":"` + token + `"}`
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "test", SID: "http-test", AuthMethod: "http/openwebui-signup", StartTime: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	for kind, output := range map[string]string{
		"http":            "POST " + target + " HTTP/1.1\nAuthorization: Bearer " + token + "\n\n" + requestBody,
		"http-submission": "signup demo@example.test password " + password,
		"http-response":   "status=200 body_bytes=50 streamed=false\nContent-Type: application/json\r\n\nbody=" + strconv.Quote(responseBody),
	} {
		_, err := st.db.ExecContext(ctx, "INSERT INTO events (session_id, ts, kind, input, output, exit_code) VALUES (?, ?, ?, '', ?, 0)", id, now.Unix(), kind, output)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = st.db.ExecContext(ctx, `INSERT INTO ssh_requests (session_id, ts, type, value, want_reply)
		VALUES (?, ?, 'http-header', ?, 0)`, id, now.Unix(), "Authorization: Bearer "+token)
	if err != nil {
		t.Fatal(err)
	}
	report, err := st.AuditSession(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), password) || strings.Contains(string(data), token) ||
		!strings.Contains(string(data), "[redacted]") || !strings.Contains(string(data), "demo@example.test") {
		t.Fatalf("historical session was not redacted correctly, marshal error: %v", err)
	}

	if err := st.IngestRequestBatch(ctx, &ingest.RequestBatch{
		Sensor: "test", Records: []ingest.RequestRecord{{
			LocalID: 1, TS: now, Protocol: "http", Target: target, BodyBytes: int64(len(requestBody)),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	_, err = st.db.ExecContext(ctx, `UPDATE request_records SET headers_json=?, body=?, response_preview=?`,
		`{"Authorization":["Bearer `+token+`"]}`, []byte(requestBody), responseBody)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := st.AuditRequests(ctx, RequestAuditFilter{Since: now.Add(-time.Second), Until: now.Add(time.Second)})
	if err != nil || len(requests.Requests) != 1 {
		t.Fatalf("auditing historical request: %v", err)
	}
	request := requests.Requests[0]
	if len(request.Body) != 0 || request.BodyBytes != int64(len(requestBody)) ||
		strings.Contains(request.ResponsePreview, token) || strings.Join(request.Headers["Authorization"], ",") != "[redacted]" {
		t.Fatal("historical request exposed credentials or lost wire byte counts")
	}
}
