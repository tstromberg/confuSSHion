package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	mstore "github.com/tstromberg/confuSSHion/pkg/master/store"
)

func seedAuditTestSessions(t *testing.T, st *mstore.Store) (sess1ID, legacyExecID, legacyIntID string) {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC()

	var err error
	sess1ID, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:       "sensor-ubuntu",
		SID:          "s-structured-1",
		Env:          "ubuntu-amd64",
		Hostname:     "ml-node-01",
		OS:           "Ubuntu 24.04.5 LTS x86_64",
		Arch:         "x86_64",
		User:         "root",
		RemoteIP:     "198.51.100.10",
		LoginCommand: "getent passwd | grep bash",
		StartTime:    now.Add(-2 * time.Minute),
		EndTime:      now.Add(-1 * time.Minute),
		LLMCalls:     2,
		Events: []ingest.Event{
			{TS: now.Add(-2 * time.Minute), Kind: "cmd", Input: "getent passwd | grep bash", Output: "ubuntu:/home/ubuntu\n", ExitCode: 0},
			{TS: now.Add(-110 * time.Second), Kind: "cmd", Input: "yum install -y curl", Output: "bash: yum: command not found\n", ExitCode: 127},
			{TS: now.Add(-100 * time.Second), Kind: "cmd", Input: "arr=(a b); echo ${arr[0]}", Output: "", ExitCode: 0},
		},
		LLMFallbacks: []ingest.LLMFallback{
			{
				TS:           now.Add(-2 * time.Minute),
				Path:         "/usr/bin/getent",
				Args:         "getent passwd",
				Command:      "getent passwd | grep bash",
				IsBaseBinary: true,
				ElapsedMS:    420,
				Stdout:       "root:x:0:0:root:/root:/bin/bash\n",
			},
			{
				TS:        now.Add(-90 * time.Second),
				Path:      "/tmp/miner",
				Args:      "./miner --threads 8",
				Command:   "./miner --threads 8",
				ElapsedMS: 610,
				Stdout:    "mining started\n",
			},
		},
		Unsupported: []ingest.ShellUnsupported{
			{
				TS:      now.Add(-100 * time.Second),
				Kind:    "array_assign",
				Detail:  "arr=(a b)",
				Command: "arr=(a b); echo ${arr[0]}",
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest structured session 1: %v", err)
	}

	if _, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:       "sensor-ubuntu",
		SID:          "s-structured-2",
		Env:          "ubuntu-amd64",
		Hostname:     "ml-node-01",
		OS:           "Ubuntu 24.04.5 LTS x86_64",
		Arch:         "x86_64",
		User:         "root",
		RemoteIP:     "198.51.100.10",
		LoginCommand: "getent passwd",
		StartTime:    now.Add(-30 * time.Second),
		EndTime:      now.Add(-20 * time.Second),
		LLMFallbacks: []ingest.LLMFallback{
			{
				TS:           now.Add(-30 * time.Second),
				Path:         "/usr/bin/getent",
				Args:         "getent passwd",
				Command:      "getent passwd",
				IsBaseBinary: true,
				Cached:       true,
			},
		},
	}); err != nil {
		t.Fatalf("ingest structured session 2: %v", err)
	}

	legacyExecID, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:       "sensor-solaris",
		SID:          "s-legacy-exec",
		Env:          "solaris11",
		Hostname:     "sparky-t4",
		OS:           "Solaris 11.2",
		Arch:         "sparc64",
		User:         "root",
		RemoteIP:     "198.51.100.20",
		LoginCommand: "prtdiag -v",
		StartTime:    now.Add(-5 * time.Minute),
		EndTime:      now.Add(-4 * time.Minute),
		LLMCalls:     1,
		Events: []ingest.Event{
			{TS: now.Add(-5 * time.Minute), Kind: "cmd", Input: "prtdiag -v", Output: "System Configuration\n"},
		},
	})
	if err != nil {
		t.Fatalf("ingest legacy exec session: %v", err)
	}

	legacyIntID, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:    "sensor-solaris",
		SID:       "s-legacy-interactive",
		Env:       "solaris11",
		Hostname:  "sparky-t4",
		OS:        "Solaris 11.2",
		Arch:      "sparc64",
		User:      "root",
		RemoteIP:  "198.51.100.30",
		StartTime: now.Add(-10 * time.Minute),
		EndTime:   now.Add(-9 * time.Minute),
		LLMCalls:  3,
		Events: []ingest.Event{
			{TS: now.Add(-10 * time.Minute), Kind: "cmd", Input: "svcs -xv"},
		},
	})
	if err != nil {
		t.Fatalf("ingest legacy interactive session: %v", err)
	}
	return sess1ID, legacyExecID, legacyIntID
}

func fetchAuditReport(t *testing.T, handler http.Handler, target string) mstore.LLMAuditReport {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, body = %s", target, rec.Code, rec.Body.String())
	}
	var report mstore.LLMAuditReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report from %s: %v", target, err)
	}
	return report
}

func TestAuditLLMEndpoint(t *testing.T) {
	st, err := mstore.Open(t.Context(), filepath.Join(t.TempDir(), "master.db"))
	if err != nil {
		t.Fatalf("open master store: %v", err)
	}
	defer st.Close() //nolint:errcheck // test cleanup

	sess1ID, legacyExecID, legacyIntID := seedAuditTestSessions(t, st)
	srv, err := New(Config{Store: st, PublicURL: "https://bots.atomdrift.org"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	handler := srv.Handler()

	report := fetchAuditReport(t, handler, "/api/v1/audit/llm")
	if report.Summary.TotalFallbacks != 3 || report.Summary.LiveCalls != 2 || report.Summary.CacheHits != 1 || report.Summary.BaseBinaryCalls != 2 {
		t.Errorf("unexpected summary: %+v", report.Summary)
	}
	if len(report.Programs) != 2 {
		t.Fatalf("programs = %d, want 2: %+v", len(report.Programs), report.Programs)
	}
	top := report.Programs[0]
	if top.Path != "/usr/bin/getent" || top.Count != 2 || top.LiveCalls != 1 || top.CacheHits != 1 || !top.IsBaseBinary {
		t.Errorf("top program = %+v", top)
	}
	if len(top.ExampleSessions) == 0 || top.ExampleSessions[0].URL != "https://bots.atomdrift.org/s/"+sess1ID {
		t.Errorf("top program example sessions = %+v", top.ExampleSessions)
	}
	if len(report.LegacyExecCommands) != 1 || report.LegacyExecCommands[0].Command != "prtdiag -v" {
		t.Errorf("legacy_exec_commands = %+v", report.LegacyExecCommands)
	}
	if report.LegacyExecCommands[0].ExampleSessions[0].SessionID != legacyExecID {
		t.Errorf("legacy exec session ref = %+v, want %s", report.LegacyExecCommands[0].ExampleSessions, legacyExecID)
	}
	if len(report.LegacyInteractiveSessions) != 1 || report.LegacyInteractiveSessions[0].SessionID != legacyIntID {
		t.Errorf("legacy_interactive_sessions = %+v, want %s", report.LegacyInteractiveSessions, legacyIntID)
	}

	filtered := fetchAuditReport(t, handler, "/api/v1/audit/llm?env=ubuntu-amd64&base_only=true&limit=10")
	if len(filtered.Programs) != 1 || filtered.Programs[0].Path != "/usr/bin/getent" {
		t.Errorf("filtered programs = %+v", filtered.Programs)
	}
	if len(filtered.LegacyExecCommands) != 0 || len(filtered.LegacyInteractiveSessions) != 0 {
		t.Errorf("filtered legacy should be empty for ubuntu-amd64: exec=%+v int=%+v",
			filtered.LegacyExecCommands, filtered.LegacyInteractiveSessions)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/audit/llm", http.NoBody)
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/v1/audit/llm status = %d, want 405", recPost.Code)
	}
}

func fetchJSON[T any](t *testing.T, handler http.Handler, target string, headers map[string]string) T {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, body = %s", target, rec.Code, rec.Body.String())
	}
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", target, err)
	}
	return out
}

func TestAuditCommandsErrorsUnsupportedAndSessionJSON(t *testing.T) {
	st, err := mstore.Open(t.Context(), filepath.Join(t.TempDir(), "master.db"))
	if err != nil {
		t.Fatalf("open master store: %v", err)
	}
	defer st.Close() //nolint:errcheck // test cleanup

	sess1ID, _, _ := seedAuditTestSessions(t, st)
	srv, err := New(Config{Store: st, PublicURL: "https://bots.atomdrift.org"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	handler := srv.Handler()

	// 1. /api/v1/audit/commands (recent + dedupe + query + errors_only).
	cmds := fetchJSON[mstore.CommandAuditReport](t, handler, "/api/v1/audit/commands?env=ubuntu-amd64", nil)
	if cmds.Summary.TotalCommands < 3 || cmds.Summary.ErrorCommands != 1 {
		t.Errorf("audit commands summary = %+v", cmds.Summary)
	}
	errCmds := fetchJSON[mstore.CommandAuditReport](t, handler, "/api/v1/audit/commands?errors_only=true&exit_code=127&dedupe=true", nil)
	if len(errCmds.Commands) != 1 || errCmds.Commands[0].Input != "yum install -y curl" || errCmds.Commands[0].ExitCode != 127 {
		t.Errorf("audit error commands = %+v", errCmds.Commands)
	}
	qCmds := fetchJSON[mstore.CommandAuditReport](t, handler, "/api/v1/audit/commands?q=ubuntu:/home/ubuntu", nil)
	if len(qCmds.Commands) != 1 || qCmds.Commands[0].Input != "getent passwd | grep bash" {
		t.Errorf("audit query commands = %+v", qCmds.Commands)
	}

	// 2. /api/v1/audit/errors (missing_commands + failed_commands + unsupported_constructs).
	errs := fetchJSON[mstore.ErrorAuditReport](t, handler, "/api/v1/audit/errors?env=ubuntu-amd64", nil)
	if errs.Summary.TotalErrorEvents != 1 || errs.Summary.UnsupportedHits != 1 {
		t.Errorf("audit errors summary = %+v", errs.Summary)
	}
	if len(errs.MissingCommands) != 1 || errs.MissingCommands[0].Command != "yum" {
		t.Errorf("missing_commands = %+v", errs.MissingCommands)
	}
	if len(errs.FailedCommands) != 1 || errs.FailedCommands[0].Input != "yum install -y curl" {
		t.Errorf("failed_commands = %+v", errs.FailedCommands)
	}
	if len(errs.UnsupportedConstructs) != 1 || errs.UnsupportedConstructs[0].Kind != "array_assign" {
		t.Errorf("unsupported_constructs = %+v", errs.UnsupportedConstructs)
	}

	// 3. /api/v1/audit/unsupported.
	unsup := fetchJSON[mstore.UnsupportedAuditReport](t, handler, "/api/v1/audit/unsupported?kind=array_assign", nil)
	if unsup.Summary.TotalHits != 1 || len(unsup.Recent) != 1 || unsup.Recent[0].Detail != "arr=(a b)" {
		t.Errorf("audit unsupported = %+v", unsup)
	}

	// 4. /s/{id}.json, Accept: application/json, and /api/v1/audit/sessions/{id}.
	for _, tc := range []struct {
		url     string
		headers map[string]string
	}{
		{"/s/" + sess1ID + ".json", nil},
		{"/s/" + sess1ID, map[string]string{"Accept": "application/json"}},
		{"/api/v1/audit/sessions/" + sess1ID, nil},
	} {
		sRep := fetchJSON[mstore.SessionAuditReport](t, handler, tc.url, tc.headers)
		if sRep.Session.CommandEventCount != 3 {
			t.Errorf("%s => command events = %d, want 3", tc.url, sRep.Session.CommandEventCount)
		}
		if sRep.Session.ID != sess1ID || len(sRep.Logins) != 2 || len(sRep.LLMFallbacks) != 3 || len(sRep.UnsupportedConstructs) != 1 {
			t.Errorf("%s => id=%s logins=%d llm=%d unsup=%d",
				tc.url, sRep.Session.ID, len(sRep.Logins), len(sRep.LLMFallbacks), len(sRep.UnsupportedConstructs))
		}
	}

	req404 := httptest.NewRequest(http.MethodGet, "/s/does-not-exist.json", http.NoBody)
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Errorf("GET /s/does-not-exist.json status = %d, want 404", rec404.Code)
	}
}
