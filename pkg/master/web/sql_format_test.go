package web

import (
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestSQLTranscriptFormatting(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 49, 15, 0, time.UTC)
	sess := &store.Session{
		ID:         "pgsql-48b65b196c42-d27b",
		Env:        "ubuntu-amd64",
		OS:         "Ubuntu 24.04.5 LTS x86_64",
		Hostname:   "ml-node-01",
		User:       "postgres",
		AuthMethod: "pgsql/postgres",
		StartTime:  now,
		Events: []ingest.Event{
			{
				TS:       now,
				Kind:     "sql",
				Input:    "GRANT pg_execute_server_program TO postgres",
				Output:   "GRANT pg_execute_server_program TO postgres;\n-- GRANT ROLE\n",
				LoginSID: "pgsql-48b65b196c42",
			},
			{
				TS:       now.Add(2 * time.Second),
				Kind:     "sql",
				Input:    "DROP DATABASE postgres",
				Output:   "SELECT 1,\n  2;\n-- SELECT 1\nDROP DATABASE postgres;\n-- ERROR:  cannot drop the currently open database (55006)\n",
				LoginSID: "pgsql-91c03ed3fa9c",
			},
		},
	}

	tv := transcriptTerm(sess, sess.Events, transcriptConnectionLabels(sess))
	if len(tv.Lines) != 8 {
		t.Fatalf("transcriptTerm lines = %+v, want 8", tv.Lines)
	}
	if tv.Lines[0].Kind != "cmd" || tv.Lines[0].Prompt != "postgres=# " || tv.Lines[0].Text != "GRANT pg_execute_server_program TO postgres;" {
		t.Errorf("line 0 = %+v", tv.Lines[0])
	}
	if tv.Lines[1].Kind != "out" || tv.Lines[1].Prompt != "" || tv.Lines[1].Text != "GRANT ROLE" {
		t.Errorf("line 1 = %+v", tv.Lines[1])
	}
	if tv.Lines[2].Kind != "sep" {
		t.Errorf("line 2 = %+v, want reconnect sep", tv.Lines[2])
	}
	if tv.Lines[3].Prompt != "postgres=# " || tv.Lines[4].Prompt != "postgres-# " {
		t.Errorf("multiline prompts = %q / %q", tv.Lines[3].Prompt, tv.Lines[4].Prompt)
	}
	if tv.Lines[7].Kind != "err" || !strings.HasPrefix(tv.Lines[7].Text, "ERROR:") {
		t.Errorf("error outcome line = %+v", tv.Lines[7])
	}

	raw := formatRawDump(sess)
	if strings.Contains(raw, "postgres@ml-node-01:~$") {
		t.Errorf("raw dump used bash prompt for SQL:\n%s", raw)
	}
	if strings.Contains(raw, "-- GRANT ROLE") {
		t.Errorf("raw dump leaked synthetic comment prefix:\n%s", raw)
	}
	if strings.Count(raw, "GRANT pg_execute_server_program TO postgres") != 1 {
		t.Errorf("raw dump duplicated SQL statement:\n%s", raw)
	}

	thumb := thumbTerm(sess, sess.Events[:1])
	if len(thumb.Lines) != 2 || thumb.Lines[0].Prompt != "=# " || thumb.Lines[1].Text != "GRANT ROLE" {
		t.Errorf("thumbTerm = %+v", thumb.Lines)
	}

	// Multi-line SELECT outcomes (row values followed by command tag) render as output lines.
	multiSess := &store.Session{
		ID:         "pgsql-multi",
		Env:        "openeuler-loongarch",
		OS:         "openEuler 24.03 (LTS) loongarch64",
		Hostname:   "loong-srv-01",
		User:       "postgres",
		AuthMethod: "pgsql/postgres",
		StartTime:  now,
		Events: []ingest.Event{{
			TS:     now,
			Kind:   "sql",
			Input:  "SELECT version()",
			Output: "SELECT version();\n-- PostgreSQL 16.4 on loongarch64\n-- SELECT 1\n",
		}},
	}
	mtv := transcriptTerm(multiSess, multiSess.Events, transcriptConnectionLabels(multiSess))
	if len(mtv.Lines) != 3 || mtv.Lines[1].Text != "PostgreSQL 16.4 on loongarch64" || mtv.Lines[2].Text != "SELECT 1" {
		t.Errorf("multi-line SQL outcome lines = %+v", mtv.Lines)
	}
}
