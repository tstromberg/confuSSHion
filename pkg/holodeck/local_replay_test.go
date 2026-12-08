package holodeck_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

func TestReplayLocal(t *testing.T) {
	ctx := t.Context()
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "capture.db")
	upload := []byte{0, 0xff, 0x7f}
	sid, err := holodeck.ReplayLocal(ctx, persona, db, "portal", []holodeck.LocalReplayStep{
		{Command: "cd /tmp; export REPLAY=fixture"},
		{Upload: &holodeck.HTTPArtifact{Name: "fixture.bin", Data: upload}},
		{Command: `printf '%s\n' "$PWD:$REPLAY"; test ! -e fixture.bin`},
		{Command: `printf '%s' "$REPLAY" > dropped.txt`},
		{Command: "/usr/bin/curl https://example.invalid/"},
		{Command: "exit 0"},
		{Command: "echo not-run"},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	events, err := st.ListEvents(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 6 || events[1].Kind != "http-upload" ||
		events[2].Output != "/tmp:fixture\n" || events[2].ExitCode != 0 ||
		events[4].ExitCode != 126 || events[4].Output != "" ||
		events[5].Input != "exit 0" {
		t.Fatalf("unexpected replay events: %+v", events)
	}
	refs, err := st.ListSampleRefsBySession(ctx, sid)
	if err != nil || len(refs) != 2 {
		t.Fatalf("replay samples: %+v, %v", refs, err)
	}
	want := map[string][]byte{"http-upload": upload, "write": []byte("fixture")}
	for _, ref := range refs {
		blob, err := st.GetBlob(ctx, ref.SHA256)
		if err != nil || !bytes.Equal(blob.Data, want[ref.Op]) {
			t.Fatalf("sample %s: %+v, %v", ref.Op, blob, err)
		}
		delete(want, ref.Op)
	}
}

func TestReplayLocalChronologicalStdStreams(t *testing.T) {
	ctx := t.Context()
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "capture.db")
	cmd := `nosuchcmd | printf '0\n'`
	sid, err := holodeck.ReplayLocal(ctx, persona, db, "ssh", []holodeck.LocalReplayStep{
		{Command: cmd},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	events, err := st.ListEvents(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	want := "sh: 1: nosuchcmd: not found\n0\n"
	if len(events) != 1 || events[0].ExitCode != 0 || events[0].Output != want {
		t.Fatalf("got events=%+v, want single event exit=0 output=%q", events, want)
	}
}
