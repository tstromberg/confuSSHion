package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

const testDropSHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

type humanoidFixture struct {
	botID       string
	human1ID    string
	human2OldID string
	human2ID    string
}

func seedHumanoidFixture(t *testing.T, st *store.Store) humanoidFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	ingestOne := func(b *ingest.SessionBundle) string {
		t.Helper()
		id, _, err := st.IngestSession(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	botID := ingestOne(&ingest.SessionBundle{
		Sensor: "sensor-a", SID: "bot-session", Env: "solaris11", Hostname: "sparky-t4", OS: "Oracle Solaris 11.2",
		User: "root", AuthMethod: "password", Password: "123456", ClientVersion: "SSH-2.0-libssh2_1.8.0",
		RemoteIP: "203.0.113.10", StartTime: now.Add(-5 * time.Minute), EndTime: now.Add(-5*time.Minute + 2*time.Second),
		Keystrokes: &ingest.KeystrokeStats{TotalReads: 1, BurstReads: 1},
		Events:     []ingest.Event{{TS: now.Add(-5 * time.Minute), Kind: "cmd", Input: "uname -m; lscpu; apt-get install -y curl; chmod +x /tmp/x"}},
	})
	ingestOne(&ingest.SessionBundle{
		Sensor: "sensor-b", SID: "bot-session-replay", Env: "haiku", Hostname: "shredder", OS: "Haiku R1/beta5",
		User: "root", AuthMethod: "password", Password: "123456", ClientVersion: "SSH-2.0-libssh2_1.8.0",
		RemoteIP: "203.0.113.11", StartTime: now.Add(-4 * time.Minute), EndTime: now.Add(-4*time.Minute + 2*time.Second),
		Keystrokes: &ingest.KeystrokeStats{TotalReads: 1, BurstReads: 1},
		Events:     []ingest.Event{{TS: now.Add(-4 * time.Minute), Kind: "cmd", Input: "uname -m; lscpu; apt-get install -y curl; chmod +x /tmp/x"}},
	})

	human1ID := ingestOne(&ingest.SessionBundle{
		Sensor: "sensor-a", SID: "human-session-1", Env: "solaris11", Hostname: "sparky-t4", OS: "Oracle Solaris 11.2",
		User: "admin", AuthMethod: "password", Password: "hunter2", ClientVersion: "SSH-2.0-OpenSSH_9.9",
		RemoteIP: "198.51.100.77", StartTime: now.Add(-2 * time.Minute), EndTime: now.Add(-1 * time.Minute),
		Keystrokes: &ingest.KeystrokeStats{
			TotalReads: 48, SingleCharReads: 47, Keystrokes: 47, Backspaces: 4, EditResumes: 2,
			BackspaceHesitations: 2, ArrowKeys: 3, TabKeys: 1, IKISamples: 40, MedianIKIMS: 190,
			MeanIKIMS: 230, StddevIKIMS: 120, CVMilli: 521, BurstPauses: 3, ThinkSamples: 3, MedianThinkMS: 2800,
		},
		SSHRequests: []ingest.SSHRequest{
			{TS: now.Add(-2 * time.Minute), Type: "pty-req", Value: "term=xterm-256color width=148 height=42"},
			{TS: now.Add(-110 * time.Second), Type: "window-change", Value: "width=160 height=48"},
		},
		Events: []ingest.Event{
			{TS: now.Add(-118 * time.Second), Kind: "cmd", Input: "sl", Output: "-bash: sl: command not found\n", ExitCode: 127},
			{TS: now.Add(-116 * time.Second), Kind: "cmd", Input: "ls", Output: "notes_2026.txt\n"},
			{TS: now.Add(-110 * time.Second), Kind: "cmd", Input: "cat notes_2026.txt", Output: "hello\n"},
		},
		Samples: []ingest.Sample{{TS: now.Add(-100 * time.Second), SHA256: testDropSHA, Size: 128, Op: "write", Path: "/tmp/notes.sh"}},
	})

	ks2 := &ingest.KeystrokeStats{
		TotalReads: 26, SingleCharReads: 26, Keystrokes: 26, Backspaces: 2, EditResumes: 1,
		IKISamples: 22, MedianIKIMS: 210, MeanIKIMS: 245, StddevIKIMS: 115, CVMilli: 469, BurstPauses: 2,
	}
	human2OldID := ingestOne(&ingest.SessionBundle{
		Sensor: "sensor-a", SID: "human-session-2-old", Env: "solaris11", Hostname: "sparky-t4", OS: "Oracle Solaris 11.2",
		User: "user", AuthMethod: "password", Password: "solaris123", ClientVersion: "SSH-2.0-OpenSSH_9.8",
		RemoteIP: "198.51.100.87", StartTime: now.Add(-45 * time.Second), EndTime: now.Add(-35 * time.Second),
		Keystrokes: ks2,
		Events:     []ingest.Event{{TS: now.Add(-40 * time.Second), Kind: "cmd", Input: "uname -a", Output: "SunOS sparky-t4 5.11\n"}},
	})
	human2ID := ingestOne(&ingest.SessionBundle{
		Sensor: "sensor-b", SID: "human-session-2", Env: "haiku", Hostname: "shredder", OS: "Haiku R1/beta5",
		User: "user", AuthMethod: "password", Password: "haiku123", ClientVersion: "SSH-2.0-OpenSSH_9.8",
		RemoteIP: "198.51.100.88", StartTime: now.Add(-30 * time.Second), EndTime: now.Add(-10 * time.Second),
		Keystrokes: ks2,
		Events:     []ingest.Event{{TS: now.Add(-25 * time.Second), Kind: "cmd", Input: "uname -a", Output: "Haiku shredder 1\n"}},
	})

	return humanoidFixture{botID: botID, human1ID: human1ID, human2OldID: human2OldID, human2ID: human2ID}
}

func TestHumanoidBadgeOnAttacksAndHumansTab(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})

	fx := seedHumanoidFixture(t, st)
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, rec.Code)
		}
		return rec.Body.String()
	}

	// 1. Attacks page (/) displays the humanoid badge for humanoid cards and
	// exposes the humans tab right next to bots in primary navigation.
	home := get("/")
	if strings.Count(home, `class="humanoid-badge"`) != 3 {
		t.Errorf("expected 3 humanoid badges on attacks page (per-honeypot dedupe), got %d", strings.Count(home, `class="humanoid-badge"`))
	}
	botsIdx := strings.Index(home, `<a href="/bots"`)
	humansIdx := strings.Index(home, `<a href="/humans"`)
	hostsIdx := strings.Index(home, `<a href="/hosts"`)
	if botsIdx < 0 || humansIdx < 0 || hostsIdx < 0 || botsIdx >= humansIdx || humansIdx >= hostsIdx {
		t.Errorf("expected /humans nav tab between /bots and /hosts (bots=%d humans=%d hosts=%d)", botsIdx, humansIdx, hostsIdx)
	}

	// 2. /bots shows terminal gallery cards deduped by input (×2 for the bot
	// replayed across Solaris and Haiku) and excludes pure human sessions.
	botsPage := get("/bots")
	if !strings.Contains(botsPage, `<div class="gallery">`) || !strings.Contains(botsPage, `<figure class="term`) {
		t.Errorf("/bots missing gallery terminal cards")
	}
	if strings.Count(botsPage, `<article class="card">`) != 1 {
		t.Errorf("expected 1 deduped bot card on /bots (excluding humans), got %d", strings.Count(botsPage, `<article class="card">`))
	}
	if !strings.Contains(botsPage, `<span class="muted">×2</span>`) {
		t.Errorf("/bots missing ×2 repeat count for bot seen across two honeypots")
	}
	if strings.Contains(botsPage, "cat notes_2026.txt") {
		t.Errorf("/bots leaked human-only session")
	}

	// 3. /humans renders terminal gallery cards deduped by inputs across
	// honeypots (so human2OldID and human2ID collapse to 1 card with ×2),
	// never leaks bots, and marks the humans nav tab current.
	humansPage := get("/humans")
	if !strings.Contains(humansPage, `<a href="/humans" aria-current="page">humans</a>`) {
		t.Errorf("/humans did not mark humans nav tab as aria-current=page")
	}
	if !strings.Contains(humansPage, `<div class="gallery">`) || !strings.Contains(humansPage, `<figure class="term`) {
		t.Errorf("/humans missing gallery terminal cards")
	}
	if strings.Count(humansPage, `<article class="card">`) != 2 {
		t.Errorf("expected 2 input-deduped human cards on /humans, got %d", strings.Count(humansPage, `<article class="card">`))
	}
	if !strings.Contains(humansPage, "/s/"+fx.human1ID) || !strings.Contains(humansPage, "/s/"+fx.human2ID) {
		t.Errorf("/humans missing expected human sessions")
	}
	if strings.Contains(humansPage, "/s/"+fx.human2OldID) {
		t.Errorf("/humans should dedupe earlier replay %s with identical inputs", fx.human2OldID)
	}
	if !strings.Contains(humansPage, `<span class="muted">×2</span>`) {
		t.Errorf("/humans missing ×2 repeat count for identical inputs across honeypots")
	}
	if strings.Contains(humansPage, "/s/"+fx.botID) || strings.Contains(humansPage, "203.0.113.10") {
		t.Errorf("/humans leaked bot session %s", fx.botID)
	}
	if !strings.Contains(humansPage, "typo repair: sl → ls") || !strings.Contains(humansPage, "terminal resized") {
		t.Errorf("/humans missing humanoid idiosyncrasy chips")
	}
	if !strings.Contains(humansPage, "/file/"+testDropSHA) || !strings.Contains(humansPage, `class="drop-badge drop-1"`) {
		t.Errorf("/humans missing dropped file link or drop badge")
	}

	// 4. Sorting & pagination on /humans preserve sort/limit/offset and dedupe.
	paged := get("/humans?sort=human&limit=1")
	if !strings.Contains(paged, "/s/"+fx.human1ID) || strings.Contains(paged, "/s/"+fx.human2ID) {
		t.Errorf("/humans?sort=human&limit=1 should show highest-score human first")
	}
	if !strings.Contains(paged, "limit=1&amp;offset=1&amp;sort=human") {
		t.Errorf("/humans pagination link missing sort/limit/offset")
	}

	// 5. Session detail page shows HUMANOID section and biometrics for human, not bot.
	humanDetail := get("/s/" + fx.human1ID)
	if !strings.Contains(humanDetail, "<h2>HUMANOID</h2>") || !strings.Contains(humanDetail, "47 keystrokes") {
		t.Errorf("human session detail missing HUMANOID telemetry section")
	}
	botDetail := get("/s/" + fx.botID)
	if strings.Contains(botDetail, "<h2>HUMANOID</h2>") {
		t.Errorf("bot session detail should not show HUMANOID section")
	}
}
