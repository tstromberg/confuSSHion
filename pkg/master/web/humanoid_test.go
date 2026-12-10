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

func TestHumanoidBadgeOnAttacksAndHiddenHumansPage(t *testing.T) {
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

	now := time.Now().UTC().Truncate(time.Second)

	// Ingest one bot session and two humanoid sessions.
	botID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "sensor-a",
		SID:           "bot-session",
		Env:           "solaris11",
		Hostname:      "sparky-t4",
		OS:            "Oracle Solaris 11.2",
		User:          "root",
		AuthMethod:    "password",
		Password:      "123456",
		ClientVersion: "SSH-2.0-libssh2_1.8.0",
		RemoteIP:      "203.0.113.10",
		StartTime:     now.Add(-5 * time.Minute),
		EndTime:       now.Add(-5*time.Minute + 2*time.Second),
		Keystrokes:    &ingest.KeystrokeStats{TotalReads: 1, BurstReads: 1},
		Events: []ingest.Event{
			{TS: now.Add(-5 * time.Minute), Kind: "cmd", Input: "uname -m; lscpu; apt-get install -y curl; chmod +x /tmp/x"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const dropSHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	human1ID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "sensor-a",
		SID:           "human-session-1",
		Env:           "solaris11",
		Hostname:      "sparky-t4",
		OS:            "Oracle Solaris 11.2",
		User:          "admin",
		AuthMethod:    "password",
		Password:      "hunter2",
		ClientVersion: "SSH-2.0-OpenSSH_9.9",
		RemoteIP:      "198.51.100.77",
		StartTime:     now.Add(-2 * time.Minute),
		EndTime:       now.Add(-1 * time.Minute),
		Keystrokes: &ingest.KeystrokeStats{
			TotalReads:           48,
			SingleCharReads:      47,
			Keystrokes:           47,
			Backspaces:           4,
			EditResumes:          2,
			BackspaceHesitations: 2,
			ArrowKeys:            3,
			TabKeys:              1,
			IKISamples:           40,
			MedianIKIMS:          190,
			MeanIKIMS:            230,
			StddevIKIMS:          120,
			CVMilli:              521,
			BurstPauses:          3,
			ThinkSamples:         3,
			MedianThinkMS:        2800,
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
		Samples: []ingest.Sample{
			{TS: now.Add(-100 * time.Second), SHA256: dropSHA, Size: 128, Op: "write", Path: "/tmp/notes.sh"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	human2ID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "sensor-b",
		SID:           "human-session-2",
		Env:           "haiku",
		Hostname:      "shredder",
		OS:            "Haiku R1/beta5",
		User:          "user",
		AuthMethod:    "password",
		Password:      "haiku123",
		ClientVersion: "SSH-2.0-OpenSSH_9.8",
		RemoteIP:      "198.51.100.88",
		StartTime:     now.Add(-30 * time.Second),
		EndTime:       now.Add(-10 * time.Second),
		Keystrokes: &ingest.KeystrokeStats{
			TotalReads:      26,
			SingleCharReads: 26,
			Keystrokes:      26,
			Backspaces:      2,
			EditResumes:     1,
			IKISamples:      22,
			MedianIKIMS:     210,
			MeanIKIMS:       245,
			StddevIKIMS:     115,
			CVMilli:         469,
			BurstPauses:     2,
		},
		Events: []ingest.Event{
			{TS: now.Add(-25 * time.Second), Kind: "cmd", Input: "uname -a", Output: "Haiku shredder 1\n"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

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
	// does NOT expose /humans in the primary navigation or footer.
	home := get("/")
	if strings.Count(home, `class="humanoid-badge"`) != 2 {
		t.Errorf("expected 2 humanoid badges on attacks page, got %d", strings.Count(home, `class="humanoid-badge"`))
	}
	if strings.Contains(home, `href="/humans"`) {
		t.Errorf("/humans link should stay hidden from attacks page nav and footer")
	}

	// 2. robots.txt does not leak /humans.
	robots := get("/robots.txt")
	if strings.Contains(robots, "/humans") {
		t.Errorf("robots.txt should not reveal hidden /humans route")
	}

	// 3. Hidden /humans page renders human interactions only, never bots.
	humansPage := get("/humans")
	if !strings.Contains(humansPage, "/s/"+human1ID) || !strings.Contains(humansPage, "/s/"+human2ID) {
		t.Errorf("/humans missing expected human sessions")
	}
	if strings.Contains(humansPage, "/s/"+botID) || strings.Contains(humansPage, "203.0.113.10") {
		t.Errorf("/humans leaked bot session %s", botID)
	}
	if !strings.Contains(humansPage, "typo repair: sl → ls") || !strings.Contains(humansPage, "terminal resized") {
		t.Errorf("/humans missing humanoid idiosyncrasy chips")
	}
	if !strings.Contains(humansPage, "/file/"+dropSHA) {
		t.Errorf("/humans missing dropped file link")
	}

	// 4. Sorting & pagination on /humans mirror /bots.
	paged := get("/humans?sort=human&limit=1")
	if !strings.Contains(paged, "/s/"+human1ID) || strings.Contains(paged, "/s/"+human2ID) {
		t.Errorf("/humans?sort=human&limit=1 should show highest-score human first")
	}
	if !strings.Contains(paged, "limit=1&amp;offset=1&amp;sort=human") {
		t.Errorf("/humans pagination link missing sort/limit/offset")
	}

	// 5. Session detail page shows HUMANOID section and biometrics for human, not bot.
	humanDetail := get("/s/" + human1ID)
	if !strings.Contains(humanDetail, "<h2>HUMANOID</h2>") || !strings.Contains(humanDetail, "47 keystrokes") {
		t.Errorf("human session detail missing HUMANOID telemetry section")
	}
	botDetail := get("/s/" + botID)
	if strings.Contains(botDetail, "<h2>HUMANOID</h2>") {
		t.Errorf("bot session detail should not show HUMANOID section")
	}
}
