package atomdrift

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeResp(code int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: code,
		Status:     http.StatusText(code),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newMockClient(fn roundTripFunc) *Client {
	return &Client{
		HTTP:        &http.Client{Transport: fn},
		BaseURL:     "https://api.atomdrift.org",
		Token:       "tok-secret",
		BaseBackoff: time.Millisecond,
	}
}

func TestAnalyzeKnown(t *testing.T) {
	var calls int
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Atomdrift-Origin") != OriginHeader {
			t.Errorf("Origin = %q, want %q", r.Header.Get("Atomdrift-Origin"), OriginHeader)
		}
		if r.Header.Get("Authorization") != "Bearer tok-secret" {
			t.Errorf("Authorization header missing")
		}
		if got := r.URL.Query().Get("follow"); got != "all" {
			t.Errorf("lookup follow = %q, want %q", got, "all")
		}
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"benign","fires_at":-1}`, nil), nil
	})

	v, err := cli.Analyze(t.Context(), []byte("known sample bytes longer than thirty-two bytes"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if calls != 1 || v.Status != "analyzed" || v.Severity != "benign" || v.NewToAtomdrift {
		t.Errorf("calls=%d verdict=%+v", calls, v)
	}
}

func TestAnalyzeUnanalyzedNDJSON(t *testing.T) {
	payload := []byte("brand new attacker script payload longer than thirty-two bytes")
	var gotBody []byte
	var gotLen int64
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		if got := r.URL.Query().Get("follow"); got != "all" {
			t.Errorf("%s %s follow = %q, want %q", r.Method, r.URL, got, "all")
		}
		if r.Method == http.MethodGet {
			return makeResp(http.StatusOK, `{"status":"unanalyzed","severity":"unknown"}`, nil), nil
		}
		gotLen = r.ContentLength
		var readErr error
		gotBody, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			return nil, readErr
		}
		ndjson := "{\"state\":\"analyzing\",\"phase\":\"unpack\"}\n" +
			"{\"status\":\"analyzed\",\"severity\":\"hostile\",\"fires_at\":5,\"reason\":\"dropper\",\"findings\":[{\"id\":\"objectives/execution/shell/bash\",\"crit\":5,\"desc\":\"executes shell dropper\"}]}\n"
		return makeResp(http.StatusOK, ndjson, nil), nil
	})

	v, err := cli.Analyze(t.Context(), payload)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if !bytes.Equal(gotBody, payload) || gotLen != int64(len(payload)) {
		t.Errorf("upload body/len mismatch: len=%d want=%d", gotLen, len(payload))
	}
	if v.Severity != "hostile" || v.FiresAt != 5 || !v.Uploaded || !v.NewToAtomdrift || !v.IsNotable() || !strings.Contains(v.FormatFindings(), "crit=5/hostile") {
		t.Errorf("verdict = %+v", v)
	}
}

func TestAnalyzeCutShortAndRetries(t *testing.T) {
	var postCount int
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return makeResp(http.StatusOK, `{"status":"unanalyzed"}`, nil), nil
		}
		postCount++
		switch postCount {
		case 1:
			// Cut short without a status line.
			return makeResp(http.StatusOK, "{\"state\":\"analyzing\"}\n", nil), nil
		case 2:
			// Saturated worker -> retryable.
			return makeResp(http.StatusOK, `{"status":"unavailable","cause":"saturated"}`, nil), nil
		default:
			return makeResp(http.StatusOK, `{"status":"analyzed","severity":"suspicious","fires_at":100}`, nil), nil
		}
	})

	v, err := cli.Analyze(t.Context(), []byte("retry test payload longer than thirty-two bytes"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if postCount != 3 || v.Status != "analyzed" {
		t.Errorf("postCount=%d verdict=%+v", postCount, v)
	}
}

func TestAnalyzeUnreachableDoesNotRetry(t *testing.T) {
	var calls int
	cli := newMockClient(func(_ *http.Request) (*http.Response, error) {
		calls++
		return makeResp(http.StatusOK, `{"status":"unavailable","cause":"unreachable"}`, nil), nil
	})

	v, err := cli.Analyze(t.Context(), []byte("unreachable test payload over 32 bytes"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if calls != 1 || v.Status != "unavailable" || v.Cause != "unreachable" {
		t.Errorf("calls=%d verdict=%+v, want 1 call with unreachable", calls, v)
	}
}

func TestAnalyze429RetryAfter(t *testing.T) {
	var calls int
	cli := newMockClient(func(_ *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return makeResp(http.StatusTooManyRequests, `{"error":{"code":"quota_exceeded"}}`, map[string]string{"Retry-After": "0"}), nil
		}
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"benign"}`, nil), nil
	})

	v, err := cli.Analyze(t.Context(), []byte("quota retry payload longer than thirty-two bytes"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if calls != 2 || v.Status != "analyzed" {
		t.Errorf("calls=%d verdict=%+v", calls, v)
	}
}

func TestUploaderDeduplicates(t *testing.T) {
	var mu sync.Mutex
	var gotVerdicts int
	cli := newMockClient(func(_ *http.Request) (*http.Response, error) {
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"benign"}`, nil), nil
	})
	up := NewUploader(cli, 16, 2, func(_ []byte, _ *Verdict) {
		mu.Lock()
		gotVerdicts++
		mu.Unlock()
	})
	up.Start(t.Context())

	data := []byte("duplicate upload sample longer than thirty-two bytes")
	sum := sha256.Sum256(data)
	if !up.Enqueue(sum[:], data) {
		t.Fatal("first Enqueue() = false, want true")
	}
	if up.Enqueue(sum[:], data) {
		t.Fatal("second Enqueue() = true, want false (deduplicated)")
	}
	up.Close()

	if gotVerdicts != 1 {
		t.Errorf("gotVerdicts = %d, want 1", gotVerdicts)
	}
}

func TestAnalyzeFileSetsXFilename(t *testing.T) {
	payload := []byte("attacker shell script payload longer than thirty-two bytes")
	var gotFilename string
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return makeResp(http.StatusOK, `{"status":"unanalyzed"}`, nil), nil
		}
		gotFilename = r.Header.Get("X-Filename")
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"suspicious","fires_at":4}`+"\n", nil), nil
	})

	v, err := cli.AnalyzeFile(t.Context(), "/tmp/drop/\x00min-yus.sh\r\n", payload)
	if err != nil {
		t.Fatalf("AnalyzeFile() error = %v", err)
	}
	if gotFilename != "min-yus.sh" {
		t.Errorf("X-Filename = %q, want %q", gotFilename, "min-yus.sh")
	}
	if v.Filename != "min-yus.sh" {
		t.Errorf("Verdict.Filename = %q, want %q", v.Filename, "min-yus.sh")
	}

	// Verify Uploader.EnqueueFile forwards the original filename.
	gotFilename = ""
	var gotVerdict *Verdict
	up := NewUploader(cli, 8, 1, func(_ []byte, ver *Verdict) {
		gotVerdict = ver
	})
	up.Start(t.Context())
	sum := sha256.Sum256(payload)
	if !up.EnqueueFile("/var/tmp/bot.elf", sum[:], payload) {
		t.Fatal("EnqueueFile() = false, want true")
	}
	up.Close()
	if gotFilename != "bot.elf" {
		t.Errorf("uploader X-Filename = %q, want %q", gotFilename, "bot.elf")
	}
	if gotVerdict == nil || gotVerdict.Filename != "bot.elf" {
		t.Errorf("verdict = %+v, want Filename=bot.elf", gotVerdict)
	}

	// Oversized filename is clamped to 255 bytes.
	if got := sanitizeFilename("/tmp/" + strings.Repeat("a", 300)); len(got) != maxFilename {
		t.Errorf("len(sanitizeFilename(300)) = %d, want %d", len(got), maxFilename)
	}
}

func TestAnalyzeSampleSendsSourceURLAndStripsCredentials(t *testing.T) {
	payload := []byte("attacker shell script payload longer than thirty-two bytes")
	var gotURLs []string
	var gotFilenames []string
	var lookupCount int
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			lookupCount++
			// First lookup reports unanalyzed (brand new); subsequent lookups report already analyzed.
			if lookupCount == 1 {
				return makeResp(http.StatusOK, `{"status":"unanalyzed","severity":"unknown"}`, nil), nil
			}
			return makeResp(http.StatusOK, `{"status":"analyzed","severity":"hostile","fires_at":5}`, nil), nil
		}
		if got := r.URL.Query().Get("follow"); got != "all" {
			t.Errorf("analyze with url follow = %q, want %q", got, "all")
		}
		gotURLs = append(gotURLs, r.URL.Query().Get("url"))
		gotFilenames = append(gotFilenames, r.Header.Get("X-Filename"))
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"hostile","fires_at":5}`+"\n", nil), nil
	})

	v, err := cli.AnalyzeSample(t.Context(), "/tmp/i", "http://user:secret@113.94.58.151:7431/i", payload)
	if err != nil {
		t.Fatalf("AnalyzeSample(http) error = %v", err)
	}
	if v.URL != "http://113.94.58.151:7431/i" {
		t.Errorf("Verdict.URL = %q, want stripped http URL", v.URL)
	}
	if !v.NewToAtomdrift {
		t.Errorf("first AnalyzeSample NewToAtomdrift = false, want true")
	}

	var verdicts []*Verdict
	up := NewUploader(cli, 8, 1, func(_ []byte, ver *Verdict) {
		verdicts = append(verdicts, ver)
	})
	up.Start(t.Context())
	sum := sha256.Sum256(payload)
	if !up.EnqueueSample("/tmp/drop.elf", "scp://root:pw@182.44.4.202/tmp/drop.elf", sum[:], payload) {
		t.Fatal("first EnqueueSample(scp) = false, want true")
	}
	if up.EnqueueSample("/tmp/drop.elf", "scp://182.44.4.202/tmp/drop.elf", sum[:], payload) {
		t.Fatal("duplicate (sha, sanitized url) EnqueueSample() = true, want false")
	}
	if !up.EnqueueSample("/tmp/drop.elf", "sftp://182.44.4.202/tmp/drop.elf", sum[:], payload) {
		t.Fatal("same sha at new sftp URL EnqueueSample() = false, want true")
	}
	if !up.EnqueueSample("/tmp/drop.elf", "ftp://user:pass@198.51.100.2/drop.elf", sum[:], payload) {
		t.Fatal("same sha at new ftp URL EnqueueSample() = false, want true")
	}
	if !up.EnqueueSample("/dev/tcp/185.221.64.112/4545", "tcp://185.221.64.112:4545", sum[:], payload) {
		t.Fatal("same sha from a raw socket EnqueueSample() = false, want true")
	}
	up.Close()

	wantURLs := []string{
		"http://113.94.58.151:7431/i",
		"scp://182.44.4.202/tmp/drop.elf",
		"sftp://182.44.4.202/tmp/drop.elf",
		"ftp://198.51.100.2/drop.elf",
		"tcp://185.221.64.112:4545",
	}
	if len(gotURLs) != len(wantURLs) {
		t.Fatalf("gotURLs = %v, want %v", gotURLs, wantURLs)
	}
	for i, want := range wantURLs {
		if gotURLs[i] != want {
			t.Errorf("gotURLs[%d] = %q, want %q", i, gotURLs[i], want)
		}
	}
	if len(gotFilenames) != 5 || gotFilenames[0] != "i" || gotFilenames[1] != "drop.elf" || gotFilenames[2] != "drop.elf" || gotFilenames[3] != "drop.elf" {
		t.Errorf("gotFilenames = %v", gotFilenames)
	}
	if len(verdicts) != 4 || verdicts[0].URL != "scp://182.44.4.202/tmp/drop.elf" || verdicts[1].URL != "sftp://182.44.4.202/tmp/drop.elf" || verdicts[2].URL != "ftp://198.51.100.2/drop.elf" {
		t.Errorf("verdicts = %+v", verdicts)
	}
	if verdicts[0].NewToAtomdrift || verdicts[1].NewToAtomdrift || verdicts[2].NewToAtomdrift {
		t.Errorf("backfilled verdicts should have NewToAtomdrift=false: %+v", verdicts)
	}
}

func TestAnalyzeSampleRetriesWithoutURLOn400(t *testing.T) {
	payload := []byte("new scp/http malware binary payload longer than thirty-two bytes")
	var postURLs []string
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return makeResp(http.StatusOK, `{"status":"unanalyzed","severity":"unknown"}`, nil), nil
		}
		postURLs = append(postURLs, r.URL.Query().Get("url"))
		if r.URL.Query().Get("url") != "" {
			return makeResp(http.StatusBadRequest, `{"error":{"code":"invalid_url","message":"url rejected"}}`, nil), nil
		}
		return makeResp(http.StatusOK, `{"status":"analyzed","severity":"hostile","fires_at":5}`+"\n", nil), nil
	})

	v, err := cli.AnalyzeSample(t.Context(), "/bin/dhpcd", "http://192.0.2.1/dhpcd", payload)
	if err != nil {
		t.Fatalf("AnalyzeSample() error = %v", err)
	}
	if len(postURLs) != 2 || postURLs[0] != "http://192.0.2.1/dhpcd" || postURLs[1] != "" {
		t.Errorf("postURLs = %v, want [http://192.0.2.1/dhpcd \"\"]", postURLs)
	}
	if v.Status != "analyzed" || v.Severity != "hostile" || !v.Uploaded || !v.NewToAtomdrift || v.URL != "" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestAnalyzePURL(t *testing.T) {
	const purl = "pkg:docker/kazutod/tene@ten"
	var methods []string
	cli := newMockClient(func(r *http.Request) (*http.Response, error) {
		methods = append(methods, r.Method)
		if got := r.URL.Query().Get("purl"); got != purl {
			t.Errorf("%s purl = %q, want %q", r.Method, got, purl)
		}
		if r.URL.Query().Has("sha256") || r.ContentLength > 0 || r.Header.Get("Content-Type") != "" {
			t.Errorf("%s %s sent bytes or a digest: len=%d type=%q", r.Method, r.URL, r.ContentLength, r.Header.Get("Content-Type"))
		}
		if r.Method == http.MethodGet {
			return makeResp(http.StatusOK, `{"status":"unanalyzed","purl":"`+purl+`"}`, nil), nil
		}
		return makeResp(http.StatusOK, `{"state":"analyzing","phase":"fetch"}`+"\n"+
			`{"status":"analyzed","purl":"`+purl+`","sha256":"`+strings.Repeat("ab", 32)+`","severity":"hostile","fires_at":0}`+"\n", nil), nil
	})
	v, err := cli.AnalyzePURL(t.Context(), purl)
	if err != nil {
		t.Fatalf("AnalyzePURL() error = %v", err)
	}
	if strings.Join(methods, ",") != "GET,POST" || v.Severity != "hostile" || !v.NewToAtomdrift || v.Uploaded || v.PURL != purl {
		t.Errorf("methods=%v verdict=%+v", methods, v)
	}
}

func TestAnalyzePURLKnownSkipsAnalyze(t *testing.T) {
	var calls int
	cli := newMockClient(func(*http.Request) (*http.Response, error) {
		calls++
		return makeResp(http.StatusOK, `{"status":"analyzed","purl":"pkg:docker/alpine@latest","severity":"benign","fires_at":-1}`, nil), nil
	})
	v, err := cli.AnalyzePURL(t.Context(), "pkg:docker/alpine@latest")
	if err != nil || calls != 1 || v.Severity != "benign" || v.NewToAtomdrift {
		t.Errorf("calls=%d verdict=%+v err=%v", calls, v, err)
	}
}

func TestUploaderPURL(t *testing.T) {
	digest := strings.Repeat("cd", 32)
	var mu sync.Mutex
	var lookups int
	cli := newMockClient(func(*http.Request) (*http.Response, error) {
		mu.Lock()
		lookups++
		mu.Unlock()
		return makeResp(http.StatusOK, `{"status":"analyzed","sha256":"`+digest+`","severity":"suspicious"}`, nil), nil
	})
	got := make(chan []byte, 1)
	u := NewUploader(cli, 4, 1, func(d []byte, v *Verdict) {
		if v.PURL != "pkg:docker/x/y@1" {
			t.Errorf("PURL = %q", v.PURL)
		}
		got <- d
	})
	if !u.EnqueuePURL("pkg:docker/x/y@1") || u.EnqueuePURL("pkg:docker/x/y@1") {
		t.Fatal("EnqueuePURL did not queue once")
	}
	u.Start(t.Context())
	if d := <-got; fmt.Sprintf("%x", d) != digest {
		t.Errorf("onVerdict digest = %x, want %s", d, digest)
	}
	u.Close()
	if lookups != 1 {
		t.Errorf("lookups = %d, want 1", lookups)
	}
}

func TestVerdictDescription(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "description field wins over reason",
			raw:  `{"status":"analyzed","severity":"hostile","description":"Custom Beamline description","reason":"Packed loader"}`,
			want: "Custom Beamline description",
		},
		{
			name: "reason preferred over findings",
			raw:  `{"status":"analyzed","severity":"hostile","reason":"Packed loader with encryption","findings":[{"id":"pack/v3","crit":5,"desc":"Pack-v3 loader"}]}`,
			want: "Packed loader with encryption",
		},
		{
			name: "findings desc fallback deduplicated",
			raw:  `{"status":"analyzed","severity":"benign","findings":[{"id":"intel/feed/malicious","crit":4,"desc":"Cited as malicious by one threat intelligence feed."},{"id":"dup","crit":3,"desc":"Cited as malicious by one threat intelligence feed."},{"id":"id/only","crit":3}]}`,
			want: "Cited as malicious by one threat intelligence feed.; id/only",
		},
		{
			name: "cause fallback when unavailable",
			raw:  `{"status":"unavailable","cause":"saturated"}`,
			want: "saturated",
		},
		{
			name: "empty when clean benign",
			raw:  `{"status":"analyzed","severity":"benign","findings":[]}`,
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := ParseVerdict(tc.raw)
			if got := v.Description(); got != tc.want {
				t.Errorf("Description() = %q, want %q", got, tc.want)
			}
		})
	}
	var nilVerdict *Verdict
	if got := nilVerdict.Description(); got != "" {
		t.Errorf("nil Description() = %q, want empty", got)
	}
}
