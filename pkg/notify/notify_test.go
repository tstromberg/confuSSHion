package notify

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestResolveTopicURL(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"confusshion", "https://ntfy.sh/confusshion", false},
		{"my_topic-1", "https://ntfy.sh/my_topic-1", false},
		{"https://ntfy.sh/confusshion", "https://ntfy.sh/confusshion", false},
		{"http://ntfy.internal:8080/alerts", "http://ntfy.internal:8080/alerts", false},
		{"ftp://ntfy.sh/confusshion", "", true},
		{"https://ntfy.sh/", "", true},
		{"bad topic with space", "", true},
		{"../escape", "", true},
	}
	for _, tc := range tests {
		got, err := ResolveTopicURL(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ResolveTopicURL(%q) err = %v, wantErr = %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ResolveTopicURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNotifierDeliversAndSanitizes(t *testing.T) {
	var mu sync.Mutex
	var gotURL, gotTitle, gotClick, gotAuth, gotBody string

	n, err := New("confusshion", "secret-tok", 16)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	n.client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				return nil, readErr
			}
			mu.Lock()
			gotURL = r.URL.String()
			gotTitle = r.Header.Get("Title")
			gotClick = r.Header.Get("Click")
			gotAuth = r.Header.Get("Authorization")
			gotBody = string(raw)
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	}

	n.Start(t.Context())
	ok := n.Send(Message{
		Title: "cmd\r\nX-Injected: evil",
		Body:  "uname -a\x00\nhttps://sha256.is/abcd",
		Click: "https://sha256.is/abcd",
	})
	if !ok {
		t.Fatal("Send() = false, want true")
	}
	n.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotURL != "https://ntfy.sh/confusshion" {
		t.Errorf("URL = %q, want https://ntfy.sh/confusshion", gotURL)
	}
	if strings.ContainsAny(gotTitle, "\r\n") {
		t.Errorf("Title retained CRLF: %q", gotTitle)
	}
	if gotClick != "https://sha256.is/abcd" {
		t.Errorf("Click = %q, want https://sha256.is/abcd", gotClick)
	}
	if gotAuth != "Bearer secret-tok" {
		t.Errorf("Authorization = %q, want Bearer secret-tok", gotAuth)
	}
	if gotBody != "uname -a\nhttps://sha256.is/abcd" {
		t.Errorf("Body = %q", gotBody)
	}
}

func TestSanitizeClickURLRejectsNonHTTP(t *testing.T) {
	if got := sanitizeClickURL("javascript:alert(1)"); got != "" {
		t.Errorf("sanitizeClickURL(javascript) = %q, want empty", got)
	}
}

func TestSanitizeBodyTruncates(t *testing.T) {
	huge := strings.Repeat("x", maxMessageBytes+500)
	got := sanitizeBody(huge)
	if len(got) > maxMessageBytes+3 || !strings.HasSuffix(got, "...") {
		t.Errorf("len(got) = %d, suffix = %q", len(got), got[max(0, len(got)-5):])
	}
}
