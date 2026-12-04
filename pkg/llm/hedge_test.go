package llm

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func okReply(text string) *http.Response {
	body := `{"choices":[{"message":{"role":"assistant","content":"` + text + `"}}]}`
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader([]byte(body))),
	}
}

func TestGenerateHedgeFallbackWinsOnSlowPrimary(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	primaryCancelled := make(chan struct{}, 1)

	cli := &Client{
		URL:         "https://router.example/v1",
		FallbackURL: "https://router2.example/v1",
		HedgeAfter:  30 * time.Millisecond,
		Model:       "test",
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.String(), "https://router.example/") {
					primaryHits.Add(1)
					<-r.Context().Done()
					primaryCancelled <- struct{}{}
					return nil, r.Context().Err()
				}
				fallbackHits.Add(1)
				return okReply("from-router2"), nil
			}),
		},
	}

	got, err := cli.Generate(t.Context(), "sys", "usr")
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if got != "from-router2" {
		t.Errorf("Generate() = %q, want from-router2", got)
	}
	if primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
		t.Errorf("hits primary=%d fallback=%d, want 1, 1", primaryHits.Load(), fallbackHits.Load())
	}
	select {
	case <-primaryCancelled:
	case <-time.After(time.Second):
		t.Error("expected primary request context to be cancelled after fallback won")
	}
}

func TestGenerateHedgeImmediateFallbackOnPrimaryError(t *testing.T) {
	var fallbackHits atomic.Int32
	cli := &Client{
		URL:         "https://router.example/v1",
		FallbackURL: "https://router2.example/v1",
		HedgeAfter:  5 * time.Second,
		Model:       "test",
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.String(), "https://router.example/") {
					return &http.Response{
						StatusCode: http.StatusBadGateway,
						Status:     "502 Bad Gateway",
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("down")),
					}, nil
				}
				fallbackHits.Add(1)
				return okReply("recovered"), nil
			}),
		},
	}

	start := time.Now()
	got, err := cli.Generate(t.Context(), "sys", "usr")
	if err != nil || got != "recovered" {
		t.Fatalf("Generate() = %q, %v; want recovered, nil", got, err)
	}
	if time.Since(start) > time.Second || fallbackHits.Load() != 1 {
		t.Errorf("fallback did not trigger immediately: elapsed=%s hits=%d", time.Since(start), fallbackHits.Load())
	}
}

func TestGenerateHedgeSkipsFallbackWhenPrimaryFast(t *testing.T) {
	var fallbackHits atomic.Int32
	cli := &Client{
		URL:         "https://router.example/v1",
		FallbackURL: "https://router2.example/v1",
		HedgeAfter:  5 * time.Second,
		Model:       "test",
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.String(), "https://router2.example/") {
					fallbackHits.Add(1)
				}
				return okReply("fast-primary"), nil
			}),
		},
	}

	got, err := cli.Generate(t.Context(), "sys", "usr")
	if err != nil || got != "fast-primary" {
		t.Fatalf("Generate() = %q, %v; want fast-primary, nil", got, err)
	}
	if fallbackHits.Load() != 0 {
		t.Errorf("fallbackHits = %d, want 0", fallbackHits.Load())
	}
}
