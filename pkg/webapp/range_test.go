package webapp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWriteRange(t *testing.T) {
	for _, tc := range []struct {
		spec, body, contentRange string
		static                   bool
	}{
		{"bytes=0-3", "0123", "bytes 0-3/10", true},
		{"bytes=7-", "789", "bytes 7-9/10", true},
		{"bytes=-2", "89", "bytes 8-9/10", true},
		{"bytes=8-99", "89", "bytes 8-9/10", true},
		{"bytes=10-", "0123456789", "", true},
		{"bytes=0-1,4-5", "0123456789", "", true},
		{"bytes=-", "0123456789", "", true},
		{"", "0123456789", "", true},
		{"bytes=0-3", "0123456789", "", false},
	} {
		resp := Response{Body: []byte("0123456789"), Header: http.Header{"Content-Type": {"text/plain"}}}
		if tc.static {
			resp.Header["Accept-Ranges"] = []string{"bytes"}
		}
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.Header.Set("Range", tc.spec)
		rec := httptest.NewRecorder()
		Write(rec, req, resp)
		want := http.StatusOK
		if tc.contentRange != "" {
			want = http.StatusPartialContent
		}
		if got := rec.Header().Get("Content-Range"); rec.Code != want || rec.Body.String() != tc.body || got != tc.contentRange {
			t.Errorf("Range %q: %d %q %q, want %d %q %q", tc.spec, rec.Code, got, rec.Body, want, tc.contentRange, tc.body)
		}
	}
}
