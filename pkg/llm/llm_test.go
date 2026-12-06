package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	tests := []struct {
		name    string
		system  string
		status  int
		reply   string
		want    string
		wantErr string
		roles   []string
	}{
		{
			name:   "system and user",
			system: "be a computer",
			status: http.StatusOK,
			reply:  `{"choices":[{"message":{"role":"assistant","content":"SunOS"}}]}`,
			want:   "SunOS",
			roles:  []string{"system", "user"},
		},
		{
			name:   "no system prompt",
			status: http.StatusOK,
			reply:  `{"choices":[{"message":{"content":""}}]}`,
			roles:  []string{"user"},
		},
		{
			name:    "no choices",
			status:  http.StatusOK,
			reply:   `{"choices":[]}`,
			wantErr: "no choices",
			roles:   []string{"user"},
		},
		{
			name:    "server error",
			status:  http.StatusTooManyRequests,
			reply:   `{"error":"slow down"}`,
			wantErr: "429",
			roles:   []string{"user"},
		},
		{
			name:    "not json",
			status:  http.StatusOK,
			reply:   `<html>`,
			wantErr: "decode response",
			roles:   []string{"user"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/chat/completions" {
					t.Errorf("path = %q, want /v1/chat/completions", r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer sekrit" {
					t.Errorf("Authorization = %q, want Bearer sekrit", got)
				}
				var req struct {
					Model    string    `json:"model"`
					Messages []message `json:"messages"`
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read request: %v", err)
				}
				if err := json.Unmarshal(body, &req); err != nil {
					t.Errorf("decode request: %v", err)
				}
				if req.Model != "tiny" {
					t.Errorf("model = %q, want tiny", req.Model)
				}
				var roles []string
				for _, m := range req.Messages {
					roles = append(roles, m.Role)
				}
				if strings.Join(roles, ",") != strings.Join(tt.roles, ",") {
					t.Errorf("roles = %v, want %v", roles, tt.roles)
				}
				w.WriteHeader(tt.status)
				if _, err := io.WriteString(w, tt.reply); err != nil {
					t.Errorf("write reply: %v", err)
				}
			}))
			defer srv.Close()

			// The trailing slash checks that the path is joined cleanly.
			c := &Client{HTTP: srv.Client(), URL: srv.URL + "/v1/", Model: "tiny", Key: "sekrit"}
			got, err := c.Generate(t.Context(), tt.system, "uname -a")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Generate() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Generate() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGenerateStream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream bool `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.Stream {
			t.Errorf("stream request = %+v, decode error = %v", req, err)
		}
		if got := r.Header.Get("Accept"); got != "text/event-stream" {
			t.Errorf("Accept = %q", got)
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		parts := []string{
			": heartbeat\r\n\r\n",
			`data: {"choices":[{"index":0,"delta":{"reasoning_content":"private thoughts"}}]}` + "\n\n",
			`data: {"choices":[{"index":0,"delta":{"content":"{\"name\":"}}]}` + "\n\n",
			`data: {"choices":[` + "\n" + `data: {"index":0,"delta":{"content":"\"Example Bot\"}"}}]}` + "\n\n",
			`data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n",
			"data: [DONE]\n\n",
		}
		for _, part := range parts {
			if _, err := io.WriteString(w, part); err != nil {
				t.Errorf("write event: %v", err)
				return
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush event: %v", err)
				return
			}
		}
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), URL: srv.URL, Model: "test", Stream: true}
	if got, err := c.Generate(t.Context(), "system", "user"); err != nil || got != `{"name":"Example Bot"}` {
		t.Fatalf("Generate() = %q, %v", got, err)
	}
}

func TestReadChatStreamRejectsIncompleteAndFailedReplies(t *testing.T) {
	for _, tc := range []struct{ body, wantErr string }{
		{`data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}` + "\n\n", "without a complete reply"},
		{`data: {"error":{"message":"busy"}}` + "\n\n", "busy"},
		{`data: {"choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":"length"}]}` + "\n\n", "finish reason"},
		{"data: [DONE]\n\n", "without a complete reply"},
	} {
		if got, err := readChatStream(strings.NewReader(tc.body)); got != "" || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("readChatStream(%q) = %q, %v, want error containing %q", tc.body, got, err, tc.wantErr)
		}
	}
}
