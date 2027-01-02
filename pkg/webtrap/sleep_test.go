package webtrap

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestContainersSleep has Docker containers and what runs in them sleep for
// real, with nobody waiting but those who ask to.
func TestContainersSleep(t *testing.T) {
	t.Parallel()
	srv, st := newUbuntuServer(t, 2375)
	ln := &testPipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
	go func() { _ = srv.Serve(t.Context(), ln, nil) }() //nolint:errcheck // stops with the test
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			c, s := net.Pipe()
			ln.ch <- s
			return c, nil
		},
	}}
	post := func(ctx context.Context, path, body string) (string, time.Duration) {
		t.Helper()
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err.Error(), time.Since(start)
		}
		defer resp.Body.Close()           //nolint:errcheck // a test's
		out, err := io.ReadAll(resp.Body) // up to the end of the command
		if err != nil {
			t.Error(err)
		}
		return string(out), time.Since(start)
	}
	id := func(out string) string {
		t.Helper()
		var created struct {
			ID string `json:"Id"`
		}
		if err := json.Unmarshal([]byte(out), &created); err != nil || created.ID == "" {
			t.Fatalf("created %q: %v", out, err)
		}
		return created.ID
	}
	post(t.Context(), "/images/create?fromImage=alpine&tag=latest", "")
	out, _ := post(t.Context(), "/containers/create", `{"Image":"alpine","Cmd":["sh","-c","sleep 5; exit 3"]}`)
	ctr := id(out)
	started := time.Now()
	if out, took := post(t.Context(), "/containers/"+ctr+"/start", ""); out != "" || took > 2*time.Second {
		t.Errorf("start took %v: %q", took, out)
	}

	exec := func(cmd string) string {
		out, _ := post(t.Context(), "/containers/"+ctr+"/exec", `{"AttachStdout":true,"Cmd":["sh","-c","`+cmd+`"]}`)
		return id(out)
	}
	if out, took := post(t.Context(), "/exec/"+exec("sleep 1; echo on")+"/start", `{}`); !strings.Contains(out, "on\n") || took < time.Second || took > 3*time.Second {
		t.Errorf("exec took %v: %q", took, out)
	}
	if out, took := post(t.Context(), "/exec/"+exec("sleep 60")+"/start", `{"Detach":true}`); out != "" || took > time.Second {
		t.Errorf("detached exec took %v: %q", took, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	post(ctx, "/exec/"+exec("sleep 600; echo payload")+"/start", `{}`)

	out, _ = post(t.Context(), "/containers/"+ctr+"/wait", "")
	if took := time.Since(started); !strings.Contains(out, `"StatusCode":3`) || took < 5*time.Second || took > 7*time.Second {
		t.Errorf("the container ended after %v: %q", took, out)
	}
	if ran := commandsRun(t, st, "http/docker-exec"); ran["sleep 600; echo payload"] != "payload\n" {
		t.Errorf("recorded %q", ran)
	}
}
