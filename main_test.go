package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/notify"
	"github.com/tstromberg/confuSSHion/pkg/store"
	gossh "golang.org/x/crypto/ssh"
)

func TestLoadOrCreateHostKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "ssh_host_rsa_key")

	s1, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("first loadOrCreateHostKey() error = %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat host key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("host key perm = %o, want 0600", perm)
	}

	s2, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("second loadOrCreateHostKey() error = %v", err)
	}
	fp1 := gossh.FingerprintSHA256(s1.PublicKey())
	fp2 := gossh.FingerprintSHA256(s2.PublicKey())
	if fp1 != fp2 {
		t.Errorf("host key fingerprint changed across reload: %s != %s", fp1, fp2)
	}
}

func TestResolveHostKeyPath(t *testing.T) {
	if got, err := resolveHostKeyPath("/var/lib/x/key", "", ""); err != nil || got != "/var/lib/x/key" {
		t.Errorf("explicit path = %q, %v", got, err)
	}
	if got, err := resolveHostKeyPath("", "/tmp/cache", ""); err != nil || got != "/tmp/cache/ssh_host_rsa_key" {
		t.Errorf("cache-dir path = %q, %v", got, err)
	}
	if got, err := resolveHostKeyPath("", "", ""); err != nil || filepath.Base(got) != "ssh_host_rsa_key" {
		t.Errorf("default path = %q, %v", got, err)
	}
}

func TestSystemdListenerInactive(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	ln, err := systemdListener()
	if err != nil || ln != nil {
		t.Errorf("systemdListener() = %v, %v; want nil, nil", ln, err)
	}
}

type mainRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mainRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotifyHelpers(t *testing.T) {
	type reqRec struct {
		title string
		click string
		body  string
	}
	var mu sync.Mutex
	var got []reqRec

	n, err := notify.New(notify.DefaultTopic, "", 16)
	if err != nil {
		t.Fatalf("notify.New() error = %v", err)
	}
	n.SetHTTPClient(&http.Client{
		Transport: mainRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				return nil, readErr
			}
			mu.Lock()
			got = append(got, reqRec{
				title: r.Header.Get("Title"),
				click: r.Header.Get("Click"),
				body:  string(raw),
			})
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	})
	n.Start(t.Context())

	sess := &store.Session{Hostname: "sparky-t4", User: "root", RemoteIP: "203.0.113.5"}
	notifyCommand(n, "nazgul", sess, "uname -a")

	sum := sha256.Sum256([]byte("sample payload"))
	hexHash := hex.EncodeToString(sum[:])
	wantURL := "https://sha256.is/" + hexHash
	notifyHost := formatNotifyHost("nazgul", "sparky-t4")
	notifyVerdict(n, notifyHost, sum[:], &atomdrift.Verdict{
		Status:   "analyzed",
		Severity: "benign",
		Filename: "notes.txt",
		Path:     "/tmp/notes.txt",
		Size:     42,
	})
	notifyVerdict(n, notifyHost, sum[:], &atomdrift.Verdict{
		Status:   "analyzed",
		Severity: "hostile",
		Reason:   "downloads and runs remote ELF dropper",
		Filename: "min-yus.sh",
		Path:     "/tmp/min-yus.sh",
		Size:     1337,
		Findings: []atomdrift.Finding{{ID: "objectives/c2", Crit: 5, Desc: "beacon"}},
	})
	n.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("got %d notifications, want 3: %+v", len(got), got)
	}
	if got[0].title != "[nazgul/sparky-t4] root@203.0.113.5" || got[0].body != "uname -a" {
		t.Errorf("cmd notification = %+v", got[0])
	}
	if got[1].title != "[nazgul/sparky-t4] benign: notes.txt" || got[1].click != wantURL ||
		!strings.Contains(got[1].body, "benign") || !strings.Contains(got[1].body, wantURL) {
		t.Errorf("benign verdict notification = %+v", got[1])
	}
	if got[2].title != "[nazgul/sparky-t4] hostile: min-yus.sh" || got[2].click != wantURL ||
		!strings.Contains(got[2].body, "hostile: downloads and runs remote ELF dropper") ||
		!strings.Contains(got[2].body, "objectives/c2") || !strings.Contains(got[2].body, wantURL) {
		t.Errorf("hostile verdict notification = %+v", got[2])
	}
}
