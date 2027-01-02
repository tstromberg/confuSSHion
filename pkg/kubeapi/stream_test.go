package kubeapi

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// streamServer serves a cluster whose containers answer a command with its
// own text and input.
func streamServer(t *testing.T) (*App, string) {
	t.Helper()
	in := testApp(t, 1).Install
	in.Workloads = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: nginx:alpine\n" +
		"---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: box\nspec:\n  containers:\n  - name: c\n    image: alpine\n    command: [sleep, 1d]\n" +
		"---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: tool\nspec:\n  terminationGracePeriodSeconds: 9223372036854775807\n  containers:\n  - name: c\n    image: nginx:alpine\n    command: [nginx-debug]\n"
	a, err := New(&in)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = webapp.WithContainerRunner(r, func(_ context.Context, _, _, cmd string, cfg *env.ContainerConfig) webapp.Result {
			return webapp.Result{Stdout: fmt.Sprintf("%s|%s|%t", cmd, cfg.Stdin, cfg.Script), Stderr: "err", ExitCode: 7}
		})
		resp := a.Respond(r, nil, idle)
		webapp.Write(w, r, resp)
	}))
	t.Cleanup(srv.Close)
	return a, strings.TrimPrefix(srv.URL, "http://")
}

// upgrade sends a request with lines of headers and returns the connection
// and the head of the answer.
func upgrade(t *testing.T, addr, method, target string, lines ...string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // a test's
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: x\r\n%s\r\n\r\n", method, target, strings.Join(lines, "\r\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	var head strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("%s %s: %v after %q", method, target, err, head.String())
		}
		if head.WriteString(line); line == "\r\n" {
			return conn, r, head.String()
		}
	}
}

// open starts a stream as a client does.
func (c *spdyConn) open(stream uint32, headers ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out.Reset()
	block := binary.BigEndian.AppendUint32(nil, uint32(len(headers)/2))
	for _, s := range headers {
		block = append(binary.BigEndian.AppendUint32(block, uint32(len(s))), s...)
	}
	if _, err := c.z.Write(block); err != nil {
		return err
	}
	if err := c.z.Flush(); err != nil {
		return err
	}
	body := append(binary.BigEndian.AppendUint32(nil, stream), 0, 0, 0, 0, 0, 0)
	return c.send(spdyControl<<16|synStream, 0, append(body, c.out.Bytes()...))
}

// collect reads what comes on each stream until all have ended.
func (c *spdyConn) collect(t *testing.T, streams ...uint32) map[uint32]string {
	t.Helper()
	out := map[uint32]string{}
	for len(streams) > 0 {
		f, err := c.next()
		if err != nil {
			t.Fatalf("read: %v, with %v", err, out)
		}
		out[f.stream] += string(f.data)
		if f.fin {
			streams = slices.DeleteFunc(streams, func(s uint32) bool { return s == f.stream })
		}
	}
	return out
}

var (
	spdyHeaders = []string{"Connection: Upgrade", "Upgrade: SPDY/3.1"}
	wsHeaders   = []string{"Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="}
	dateLine    = regexp.MustCompile(`(?m)^Date: .*\r?\n`)
)

// dialForward opens a port-forward over SPDY, or over SPDY in a WebSocket.
func dialForward(t *testing.T, addr, pod string, socket bool) *spdyConn {
	t.Helper()
	target := "/api/v1/namespaces/default/pods/" + pod + "/portforward"
	lines, method := append(slices.Clone(spdyHeaders), "X-Stream-Protocol-Version: portforward.k8s.io"), http.MethodPost
	if socket {
		lines, method = append(slices.Clone(wsHeaders), "Sec-WebSocket-Protocol: SPDY/3.1+portforward.k8s.io"), http.MethodGet
	}
	conn, r, head := upgrade(t, addr, method, target, lines...)
	want := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: portforward.k8s.io\r\n\r\n"
	if socket {
		want = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" +
			"Sec-WebSocket-Protocol: SPDY/3.1+portforward.k8s.io\r\n\r\n"
		tunnel := &tunnelConn{Conn: conn, in: r}
		conn, r = tunnel, bufio.NewReader(tunnel)
	}
	if got := dateLine.ReplaceAllString(head, ""); got != want {
		t.Fatalf("head %q, want %q", got, want)
	}
	c, err := newSPDY(conn, r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// connect makes one connection to port through c and returns what the pod
// sends back and what went wrong.
func (c *spdyConn) connect(t *testing.T, first uint32, port, send string) (data, fault string) {
	t.Helper()
	id := fmt.Sprint(first)
	if err := c.open(first, "streamtype", "error", "port", port, "requestid", id); err != nil {
		t.Fatal(err)
	}
	if err := c.open(first+2, "streamtype", "data", "port", port, "requestid", id); err != nil {
		t.Fatal(err)
	}
	if err := c.write(first+2, []byte(send), true); err != nil {
		t.Fatal(err)
	}
	out := c.collect(t, first, first+2)
	return out[first+2], out[first]
}

func TestForward(t *testing.T) {
	a, addr := streamServer(t)
	raw, err := os.ReadFile("testdata/nginx.txt")
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	v, err := a.view("", time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	box := a.sandboxID(v.get(key{"pods", "default", "web"}))
	a.mu.Unlock()
	refused := regexp.MustCompile(`^error forwarding port 81 to pod ` + box + `, uid : failed to execute portforward in network namespace ` +
		`"/var/run/netns/cni-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}": failed to connect to localhost:81 inside namespace "` + box +
		`", IPv4: dial tcp4 127.0.0.1:81: connect: connection refused IPv6 dial tcp6: address localhost: no suitable address found $`)
	for _, socket := range []bool{false, true} {
		t.Run(fmt.Sprintf("websocket=%t", socket), func(t *testing.T) {
			c := dialForward(t, addr, "web", socket)
			stream := uint32(1)
			for _, part := range strings.Split(string(raw), "@@ ")[1:] {
				what, want, _ := strings.Cut(part, "\n")
				words := strings.Fields(what)
				method, target := http.MethodGet, words[0]
				switch words[0] {
				case "-X":
					method, target = words[1], words[2]
				case "-I":
					method, target = http.MethodHead, words[1]
				default:
				}
				send := method + " " + target + " HTTP/1.1\r\nHost: x\r\n\r\n"
				switch what {
				case "junk":
					send = "junk\r\n\r\n"
				case "nohost":
					send = "GET / HTTP/1.1\r\n\r\n"
				default:
				}
				got, fault := c.connect(t, stream, "80", send)
				stream += 4
				// The recording has lost the distinction between line endings.
				norm := func(s string) string { return strings.ReplaceAll(dateLine.ReplaceAllString(s, ""), "\r", "") }
				if fault != "" || norm(got) != norm(want) {
					t.Errorf("%s: %q\n got %q\nwant %q", what, fault, norm(got), norm(want))
				}
			}
			if data, fault := c.connect(t, stream, "81", "GET / HTTP/1.1\r\n\r\n"); data != "" || !refused.MatchString(fault) {
				t.Errorf("port 81: %q %q", data, fault)
			}
		})
	}
}

// TestForwardRefused checks the answers to requests that cannot be upgraded.
func TestForwardRefused(t *testing.T) {
	_, addr := streamServer(t)
	for _, tc := range []struct {
		want   string
		header []string
	}{
		{"HTTP/1.1 400 Bad Request", nil},
		{`HTTP/1.1 400 Bad Request|query parameter "port" is required`, wsHeaders},
		{"HTTP/1.1 500 Internal Server Error|invalid upgrade response: status code 200\n", spdyHeaders},
		{
			"HTTP/1.1 403 Forbidden|unable to upgrade: unable to negotiate protocol: client supports [bogus], server accepts [portforward.k8s.io]\n",
			append(slices.Clone(spdyHeaders), "X-Stream-Protocol-Version: bogus"),
		},
	} {
		_, r, head := upgrade(t, addr, http.MethodPost, "/api/v1/namespaces/default/pods/web/portforward",
			append(slices.Clone(tc.header), "X-Test: 1")...)
		status, body, _ := strings.Cut(tc.want, "|")
		got := make([]byte, len(body))
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(head, status+"\r\n") || string(got) != body {
			t.Errorf("%q: %q %q", tc.header, head, got)
		}
	}
}

const execPath = "/api/v1/namespaces/default/pods/box/exec?stdin=1&stdout=1&stderr=1"

func TestExecSPDY(t *testing.T) {
	_, addr := streamServer(t)
	for _, tc := range []struct{ query, stdin, want string }{
		{"&command=sh", "id\n", "sh|id\n|true"},
		{"&command=cat", "data", "cat|data|false"},
		{"&command=chroot&command=/host&command=sh&command=-c&command=id+-u", "", "chroot /host sh -c 'id -u'||false"},
	} {
		conn, r, head := upgrade(t, addr, http.MethodPost, execPath+tc.query,
			append(slices.Clone(spdyHeaders), "X-Stream-Protocol-Version: v4.channel.k8s.io")...)
		if !strings.Contains(head, "101 Switching Protocols") || !strings.Contains(head, "X-Stream-Protocol-Version: v4.channel.k8s.io\r\n") {
			t.Fatalf("head %q", head)
		}
		c, err := newSPDY(conn, r)
		if err != nil {
			t.Fatal(err)
		}
		for i, kind := range []string{"error", "stdin", "stdout", "stderr"} {
			if err := c.open(uint32(2*i+1), "streamtype", kind); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.write(3, []byte(tc.stdin), true); err != nil {
			t.Fatal(err)
		}
		out := c.collect(t, 1, 5, 7)
		var st struct {
			Reason  string
			Details struct{ Causes []struct{ Message string } }
		}
		if err := json.Unmarshal([]byte(out[1]), &st); err != nil {
			t.Fatalf("%v: %q", err, out[1])
		}
		if out[5] != tc.want || out[7] != "err" || st.Reason != "NonZeroExitCode" || st.Details.Causes[0].Message != "7" {
			t.Errorf("%s: %v, want %q", tc.query, out, tc.want)
		}
	}
}

func TestExecWebSocket(t *testing.T) {
	_, addr := streamServer(t)
	conn, r, head := upgrade(t, addr, http.MethodGet, execPath+"&command=sh",
		append(slices.Clone(wsHeaders), "Sec-WebSocket-Protocol: v5.channel.k8s.io")...)
	if !strings.Contains(head, "Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n") {
		t.Fatalf("head %q", head)
	}
	for _, msg := range []string{"\x00id\n", "\xff\x00"} { // input, and its end
		if err := writeFrame(conn, wsBinary, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	out := map[byte]string{}
	for {
		op, msg, err := readFrame(r)
		if err != nil {
			t.Fatalf("%v, with %q", err, out)
		}
		if op == wsClose {
			break
		}
		out[msg[0]] += string(msg[1:])
	}
	if out[1] != "sh|id\n|true" || out[2] != "err" || !strings.Contains(out[3], `"reason":"NonZeroExitCode"`) {
		t.Errorf("channels %q", out)
	}
}

// TestStopping checks that a deleted service is gone in a moment and that a
// pod of sleep uses up its grace period.
func TestStopping(t *testing.T) {
	a, _ := streamServer(t)
	now := time.Now().UTC()
	at := func(d time.Duration, f func(view)) {
		a.mu.Lock()
		defer a.mu.Unlock()
		v, err := a.view("192.0.2.1", now.Add(d), true)
		if err != nil {
			t.Fatal(err)
		}
		f(v)
	}
	left := func(v view) (names []string) {
		for _, pod := range v.list("pods", "default") {
			names = append(names, str(pod, "metadata", "name"))
		}
		slices.Sort(names)
		return names
	}
	at(0, func(v view) {
		for _, name := range []string{"web", "box", "tool"} {
			v.erase(a.rel.lookup("v1", "pods"), v.get(key{"pods", "default", name}), -1, false)
		}
		if got := left(v); !slices.Equal(got, []string{"box", "tool", "web"}) {
			t.Errorf("at once: %q", got)
		}
	})
	at(3*time.Second, func(v view) {
		if got := left(v); !slices.Equal(got, []string{"box"}) {
			t.Errorf("after 3s: %q", got)
		}
	})
	at(31*time.Second, func(v view) {
		if got := left(v); len(got) != 0 {
			t.Errorf("after 31s: %q", got)
		}
	})
}

// TestEviction checks that the grace period an eviction asks for is the one
// the pod gets.
func TestEviction(t *testing.T) {
	a, _ := streamServer(t)
	send := func(method, path, body string) (int, object) {
		r := httptest.NewRequest(method, "/api/v1/namespaces/default/pods/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		resp := a.Respond(r, []byte(body), idle)
		v, err := decodeJSON(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status, sub(v)
	}
	const body = `{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"box"},"deleteOptions":{"gracePeriodSeconds":7}}`
	if code, v := send(http.MethodPost, "box/eviction", body); code != http.StatusCreated {
		t.Fatalf("eviction: %d %v", code, v)
	}
	if _, v := send(http.MethodGet, "box", ""); integer(v, -1, "metadata", "deletionGracePeriodSeconds") != 7 {
		t.Errorf("metadata: %v", v["metadata"])
	}
	if code, v := send(http.MethodPost, "none/eviction", body); code != http.StatusNotFound {
		t.Errorf("eviction of no pod: %d %v", code, v)
	}
}
