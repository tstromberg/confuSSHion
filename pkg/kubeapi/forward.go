package kubeapi

import (
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec // the WebSocket handshake uses it
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

const (
	forwardProtocol = "portforward.k8s.io"
	maxForwarded    = 1024    // connections in one port-forward
	maxForwardBody  = 1 << 20 // of a request to what a pod serves
	// forwardRecords bounds the connections recorded for one port-forward.
	forwardRecords = 16
)

// forward answers a port-forward, which is SPDY, or SPDY within a WebSocket.
func (rq *request) forward(pod object) webapp.Response {
	plain := func(code int, h http.Header, msg string) webapp.Response {
		h["Content-Type"] = []string{"text/plain; charset=utf-8"}
		return webapp.Response{Status: code, Header: h, Body: []byte(msg)}
	}
	if !rq.upgrades() {
		return rq.fail(needsUpgrade)
	}
	if strings.EqualFold(rq.r.Header.Get("Upgrade"), "websocket") {
		tunnel := "SPDY/3.1+" + forwardProtocol
		if proto, _ := offered(rq.r, "Sec-Websocket-Protocol", []string{tunnel}); proto == "" {
			if !rq.r.URL.Query().Has("port") && !rq.r.URL.Query().Has("ports") {
				return plain(http.StatusBadRequest, http.Header{}, `query parameter "port" is required`)
			}
			return rq.fail(needsUpgrade)
		}
		sum := sha1.Sum([]byte(rq.r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // as RFC 6455 has it
		accept := base64.StdEncoding.EncodeToString(sum[:])
		head := "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\nSec-WebSocket-Protocol: " + tunnel + "\r\n"
		up := http.Header{"Sec-Websocket-Accept": {accept}, "Sec-Websocket-Protocol": {tunnel}}
		return rq.switched(up, head, func(conn net.Conn, in *bufio.Reader, r *http.Request) {
			t := &tunnelConn{Conn: conn, in: in}
			rq.forwardStreams(t, bufio.NewReader(t), r, pod)
			_ = writeFrame(conn, wsClose, []byte{0x03, 0xe8}) //nolint:errcheck // the client may be gone
		})
	}
	const header = "X-Stream-Protocol-Version"
	proto, asked := offered(rq.r, header, []string{forwardProtocol})
	switch {
	case !asked:
		return plain(http.StatusInternalServerError, http.Header{"X-Content-Type-Options": {"nosniff"}},
			"invalid upgrade response: status code 200\n")
	case proto == "":
		h := http.Header{"X-Accepted-Stream-Protocol-Versions": {forwardProtocol}, "X-Content-Type-Options": {"nosniff"}}
		return plain(http.StatusForbidden, h, fmt.Sprintf("unable to upgrade: unable to negotiate protocol: client supports [%s], server accepts [%s]\n",
			strings.Join(rq.r.Header.Values(header), " "), forwardProtocol))
	default:
		return rq.switched(http.Header{header: {proto}}, "Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n"+header+": "+proto+"\r\n",
			func(conn net.Conn, in *bufio.Reader, r *http.Request) { rq.forwardStreams(conn, in, r, pod) })
	}
}

// tunnelConn carries a stream of bytes in a WebSocket's messages.
type tunnelConn struct {
	net.Conn

	in   *bufio.Reader
	rest []byte // of the message being read
}

func (t *tunnelConn) Read(b []byte) (int, error) {
	for len(t.rest) == 0 {
		op, msg, err := readFrame(t.in)
		if err != nil {
			return 0, err
		}
		switch op {
		case wsClose:
			return 0, io.EOF
		case wsPing, wsPong: // the SPDY within has its own
		default:
			t.rest = msg
		}
	}
	n := copy(b, t.rest)
	t.rest = t.rest[n:]
	return n, nil
}

func (t *tunnelConn) Write(b []byte) (int, error) {
	if err := writeFrame(t.Conn, wsBinary, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// forwarded is a connection to a pod's port: a stream each way, and one for
// what goes wrong.
type forwarded struct {
	in          *pipe
	port        int
	data, fault uint32
}

// forwardStreams serves the connections a client makes through conn.
func (rq *request) forwardStreams(conn net.Conn, in *bufio.Reader, r *http.Request, pod object) {
	sc, err := newSPDY(conn, in)
	if err != nil {
		klog.Warningf("kubeapi: port-forward from=%s: %v", rq.from, err)
		return
	}
	links, streams := map[string]*forwarded{}, map[uint32]*forwarded{}
	defer func() {
		for _, l := range links {
			_ = l.in.Close() //nolint:errcheck // always nil
			l.in.drop()
		}
	}()
	for {
		f, err := sc.next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				klog.V(1).Infof("kubeapi: port-forward from=%s: %v", rq.from, err)
			}
			return
		}
		l := streams[f.stream]
		if f.headers == nil {
			if l == nil || f.stream != l.data {
				continue
			}
			if _, err := l.in.Write(f.data); err != nil {
				return
			}
			if f.fin {
				_ = l.in.Close() //nolint:errcheck // always nil
			}
			continue
		}
		id := f.headers["requestid"]
		port, err := strconv.ParseUint(f.headers["port"], 10, 16)
		if err != nil || port == 0 {
			klog.V(1).Infof("kubeapi: port-forward from=%s: bad port %q", rq.from, f.headers["port"])
			return
		}
		if l = links[id]; l == nil {
			if len(links) >= maxForwarded {
				return
			}
			l = &forwarded{in: newPipe(), port: int(port)}
			links[id] = l
		}
		switch f.headers["streamtype"] {
		case "error":
			l.fault = f.stream
		case "data":
			l.data = f.stream
		default:
			return
		}
		streams[f.stream] = l
		if err := sc.accept(f.stream); err != nil {
			return
		}
		if l.data != 0 && l.fault != 0 {
			go rq.forwardOne(sc, *l, r, pod, len(links) <= forwardRecords)
		}
	}
}

// forwardOne connects l to what listens on its port.
func (rq *request) forwardOne(sc *spdyConn, l forwarded, r *http.Request, pod object, record bool) {
	name := str(pod, "metadata", "namespace") + "/" + str(pod, "metadata", "name")
	app := served(pod, l.port)
	klog.Infof("kubeapi: port-forward from=%s pod=%s port=%d served=%t", rq.from, name, l.port, app != nil)
	note := func(sent string) {
		if record {
			webapp.RecordSubmission(r, rq.run, "k8s-portforward", daemonUser,
				strings.TrimSpace(fmt.Sprintf("port-forward pod/%s %d\n%s", name, l.port, sent)))
		}
	}
	if app == nil {
		note("")
		box := rq.a.sandboxID(pod)
		ns := rq.a.hash("netns|" + box)
		_ = sc.write(l.fault, fmt.Appendf(nil, //nolint:errcheck // the client may be gone
			"error forwarding port %d to pod %s, uid : failed to execute portforward in network namespace \"/var/run/netns/cni-%s-%s-%s-%s-%s\": "+
				"failed to connect to localhost:%d inside namespace %q, IPv4: dial tcp4 127.0.0.1:%d: connect: connection refused "+
				"IPv6 dial tcp6: address localhost: no suitable address found ",
			l.port, box, ns[:8], ns[8:12], ns[12:16], ns[16:20], ns[20:32], l.port, box, l.port), true)
		_ = sc.write(l.data, nil, true) //nolint:errcheck // as above
		return
	}
	defer func() {
		_ = sc.write(l.data, nil, true)  //nolint:errcheck // the client may be gone
		_ = sc.write(l.fault, nil, true) //nolint:errcheck // as above
	}()
	var sent bytes.Buffer
	in := bufio.NewReader(io.TeeReader(l.in, &capped{w: &sent, left: 8 << 10}))
	for first := true; ; first = false {
		req, err := http.ReadRequest(in)
		if errors.Is(err, io.EOF) {
			if first {
				note("")
			}
			return
		}
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(req.Body, maxForwardBody))
		}
		if first {
			note(strings.ToValidUTF8(sent.String(), ""))
		}
		bad := err != nil || req.Host == "" && req.ProtoAtLeast(1, 1)
		var resp webapp.Response
		if bad {
			req, resp = &http.Request{Method: http.MethodGet}, nginx{}.page(http.StatusBadRequest)
		} else {
			resp = app.Respond(req.WithContext(r.Context()), body, nil)
		}
		last := bad || req.Close || resp.Status == http.StatusBadRequest
		if sc.write(l.data, wire(req, &resp, last), false) != nil || last {
			return
		}
	}
}

// capped keeps the first left bytes written to it.
type capped struct {
	w    io.Writer
	left int
}

func (c *capped) Write(b []byte) (int, error) {
	n := min(len(b), c.left)
	c.left -= n
	if _, err := c.w.Write(b[:n]); err != nil {
		return 0, err
	}
	return len(b), nil
}

// wire returns resp as nginx sends it.
func wire(r *http.Request, resp *webapp.Response, last bool) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.Status, statusLine(resp.Status))
	h := resp.Header.Clone()
	h["Date"] = []string{time.Now().UTC().Format(http.TimeFormat)}
	h["Content-Length"] = []string{strconv.Itoa(len(resp.Body))}
	h["Connection"] = []string{"keep-alive"}
	if last {
		h["Connection"] = []string{"close"}
	}
	for _, k := range []string{"Server", "Date", "Content-Type", "Content-Length", "Last-Modified", "Connection", "Etag", "Accept-Ranges"} {
		if v := h.Get(k); v != "" {
			if k == "Etag" {
				k = "ETag"
			}
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	b.WriteString("\r\n")
	if r.Method != http.MethodHead {
		b.Write(resp.Body)
	}
	return b.Bytes()
}

func statusLine(code int) string {
	if code == http.StatusMethodNotAllowed {
		return "Not Allowed"
	}
	return http.StatusText(code)
}

// served returns what answers on port of pod, or nil.
func served(pod object, port int) webapp.App {
	if str(pod, "status", "phase") != "Running" || port != 80 {
		return nil
	}
	for _, ct := range items(pod, "spec", "containers") {
		if name, _, _ := strings.Cut(path.Base(fullRef(str(ct, "image"))), ":"); name == "nginx" && command(ct) == nil {
			return nginx{}
		}
	}
	return nil
}

// nginx is the web server of the nginx image as it comes.
type nginx struct{}

const nginxVersion = "nginx/1.31.11"

var (
	//go:embed nginx/index.html
	nginxIndex []byte
	//go:embed nginx/50x.html
	nginx50x []byte
)

// Respond implements webapp.App.
func (n nginx) Respond(r *http.Request, _ []byte, _ webapp.Runner) webapp.Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return n.page(http.StatusMethodNotAllowed)
	}
	p := path.Clean("/" + r.URL.Path)
	if strings.HasPrefix(path.Clean(strings.TrimLeft(r.URL.Path, "/")), "..") {
		return n.page(http.StatusBadRequest)
	}
	var body []byte
	switch p {
	case "/", "/index.html":
		body = nginxIndex
	case "/50x.html":
		body = nginx50x
	default:
		return n.page(http.StatusNotFound)
	}
	return webapp.Response{Status: http.StatusOK, Body: body, Header: http.Header{
		"Server": {nginxVersion}, "Content-Type": {"text/html"}, "Last-Modified": {"Wed, 02 Dec 2026 18:21:46 GMT"},
		"Etag": {fmt.Sprintf(`"6b1061ba-%x"`, len(body))}, "Accept-Ranges": {"bytes"},
	}}
}

// page is one of nginx's own error pages.
func (nginx) page(code int) webapp.Response {
	title := strconv.Itoa(code) + " " + statusLine(code)
	return webapp.Response{
		Status: code, Header: http.Header{"Server": {nginxVersion}, "Content-Type": {"text/html"}},
		Body: []byte(strings.ReplaceAll("<html>\n<head><title>"+title+"</title></head>\n<body>\n<center><h1>"+title+"</h1></center>\n<hr><center>"+
			nginxVersion+"</center>\n</body>\n</html>\n", "\n", "\r\n")),
	}
}
