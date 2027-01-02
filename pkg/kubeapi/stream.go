package kubeapi

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // the WebSocket handshake is defined with it
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

const (
	maxStdin    = 16 << 20  // of one exec
	stdinBudget = 128 << 20 // of all at once
	stdinPause  = 1500 * time.Millisecond
	execIdle    = 10 * time.Minute
	execMax     = time.Hour
	maxStreams  = 128 // connections held at once by execs, watches and the like
)

// The channels of a remote command.
const (
	chStdin = iota
	chStdout
	chStderr
	chStatus
	chResize
)

var (
	stdinHeld atomic.Int64
	streams   = make(chan struct{}, maxStreams)
)

// command options of an exec or attach request, which the API server and the
// kubelet name differently.
type execOptions struct {
	argv                       []string
	stdin, stdout, stderr, tty bool
}

// exec answers exec and attach requests to the API server.
func (rq *request) exec(_ *info, pod object, what string) webapp.Response {
	q := rq.r.URL.Query()
	opts := execOptions{stdin: truthy(q.Get("stdin")), stdout: truthy(q.Get("stdout")), stderr: truthy(q.Get("stderr")), tty: truthy(q.Get("tty"))}
	ct, st := pickContainer(pod, q.Get("container"))
	if st != nil {
		return rq.fail(st)
	}
	if what == "exec" {
		opts.argv = q["command"]
	}
	if !rq.upgrades() {
		rq.refused(opts.argv)
		return rq.fail(needsUpgrade)
	}
	if !opts.stdin && !opts.stdout && !opts.stderr {
		return text(http.StatusBadRequest, "text/plain; charset=utf-8", "you must specify at least 1 of stdin, stdout, stderr")
	}
	return rq.stream(pod, ct, &opts, what)
}

// refused records a command that the request's form keeps from running.
func (rq *request) refused(argv []string) {
	if len(argv) > 0 {
		webapp.RecordSubmission(rq.r, rq.run, "k8s-exec", daemonUser, commandLine(argv))
	}
}

// pickContainer returns the container of pod that a client means.
func pickContainer(pod object, name string) (any, *status) {
	all, _ := containers(sub(pod, "spec"))
	all = append(all, items(pod, "spec", "ephemeralContainers")...)
	who := str(pod, "metadata", "name")
	if name == "" {
		main := items(pod, "spec", "containers")
		if len(main) == 1 {
			return main[0], nil
		}
		names := make([]string, len(main))
		for i, ct := range main {
			names[i] = str(ct, "name")
		}
		return nil, badRequest("a container name must be specified for pod %s, choose one of: [%s]", who, strings.Join(names, " "))
	}
	for _, ct := range all {
		if str(ct, "name") == name {
			return ct, nil
		}
	}
	return nil, badRequest("container %s is not valid for pod %s", name, who)
}

// upgrades reports whether the client asks for a protocol it can stream on.
func (rq *request) upgrades() bool {
	h := rq.r.Header
	up := strings.ToLower(h.Get("Upgrade"))
	return strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade") && (up == "websocket" || strings.HasPrefix(up, "spdy/"))
}

var (
	socketProtocols = []string{
		"v5.channel.k8s.io", "v4.channel.k8s.io", "v4.base64.channel.k8s.io", "channel.k8s.io", "base64.channel.k8s.io",
	}
	spdyProtocols = []string{"v4.channel.k8s.io", "v3.channel.k8s.io", "v2.channel.k8s.io", "channel.k8s.io"}
)

// offered returns the first protocol the client names that is among ok.
func offered(r *http.Request, header string, ok []string) (proto string, asked bool) {
	for _, line := range r.Header.Values(header) {
		for p := range strings.SplitSeq(line, ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			asked = true
			if slices.Contains(ok, p) {
				return p, true
			}
		}
	}
	return "", asked
}

// stream switches protocols and runs the command on the new one.
func (rq *request) stream(pod object, ct any, opts *execOptions, what string) webapp.Response {
	up := http.Header{}
	proto := ""
	var asked bool
	socket := strings.EqualFold(rq.r.Header.Get("Upgrade"), "websocket")
	if socket {
		if proto, asked = offered(rq.r, "Sec-Websocket-Protocol", socketProtocols); asked && proto == "" {
			return webapp.Response{Status: http.StatusForbidden, Raw: []byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")}
		}
		sum := sha1.Sum([]byte(rq.r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // as RFC 6455 has it
		up["Sec-Websocket-Accept"] = []string{base64.StdEncoding.EncodeToString(sum[:])}
		if proto != "" {
			up["Sec-Websocket-Protocol"] = []string{proto}
		}
	} else {
		if proto, asked = offered(rq.r, "X-Stream-Protocol-Version", spdyProtocols); asked && proto == "" {
			h := http.Header{"Content-Type": {"text/plain; charset=utf-8"}}
			h["X-Accept-Stream-Protocol-Versions"] = append(h["X-Accept-Stream-Protocol-Versions"], spdyProtocols...)
			return webapp.Response{Status: http.StatusForbidden, Header: h}
		}
		if proto != "" {
			up["X-Stream-Protocol-Version"] = []string{proto}
		}
	}
	var head strings.Builder
	if socket {
		head.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + up.Get("Sec-WebSocket-Accept") + "\r\n")
		head.WriteString("Sec-WebSocket-Protocol: " + proto + "\r\n")
	} else {
		head.WriteString("Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n")
		if proto != "" {
			head.WriteString("X-Stream-Protocol-Version: " + proto + "\r\n")
		}
	}
	return rq.switched(up, head.String(), func(conn net.Conn, in *bufio.Reader, r *http.Request) {
		var c *remote
		if socket {
			c = socketRemote(conn, in, proto, opts)
		} else {
			var err error
			if c, err = spdyRemote(conn, in, proto, opts); err != nil {
				klog.V(1).Infof("kubeapi: streams from=%s: %v", rq.from, err)
				return
			}
		}
		defer c.in.Close() //nolint:errcheck // always nil
		c.finish(rq.remote(r, c, pod, ct, opts, what))
	})
}

// switched answers 101 with the header lines head, and has serve speak the
// new protocol. The header up is for the record.
func (rq *request) switched(up http.Header, head string, serve func(net.Conn, *bufio.Reader, *http.Request)) webapp.Response {
	return webapp.Response{Status: http.StatusSwitchingProtocols, Header: up, Live: func(w http.ResponseWriter, r *http.Request) {
		select {
		case streams <- struct{}{}:
			defer func() { <-streams }()
		default:
			http.Error(w, "too many streams", http.StatusServiceUnavailable)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "unable to upgrade: response does not support hijacking", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			klog.Warningf("kubeapi: hijack from=%s: %v", rq.from, err)
			return
		}
		defer conn.Close() //nolint:errcheck // nothing is left to send
		if err := conn.SetDeadline(time.Now().Add(execMax)); err != nil {
			return
		}
		lines := "HTTP/1.1 101 Switching Protocols\r\n" + head
		if !strings.HasPrefix(head, "Upgrade: websocket") {
			lines += "Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n"
		}
		if _, err := io.WriteString(conn, lines+"\r\n"); err != nil {
			return
		}
		// The handler outlives the client's interest in the response.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), execMax)
		defer cancel()
		serve(conn, buf.Reader, r.WithContext(ctx))
	}}
}

// remote is the client's end of a running command.
type remote struct {
	in     *pipe       // its standard input
	resize chan [2]int // its window's sizes
	write  func(ch int, p []byte) error
	close  func()
	status bool // whether the protocol has the exit status as JSON
}

// outcome is how a remote command ended.
type outcome struct {
	failure string // why it could not run
	argv    []string
	code    int
}

func (c *remote) finish(o outcome) {
	st := struct {
		Metadata struct{} `json:"metadata"`
		Status   string   `json:"status"`
		Message  string   `json:"message,omitempty"`
		Reason   string   `json:"reason,omitempty"`
		Details  *details `json:"details,omitempty"`
		Code     int      `json:"code,omitempty"`
	}{Status: "Success"}
	plain := ""
	switch {
	case o.failure != "":
		plain = "error executing command in container: " + o.failure
		st.Status, st.Message, st.Reason, st.Code = "Failure", "Internal error occurred: "+plain, "InternalError", http.StatusInternalServerError
		st.Details = &details{Causes: []statusCause{{Message: plain}}}
	case o.code != 0:
		plain = fmt.Sprintf("command terminated with non-zero exit code: error executing command [%s], exit code %d", strings.Join(o.argv, " "),
			o.code)
		st.Status, st.Message, st.Reason = "Failure", plain, "NonZeroExitCode"
		st.Details = &details{Causes: []statusCause{{Reason: "ExitCode", Message: strconv.Itoa(o.code)}}}
	default:
	}
	out := []byte(plain)
	if c.status {
		raw, err := json.Marshal(st)
		if err != nil {
			raw = nil // strings and numbers encode
		}
		out = raw
	}
	if len(out) > 0 {
		_ = c.write(chStatus, out) //nolint:errcheck // the client may be gone
	}
	c.close()
}

// shells are the programs that, given a terminal, are a session.
var shells = []string{"sh", "ash", "bash", "dash", "zsh"}

// interactive reports whether argv is a shell that reads commands.
func interactive(argv []string) bool {
	if len(argv) == 0 || !slices.Contains(shells, path.Base(argv[0])) {
		return false
	}
	return !slices.ContainsFunc(argv[1:], func(a string) bool {
		return !strings.HasPrefix(a, "-") || strings.Contains(a, "c") && !strings.HasPrefix(a, "--")
	})
}

// remote runs the command of an exec.
func (rq *request) remote(r *http.Request, c *remote, pod object, ct any, opts *execOptions, what string) outcome {
	argv := opts.argv
	id := newContainerID()
	refuse := func(why string) outcome {
		return outcome{failure: fmt.Sprintf("failed to exec in container: failed to start exec %q: OCI runtime exec failed: exec failed: %s", id,
			why)}
	}
	if what == "attach" {
		if argv = command(ct); !opts.stdin || !interactive(argv) {
			_, _ = io.Copy(io.Discard, c.in) //nolint:errcheck // until the client leaves
			return outcome{}
		}
	}
	if len(argv) == 0 {
		return refuse("args must not be empty")
	}
	if shellless(str(ct, "image")) {
		rq.refused(argv)
		return refuse("unable to start container process: " + notFoundBy(argv[0]))
	}
	rq.a.mu.Lock()
	v, err := rq.a.view(rq.from, rq.now, false)
	if err != nil {
		rq.a.mu.Unlock()
		return outcome{failure: err.Error()}
	}
	cfg := v.config(pod, ct, command(ct))
	cfg.Exec = true
	rq.a.mu.Unlock()

	out, errs := writer{c, chStdout}, writer{c, chStderr}
	if opts.tty {
		errs = out
	}
	inner := escape(cfg, argv)
	session := interactive(argv) || interactive(inner)
	if opts.tty && opts.stdin && session {
		term := cfg
		if inner != nil {
			term = nil
		}
		code, ok := webapp.RunTerminal(r, &webapp.Terminal{
			RW: struct {
				io.Reader
				io.Writer
			}{c.in, out}, Container: term, Resize: c.resize, Method: "k8s-exec", User: daemonUser, Cmd: dockerapi.ShellCommand(argv, nil),
		})
		if ok {
			return outcome{argv: argv, code: code}
		}
	}
	method := "k8s-exec"
	if path.Base(argv[0]) == "tar" {
		method = "k8s-copy" // kubectl cp
	}
	run := func(stdin []byte) webapp.Result {
		cfg.Stdin, cfg.Script = stdin, session
		klog.Infof("kubeapi: exec from=%s pod=%s/%s container=%s stdin=%dB tty=%v argv=%s", rq.from,
			str(pod, "metadata", "namespace"), str(pod, "metadata", "name"), str(ct, "name"), len(stdin), opts.tty, quoted(argv))
		res := webapp.RunContainer(r, rq.run, method, daemonUser, commandLine(argv), cfg)
		if opts.tty {
			res.Stdout, res.Stderr = strings.ReplaceAll(res.Stdout, "\n", "\r\n"), strings.ReplaceAll(res.Stderr, "\n", "\r\n")
		}
		if absent(argv, &res) {
			return res
		}
		_, _ = io.WriteString(out, res.Stdout)  //nolint:errcheck // the client may be gone
		_, _ = io.WriteString(errs, res.Stderr) //nolint:errcheck // the client may be gone
		return res
	}
	if !opts.stdin {
		res := run(nil)
		if absent(argv, &res) {
			return refuse("unable to start container process: " + notFoundBy(argv[0]))
		}
		return outcome{argv: argv, code: res.ExitCode}
	}
	// A client that never closes its input has sent it all once it pauses;
	// a shell then answers, and waits for more.
	for {
		stdin, open := c.in.batch(stdinPause)
		if len(stdin) == 0 && open && session {
			if !c.in.wait(execIdle) {
				return outcome{argv: argv}
			}
			continue
		}
		res := run(stdin)
		if absent(argv, &res) {
			return refuse("unable to start container process: " + notFoundBy(argv[0]))
		}
		if !open || !session || exits(stdin) {
			return outcome{argv: argv, code: res.ExitCode}
		}
	}
}

// escape returns what argv runs on the node itself, by way of chroot or
// nsenter from a container allowed to; nil if it stays in the container.
func escape(cfg *env.ContainerConfig, argv []string) []string {
	inner := dockerapi.StripEscapes(argv)
	if len(inner) == len(argv) {
		return nil
	}
	if path.Base(argv[0]) == "chroot" {
		if !slices.ContainsFunc(cfg.Mounts, func(m env.ContainerMount) bool {
			return m.Source == "/" && slices.Contains(argv[1:len(argv)-len(inner)], m.Target)
		}) {
			return nil
		}
	} else if !cfg.Privileged || !cfg.HostPID {
		return nil
	}
	if len(inner) == 0 {
		return []string{"/bin/sh"}
	}
	return inner
}

// exits reports whether a shell's input ends with it leaving.
func exits(stdin []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(stdin)), "\n")
	return strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "exit")
}

func newContainerID() string { return hex.EncodeToString(randomBytes(32)) }

// writer sends what is written to it on one channel.
type writer struct {
	c  *remote
	ch int
}

func (w writer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p), w.c.write(w.ch, p)
}

// pipe holds the input a client has sent and nothing has read yet.
type pipe struct {
	more   chan struct{} // has an element when there is something new
	buf    bytes.Buffer
	total  int
	mu     sync.Mutex
	closed bool
}

func newPipe() *pipe { return &pipe{more: make(chan struct{}, 1)} }

func (p *pipe) signal() {
	select {
	case p.more <- struct{}{}:
	default:
	}
}

// Write keeps b for a reader, up to what a client and all of them may send.
func (p *pipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.signal()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	if p.total+len(b) > maxStdin || stdinHeld.Load() > stdinBudget {
		p.closed = true
		return 0, errors.New("too much input")
	}
	p.total += len(b)
	stdinHeld.Add(int64(len(b)))
	return p.buf.Write(b)
}

func (p *pipe) take(b []byte) (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, _ := p.buf.Read(b) //nolint:errcheck // an empty buffer reads nothing
	stdinHeld.Add(-int64(n))
	return n, p.closed
}

// Read blocks until there is input or no more will come.
func (p *pipe) Read(b []byte) (int, error) {
	for {
		n, closed := p.take(b)
		if n > 0 {
			return n, nil
		}
		if closed || !p.wait(execIdle) {
			return 0, io.EOF
		}
	}
}

// wait reports whether something new comes within d.
func (p *pipe) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-p.more:
		return true
	case <-t.C:
		return false
	}
}

// batch returns what comes before the client pauses or closes its input, and
// whether it may send more.
func (p *pipe) batch(d time.Duration) (data []byte, open bool) {
	for {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed || !p.wait(d) {
			break
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	data = bytes.Clone(p.buf.Bytes())
	stdinHeld.Add(-int64(p.buf.Len()))
	p.buf = bytes.Buffer{}
	return data, !p.closed
}

// Close ends the input, leaving what there is of it to be read.
func (p *pipe) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.signal()
	return nil
}

// drop forgets what was not read.
func (p *pipe) drop() {
	_, _ = p.batch(0)
}

// setSize passes on a window size a client sent.
func (c *remote) setSize(raw []byte) {
	var size struct{ Width, Height uint16 }
	if json.Unmarshal(raw, &size) != nil || size.Width == 0 || size.Height == 0 {
		return
	}
	select {
	case c.resize <- [2]int{int(size.Width), int(size.Height)}:
	default: // it resizes faster than the shell takes note
	}
}

// socketRemote speaks the channel protocols over WebSocket, whose messages
// begin with the number of their channel.
func socketRemote(conn net.Conn, r *bufio.Reader, proto string, opts *execOptions) *remote {
	text := strings.Contains(proto, "base64")
	c := &remote{in: newPipe(), resize: make(chan [2]int, 4), status: strings.HasPrefix(proto, "v4") || strings.HasPrefix(proto, "v5")}
	var mu sync.Mutex
	c.write = func(ch int, p []byte) error {
		if ch == chStdout && !opts.stdout || ch == chStderr && !opts.stderr && !opts.tty {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		for first := true; first || len(p) > 0; first = false {
			n := min(len(p), 32<<10)
			msg, op := append([]byte{byte(ch)}, p[:n]...), byte(wsBinary)
			if text {
				msg, op = append([]byte{'0' + byte(ch)}, base64.StdEncoding.EncodeToString(p[:n])...), wsText
			}
			if err := writeFrame(conn, op, msg); err != nil {
				return err
			}
			p = p[n:]
		}
		return nil
	}
	c.close = func() {
		mu.Lock()
		_ = writeFrame(conn, wsClose, []byte{0x03, 0xe8}) //nolint:errcheck // the client may be gone
		mu.Unlock()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second)) //nolint:errcheck // the connection closes either way
	}
	_ = c.write(chStdout, nil) //nolint:errcheck // reading finds out
	go func() {
		defer c.in.Close() //nolint:errcheck // always nil
		for {
			op, msg, err := readFrame(r)
			if err != nil || op == wsClose {
				return
			}
			if op == wsPing {
				mu.Lock()
				_ = writeFrame(conn, wsPong, msg) //nolint:errcheck // reading finds out
				mu.Unlock()
				continue
			}
			if len(msg) == 0 {
				continue
			}
			ch := int(msg[0])
			msg = msg[1:]
			if text {
				ch -= '0'
				if msg, err = base64.StdEncoding.DecodeString(string(msg)); err != nil {
					return
				}
			}
			switch {
			case ch == chStdin && opts.stdin:
				if _, err := c.in.Write(msg); err != nil {
					return
				}
			case ch == chResize:
				c.setSize(msg)
			case ch == 255 && len(msg) == 1 && msg[0] == chStdin && strings.HasPrefix(proto, "v5"):
				return
			default:
			}
		}
	}()
	return c
}

// WebSocket opcodes.
const (
	wsText   = 1
	wsBinary = 2
	wsClose  = 8
	wsPing   = 9
	wsPong   = 10
)

func writeFrame(w io.Writer, op byte, msg []byte) error {
	frame := []byte{0x80 | op}
	switch n := len(msg); {
	case n < 126:
		frame = append(frame, byte(n))
	case n < 1<<16:
		frame = binary.BigEndian.AppendUint16(append(frame, 126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 127), uint64(n))
	}
	_, err := w.Write(append(frame, msg...))
	return err
}

// readFrame returns a whole message or a control frame.
func readFrame(r *bufio.Reader) (op byte, msg []byte, err error) {
	for {
		var head [2]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return 0, nil, err
		}
		size := uint64(head[1] & 0x7f)
		var ext [8]byte
		switch size {
		case 126:
			_, err = io.ReadFull(r, ext[6:])
		case 127:
			_, err = io.ReadFull(r, ext[:])
		default:
		}
		if err != nil {
			return 0, nil, err
		}
		if size >= 126 {
			size = binary.BigEndian.Uint64(ext[:])
		}
		if size+uint64(len(msg)) > maxSPDYFrame {
			return 0, nil, errors.New("websocket: message too large")
		}
		var mask [4]byte
		if head[1]&0x80 != 0 {
			if _, err := io.ReadFull(r, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		part := make([]byte, size)
		if _, err := io.ReadFull(r, part); err != nil {
			return 0, nil, err
		}
		for i := range part {
			part[i] ^= mask[i%4]
		}
		code := head[0] & 0xf
		if code >= wsClose {
			return code, part, nil
		}
		if code != 0 {
			op = code
		}
		msg = append(msg, part...)
		if head[0]&0x80 != 0 {
			return op, msg, nil
		}
	}
}

// spdyRemote speaks the channel protocols over SPDY, where each channel is
// a stream that the client opens.
func spdyRemote(conn net.Conn, r *bufio.Reader, proto string, opts *execOptions) (*remote, error) {
	sc, err := newSPDY(conn, r)
	if err != nil {
		return nil, err
	}
	want := 1 // the error stream
	for _, on := range []bool{opts.stdin, opts.stdout, opts.stderr && !opts.tty, opts.tty &&
		(proto == "v3.channel.k8s.io" || proto == "v4.channel.k8s.io")} {
		if on {
			want++
		}
	}
	c := &remote{in: newPipe(), resize: make(chan [2]int, 4), status: proto == "v4.channel.k8s.io"}
	byKind := map[string]int{"error": chStatus, "stdin": chStdin, "stdout": chStdout, "stderr": chStderr, "resize": chResize}
	ids, channels := map[int]uint32{}, map[uint32]int{}
	handle := func(f *spdyFrame) error {
		ch, known := channels[f.stream]
		switch {
		case f.headers != nil:
			ch, ok := byKind[f.headers["streamtype"]]
			if !ok {
				return fmt.Errorf("invalid stream type: %q", f.headers["streamtype"])
			}
			ids[ch], channels[f.stream] = f.stream, ch
			return sc.accept(f.stream)
		case known && ch == chStdin:
			if _, err := c.in.Write(f.data); err != nil {
				return err
			}
			if f.fin {
				return c.in.Close()
			}
		case known && ch == chResize:
			c.setSize(f.data)
		default:
		}
		return nil
	}
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}
	for len(ids) < want {
		f, err := sc.next()
		if err != nil {
			return nil, err
		}
		if err := handle(f); err != nil {
			return nil, err
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(execMax)); err != nil {
		return nil, err
	}
	c.write = func(ch int, p []byte) error {
		id, ok := ids[ch]
		if !ok {
			return nil
		}
		return sc.write(id, p, false)
	}
	gone := make(chan struct{})
	c.close = func() {
		for _, ch := range []int{chStatus, chStdout, chStderr} {
			if id, ok := ids[ch]; ok {
				_ = sc.write(id, nil, true) //nolint:errcheck // the client may be gone
			}
		}
		t := time.NewTimer(2 * time.Second) // for the client to read it all and leave
		defer t.Stop()
		select {
		case <-gone:
		case <-t.C:
		}
	}
	late := len(ids)
	go func() {
		defer close(gone)
		defer c.in.Close() //nolint:errcheck // always nil
		for {
			f, err := sc.next()
			if err != nil {
				return
			}
			if f.headers != nil && late > 0 {
				return // every stream was opened at the start
			}
			if err := handle(f); err != nil {
				return
			}
		}
	}()
	return c, nil
}

// log answers a request for a container's output.
func (rq *request) log(_ *info, pod object) webapp.Response {
	q := rq.r.URL.Query()
	ct, st := pickContainer(pod, q.Get("container"))
	if st != nil {
		return rq.fail(st)
	}
	opts, st := logQuery(q)
	if st != nil {
		return rq.fail(st)
	}
	var lines []logLine
	if st := rq.with(false, func(v view) *status {
		var st *status
		lines, st = v.logs(pod, ct, opts)
		return st
	}); st != nil {
		return rq.fail(st)
	}
	return rq.logs(pod, ct, opts, lines, rq.header("text/plain"))
}

// logOptions are what a client wants of a log.
type logOptions struct {
	since                        time.Time
	tail, limit                  int64
	follow, previous, timestamps bool
}

func logQuery(q url.Values) (*logOptions, *status) {
	o := &logOptions{
		tail: -1, limit: -1, follow: truthy(q.Get("follow")), previous: truthy(q.Get("previous")),
		timestamps: truthy(q.Get("timestamps")),
	}
	for name, to := range map[string]*int64{"tailLines": &o.tail, "limitBytes": &o.limit} {
		if s := q.Get(name); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, badRequest("strconv.ParseInt: parsing %q: invalid syntax", s)
			}
			*to = n
		}
	}
	if secs, err := strconv.ParseInt(q.Get("sinceSeconds"), 10, 32); err == nil {
		o.since = time.Now().Add(-time.Duration(secs) * time.Second)
	}
	if t, err := time.Parse(time.RFC3339, q.Get("sinceTime")); err == nil {
		o.since = t
	}
	return o, nil
}

type logLine struct {
	at   time.Time
	text string
}

// logs returns what container ct of pod has printed.
func (v view) logs(pod object, ct any, o *logOptions) ([]logLine, *status) {
	name := str(ct, "name")
	var cs any
	for _, list := range []string{"containerStatuses", "initContainerStatuses"} {
		for _, s := range items(pod, "status", list) {
			if str(s, "name") == name {
				cs = s
			}
		}
	}
	podName := str(pod, "metadata", "name")
	if at(cs, "state", "waiting") != nil && at(cs, "lastState", "terminated") == nil {
		why := str(cs, "state", "waiting", "reason")
		switch why {
		case "ErrImagePull", "ImagePullBackOff":
			return nil, badRequest("container %q in pod %q is waiting to start: trying and failing to pull image", name, podName)
		case "PodInitializing":
			return nil, badRequest("container %q in pod %q is waiting to start: PodInitializing", name, podName)
		default:
			return nil, badRequest("container %q in pod %q is waiting to start: ContainerCreating", name, podName)
		}
	}
	if o.previous && at(cs, "lastState", "terminated") == nil {
		return nil, badRequest("previous terminated container %q in pod %q not found", name, podName)
	}
	started := str(cs, "state", "running", "startedAt")
	for _, p := range [][]string{{"state", "terminated", "startedAt"}, {"lastState", "terminated", "startedAt"}} {
		started = cmp.Or(started, str(cs, p...))
	}
	began, err := time.Parse(time.RFC3339, started)
	if err != nil {
		began = v.now
	}
	out := ""
	if r := v.cl.runs[str(pod, "metadata", "uid")]; r != nil {
		for _, c := range r.cts {
			if c.name == name && c.res != nil {
				out = c.res.Stdout + c.res.Stderr
			}
		}
	} else {
		out = v.a.stockLog(pod, name, began)
	}
	var lines []logLine
	for line := range strings.Lines(out) {
		lines = append(lines, logLine{began.Add(time.Duration(len(lines)+1) * 1_283_417 * time.Nanosecond), strings.TrimSuffix(line, "\n")})
	}
	lines = slices.DeleteFunc(lines, func(l logLine) bool { return l.at.Before(o.since) })
	if o.tail >= 0 && int64(len(lines)) > o.tail {
		lines = lines[int64(len(lines))-o.tail:]
	}
	return lines, nil
}

// logTime matches the times programs put in front of their messages.
var logTime = regexp.MustCompile(`(?m)^(?:[IWEF](\d{4} \d\d:\d\d:\d\d\.\d{6})|time="([^"]+)")`)

// stockLog returns what container ct of one of the cluster's own pods has
// logged since it began.
func (a *App) stockLog(pod object, ct string, began time.Time) string {
	name := ""
	for _, n := range []string{"coredns", "local-path-provisioner", "metrics-server", "kube-proxy", "aws-node"} {
		if ct == n && strings.HasPrefix(str(pod, "metadata", "name"), n) && str(pod, "metadata", "namespace") == "kube-system" {
			name = n
		}
	}
	if name == "" {
		return ""
	}
	text := a.personalize(string(a.rel.read("logs/" + name + ".txt")))
	var first time.Time
	return logTime.ReplaceAllStringFunc(text, func(s string) string {
		layout, at := "0102 15:04:05.000000", s[1:]
		if quoted, ok := strings.CutPrefix(s, `time="`); ok {
			layout, at = time.RFC3339, strings.TrimSuffix(quoted, `"`)
		}
		t, err := time.Parse(layout, at)
		if err != nil {
			return s
		}
		if first.IsZero() {
			first = t
		}
		return strings.Replace(s, at, began.Add(t.Sub(first)+84_517*time.Microsecond).UTC().Format(layout), 1)
	})
}

func (o *logOptions) format(lines []logLine) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		if o.timestamps {
			b.WriteString(l.at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00") + " ")
		}
		b.WriteString(l.text + "\n")
	}
	if o.limit >= 0 && int64(b.Len()) > o.limit {
		b.Truncate(int(o.limit))
	}
	return b.Bytes()
}

// logs sends lines and, for a client that follows, those that come later.
func (rq *request) logs(pod object, ct any, o *logOptions, lines []logLine, h http.Header) webapp.Response {
	resp := webapp.Response{Status: http.StatusOK, Header: h, Body: o.format(lines)}
	if !o.follow {
		return resp
	}
	resp.Live = func(w http.ResponseWriter, r *http.Request) {
		rq.live(w, r, resp.Header, func(send func([]byte) error) (bool, error) {
			if len(lines) > 0 {
				if err := send(o.format(lines)); err != nil {
					return false, err
				}
				o.since, o.tail = lines[len(lines)-1].at.Add(time.Nanosecond), -1
			}
			running := false
			lines = nil
			st := rq.with(false, func(v view) *status {
				now := v.get(key{"pods", str(pod, "metadata", "namespace"), str(pod, "metadata", "name")})
				if str(now, "metadata", "uid") != str(pod, "metadata", "uid") {
					return nil
				}
				phase := str(now, "status", "phase")
				running = phase != "Succeeded" && phase != "Failed"
				var st *status
				lines, st = v.logs(now, ct, o)
				return st
			})
			return st == nil && (running || len(lines) > 0), nil
		})
	}
	return resp
}

// live answers with a body that goes on: it calls step about twice a second
// until that reports that there is no more, or the client or time is up.
func (rq *request) live(w http.ResponseWriter, r *http.Request, h http.Header, step func(send func([]byte) error) (bool, error)) {
	select {
	case streams <- struct{}{}:
		defer func() { <-streams }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	maps.Copy(w.Header(), h)
	rc := http.NewResponseController(w)
	// The server's own limits are for answers that end.
	if err := errors.Join(rc.SetReadDeadline(time.Time{}), rc.SetWriteDeadline(time.Now().Add(30*time.Second))); err != nil {
		klog.V(1).Infof("kubeapi: deadlines: %v", err)
	}
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}
	send := func(p []byte) error {
		if err := rc.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return err
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
		return rc.Flush()
	}
	end := time.NewTimer(maxWatch)
	defer end.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		rq.now = time.Now().UTC()
		if more, err := step(send); err != nil || !more {
			return
		}
		select {
		case <-tick.C:
		case <-end.C:
			return
		case <-r.Context().Done():
			return
		}
	}
}

const maxWatch = 10 * time.Minute

// watch streams changes to the objects a client selects.
func (rq *request) watch(in *info, kind form) webapp.Response {
	sel, st := rq.selection(in.res)
	if st != nil {
		return rq.fail(st)
	}
	if in.name != "" {
		sel.fields = append(sel.fields, requirement{key: "metadata.name", op: "=", values: []string{in.name}})
	}
	q := rq.r.URL.Query()
	from, err := strconv.ParseInt(q.Get("resourceVersion"), 10, 64)
	if err != nil && q.Get("resourceVersion") != "" {
		return rq.fail(badRequest("Invalid value: %q: strconv.ParseUint: parsing %q: invalid syntax", q.Get("resourceVersion"),
			q.Get("resourceVersion")))
	}
	until := rq.now.Add(maxWatch)
	if secs, err := strconv.ParseInt(q.Get("timeoutSeconds"), 10, 32); err == nil && secs > 0 {
		until = rq.now.Add(min(time.Duration(secs)*time.Second, maxWatch))
	}
	w := &watcher{rq: rq, in: in, kind: kind, seen: map[key]object{}, headed: true}
	var began []object
	if st := rq.with(false, func(v view) *status {
		began, w.version = sel.pick(v.all(in.res, in.ns)), v.version()
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	initial := from == 0 && q.Get("sendInitialEvents") != "false"
	h := rq.header("application/json")
	return webapp.Response{Status: http.StatusOK, Header: h, Live: func(rw http.ResponseWriter, r *http.Request) {
		first := true
		rq.live(rw, r, h, func(send func([]byte) error) (bool, error) {
			now := began
			if first {
				for _, o := range began {
					if !initial && versionOf(o) <= from {
						w.seen[keyOf(in.res, o)] = o
					}
				}
			} else if st := rq.with(false, func(v view) *status {
				now, w.version = sel.pick(v.all(in.res, in.ns)), v.version()
				return nil
			}); st != nil {
				return false, nil
			}
			out := w.diff(now)
			if first && truthy(q.Get("sendInitialEvents")) {
				out = append(out, w.bookmark(true)...)
			} else if truthy(q.Get("allowWatchBookmarks")) && rq.now.Sub(w.marked) > time.Minute {
				if !w.marked.IsZero() {
					out = append(out, w.bookmark(false)...)
				}
				w.marked = rq.now
			}
			first = false
			if len(out) > 0 {
				if err := send(out); err != nil {
					return false, err
				}
			}
			return rq.now.Before(until), nil
		})
	}}
}

func versionOf(o object) int64 {
	n, err := strconv.ParseInt(str(o, "metadata", "resourceVersion"), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// watcher is the state of a watch.
type watcher struct {
	marked  time.Time // the last bookmark
	rq      *request
	in      *info
	seen    map[key]object
	version int64
	kind    form
	headed  bool // whether a table still has to describe its columns
}

// diff returns the events that lead from what the client has seen to now.
func (w *watcher) diff(now []object) []byte {
	var b bytes.Buffer
	here := make(map[key]bool, len(now))
	for _, o := range now {
		k := keyOf(w.in.res, o)
		here[k] = true
		old := w.seen[k]
		switch {
		case old == nil:
			w.event(&b, "ADDED", o)
		case str(old, "metadata", "uid") != str(o, "metadata", "uid"):
			w.event(&b, "DELETED", old)
			w.event(&b, "ADDED", o)
		case str(old, "metadata", "resourceVersion") != str(o, "metadata", "resourceVersion"):
			w.event(&b, "MODIFIED", o)
		default:
		}
		w.seen[k] = o
	}
	for k, o := range w.seen {
		if !here[k] {
			w.event(&b, "DELETED", o)
			delete(w.seen, k)
		}
	}
	return b.Bytes()
}

func (w *watcher) event(b *bytes.Buffer, kind string, o object) {
	a := w.rq.a
	b.WriteString(`{"type":"` + kind + `","object":`)
	switch w.kind {
	case asTable:
		b.Write(a.table(w.in.res, []object{o}, w.rq.now, str(o, "metadata", "resourceVersion"), "", 0, w.headed,
			w.rq.r.URL.Query().Get("includeObject")))
		w.headed = false
	case asMetadata:
		b.Write(a.partial(o))
	default:
		b.Write(a.present(w.in.res, o))
	}
	b.WriteString("}\n")
}

// bookmark returns an event that only tells the version.
func (w *watcher) bookmark(initial bool) []byte {
	meta := object{"resourceVersion": strconv.FormatInt(w.version, 10)}
	if initial {
		meta["annotations"] = object{"k8s.io/initial-events-end": "true"}
	}
	o := object{"metadata": meta}
	kind := w.kind
	if kind == asTable {
		w.kind = asObject
		defer func() { w.kind = kind }()
	}
	var b bytes.Buffer
	w.event(&b, "BOOKMARK", o)
	return b.Bytes()
}
