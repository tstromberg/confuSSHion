// Package xfer implements file transfers over a virtual filesystem:
//   - Server-side legacy SCP (`scp -t` and `scp -f`) over SSH exec.
//   - Server-side SFTP subsystem over `vfs.FS`.
//   - Guarded outbound SCP client (`scp user@host:src dst` and
//     `scp src user@host:dst`) restricted to public IP addresses with size and
//     time caps.
package xfer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

const (
	ackOK    = byte(0)
	ackWarn  = byte(1)
	ackFatal = byte(2)

	maxHeaderLine = 4096
	maxSCPDepth   = 64
	maxSCPEntries = 2048
)

// scpHeader is one parsed SCP protocol control record.
type scpHeader struct {
	name  string
	size  int64
	mtime int64
	mode  fs.FileMode
	kind  byte // 'C', 'D', 'E', 'T'
}

// Remote describes a parsed `[user@]host:path` SCP target.
type Remote struct {
	User string
	Host string
	Path string
}

// ParseSCPHeader parses a single SCP control line (without trailing newline).
// Exported for fuzzing and unit tests.
func ParseSCPHeader(line string) (scpHeader, error) {
	if line == "" {
		return scpHeader{}, errors.New("empty scp header")
	}
	kind := line[0]
	switch kind {
	case 'E':
		if line != "E" {
			return scpHeader{}, fmt.Errorf("invalid E header: %q", line)
		}
		return scpHeader{kind: 'E'}, nil
	case 'T':
		fields := strings.Fields(line[1:])
		if len(fields) != 4 {
			return scpHeader{}, fmt.Errorf("invalid T header: %q", line)
		}
		mtime, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return scpHeader{}, fmt.Errorf("invalid T mtime: %w", err)
		}
		return scpHeader{kind: 'T', mtime: mtime}, nil
	case 'C', 'D':
		rest := line[1:]
		modeStr, afterMode, ok := strings.Cut(rest, " ")
		if !ok || modeStr == "" || len(modeStr) > 4 {
			return scpHeader{}, fmt.Errorf("invalid %c mode: %q", kind, line)
		}
		modeVal, err := strconv.ParseUint(modeStr, 8, 12)
		if err != nil {
			return scpHeader{}, fmt.Errorf("invalid %c mode: %w", kind, err)
		}
		sizeStr, name, ok := strings.Cut(afterMode, " ")
		if !ok {
			return scpHeader{}, fmt.Errorf("invalid %c header: %q", kind, line)
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 || size > vfs.MaxBytes {
			return scpHeader{}, fmt.Errorf("invalid %c size: %q", kind, sizeStr)
		}
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || strings.ContainsRune(name, 0) {
			return scpHeader{}, fmt.Errorf("invalid %c filename: %q", kind, name)
		}
		return scpHeader{
			kind: kind,
			mode: fs.FileMode(modeVal).Perm(),
			size: size,
			name: name,
		}, nil
	default:
		return scpHeader{}, fmt.Errorf("unknown scp header kind %q", kind)
	}
}

// ParseRemote parses an SCP remote spec of the form `[user@]host:path` or
// `[user@][ipv6]:path`.
func ParseRemote(spec string) (Remote, bool) {
	if spec == "" || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, ".") {
		return Remote{}, false
	}
	var user string
	rest := spec
	if beforeAt, afterAt, hasAt := strings.Cut(rest, "@"); hasAt {
		if beforeAt == "" || strings.ContainsAny(beforeAt, "/:") {
			return Remote{}, false
		}
		user = beforeAt
		rest = afterAt
	}
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]:")
		if end < 2 {
			return Remote{}, false
		}
		return Remote{User: user, Host: rest[1:end], Path: rest[end+2:]}, true
	}
	h, p, hasColon := strings.Cut(rest, ":")
	if !hasColon || h == "" || strings.Contains(h, "/") {
		return Remote{}, false
	}
	return Remote{User: user, Host: h, Path: p}, true
}

// ServeSCP serves a server-side legacy SCP command (`scp -t ...` or `scp -f ...`)
// against fsys, returning the process exit status.
func ServeSCP(fsys *vfs.FS, dir string, args []string, rw io.ReadWriter) int {
	var sink, source, recursive, targetDir, preserve bool
	var targets []string
	endOpts := false
	for _, arg := range args {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 't':
					sink = true
				case 'f':
					source = true
				case 'r':
					recursive = true
				case 'd':
					targetDir = true
				case 'p':
					preserve = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 || (sink == source) {
		writeSCPError(rw, "scp: ambiguous or missing mode/target")
		return 1
	}

	resolve := func(name string) string {
		if path.IsAbs(name) {
			return path.Clean(name)
		}
		return path.Join(dir, name)
	}

	start := time.Now()
	if sink {
		dst := resolve(targets[0])
		n, err := recvSCP(fsys, dst, targetDir, rw, rw, vfs.MaxBytes)
		status := ""
		code := 0
		if err != nil {
			writeSCPError(rw, "scp: "+err.Error())
			status = err.Error()
			code = 1
		}
		fsys.RecordTransfer(vfs.Transfer{
			Tool:     "scp",
			Target:   dst,
			Received: n,
			Duration: time.Since(start),
			Status:   status,
		})
		return code
	}

	var resolved []string
	for _, t := range targets {
		resolved = append(resolved, resolve(t))
	}
	n, err := sendSCP(fsys, resolved, recursive, preserve, rw, rw, vfs.MaxBytes)
	status := ""
	code := 0
	if err != nil {
		writeSCPError(rw, "scp: "+err.Error())
		status = err.Error()
		code = 1
	}
	fsys.RecordTransfer(vfs.Transfer{
		Tool:     "scp",
		Target:   strings.Join(resolved, ", "),
		Sent:     n,
		Duration: time.Since(start),
		Status:   status,
	})
	return code
}

// recvSCP runs the SCP sink protocol (reading C/D/E/T records from r, sending
// acks to w) and writes received files/directories into fsys at target.
func recvSCP(fsys *vfs.FS, target string, mustBeDir bool, r io.Reader, w io.Writer, maxBytes int64) (int64, error) {
	if mustBeDir {
		node, err := fsys.Stat(target)
		if err != nil {
			return 0, err
		}
		if !node.Mode.IsDir() {
			return 0, fmt.Errorf("%s: not a directory", target)
		}
	}
	if err := writeAck(w); err != nil {
		return 0, err
	}

	br := bufio.NewReader(r)
	stack := []string{target}
	var pendingMTime time.Time
	var totalWritten int64
	entries := 0

	for {
		line, err := readHeaderLine(br)
		if errors.Is(err, io.EOF) {
			return totalWritten, nil
		}
		if err != nil {
			return totalWritten, err
		}
		if line == "" {
			continue
		}
		if line[0] == ackWarn || line[0] == ackFatal {
			return totalWritten, errors.New(strings.TrimSpace(line[1:]))
		}
		hdr, err := ParseSCPHeader(line)
		if err != nil {
			return totalWritten, err
		}
		switch hdr.kind {
		case 'T':
			pendingMTime = time.Unix(hdr.mtime, 0).UTC()
			if err := writeAck(w); err != nil {
				return totalWritten, err
			}
		case 'E':
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			pendingMTime = time.Time{}
			if err := writeAck(w); err != nil {
				return totalWritten, err
			}
		case 'D':
			if len(stack) >= maxSCPDepth || entries >= maxSCPEntries {
				return totalWritten, vfs.ErrNoSpace
			}
			dst, err := recvSCPDir(fsys, stack[len(stack)-1], hdr, pendingMTime, w)
			if err != nil {
				return totalWritten, err
			}
			pendingMTime = time.Time{}
			stack = append(stack, dst)
			entries++
		case 'C':
			if entries >= maxSCPEntries || hdr.size > maxBytes-totalWritten {
				return totalWritten, vfs.ErrNoSpace
			}
			if err := recvSCPFile(fsys, stack[len(stack)-1], hdr, pendingMTime, br, w); err != nil {
				return totalWritten, err
			}
			pendingMTime = time.Time{}
			totalWritten += hdr.size
			entries++
		default:
			return totalWritten, fmt.Errorf("unexpected scp record %q", hdr.kind)
		}
	}
}

func recvSCPDir(fsys *vfs.FS, cur string, hdr scpHeader, mtime time.Time, w io.Writer) (string, error) {
	dst := cur
	if node, statErr := fsys.Stat(cur); statErr == nil && node.Mode.IsDir() {
		dst = path.Join(cur, hdr.name)
	}
	if err := fsys.Mkdir(dst, hdr.mode); err != nil && !errors.Is(err, vfs.ErrExist) {
		return "", err
	}
	if !mtime.IsZero() {
		_ = fsys.Chtimes(dst, mtime) //nolint:errcheck // best-effort mtime
	}
	return dst, writeAck(w)
}

func recvSCPFile(fsys *vfs.FS, cur string, hdr scpHeader, mtime time.Time, br *bufio.Reader, w io.Writer) error {
	if err := writeAck(w); err != nil {
		return err
	}
	// Read incrementally instead of pre-allocating hdr.size bytes so a client
	// claiming a 32 MiB file and sending nothing cannot force OOM.
	data, err := io.ReadAll(io.LimitReader(br, hdr.size))
	if err != nil {
		return err
	}
	if int64(len(data)) != hdr.size {
		return io.ErrUnexpectedEOF
	}
	statusByte, err := br.ReadByte()
	if err != nil {
		return err
	}
	if statusByte != ackOK {
		return errors.New("remote transfer aborted")
	}
	dst := cur
	if node, statErr := fsys.Stat(cur); statErr == nil && node.Mode.IsDir() {
		dst = path.Join(cur, hdr.name)
	}
	if err := fsys.WriteFile(dst, data, hdr.mode, false); err != nil {
		return err
	}
	if !mtime.IsZero() {
		_ = fsys.Chtimes(dst, mtime) //nolint:errcheck // best-effort mtime
	}
	return writeAck(w)
}

// sendSCP runs the SCP source protocol (sending C/D/E/T records to w and
// reading acks from r) for targets in fsys.
func sendSCP(fsys *vfs.FS, targets []string, recursive, preserve bool, r io.Reader, w io.Writer, maxBytes int64) (int64, error) {
	br := bufio.NewReader(r)
	if err := readAck(br); err != nil {
		return 0, err
	}
	state := &scpSendState{maxBytes: maxBytes}
	for _, target := range targets {
		if err := sendOneSCP(fsys, target, recursive, preserve, br, w, state, 0); err != nil {
			return state.totalSent, err
		}
	}
	return state.totalSent, nil
}

type scpSendState struct {
	totalSent int64
	maxBytes  int64
	entries   int
}

func sendOneSCP(
	fsys *vfs.FS,
	abs string,
	recursive, preserve bool,
	br *bufio.Reader,
	w io.Writer,
	state *scpSendState,
	depth int,
) error {
	if depth > maxSCPDepth || state.entries >= maxSCPEntries {
		return fetch.ErrTooLarge
	}
	state.entries++
	node, err := fsys.Stat(abs)
	if err != nil {
		return err
	}
	base := path.Base(abs)
	if node.Mode.IsDir() {
		if !recursive {
			return fmt.Errorf("%s: not a regular file", abs)
		}
		if preserve && !node.MTime.IsZero() {
			sec := node.MTime.UTC().Unix()
			if _, err := fmt.Fprintf(w, "T%d 0 %d 0\n", sec, sec); err != nil {
				return err
			}
			if err := readAck(br); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "D%04o 0 %s\n", node.Mode.Perm(), base); err != nil {
			return err
		}
		if err := readAck(br); err != nil {
			return err
		}
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := sendOneSCP(fsys, path.Join(abs, name), true, preserve, br, w, state, depth+1); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "E\n"); err != nil {
			return err
		}
		return readAck(br)
	}
	if !node.Mode.IsRegular() {
		return fmt.Errorf("%s: not a regular file", abs)
	}
	data, err := fsys.ReadFile(abs)
	if err != nil {
		return err
	}
	if int64(len(data)) > state.maxBytes-state.totalSent {
		return fetch.ErrTooLarge
	}
	if preserve && !node.MTime.IsZero() {
		sec := node.MTime.UTC().Unix()
		if _, err := fmt.Fprintf(w, "T%d 0 %d 0\n", sec, sec); err != nil {
			return err
		}
		if err := readAck(br); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "C%04o %d %s\n", node.Mode.Perm(), len(data), base); err != nil {
		return err
	}
	if err := readAck(br); err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if err := writeAck(w); err != nil {
		return err
	}
	state.totalSent += int64(len(data))
	return readAck(br)
}

func readHeaderLine(br *bufio.Reader) (string, error) {
	var buf bytes.Buffer
	for range maxHeaderLine {
		ch, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() == 0 {
				return "", io.EOF
			}
			return "", err
		}
		if ch == '\n' {
			return buf.String(), nil
		}
		buf.WriteByte(ch)
	}
	return "", errors.New("scp header line too long")
}

func writeAck(w io.Writer) error {
	_, err := w.Write([]byte{ackOK})
	return err
}

func readAck(br *bufio.Reader) error {
	code, err := br.ReadByte()
	if err != nil {
		return err
	}
	if code == ackOK {
		return nil
	}
	msg, _ := readHeaderLine(br) //nolint:errcheck // best-effort diagnostic message
	if msg == "" {
		return fmt.Errorf("remote scp error (%d)", code)
	}
	return errors.New(msg)
}

func writeSCPError(w io.Writer, msg string) {
	_, _ = fmt.Fprintf(w, "%c%s\n", ackWarn, strings.ReplaceAll(msg, "\n", " ")) //nolint:errcheck // best-effort scp error
}

// OutboundOpts configures a guarded outbound SCP transfer initiated from inside
// the honeypot shell.
type OutboundOpts struct {
	User       string
	Host       string
	RemotePath string
	Password   string
	KeyPEM     []byte
	Port       int
	Recursive  bool
	Preserve   bool
}

// Client performs guarded outbound SCP transfers to public IP addresses only,
// enforcing size and time caps.
type Client struct {
	limit        int64
	timeout      time.Duration
	allowPrivate bool // test-only override for loopback unit tests
}

// NewClient returns an outbound SCP client that caps transferred bytes at limit
// and total operation duration at timeout.
func NewClient(limit int64, timeout time.Duration) *Client {
	if limit <= 0 || limit > vfs.MaxBytes {
		limit = vfs.MaxBytes
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{limit: limit, timeout: timeout}
}

// Fetch downloads opts.RemotePath from opts.Host into fsys at localDst.
func (c *Client) Fetch(ctx context.Context, opts OutboundOpts, fsys *vfs.FS, localDst string) error {
	start := time.Now()
	target := formatOutboundTarget(opts)
	var received int64
	var outErr error
	defer func() {
		status := ""
		if outErr != nil {
			status = outErr.Error()
		}
		fsys.RecordTransfer(vfs.Transfer{
			Tool:     "scp",
			Target:   target,
			Received: received,
			Duration: time.Since(start),
			Status:   status,
		})
	}()

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	client, err := c.dialSSH(ctx, opts)
	if err != nil {
		outErr = err
		return err
	}
	defer client.Close() //nolint:errcheck // closing completed ssh client

	sess, err := client.NewSession()
	if err != nil {
		outErr = err
		return err
	}
	defer sess.Close() //nolint:errcheck // closing completed ssh session

	stdin, err := sess.StdinPipe()
	if err != nil {
		outErr = err
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		outErr = err
		return err
	}
	remoteCmd := buildRemoteSCPCmd("-f", opts.RemotePath, opts.Recursive, opts.Preserve)
	if err := sess.Start(remoteCmd); err != nil {
		outErr = err
		return err
	}

	var recvErr error
	received, recvErr = recvSCP(fsys, localDst, false, stdout, stdin, c.limit)
	_ = stdin.Close() //nolint:errcheck // signal EOF to remote scp
	waitErr := sess.Wait()
	if recvErr != nil {
		outErr = recvErr
		return recvErr
	}
	outErr = waitErr
	return waitErr
}

// Push uploads localSrc from fsys to opts.RemotePath on opts.Host.
func (c *Client) Push(ctx context.Context, opts OutboundOpts, fsys *vfs.FS, localSrc string) error {
	start := time.Now()
	target := formatOutboundTarget(opts)
	var sent int64
	var outErr error
	defer func() {
		status := ""
		if outErr != nil {
			status = outErr.Error()
		}
		fsys.RecordTransfer(vfs.Transfer{
			Tool:     "scp",
			Target:   target,
			Sent:     sent,
			Duration: time.Since(start),
			Status:   status,
		})
	}()

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	client, err := c.dialSSH(ctx, opts)
	if err != nil {
		outErr = err
		return err
	}
	defer client.Close() //nolint:errcheck // closing completed ssh client

	sess, err := client.NewSession()
	if err != nil {
		outErr = err
		return err
	}
	defer sess.Close() //nolint:errcheck // closing completed ssh session

	stdin, err := sess.StdinPipe()
	if err != nil {
		outErr = err
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		outErr = err
		return err
	}
	remoteCmd := buildRemoteSCPCmd("-t", opts.RemotePath, opts.Recursive, opts.Preserve)
	if err := sess.Start(remoteCmd); err != nil {
		outErr = err
		return err
	}

	var sendErr error
	sent, sendErr = sendSCP(fsys, []string{localSrc}, opts.Recursive, opts.Preserve, stdout, stdin, c.limit)
	_ = stdin.Close() //nolint:errcheck // signal EOF to remote scp
	waitErr := sess.Wait()
	if sendErr != nil {
		outErr = sendErr
		return sendErr
	}
	outErr = waitErr
	return waitErr
}

func formatOutboundTarget(opts OutboundOpts) string {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return opts.RemotePath
	}
	if opts.Port > 0 && opts.Port != 22 {
		host = net.JoinHostPort(host, strconv.Itoa(opts.Port))
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	p := opts.RemotePath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "scp://" + host + p
}

func buildRemoteSCPCmd(mode, remotePath string, recursive, preserve bool) string {
	var flags []string
	if recursive {
		flags = append(flags, "-r")
	}
	if preserve {
		flags = append(flags, "-p")
	}
	flags = append(flags, mode, "--", "'"+strings.ReplaceAll(remotePath, "'", `'\''`)+"'")
	return "scp " + strings.Join(flags, " ")
}

func (c *Client) dialSSH(ctx context.Context, opts OutboundOpts) (*gossh.Client, error) {
	port := opts.Port
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(opts.Host, strconv.Itoa(port))

	dialer := &net.Dialer{
		Timeout: min(c.timeout, 10*time.Second),
		Control: func(_, address string, _ syscall.RawConn) error {
			if c.allowPrivate {
				return nil
			}
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !fetch.Public(ap.Addr()) {
				return fmt.Errorf("%s: %w", address, fetch.ErrForbidden)
			}
			return nil
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) //nolint:errcheck // best-effort deadline
	}

	var authMethods []gossh.AuthMethod
	if len(opts.KeyPEM) > 0 {
		if signer, parseErr := gossh.ParsePrivateKey(opts.KeyPEM); parseErr == nil {
			authMethods = append(authMethods, gossh.PublicKeys(signer))
		}
	}
	if opts.Password != "" {
		pw := opts.Password
		authMethods = append(authMethods,
			gossh.Password(pw),
			gossh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}),
		)
	}
	user := opts.User
	if user == "" {
		user = "root"
	}
	cfg := &gossh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), //nolint:gosec // attackers connect to arbitrary unknown hosts
		Timeout:         min(c.timeout, 10*time.Second),
		ClientVersion:   "SSH-2.0-Sun_SSH_2.2",
	}
	sshConn, chans, reqs, err := gossh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close() //nolint:errcheck // cleanup failed handshake
		return nil, err
	}
	return gossh.NewClient(sshConn, chans, reqs), nil
}

// IsServerSCP reports whether an SSH exec command invokes server-side SCP
// (`scp -t ...` or `scp -f ...`), returning the argument slice after "scp".
func IsServerSCP(cmd []string) ([]string, bool) {
	if len(cmd) < 2 {
		return nil, false
	}
	if path.Base(cmd[0]) != "scp" {
		return nil, false
	}
	hasMode := slices.ContainsFunc(cmd[1:], func(arg string) bool {
		return strings.HasPrefix(arg, "-") && strings.ContainsAny(arg[1:], "tf")
	})
	if !hasMode {
		return nil, false
	}
	return cmd[1:], true
}
