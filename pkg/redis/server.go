package redis

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // script digests, as Redis computes them
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Protocol limits, tighter than Redis's own.
const (
	maxArgs        = 1024
	maxBulk        = 1 << 20  // bytes in one argument
	maxInline      = 64 << 10 // bytes in an inline command
	maxCommands    = 10_000   // commands on one connection
	idleTimeout    = 5 * time.Minute
	maxCronCmds    = 4
	maxWrittenSize = 8 << 20
)

// Backend connects a connection to the persona: it records the exchange and
// the payloads it carries, and reaches the client address's file system.
type Backend interface {
	// Note records one command and its reply or disposition.
	Note(cmd, reply string)
	// ReadFile reads p as the server, keeping a dropped file it reads, such
	// as a module, as a sample.
	ReadFile(p string) ([]byte, error)
	// WriteFile writes p as the server. source is the URL data came from,
	// such as a replication master's redis://host:port, or "" for a SAVE.
	WriteFile(p string, data []byte, source string) error
	IsDir(p string) bool
	// UserExists reports whether name is a local account on the host
	// (e.g. in /etc/passwd), used to validate the user column in system
	// crontabs such as /etc/crontab and /etc/cron.d/*.
	UserExists(name string) bool
	// Run runs cmd in the persona's shell as the server's code execution
	// origin describes, such as a planted cron job or a module command, and
	// returns its output. Cron jobs run on goroutines of their own, so calls
	// may overlap.
	Run(origin, cmd string) string
	// ReverseShell connects a shell to host:port, as a module's reverse
	// shell command does, as origin describes.
	ReverseShell(origin, host, port string)
	// Payload keeps data the client handed the server, such as a stored
	// value or a script, as a sample named name.
	Payload(name string, data []byte)
	// Dial connects to a replication master at address, host:port. An
	// error wrapping ErrNoRoute ends the replication without retries.
	Dial(ctx context.Context, address string) (net.Conn, error)
	// Upstream records what came of replicating from the master at url,
	// redis://host:port.
	Upstream(url, outcome string)
}

// ErrNoRoute reports a master the server may never reach, such as one on a
// private network or any when outbound connections are off.
var ErrNoRoute = errors.New("no route to master")

// conn is one connection's state.
type conn struct {
	b      Backend
	kept   map[[sha1.Size]byte]bool // payloads already handed to Payload
	i      *Instance
	ip     string
	name   string         // set by CLIENT SETNAME
	wg     sync.WaitGroup // replications and cron jobs this connection started
	id     int
	authed bool
}

// ServeConn speaks RESP on nc as ip's view of the server. It closes nc,
// then returns once the replications and cron jobs the connection started have
// ended, so b outlives them.
func (i *Instance) ServeConn(ctx context.Context, nc net.Conn, b Backend) {
	ip := nc.RemoteAddr().String()
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	c := &conn{i: i, b: b, ip: ip, id: 3 + int(time.Since(i.Started).Seconds())%9_000}
	defer c.wg.Wait()
	defer nc.Close() //nolint:errcheck // best-effort close
	r, w := bufio.NewReader(nc), bufio.NewWriter(nc)
	httpPending := false
	for range maxCommands {
		if ctx.Err() != nil {
			return
		}
		_ = nc.SetDeadline(time.Now().Add(idleTimeout)) //nolint:errcheck // a failed deadline only delays the close
		args, err := readCommand(r)
		if perr, ok := errors.AsType[protocolError](err); ok {
			writeReply(w, b, "(protocol error)", errorReply("ERR Protocol error: "+string(perr)))
			return
		}
		if errors.Is(err, errIncompleteBinaryInline) {
			reason := "input read ended"
			if errors.Is(err, io.EOF) {
				reason = "peer closed its send side"
			} else if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
				reason = "server read deadline expired"
			}
			b.Note("(binary inline input)", "(no reply: NUL byte before the line terminator, "+reason+")")
			return
		}
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		// Redis processes everything obtained by one socket read before its
		// writable event flushes replies. If a normal HTTP request and its Host:
		// header arrived together, securityWarningCommand closes the client and
		// discards an error queued for the request line. Preserve a reply only
		// when the request was fragmented before Host: arrived.
		if !httpPending && isHTTPRequestLine(args) && bufferedSecurityCommand(r) {
			httpPending = true
		}
		// Redis drops a connection that speaks HTTP to it.
		if name := strings.ToLower(args[0]); name == "post" || name == "host:" {
			b.Note(quoteArgs(args), "(connection closed: possible security attack)")
			return
		}
		if host, ok := b.(interface{ WaitForCPU(context.Context) }); ok {
			host.WaitForCPU(ctx)
		}
		rep, quit := c.dispatch(ctx, args)
		if httpPending {
			b.Note(quoteArgs(args), "(reply discarded before write) "+rep.String())
			continue
		}
		if !writeReply(w, b, quoteArgs(args), rep) || quit {
			return
		}
	}
}

// writeReply records a reply only after the buffered socket write succeeds.
func writeReply(w *bufio.Writer, b Backend, input string, rep reply) bool {
	_, err := w.WriteString(rep.encode())
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		b.Note(input, "(reply delivery unconfirmed) "+rep.String())
		return false
	}
	b.Note(input, rep.String())
	return true
}

func isHTTPRequestLine(args []string) bool {
	return len(args) >= 3 && strings.HasPrefix(strings.ToUpper(args[len(args)-1]), "HTTP/")
}

// bufferedSecurityCommand reports whether the bytes already read from the
// socket contain a complete POST or Host: inline command. Redis binds both
// names to securityWarningCommand as its cross-protocol scripting defense.
func bufferedSecurityCommand(r *bufio.Reader) bool {
	data, err := r.Peek(r.Buffered())
	if err != nil && len(data) == 0 {
		return false
	}
	buffered := bufio.NewReader(bytes.NewReader(data))
	for {
		first, err := buffered.Peek(1)
		if err != nil || first[0] == '*' {
			return false
		}
		line, err := readInlineLine(buffered)
		if err != nil {
			return false
		}
		args, err := splitInline(line)
		if err != nil {
			return false
		}
		if len(args) == 0 {
			continue
		}
		switch strings.ToLower(args[0]) {
		case "post", "host:":
			return true
		case "quit":
			return false
		}
	}
}

type protocolError string

func (e protocolError) Error() string { return string(e) }

var errIncompleteBinaryInline = errors.New("incomplete inline request containing NUL")

// readCommand reads a RESP array of bulk strings or an inline command.
func readCommand(r *bufio.Reader) ([]string, error) {
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] != '*' {
		line, err := readInlineLine(r)
		if err != nil {
			return nil, err
		}
		return splitInline(line)
	}
	line, err := readLine(r, maxInline)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n > maxArgs {
		return nil, protocolError("invalid multibulk length")
	}
	args := make([]string, 0, max(n, 0))
	for range n {
		hdr, err := readLine(r, 64)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(hdr, "$") {
			return nil, protocolError("expected '$', got '" + hdr[:min(len(hdr), 1)] + "'")
		}
		size, err := strconv.Atoi(hdr[1:])
		if err != nil || size < 0 || size > maxBulk {
			return nil, protocolError("invalid bulk length")
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// The legacy Redis inline parser searches for LF in a NUL-terminated string.
// A NUL encountered first leaves the request pending until the peer closes
// or the inline buffer limit is exceeded. RESP bulk data is length-delimited.
func readInlineLine(r *bufio.Reader) (string, error) {
	var line []byte
	var size int
	blocked := false
	for {
		chunk, err := r.ReadSlice('\n')
		size += len(chunk)
		blocked = blocked || bytes.IndexByte(chunk, 0) >= 0
		if blocked {
			if size > maxInline {
				return "", protocolError("too big inline request")
			}
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				return "", fmt.Errorf("%w: %w", errIncompleteBinaryInline, err)
			}
			continue
		}
		if size > maxInline+2 {
			return "", protocolError("too big inline request")
		}
		line = append(line, chunk...)
		if err == nil {
			line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
			if len(line) > maxInline {
				return "", protocolError("too big inline request")
			}
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

func readLine(r *bufio.Reader, limit int) (string, error) {
	var b []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		b = append(b, chunk...)
		if len(b) > limit {
			return "", protocolError("too big inline request")
		}
		if !isPrefix {
			return string(b), nil
		}
	}
}

// splitInline splits an inline command into words, honoring double and
// single quotes and backslash escapes inside double quotes.
func splitInline(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	in, quote := false, byte(0)
	for j := 0; j < len(line); j++ {
		ch := line[j]
		switch {
		case quote == '"' && ch == '\\' && j+1 < len(line):
			j++
			switch e := line[j]; e {
			case 'n':
				cur.WriteByte('\n')
			case 'r':
				cur.WriteByte('\r')
			case 't':
				cur.WriteByte('\t')
			default:
				cur.WriteByte(e)
			}
		case quote != 0 && ch == quote:
			quote = 0
		case quote != 0:
			cur.WriteByte(ch)
		case ch == '"' || ch == '\'':
			quote, in = ch, true
		case ch == ' ' || ch == '\t':
			if in {
				args = append(args, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteByte(ch)
			in = true
		}
	}
	if quote != 0 {
		return nil, protocolError("unbalanced quotes in request")
	}
	if in {
		args = append(args, cur.String())
	}
	return args, nil
}

// quoteArgs renders a command for the transcript the way redis-cli echoes it.
func quoteArgs(args []string) string {
	out := make([]string, len(args))
	for j, a := range args {
		if a != "" && !strings.ContainsAny(a, " \t\r\n\"'\\") && strconv.QuoteToGraphic(a) == `"`+a+`"` {
			out[j] = a
		} else {
			out[j] = strconv.Quote(a)
		}
	}
	return strings.Join(out, " ")
}

// dispatch runs one command, returning its reply and whether to close. A
// loaded module's command runs without the instance lock, as it may take
// as long as the shell it starts.
func (c *conn) dispatch(ctx context.Context, args []string) (reply, bool) {
	name := strings.ToLower(args[0])
	c.i.mu.Lock()
	rep, quit, mod := c.locked(ctx, name, args)
	c.i.mu.Unlock()
	if mod {
		return c.runModule(name, args[1:]), false
	}
	return rep, quit
}

// locked runs a command under the instance lock, or reports that it is a
// loaded module's.
func (c *conn) locked(ctx context.Context, name string, args []string) (rep reply, quit, mod bool) {
	argv := args[1:]
	st := c.i.client(c.ip)
	switch {
	case name == "quit":
		return simple("OK"), true, false
	case st.config["requirepass"] != "" && !c.authed && name != "auth" && name != "hello":
		return errorReply("NOAUTH Authentication required."), false, false
	case moduleCommandLoaded(st, name):
		return reply{}, false, true
	}
	if v, ok := introduced[name]; !ok || c.i.atLeast(v[0], v[1]) {
		rep, ok := c.keyspace(st, name, argv)
		if !ok {
			rep, ok = c.server(ctx, st, name, argv)
		}
		if ok {
			if rep.kind != '-' {
				c.capture(name, argv)
			}
			return rep, false, false
		}
	}
	return c.i.unknown(args), false, false
}

// maxKept bounds the distinct payloads one connection hands to Payload.
const maxKept = 256

// capture hands the payloads a successful command carried to the backend:
// the values written by SET and its kin, and scripts.
func (c *conn) capture(name string, argv []string) {
	keep := func(label string, data string) {
		sum := sha1.Sum([]byte(data)) //nolint:gosec // deduplication, not security
		if c.kept == nil {
			c.kept = map[[sha1.Size]byte]bool{}
		}
		if c.kept[sum] || len(c.kept) >= maxKept {
			return
		}
		c.kept[sum] = true
		c.b.Payload(label, []byte(data))
	}
	key := func(k string) string { return "redis-key-" + strings.ReplaceAll(k[:min(len(k), 64)], "/", "_") }
	switch {
	case (name == "set" || name == "setnx" || name == "getset" || name == "append") && len(argv) >= 2:
		keep(key(argv[0]), argv[1])
	case (name == "setex" || name == "psetex") && len(argv) == 3:
		keep(key(argv[0]), argv[2])
	case name == "mset":
		for j := 0; j+1 < len(argv); j += 2 {
			keep(key(argv[j]), argv[j+1])
		}
	case name == "eval" && len(argv) >= 1, name == "script" && len(argv) == 2 && strings.EqualFold(argv[0], "load"):
		script := argv[len(argv)-1]
		if name == "eval" {
			script = argv[0]
		}
		sum := sha1.Sum([]byte(script)) //nolint:gosec // the digest Redis names scripts by
		keep("redis-script-"+hex.EncodeToString(sum[:])+".lua", script)
	default:
	}
}

// introduced holds the release that added each command added after 2.8.
var introduced = map[string][2]int{
	"hello": {6, 0}, "acl": {6, 0}, "replicaof": {5, 0}, "unlink": {4, 0}, "module": {4, 0}, "swapdb": {4, 0},
}

// unknown is the error for a command the server lacks, worded as its
// release words it.
func (i *Instance) unknown(args []string) reply {
	clip := func(s string) string { return s[:min(len(s), 128)] }
	if !i.atLeast(5, 0) {
		return errorReply("ERR unknown command '" + clip(args[0]) + "'")
	}
	q := "`"
	if i.atLeast(7, 0) {
		q = "'"
	}
	var b strings.Builder
	for _, a := range args[1:min(len(args), 7)] {
		if q == "'" {
			b.WriteString("'" + clip(a) + "' ")
		} else {
			b.WriteString("`" + clip(a) + "`, ")
		}
	}
	return errorReply("ERR unknown command " + q + clip(args[0]) + q + ", with args beginning with: " + b.String())
}

// notAllowed is the error 7.0 and later give for DEBUG and MODULE, which
// they disable by default.
func notAllowed(cmd string) reply {
	return errorReply("ERR " + cmd + " command not allowed. If the enable-" + strings.ToLower(cmd) +
		"-command option is set to \"local\", you can run it from a local connection, otherwise you need to set " +
		"this option in the configuration file, and then restart the server.")
}

// keyspace runs a command on the address's keys, reporting whether name
// is one.
func (c *conn) keyspace(st *client, name string, argv []string) (reply, bool) {
	arity := func(lo, hi int) bool { return len(argv) >= lo && (hi < 0 || len(argv) <= hi) }
	wrong := errorReply("ERR wrong number of arguments for '" + name + "' command")
	switch name {
	case "select":
		if !arity(1, 1) {
			return wrong, true
		}
		if n, err := strconv.Atoi(argv[0]); err != nil || n < 0 || n > 15 {
			return errorReply("ERR DB index is out of range"), true
		}
		return simple("OK"), true
	case "set", "setnx", "getset", "setex", "psetex":
		return c.set(st, name, argv, wrong), true
	case "mset":
		if len(argv) == 0 || len(argv)%2 != 0 {
			return wrong, true
		}
		for j := 0; j < len(argv); j += 2 {
			st.put(argv[j], argv[j+1])
		}
		return simple("OK"), true
	case "append":
		if !arity(2, 2) {
			return wrong, true
		}
		st.put(argv[0], st.keys[argv[0]]+argv[1])
		return integer(len(st.keys[argv[0]])), true
	case "get":
		if !arity(1, 1) {
			return wrong, true
		}
		return st.value(argv[0]), true
	case "mget":
		if len(argv) == 0 {
			return wrong, true
		}
		out := make([]reply, len(argv))
		for j, k := range argv {
			out[j] = st.value(k)
		}
		return array(out...), true
	case "strlen":
		if !arity(1, 1) {
			return wrong, true
		}
		return integer(len(st.keys[argv[0]])), true
	case "incr", "decr", "incrby", "decrby":
		return c.incr(st, name, argv, wrong), true
	case "del", "unlink", "exists":
		if len(argv) == 0 {
			return wrong, true
		}
		return integer(st.count(argv, name != "exists")), true
	case "keys":
		if !arity(1, 1) {
			return wrong, true
		}
		return array(st.match(argv[0])...), true
	case "scan":
		if !arity(1, -1) {
			return wrong, true
		}
		pattern := "*"
		for j := 1; j+1 < len(argv); j += 2 {
			if strings.EqualFold(argv[j], "match") {
				pattern = argv[j+1]
			}
		}
		return array(bulk("0"), array(st.match(pattern)...)), true
	case "randomkey":
		for k := range st.keys {
			return bulk(k), true
		}
		return nilBulk(), true
	case "type":
		if !arity(1, 1) {
			return wrong, true
		}
		if _, ok := st.keys[argv[0]]; ok {
			return simple("string"), true
		}
		return simple("none"), true
	case "ttl", "pttl":
		if !arity(1, 1) {
			return wrong, true
		}
		if _, ok := st.keys[argv[0]]; ok {
			return integer(-1), true
		}
		return integer(-2), true
	case "expire", "pexpire", "expireat", "persist":
		if len(argv) == 0 {
			return wrong, true
		}
		if _, ok := st.keys[argv[0]]; ok && name != "persist" {
			return integer(1), true
		}
		return integer(0), true
	case "hset", "hmset", "lpush", "rpush", "sadd", "zadd", "publish", "pfadd":
		if len(argv) < 2 {
			return wrong, true
		}
		if name == "hmset" {
			return simple("OK"), true
		}
		return integer(1), true
	case "dbsize":
		return integer(len(st.keys)), true
	case "flushall", "flushdb":
		clear(st.keys)
		st.size = 0
		st.changes++
		return simple("OK"), true
	default:
		return reply{}, false
	}
}

// server runs a connection, configuration, persistence, or replication
// command, reporting whether name is one.
func (c *conn) server(ctx context.Context, st *client, name string, argv []string) (reply, bool) {
	arity := func(lo, hi int) bool { return len(argv) >= lo && (hi < 0 || len(argv) <= hi) }
	wrong := errorReply("ERR wrong number of arguments for '" + name + "' command")
	switch name {
	case "ping":
		if len(argv) > 0 {
			return bulk(argv[0]), true
		}
		return simple("PONG"), true
	case "echo":
		if !arity(1, 1) {
			return wrong, true
		}
		return bulk(argv[0]), true
	case "auth":
		if !arity(1, 2) {
			return wrong, true
		}
		pass := st.config["requirepass"]
		switch {
		case pass == "" && c.i.atLeast(6, 0):
			return errorReply("ERR AUTH <password> called without any password configured for the default user. " +
				"Are you sure your configuration is correct?"), true
		case pass == "":
			return errorReply("ERR Client sent AUTH, but no password is set"), true
		case argv[len(argv)-1] == pass:
		case c.i.atLeast(6, 2):
			return errorReply("WRONGPASS invalid username-password pair or user is disabled."), true
		case c.i.atLeast(6, 0):
			return errorReply("WRONGPASS invalid username-password pair"), true
		default:
			return errorReply("ERR invalid password"), true
		}
		c.authed = true
		return simple("OK"), true
	case "hello":
		if len(argv) > 0 && argv[0] != "2" {
			return errorReply("NOPROTO unsupported protocol version"), true
		}
		return array(bulk("server"), bulk("redis"), bulk("version"), bulk(c.i.Version), bulk("proto"), integer(2),
			bulk("id"), integer(c.id), bulk("mode"), bulk("standalone"), bulk("role"), bulk(c.role(st)), bulk("modules"), array()), true
	case "info":
		var section string
		if len(argv) > 0 {
			section = strings.ToLower(argv[0])
		}
		return bulk(c.i.info(st, section, time.Now())), true
	case "config":
		return c.config(st, argv), true
	case "save", "bgsave":
		return c.save(st, name), true
	case "lastsave":
		return integer(int(st.saved.Unix())), true
	case "slaveof", "replicaof":
		if !arity(2, 2) {
			return wrong, true
		}
		if strings.EqualFold(argv[0], "no") && strings.EqualFold(argv[1], "one") {
			c.unfollow(st)
			return simple("OK"), true
		}
		if _, err := strconv.Atoi(argv[1]); err != nil {
			return errorReply("ERR value is not an integer or out of range"), true
		}
		master := net.JoinHostPort(argv[0], argv[1])
		if st.master == master {
			return simple("OK Already connected to specified master"), true
		}
		c.follow(ctx, st, master)
		return simple("OK"), true
	case "role":
		if st.master != "" {
			host, port, _ := net.SplitHostPort(st.master) //nolint:errcheck // joined by REPLICAOF
			p, _ := strconv.Atoi(port)                    //nolint:errcheck // validated by REPLICAOF
			link, offset := "connect", -1
			if st.linkUp {
				link, offset = "connected", 0
			}
			return array(bulk("slave"), bulk(host), integer(p), bulk(link), integer(offset)), true
		}
		return array(bulk("master"), integer(0), array()), true
	case "module":
		if c.i.atLeast(7, 0) {
			return notAllowed("MODULE"), true
		}
		return c.module(st, argv), true
	case "eval", "evalsha", "script":
		return c.script(name, argv), true
	case "client":
		return c.clientCmd(argv), true
	case "command":
		return c.commandCmd(argv), true
	case "time":
		now := time.Now()
		return array(bulk(strconv.FormatInt(now.Unix(), 10)), bulk(strconv.Itoa(now.Nanosecond()/1000))), true
	case "debug":
		if c.i.atLeast(7, 0) {
			return notAllowed("DEBUG"), true
		}
		return simple("OK"), true
	case "monitor", "flushcache":
		return simple("OK"), true
	case "shutdown":
		return errorReply("ERR Errors trying to SHUTDOWN. Check logs."), true
	default:
		return reply{}, false
	}
}

func (*conn) role(st *client) string {
	if st.master != "" {
		return "replica"
	}
	return "master"
}

// value returns k's value, or nil.
func (st *client) value(k string) reply {
	if v, ok := st.keys[k]; ok {
		return bulk(v)
	}
	return nilBulk()
}

// count returns how many of keys exist, deleting them when del is set.
func (st *client) count(keys []string, del bool) int {
	n := 0
	for _, k := range keys {
		v, ok := st.keys[k]
		if !ok {
			continue
		}
		n++
		if del {
			st.size -= len(k) + len(v)
			delete(st.keys, k)
			st.changes++
		}
	}
	return n
}

// put stores k, unless the address's keyspace is full.
func (st *client) put(k, v string) bool {
	old, had := st.keys[k]
	grow := len(v) - len(old)
	if !had {
		grow += len(k)
	}
	if (!had && len(st.keys) >= maxKeys) || st.size+grow > maxDataBytes {
		return false
	}
	st.keys[k] = v
	st.size += grow
	st.changes++
	return true
}

func (st *client) match(pattern string) []reply {
	var names []string
	for k := range st.keys {
		if ok, err := path.Match(pattern, k); (err == nil && ok) || pattern == "*" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	out := make([]reply, len(names))
	for j, k := range names {
		out[j] = bulk(k)
	}
	return out
}

func (*conn) set(st *client, name string, argv []string, wrong reply) reply {
	switch name {
	case "setex", "psetex":
		if len(argv) != 3 {
			return wrong
		}
		argv = []string{argv[0], argv[2]}
	case "setnx", "getset":
		if len(argv) != 2 {
			return wrong
		}
	default:
	}
	if len(argv) < 2 {
		return wrong
	}
	k, v := argv[0], argv[1]
	old, had := st.keys[k]
	nx := name == "setnx" || slices.ContainsFunc(argv[2:], func(s string) bool { return strings.EqualFold(s, "nx") })
	xx := slices.ContainsFunc(argv[2:], func(s string) bool { return strings.EqualFold(s, "xx") })
	get := name == "getset" || slices.ContainsFunc(argv[2:], func(s string) bool { return strings.EqualFold(s, "get") })
	if (nx && had) || (xx && !had) {
		if name == "setnx" {
			return integer(0)
		}
		return nilBulk()
	}
	if !st.put(k, v) {
		return errorReply("OOM command not allowed when used memory > 'maxmemory'.")
	}
	switch {
	case name == "setnx":
		return integer(1)
	case get && had:
		return bulk(old)
	case get:
		return nilBulk()
	}
	return simple("OK")
}

func (*conn) incr(st *client, name string, argv []string, wrong reply) reply {
	by := 1
	switch name {
	case "incrby", "decrby":
		if len(argv) != 2 {
			return wrong
		}
		n, err := strconv.Atoi(argv[1])
		if err != nil {
			return errorReply("ERR value is not an integer or out of range")
		}
		by = n
	default:
		if len(argv) != 1 {
			return wrong
		}
	}
	if strings.HasPrefix(name, "decr") {
		by = -by
	}
	cur := 0
	if v, ok := st.keys[argv[0]]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errorReply("ERR value is not an integer or out of range")
		}
		cur = n
	}
	st.put(argv[0], strconv.Itoa(cur+by))
	return integer(cur + by)
}

// configParams lists the parameters CONFIG SET accepts beyond those with
// defaults; anything else is unsupported.
var configParams = []string{"slave-serve-stale-data", "stop-writes-on-bgsave-error", "rdbcompression", "rdbchecksum", "lua-time-limit"}

func (c *conn) config(st *client, argv []string) reply {
	if len(argv) == 0 {
		return errorReply("ERR wrong number of arguments for 'config' command")
	}
	switch strings.ToLower(argv[0]) {
	case "get":
		if len(argv) != 2 {
			return errorReply("ERR Unknown subcommand or wrong number of arguments for 'GET'. Try CONFIG HELP.")
		}
		var names []string
		for k := range st.config {
			if ok, err := path.Match(strings.ToLower(argv[1]), k); err == nil && ok {
				names = append(names, k)
			}
		}
		slices.Sort(names)
		var out []reply
		for _, k := range names {
			out = append(out, bulk(k), bulk(st.config[k]))
		}
		return array(out...)
	case "set":
		if len(argv) != 3 {
			return errorReply("ERR Unknown subcommand or wrong number of arguments for 'SET'. Try CONFIG HELP.")
		}
		k, v := strings.ToLower(argv[1]), argv[2]
		_, known := st.config[k]
		if !known && !slices.Contains(configParams, k) {
			return errorReply("ERR Unsupported CONFIG parameter: " + argv[1])
		}
		failed := "ERR CONFIG SET failed (possibly related to argument '" + k + "') - "
		switch {
		case (k == "dir" || k == "dbfilename") && c.i.atLeast(7, 0):
			return errorReply(failed + "can't set protected config")
		case k == "dir":
			if v = c.i.abs(st.config["dir"], v); !c.b.IsDir(v) {
				return errorReply("ERR Changing directory: No such file or directory")
			}
		case k == "dbfilename" && strings.ContainsAny(v, `/\`):
			return errorReply("ERR Invalid argument '" + v + "' for CONFIG SET 'dbfilename'")
		default:
		}
		st.config[k] = v
		return simple("OK")
	case "resetstat":
		return simple("OK")
	case "rewrite":
		if c.i.Conf == "" {
			return errorReply("ERR The server is running without a config file")
		}
		return simple("OK")
	}
	return errorReply("ERR Unknown subcommand or wrong number of arguments for '" + argv[0] + "'. Try CONFIG HELP.")
}

// abs resolves p against dir in the platform's path syntax.
func (i *Instance) abs(dir, p string) string {
	if !i.windows() {
		if !path.IsAbs(p) {
			p = path.Join(dir, p)
		}
		return path.Clean(p)
	}
	p = strings.ReplaceAll(p, "/", `\`)
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		p = strings.TrimRight(dir, `\`) + `\` + p
	}
	if t := strings.TrimRight(p, `\`); len(t) > 2 {
		return t
	}
	return p
}

// save writes the address's keyspace where its configuration points, and
// starts the jobs a cron table written that way would run. They run in the
// background, as cron's do: SAVE does not wait for them, and the caller holds
// the instance lock, which would stall every other client.
func (c *conn) save(st *client, name string) reply {
	p := c.i.abs(st.config["dir"], st.config["dbfilename"])
	data := c.i.rdb(st.keys, time.Now())
	if len(data) > maxWrittenSize || c.b.WriteFile(p, data, "") != nil {
		if name == "bgsave" {
			return simple("Background saving started")
		}
		return errorReply("ERR")
	}
	st.saved, st.changes = time.Now(), 0
	vals := slices.Sorted(maps.Values(st.keys))
	c.wg.Go(func() { c.runCron(p, vals) })
	if name == "bgsave" {
		return simple("Background saving started")
	}
	return simple("OK")
}

// runCron runs the jobs cron would find in a table, written to p, whose
// contents include vals.
func (c *conn) runCron(p string, vals []string) {
	user, ok := c.i.cronUser(p)
	if !ok {
		return
	}
	jobs := cronJobs(vals, user == "")
	ran := 0
	for _, job := range jobs {
		if ran >= maxCronCmds {
			break
		}
		runUser := cmp.Or(job.user, user)
		if user == "" && !c.b.UserExists(runUser) {
			continue
		}
		c.b.Run("redis cron job for "+runUser, job.cmd)
		ran++
	}
}

func (c *conn) module(st *client, argv []string) reply {
	if len(argv) == 0 {
		return errorReply("ERR wrong number of arguments for 'module' command")
	}
	switch strings.ToLower(argv[0]) {
	case "list":
		return moduleList(st)
	case "load":
		if len(argv) < 2 {
			return errorReply("ERR wrong number of arguments for 'module|load' command")
		}
		// dlopen resolves a path with a slash against the working
		// directory, which CONFIG SET dir changes.
		p := argv[1]
		if strings.ContainsAny(p, `/\`) {
			p = c.i.abs(st.config["dir"], p)
		}
		data, err := c.b.ReadFile(p)
		m, ok := c.i.loadModule(p, data)
		if _, dup := st.modules[m.name]; err != nil || !ok || dup {
			return errorReply("ERR Error loading the extension. Please check the server logs.")
		}
		if st.modules == nil {
			st.modules = map[string]module{}
		}
		st.modules[m.name] = m
		return simple("OK")
	case "unload":
		if len(argv) != 2 {
			return errorReply("ERR wrong number of arguments for 'module|unload' command")
		}
		if _, ok := st.modules[argv[1]]; !ok {
			return errorReply("ERR Error unloading module: no such module with that name")
		}
		delete(st.modules, argv[1])
		return simple("OK")
	}
	return errorReply("ERR Unknown subcommand or wrong number of arguments for '" + argv[0] + "'. Try MODULE HELP.")
}

func (*conn) script(name string, argv []string) reply {
	switch {
	case name == "eval" && len(argv) >= 2:
		return nilBulk()
	case name == "evalsha" && len(argv) >= 2:
		return errorReply("NOSCRIPT No matching script. Please use EVAL.")
	case name == "script" && len(argv) == 2 && strings.EqualFold(argv[0], "load"):
		sum := sha1.Sum([]byte(argv[1])) //nolint:gosec // the digest Redis names scripts by
		return bulk(hex.EncodeToString(sum[:]))
	case name == "script" && len(argv) >= 1 && strings.EqualFold(argv[0], "exists"):
		out := make([]reply, len(argv)-1)
		for j := range out {
			out[j] = integer(0)
		}
		return array(out...)
	case name == "script" && len(argv) >= 1 && strings.EqualFold(argv[0], "flush"):
		return simple("OK")
	}
	return errorReply("ERR wrong number of arguments for '" + name + "' command")
}

func (c *conn) clientCmd(argv []string) reply {
	if len(argv) == 0 {
		return errorReply("ERR wrong number of arguments for 'client' command")
	}
	switch strings.ToLower(argv[0]) {
	case "id":
		return integer(c.id)
	case "getname":
		if c.name == "" {
			return nilBulk()
		}
		return bulk(c.name)
	case "setname":
		if len(argv) == 2 {
			c.name = argv[1]
		}
		return simple("OK")
	case "list", "info":
		return bulk("id=" + strconv.Itoa(c.id) + " addr=" + c.ip + ":0 fd=8 name=" + c.name +
			" age=0 idle=0 flags=N db=0 sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 obl=0 oll=0 omem=0 events=r cmd=client user=default\n")
	case "kill":
		return errorReply("ERR No such client")
	}
	return simple("OK")
}

// reply is a RESP2 value.
type reply struct {
	s    string
	arr  []reply
	n    int
	kind byte // '+', '-', ':', '$', '*'
	nil  bool
}

func simple(s string) reply          { return reply{kind: '+', s: s} }
func errorReply(s string) reply      { return reply{kind: '-', s: s} }
func integer(n int) reply            { return reply{kind: ':', n: n} }
func bulk(s string) reply            { return reply{kind: '$', s: s} }
func nilBulk() reply                 { return reply{kind: '$', nil: true} }
func array(items ...reply) reply     { return reply{kind: '*', arr: items} }
func (r reply) line(s string) string { return string(r.kind) + s + "\r\n" }

func (r reply) encode() string {
	switch r.kind {
	case ':':
		return r.line(strconv.Itoa(r.n))
	case '$':
		if r.nil {
			return "$-1\r\n"
		}
		return r.line(strconv.Itoa(len(r.s))) + r.s + "\r\n"
	case '*':
		var b strings.Builder
		b.WriteString(r.line(strconv.Itoa(len(r.arr))))
		for _, it := range r.arr {
			b.WriteString(it.encode())
		}
		return b.String()
	}
	return r.line(r.s)
}

// String renders r as redis-cli would.
func (r reply) String() string {
	switch r.kind {
	case '-':
		return "(error) " + r.s
	case ':':
		return "(integer) " + strconv.Itoa(r.n)
	case '$':
		if r.nil {
			return "(nil)"
		}
		return strconv.Quote(r.s)
	case '*':
		if len(r.arr) == 0 {
			return "(empty array)"
		}
		lines := make([]string, len(r.arr))
		for j, it := range r.arr {
			lines[j] = strconv.Itoa(j+1) + ") " + it.String()
		}
		return strings.Join(lines, "\n")
	}
	return r.s
}
