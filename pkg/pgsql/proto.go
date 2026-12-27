package pgsql

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"k8s.io/klog/v2"
)

// Protocol limits and codes.
const (
	maxStartup     = 10_000
	maxMessage     = 4 << 20
	authTimeout    = time.Minute // authentication_timeout
	idleTimeout    = 10 * time.Minute
	protocol3      = 3 << 16
	sslRequest     = 80877103
	gssEncRequest  = 80877104
	cancelRequest  = 80877102
	maxStatements  = 256 // per simple query
	maxCopyInBytes = 16 << 20
)

// backendPIDs numbers backend processes, as the postmaster forks them.
var backendPIDs atomic.Int64

// conn is one client connection.
type conn struct {
	r *bufio.Reader
	w *bufio.Writer
	s *session
	// extended query protocol state
	statements map[string]string
	portals    map[string]string
	described  map[string]*result // portal results computed by Describe
	skipToSync bool
}

// ServeConn speaks the PostgreSQL protocol on nc as this server until the
// client leaves, with b deciding logins and running what it asks. It closes
// nc. SSLRequest is declined ('N') unless ServeConnTLS is used with a non-nil
// TLS config.
func (i *Instance) ServeConn(ctx context.Context, nc net.Conn, b Backend) {
	i.ServeConnTLS(ctx, nc, nil, b)
}

// ServeConnTLS speaks the PostgreSQL protocol on nc, upgrading to TLS ('S') on
// SSLRequest when tlsCfg is non-nil. It closes nc.
func (i *Instance) ServeConnTLS(ctx context.Context, nc net.Conn, tlsCfg *tls.Config, b Backend) {
	defer nc.Close() //nolint:errcheck // best-effort close
	c := &conn{
		r: bufio.NewReader(nc), w: bufio.NewWriter(nc),
		statements: map[string]string{}, portals: map[string]string{}, described: map[string]*result{},
	}
	_ = nc.SetDeadline(time.Now().Add(authTimeout)) //nolint:errcheck // a failed deadline only delays the close
	if !c.login(ctx, i, nc, tlsCfg, b) {
		return
	}
	// Like a real backend, replies to the extended query protocol wait in
	// the buffer for Sync or Flush; everything else is sent at once.
	for flush := true; ; {
		if ctx.Err() != nil || (flush && c.w.Flush() != nil) {
			return
		}
		_ = nc.SetDeadline(time.Now().Add(idleTimeout)) //nolint:errcheck // a failed deadline only delays the close
		typ, body, err := c.read()
		if err != nil {
			return
		}
		if !c.handle(typ, body) {
			_ = c.w.Flush() //nolint:errcheck // closing anyway
			return
		}
		flush = !strings.ContainsRune("PBDEC", rune(typ))
	}
}

func isKnownPGRole(user string) bool {
	switch strings.ToLower(user) {
	case "postgres", "admin", "root", "pgadmin", "dbadmin", "pgsql", "postgresql":
		return true
	default:
		return false
	}
}

// login reads the startup packet, authenticates the client, and starts its
// session, reporting whether it is logged in.
func (c *conn) login(ctx context.Context, inst *Instance, nc net.Conn, tlsCfg *tls.Config, backend Backend) bool {
	params, tlsUsed, err := c.startup(ctx, nc, tlsCfg)
	if err != nil {
		klog.Infof("pgsql handshake from=%s tls=%t failed: %v", nc.RemoteAddr(), tlsUsed, err)
		return false
	}
	user, database, app := params["user"], params["database"], params["application_name"]
	if user == "" {
		klog.Infof("pgsql handshake from=%s tls=%t failed: missing user", nc.RemoteAddr(), tlsUsed)
		c.fatal(&pgError{
			Code: "28000", Message: "no PostgreSQL user name specified in startup packet",
			File: "backend_startup.c", Line: 771, Routine: "ProcessStartupPacket",
		})
		return false
	}
	if database == "" {
		database = "postgres"
	}
	c.auth(3) // cleartext password, as pg_hba.conf asks
	if err := c.w.Flush(); err != nil {
		klog.Infof("pgsql handshake from=%s tls=%t user=%q db=%q failed: flush auth prompt: %v", nc.RemoteAddr(), tlsUsed, user, database, err)
		return false
	}
	typ, body, err := c.read()
	if err != nil || typ != 'p' {
		klog.Infof("pgsql handshake from=%s tls=%t user=%q db=%q failed: password read typ=%q err=%v",
			nc.RemoteAddr(), tlsUsed, user, database, typ, err)
		return false // scanners often hang up at the password prompt
	}
	password, _, _ := strings.Cut(string(body), "\x00")
	remoteIP, _ := splitAddr(nc.RemoteAddr().String())
	known := isKnownPGRole(user) || inst.hasClientRole(remoteIP, user)
	var authed bool
	if _, hasSetter := backend.(PasswordSetter); !hasSetter {
		if wantPW, ok := inst.clientRolePassword(remoteIP, user); ok {
			authed = password == wantPW
		} else {
			authed = backend.Login(user, password, app, known)
		}
	} else {
		authed = backend.Login(user, password, app, known)
	}
	if !authed {
		c.fatal(&pgError{
			Code: "28P01", Message: `password authentication failed for user "` + user + `"`,
			File: "auth.c", Line: 323, Routine: "auth_failed",
		})
		return false
	}
	if inst.roleLoginDenied(remoteIP, user) {
		c.fatal(&pgError{
			Code: "28000", Message: `role "` + user + `" is not permitted to log in`,
			File: "postinit.c", Line: 432, Routine: "InitializeSessionUserId",
		})
		return false
	}
	exists, allowConn := inst.hasDatabase(remoteIP, database)
	switch {
	case !exists:
		klog.Infof("pgsql handshake from=%s tls=%t user=%q db=%q failed: unknown database", nc.RemoteAddr(), tlsUsed, user, database)
		c.fatal(&pgError{
			Code: "3D000", Message: `database "` + database + `" does not exist`,
			File: "postinit.c", Line: 1032, Routine: "InitPostgres",
		})
		return false
	case !allowConn:
		klog.Infof("pgsql handshake from=%s tls=%t user=%q db=%q failed: connections refused",
			nc.RemoteAddr(), tlsUsed, user, database)
		c.fatal(&pgError{
			Code: "55000", Message: `database "` + database + `" is not currently accepting connections`,
			File: "postinit.c", Line: 334, Routine: "CheckMyDatabase",
		})
		return false
	}
	if b, ok := backend.(interface{ SetDatabase(string) }); ok {
		b.SetDatabase(database)
	}
	pid := inst.PID + 4000 + int(backendPIDs.Add(1)%20000)
	c.s = &session{
		ctx: ctx, in: inst, b: backend, c: inst.client(remoteIP), user: user, database: database, app: app,
		localAddr: nc.LocalAddr().String(), remoteAddr: nc.RemoteAddr().String(), pid: pid, ssl: tlsCfg != nil,
	}
	c.auth(0)
	for _, p := range inst.ServerParams(user, app, c.s.superuser()) {
		c.msg('S', cstr(p[0]), cstr(p[1]))
	}
	var key [4]byte
	_, _ = rand.Read(key[:])
	c.msg('K', beInt32(pid), key[:])
	c.ready()
	return true
}

// splitAddr splits a host:port address, returning addr itself as the host
// if it has no port.
func splitAddr(addr string) (host, port string) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, ""
	}
	return h, p
}

// startup reads the startup packet, upgrading to TLS on SSLRequest when tlsCfg
// is set (or answering 'N' otherwise), and returns its parameters.
func (c *conn) startup(ctx context.Context, nc net.Conn, tlsCfg *tls.Config) (params map[string]string, tlsUsed bool, err error) {
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
			return nil, tlsUsed, fmt.Errorf("read startup header: %w", err)
		}
		n := binary.BigEndian.Uint32(hdr[:4])
		code := binary.BigEndian.Uint32(hdr[4:])
		if n < 8 || n > maxStartup {
			c.fatal(&pgError{Code: "08P01", Message: "invalid length of startup packet"})
			return nil, tlsUsed, fmt.Errorf("invalid startup length %d", n)
		}
		body := make([]byte, n-8)
		if _, err := io.ReadFull(c.r, body); err != nil {
			return nil, tlsUsed, fmt.Errorf("read startup body: %w", err)
		}
		switch {
		case code == sslRequest:
			if tlsCfg != nil && !tlsUsed {
				if err := c.w.WriteByte('S'); err != nil {
					return nil, false, fmt.Errorf("write ssl S: %w", err)
				}
				if err := c.w.Flush(); err != nil {
					return nil, false, fmt.Errorf("flush ssl S: %w", err)
				}
				tlsConn := tls.Server(nc, tlsCfg)
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					return nil, false, fmt.Errorf("tls handshake: %w", err)
				}
				c.r = bufio.NewReader(tlsConn)
				c.w = bufio.NewWriter(tlsConn)
				tlsUsed = true
				continue
			}
			if c.w.WriteByte('N') != nil || c.w.Flush() != nil {
				return nil, tlsUsed, errors.New("write ssl N failed")
			}
			continue
		case code == gssEncRequest:
			if c.w.WriteByte('N') != nil || c.w.Flush() != nil {
				return nil, tlsUsed, errors.New("write gss N failed")
			}
			continue
		case code == cancelRequest:
			return nil, tlsUsed, errors.New("cancel request")
		case code>>16 != 3:
			msg := fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0 to 3.0", code>>16, code&0xffff)
			c.fatal(&pgError{Code: "0A000", Message: msg})
			return nil, tlsUsed, errors.New(msg)
		default:
		}
		params = map[string]string{}
		var unknown []string
		fields := strings.Split(string(body), "\x00")
		for k := 0; k+1 < len(fields); k += 2 {
			if fields[k] == "" {
				break
			}
			if strings.HasPrefix(fields[k], "_pq_.") {
				unknown = append(unknown, fields[k])
				continue
			}
			params[fields[k]] = fields[k+1]
		}
		if code&0xffff != 0 || len(unknown) > 0 {
			parts := [][]byte{be32(0), beInt32(len(unknown))}
			for _, u := range unknown {
				parts = append(parts, cstr(u))
			}
			c.msg('v', parts...)
		}
		return params, tlsUsed, nil
	}
}

// read reads one message.
func (c *conn) read() (typ byte, body []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n > maxMessage {
		return 0, nil, errors.New("invalid message length")
	}
	body = make([]byte, n-4)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// handle processes one message, reporting false to end the connection.
func (c *conn) handle(typ byte, body []byte) bool {
	if c.skipToSync && typ != 'S' && typ != 'X' {
		return true
	}
	switch typ {
	case 'Q':
		q, _, _ := strings.Cut(string(body), "\x00")
		c.simpleQuery(q)
	case 'P':
		f := strings.SplitN(string(body), "\x00", 3)
		if len(f) >= 2 {
			c.statements[f[0]] = f[1]
		}
		c.msg('1')
	case 'B':
		c.bind(body)
	case 'D':
		c.describe(body)
	case 'E':
		portal, _, _ := strings.Cut(string(body), "\x00")
		c.execute(portal)
	case 'C':
		c.msg('3')
	case 'S':
		c.skipToSync = false
		c.ready()
	case 'X':
		return false
	case 'H', 'd', 'c', 'f': // Flush (the loop flushes) or COPY data outside COPY
	default:
		c.fatal(&pgError{
			Code: "08P01", Message: "invalid frontend message type " + strconv.Itoa(int(typ)),
			File: "postgres.c", Line: 4886, Routine: "PostgresMain",
		})
		return false
	}
	return true
}

func (c *conn) simpleQuery(q string) {
	stmts := splitStatements(q)
	if len(stmts) == 0 {
		c.msg('I')
	}
	for n, stmt := range stmts {
		if n >= maxStatements {
			break
		}
		res, err := c.s.exec(stmt)
		if err != nil {
			c.sendError(err)
			break
		}
		if !c.send(res, true) {
			break
		}
	}
	c.ready()
}

// send writes a statement's result; with describe, its row description too.
// It reports false if a COPY from the client failed.
func (c *conn) send(res *result, describe bool) bool {
	for _, n := range res.notices {
		c.notice(n)
	}
	switch {
	case res.copyIn != nil:
		return c.copyIn(res.copyIn)
	case res.copyOut:
		c.msg('H', []byte{0}, beInt16(len(firstRow(res.rows))), make([]byte, 2*len(firstRow(res.rows))))
		for _, line := range strings.SplitAfter(copyText(res.rows), "\n") {
			if line != "" {
				c.msg('d', []byte(line))
			}
		}
		c.msg('c')
	case res.cols != nil:
		if describe {
			c.rowDescription(res.cols)
		}
		for _, row := range res.rows {
			c.dataRow(res.cols, row)
		}
	case res.tag == "":
		c.msg('I')
		return true
	default:
	}
	c.msg('C', cstr(res.tag))
	return true
}

func firstRow(rows [][]*string) []*string {
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

// copyIn receives COPY FROM STDIN data for t.
func (c *conn) copyIn(t *table) bool {
	c.msg('G', []byte{0}, beInt16(len(t.cols)), make([]byte, 2*len(t.cols)))
	if c.w.Flush() != nil {
		return false
	}
	var data strings.Builder
	for {
		typ, body, err := c.read()
		if err != nil {
			return false
		}
		switch typ {
		case 'd':
			if data.Len()+len(body) <= maxCopyInBytes {
				data.Write(body)
			}
		case 'c':
			n, perr := c.s.load(t, data.String(), false, "")
			if perr != nil {
				c.sendError(perr)
				return false
			}
			c.s.b.Note("COPY "+t.name+" FROM STDIN data:\n"+truncate(data.String(), 4096), "COPY "+strconv.Itoa(n))
			c.msg('C', cstr("COPY "+strconv.Itoa(n)))
			return true
		case 'f':
			msg, _, _ := strings.Cut(string(body), "\x00")
			c.sendError(sqlErr("57014", "COPY from stdin failed: "+msg))
			return false
		case 'H', 'S':
		default:
			c.sendError(sqlErr("08P01", "unexpected message type 0x"+hex.EncodeToString([]byte{typ})+" during COPY from stdin"))
			return false
		}
	}
}

// bind fills a portal from a prepared statement, substituting its text
// parameters as literals.
func (c *conn) bind(body []byte) {
	f := strings.SplitN(string(body), "\x00", 3)
	if len(f) < 3 {
		c.extendedError(sqlErr("08P01", "invalid message format"))
		return
	}
	portal, stmt, rest := f[0], f[1], []byte(f[2])
	q := c.statements[stmt]
	var params []*string
	if len(rest) >= 2 {
		nfmt := int(binary.BigEndian.Uint16(rest))
		rest = rest[min(2+2*nfmt, len(rest)):]
		if len(rest) >= 2 {
			n := int(binary.BigEndian.Uint16(rest))
			rest = rest[2:]
			for k := 0; k < n && len(rest) >= 4; k++ {
				u := binary.BigEndian.Uint32(rest)
				rest = rest[4:]
				if u == math.MaxUint32 { // -1: NULL
					params = append(params, nil)
					continue
				}
				l := min(int(u), len(rest))
				v := string(rest[:l])
				params = append(params, &v)
				rest = rest[l:]
			}
		}
	}
	for k := len(params); k > 0; k-- {
		lit := "NULL"
		if params[k-1] != nil {
			lit = "'" + strings.ReplaceAll(*params[k-1], "'", "''") + "'"
		}
		q = strings.ReplaceAll(q, "$"+strconv.Itoa(k), lit)
	}
	c.portals[portal] = q
	delete(c.described, portal)
	c.msg('2')
}

// describe answers Describe. A statement or portal that returns rows is run
// to learn its columns; Execute then reuses the result.
func (c *conn) describe(body []byte) {
	if len(body) < 1 {
		return
	}
	kind, name := body[0], strings.TrimSuffix(string(body[1:]), "\x00")
	q := c.portals[name]
	if kind == 'S' {
		q = c.statements[name]
		nparams := maxParam(q)
		c.msg('t', beInt16(nparams), make([]byte, 4*nparams))
	}
	if !returnsRows(q) {
		c.msg('n')
		return
	}
	if kind == 'S' {
		stmt := q
		for k := maxParam(q); k > 0; k-- {
			q = strings.ReplaceAll(q, "$"+strconv.Itoa(k), "NULL")
		}
		res, err := c.s.describeStatement(q)
		if err != nil {
			c.s.noteError(stmt, err)
			c.extendedError(err)
			return
		}
		c.rowDescription(res.cols)
		return
	}
	res, err := c.s.exec(q)
	if err != nil {
		c.extendedError(err)
		return
	}
	if kind == 'P' {
		c.described[name] = res
	}
	c.rowDescription(res.cols)
}

// maxParam returns the highest $N parameter number in q outside quotes.
func maxParam(q string) int {
	hi := 0
	for i := 0; i < len(q); {
		switch q[i] {
		case '\'', '"':
			i = skipQuoted(q, i, q[i])
		case '$':
			if dollarTag(q, i) != "" {
				i = skipDollar(q, i)
				continue
			}
			j := i + 1
			for j < len(q) && q[j] >= '0' && q[j] <= '9' {
				j++
			}
			if j > i+1 {
				if n, err := strconv.Atoi(q[i+1 : j]); err == nil && n > hi {
					hi = n
				}
			}
			i = j
		default:
			i++
		}
	}
	return hi
}

func returnsRows(q string) bool {
	toks := lex(q)
	return len(toks) > 0 && (toks[0].text == "select" || toks[0].text == "show" || toks[0].text == "values" || toks[0].text == "table")
}

func (c *conn) execute(portal string) {
	res, ok := c.described[portal]
	delete(c.described, portal)
	if !ok {
		var err *pgError
		if res, err = c.s.exec(c.portals[portal]); err != nil {
			c.extendedError(err)
			return
		}
	}
	c.send(res, false)
}

func (c *conn) extendedError(err *pgError) {
	c.sendError(err)
	c.skipToSync = true
}

func (c *conn) ready() {
	status := byte('I')
	if c.s != nil && c.s.inTx {
		status = 'T'
		if c.s.failed {
			status = 'E'
		}
	}
	c.msg('Z', []byte{status})
}

func (c *conn) auth(code uint32) { c.msg('R', be32(code)) }

func (c *conn) rowDescription(cols []column) {
	parts := [][]byte{beInt16(len(cols))}
	for _, col := range cols {
		size := uint16(0xffff) // variable length
		switch col.oid {
		case oidBool:
			size = 1
		case oidInt4, oidOID:
			size = 4
		case oidInt8, oidFloat8, oidTstz:
			size = 8
		case oidName:
			size = 64
		default:
		}
		parts = append(parts, cstr(col.name), be32(0), be16(0), be32(col.oid), be16(size), be32(0xffffffff), be16(0))
	}
	c.msg('T', parts...)
}

func (c *conn) dataRow(cols []column, row []*string) {
	parts := [][]byte{beInt16(len(row))}
	for k, v := range row {
		if v == nil {
			parts = append(parts, be32(0xffffffff))
			continue
		}
		val := *v
		if k < len(cols) && cols[k].oid == oidBytea {
			val = `\x` + hex.EncodeToString([]byte(val))
		}
		parts = append(parts, beInt32(len(val)), []byte(val))
	}
	c.msg('D', parts...)
}

func (c *conn) sendError(e *pgError) {
	if e.Severity == "" {
		e.Severity = "ERROR"
	}
	c.msg('E', errorFields(e)...)
}

func (c *conn) notice(e *pgError) { c.msg('N', errorFields(e)...) }

// fatal reports a connection-ending error.
func (c *conn) fatal(e *pgError) {
	e.Severity = "FATAL"
	c.msg('E', errorFields(e)...)
	_ = c.w.Flush() //nolint:errcheck // closing anyway
}

func errorFields(e *pgError) [][]byte {
	f := func(code byte, v string) []byte { return append([]byte{code}, cstr(v)...) }
	out := [][]byte{f('S', e.Severity), f('V', e.Severity), f('C', e.Code), f('M', e.Message)}
	if e.Detail != "" {
		out = append(out, f('D', e.Detail))
	}
	if e.Hint != "" {
		out = append(out, f('H', e.Hint))
	}
	if e.Position > 0 {
		out = append(out, f('P', strconv.Itoa(e.Position)))
	}
	if e.Context != "" {
		out = append(out, f('W', e.Context))
	}
	if e.File != "" {
		out = append(out, f('F', e.File), f('L', strconv.Itoa(e.Line)), f('R', e.Routine))
	}
	return append(out, []byte{0})
}

// msg writes a message of type typ with the concatenated parts.
func (c *conn) msg(typ byte, parts ...[]byte) {
	n := 4
	for _, p := range parts {
		n += len(p)
	}
	_ = c.w.WriteByte(typ)            //nolint:errcheck // reported by Flush
	_, _ = c.w.Write(be32(uint32(n))) //nolint:errcheck // reported by Flush
	for _, p := range parts {
		_, _ = c.w.Write(p) //nolint:errcheck // reported by Flush
	}
}

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

// beInt16 and beInt32 encode counts and lengths, which the limits on
// messages and stored data keep in range.
func beInt16(n int) []byte { return be16(uint16(min(max(n, 0), math.MaxUint16))) }
func beInt32(n int) []byte { return be32(uint32(min(max(n, 0), math.MaxInt32))) }
func cstr(s string) []byte { return append([]byte(s), 0) }
