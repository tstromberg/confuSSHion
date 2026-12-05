// Package styx serves a read-only namespace over Styx, Inferno's name for
// 9P2000, answering as emu's export server does for "styxlisten -A tcp!*!styx
// export /": no authentication, and the export's files readable but never
// written, created, or removed.
package styx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net"
	"path"
	"strings"
	"time"
)

// Port is the styx service's port, from Inferno's /lib/ndb/services.
const Port = 6666

// Export is what a persona serves over Styx.
type Export struct {
	Root string // the namespace directory exported
	User string // the account the export runs as
}

// Host is a persona that runs a Styx export.
type Host interface {
	StyxExport() Export
}

// Info describes a file of the namespace.
type Info struct {
	MTime time.Time
	Owner string
	Group string
	Size  int64
	Mode  fs.FileMode
}

// Backend is the namespace a connection reads. Names are absolute and clean.
type Backend interface {
	Stat(name string) (Info, error)
	ReadDir(name string) ([]string, error)
	ReadFile(name string) ([]byte, error)
}

// Session is what a connection did.
type Session struct {
	Version    string // the client's first Tversion version
	Uname      string // the first Tattach's user
	Aname      string // and the tree it named
	Transcript string // each message and its reply, in Plan 9's fcall notation
	Messages   int
}

// Bounds on what one connection may hold or cost.
const (
	ioHdrSz       = 24
	maxMsize      = ioHdrSz + 64<<10 // emu's MAXRPCMAX
	defMsize      = ioHdrSz + 8192   // and MAXRPCDEF, until Tversion
	maxWalkElem   = 16
	maxFids       = 256
	maxMessages   = 10_000
	maxTranscript = 64 << 10
	maxFileBytes  = 16 << 20 // largest file a fid opens
	maxServed     = 64 << 20 // bytes of file data one connection reads
	idleTimeout   = 2 * time.Minute
	maxLifetime   = 10 * time.Minute
	noTag         = 0xffff
	noFid         = 0xffffffff
)

// Message types.
const (
	tVersion = 100 + 2*iota
	tAuth
	tAttach
	tError
	tFlush
	tWalk
	tOpen
	tCreate
	tRead
	tWrite
	tClunk
	tRemove
	tStat
	tWstat
	tMax
)

var msgNames = [...]string{
	"version", "auth", "attach", "error", "flush", "walk", "open", "create", "read", "write",
	"clunk", "remove", "stat", "wstat",
}

// Errors, worded as emu's export server and kernel word them.
const (
	eNoFid      = "no such fid"
	eDupFid     = "fid in use"
	eMode       = "open/create -- unknown mode"
	eAccess     = "read/write -- not open in suitable mode"
	eCount      = "read/write -- count too big"
	eSeekDir    = "can't seek on a directory"
	eWalkOpen   = "walk of open fid"
	eNotExist   = "file does not exist"
	eNotDir     = "not a directory"
	ePerm       = "permission denied"
	eNoVersion  = "Tversion not seen"
	eNoAuth     = "authentication not required"
	eSmallMsize = "message size too small"
	eTooMany    = "too many fids"
	eNegOffset  = "negative i/o offset"
)

const (
	qtDir = 0x80
	dmDir = 0x80000000
)

var errProtocol = errors.New("styx: protocol error")

type fid struct {
	path   string
	data   []byte // an open file's contents, or an open directory's entries
	dirOff uint64 // the offset of the next directory read
	open   bool
	isDir  bool
}

type conn struct {
	b      Backend
	fids   map[uint32]*fid
	root   string
	sess   Session
	trans  strings.Builder
	msize  uint32
	served int64
}

// Serve answers 9P2000 requests on c from b's namespace, rooted at root,
// until the client hangs up, breaks the protocol, idles, or exceeds a
// bound. It returns what the client did; it does not close c.
func Serve(ctx context.Context, c net.Conn, b Backend, root string) Session {
	s := &conn{b: b, root: path.Clean("/" + root), fids: make(map[uint32]*fid)}
	deadline := time.Now().Add(maxLifetime)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) }) //nolint:errcheck // unblocks the read
	defer stop()
	for s.sess.Messages < maxMessages && ctx.Err() == nil {
		next := time.Now().Add(idleTimeout)
		if deadline.Before(next) {
			next = deadline
		}
		_ = c.SetReadDeadline(next) //nolint:errcheck // a failed read ends the loop
		msg, err := s.read(c)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.note("# " + err.Error())
			}
			break
		}
		s.sess.Messages++
		reply, err := s.handle(msg)
		if err != nil {
			s.note("# " + err.Error())
			break
		}
		_ = c.SetWriteDeadline(time.Now().Add(idleTimeout)) //nolint:errcheck // a failed write ends the loop
		if _, err := c.Write(reply); err != nil {
			break
		}
	}
	s.sess.Transcript = s.trans.String()
	return s.sess
}

func (s *conn) note(line string) {
	if s.trans.Len() < maxTranscript {
		s.trans.WriteString(line + "\n")
	}
}

// read reads one message, of at most the negotiated size.
func (s *conn) read(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(hdr[:])
	limit := s.msize
	if limit == 0 {
		limit = defMsize
	}
	if size < 7 || size > limit {
		return nil, fmt.Errorf("%w: message of %d bytes, limit %d", errProtocol, size, limit)
	}
	msg := make([]byte, size)
	copy(msg, hdr[:])
	if _, err := io.ReadFull(r, msg[4:]); err != nil {
		return nil, err
	}
	return msg, nil
}

// decoder reads a message's fields, failing once it runs short.
type decoder struct {
	b   []byte
	bad bool
}

func (d *decoder) take(n int) []byte {
	if d.bad || len(d.b) < n {
		d.bad = true
		return make([]byte, n)
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}

func (d *decoder) u8() uint8   { return d.take(1)[0] }
func (d *decoder) u16() uint16 { return binary.LittleEndian.Uint16(d.take(2)) }
func (d *decoder) u32() uint32 { return binary.LittleEndian.Uint32(d.take(4)) }
func (d *decoder) u64() uint64 { return binary.LittleEndian.Uint64(d.take(8)) }
func (d *decoder) str() string { return string(d.take(int(d.u16()))) }

// encoder builds a reply.
type encoder struct{ b []byte }

func (e *encoder) u8(v uint8)   { e.b = append(e.b, v) }
func (e *encoder) u16(v uint16) { e.b = binary.LittleEndian.AppendUint16(e.b, v) }
func (e *encoder) u32(v uint32) { e.b = binary.LittleEndian.AppendUint32(e.b, v) }
func (e *encoder) u64(v uint64) { e.b = binary.LittleEndian.AppendUint64(e.b, v) }
func (e *encoder) str(v string) {
	e.u16(uint16(min(len(v), 0xffff)))
	e.b = append(e.b, v[:min(len(v), 0xffff)]...)
}

func (e *encoder) qid(q qid) {
	e.u8(q.typ)
	e.u32(0)
	e.u64(q.path)
}

func reply(typ uint8, tag uint16, body func(*encoder)) []byte {
	e := &encoder{b: make([]byte, 7, 64)}
	if body != nil {
		body(e)
	}
	binary.LittleEndian.PutUint32(e.b, uint32(len(e.b))) //nolint:gosec // bounded by msize
	e.b[4] = typ
	binary.LittleEndian.PutUint16(e.b[5:], tag)
	return e.b
}

func (s *conn) rerror(t string, tag uint16, ename string) []byte {
	s.note(t)
	s.note(fmt.Sprintf("Rerror tag %d ename %s", tag, quote(ename)))
	return reply(tError+1, tag, func(e *encoder) { e.str(ename) })
}

type qid struct {
	path uint64
	typ  uint8
}

func qidOf(p string, info Info) qid {
	h := fnv.New64a()
	_, _ = h.Write([]byte(p))
	q := qid{path: h.Sum64()}
	if info.Mode.IsDir() {
		q.typ = qtDir
	}
	return q
}

// stat encodes the 9P2000 stat entry of the file at p.
func stat(p string, info Info) []byte {
	e := &encoder{b: make([]byte, 2, 96)}
	e.u16('U') // the host file system device, #U
	e.u32(0)
	e.qid(qidOf(p, info))
	mode := uint32(info.Mode.Perm())
	size := uint64(max(info.Size, 0))
	if info.Mode.IsDir() {
		mode |= dmDir
		size = 0
	}
	e.u32(mode)
	mt := uint32(max(info.MTime.Unix(), 0)) //nolint:gosec // clamped
	e.u32(mt)
	e.u32(mt)
	e.u64(size)
	name := path.Base(p)
	e.str(name)
	e.str(info.Owner)
	e.str(info.Group)
	e.str(info.Owner)
	binary.LittleEndian.PutUint16(e.b, uint16(len(e.b)-2)) //nolint:gosec // short strings
	return e.b
}

func (s *conn) handle(msg []byte) ([]byte, error) {
	typ, tag := msg[4], binary.LittleEndian.Uint16(msg[5:])
	if typ < tVersion || typ >= tMax || typ&1 != 0 || typ == tError {
		return nil, fmt.Errorf("%w: message type %d", errProtocol, typ)
	}
	d := &decoder{b: msg[7:]}
	name := "T" + msgNames[(typ-tVersion)/2]
	if s.msize == 0 && typ != tVersion {
		return s.rerror(fmt.Sprintf("%s tag %d", name, tag), tag, eNoVersion), nil
	}
	var r []byte
	switch typ {
	case tVersion:
		r = s.version(d, tag)
	case tAuth:
		afid, uname, aname := d.u32(), d.str(), d.str()
		r = s.rerror(fmt.Sprintf("Tauth tag %d afid %d uname %s aname %s", tag, afid, quote(uname), quote(aname)), tag, eNoAuth)
	case tAttach:
		r = s.attach(d, tag)
	case tFlush:
		old := d.u16()
		s.note(fmt.Sprintf("Tflush tag %d oldtag %d", tag, old))
		s.note(fmt.Sprintf("Rflush tag %d", tag))
		r = reply(tFlush+1, tag, nil)
	case tWalk:
		r = s.walk(d, tag)
	case tOpen:
		r = s.open(d, tag)
	case tCreate:
		f, n, perm, mode := d.u32(), d.str(), d.u32(), d.u8()
		t := fmt.Sprintf("Tcreate tag %d fid %d name %s perm %o mode %d", tag, f, quote(n), perm, mode)
		r = s.refuse(t, tag, f)
	case tRead:
		r = s.readMsg(d, tag)
	case tWrite:
		f, off, count := d.u32(), d.u64(), d.u32()
		r = s.write(fmt.Sprintf("Twrite tag %d fid %d offset %d count %d", tag, f, off, count), tag, f)
	case tClunk:
		f := d.u32()
		t := fmt.Sprintf("Tclunk tag %d fid %d", tag, f)
		if _, ok := s.fids[f]; !ok {
			return s.rerror(t, tag, eNoFid), nil
		}
		delete(s.fids, f)
		s.note(t)
		s.note(fmt.Sprintf("Rclunk tag %d", tag))
		r = reply(tClunk+1, tag, nil)
	case tRemove:
		f := d.u32()
		t := fmt.Sprintf("Tremove tag %d fid %d", tag, f)
		if _, ok := s.fids[f]; !ok {
			return s.rerror(t, tag, eNoFid), nil
		}
		delete(s.fids, f) // a remove clunks its fid, even when it fails
		r = s.rerror(t, tag, ePerm)
	case tStat:
		r = s.statMsg(d, tag)
	case tWstat:
		f := d.u32()
		r = s.refuse(fmt.Sprintf("Twstat tag %d fid %d", tag, f), tag, f)
	default: // checked above
	}
	if d.bad {
		return nil, fmt.Errorf("%w: short %s", errProtocol, name)
	}
	return r, nil
}

// version answers Tversion as emu's Exversion does.
func (s *conn) version(d *decoder, tag uint16) []byte {
	msize, version := d.u32(), d.str()
	if s.sess.Version == "" {
		s.sess.Version = version
	}
	t := fmt.Sprintf("Tversion tag %d msize %d version %s", tag, msize, quote(version))
	msize = min(msize, maxMsize)
	if msize < 64 {
		return s.rerror(t, tag, eSmallMsize)
	}
	v, _, _ := strings.Cut(version, ".")
	answer := "unknown"
	if strings.HasPrefix(v, "9P") && v >= "9P2000" {
		answer = "9P2000"
		s.msize = msize
		clear(s.fids)
	}
	s.note(t)
	s.note(fmt.Sprintf("Rversion tag %d msize %d version %s", tag, msize, quote(answer)))
	return reply(tVersion+1, tag, func(e *encoder) {
		e.u32(msize)
		e.str(answer)
	})
}

// addFid makes fid n, naming p.
func (s *conn) addFid(n uint32, p string) (ename string) {
	if _, ok := s.fids[n]; ok || n == noFid {
		return eDupFid
	}
	if len(s.fids) >= maxFids {
		return eTooMany
	}
	s.fids[n] = &fid{path: p}
	return ""
}

func (s *conn) attach(d *decoder, tag uint16) []byte {
	n, afid, uname, aname := d.u32(), d.u32(), d.str(), d.str()
	if s.sess.Uname == "" {
		s.sess.Uname, s.sess.Aname = uname, aname
	}
	t := fmt.Sprintf("Tattach tag %d fid %d afid %d uname %s aname %s",
		tag, n, int32(afid), quote(uname), quote(aname)) //nolint:gosec // NOFID prints as -1
	info, err := s.b.Stat(s.root)
	if err != nil {
		return s.rerror(t, tag, errText(err))
	}
	if e := s.addFid(n, s.root); e != "" {
		return s.rerror(t, tag, e)
	}
	q := qidOf(s.root, info)
	s.note(t)
	s.note(fmt.Sprintf("Rattach tag %d qid %s", tag, qidText(q)))
	return reply(tAttach+1, tag, func(e *encoder) { e.qid(q) })
}

func (s *conn) walk(d *decoder, tag uint16) []byte {
	n, newfid, nw := d.u32(), d.u32(), d.u16()
	if nw > maxWalkElem {
		d.bad = true
		return nil
	}
	names := make([]string, nw)
	for i := range names {
		names[i] = d.str()
	}
	var tb strings.Builder
	fmt.Fprintf(&tb, "Twalk tag %d fid %d newfid %d nwname %d", tag, n, newfid, nw)
	for _, nm := range names {
		tb.WriteString(" " + quote(nm))
	}
	t := tb.String()
	f, ok := s.fids[n]
	switch {
	case !ok:
		return s.rerror(t, tag, eNoFid)
	case f.open:
		return s.rerror(t, tag, eWalkOpen)
	default:
	}
	p := f.path
	var qids []qid
	for i, nm := range names {
		next := path.Join(p, nm)
		var err error
		switch {
		case nm == "..":
			next = path.Dir(p)
			if p == s.root {
				next = p
			}
		case nm == "" || nm == "." || strings.Contains(nm, "/"):
			err = errBadName
		default:
		}
		if err == nil {
			if cur, serr := s.b.Stat(p); serr != nil {
				err = serr
			} else if !cur.Mode.IsDir() {
				err = errNotDir
			}
		}
		var info Info
		if err == nil {
			info, err = s.b.Stat(next)
		}
		if err != nil {
			if i == 0 {
				return s.rerror(t, tag, errText(err))
			}
			break
		}
		p = next
		qids = append(qids, qidOf(p, info))
	}
	if len(qids) == len(names) {
		if newfid == n {
			f.path = p
		} else if e := s.addFid(newfid, p); e != "" {
			return s.rerror(t, tag, e)
		}
	}
	s.note(t)
	var rt strings.Builder
	fmt.Fprintf(&rt, "Rwalk tag %d nwqid %d", tag, len(qids))
	for _, q := range qids {
		rt.WriteString(" " + qidText(q))
	}
	s.note(rt.String())
	return reply(tWalk+1, tag, func(e *encoder) {
		e.u16(uint16(len(qids))) //nolint:gosec // at most maxWalkElem
		for _, q := range qids {
			e.qid(q)
		}
	})
}

var (
	errNotDir  = errors.New(eNotDir)
	errBadName = errors.New("file name syntax")
)

func (s *conn) open(d *decoder, tag uint16) []byte {
	n, mode := d.u32(), d.u8()
	t := fmt.Sprintf("Topen tag %d fid %d mode %d", tag, n, mode)
	f, ok := s.fids[n]
	switch {
	case !ok:
		return s.rerror(t, tag, eNoFid)
	case f.open:
		return s.rerror(t, tag, eMode)
	case mode&3 == 1 || mode&3 == 2 || mode&0x10 != 0 || mode&0x40 != 0: // OWRITE, ORDWR, OTRUNC, ORCLOSE
		return s.rerror(t, tag, ePerm)
	default:
	}
	info, err := s.b.Stat(f.path)
	if err != nil {
		return s.rerror(t, tag, errText(err))
	}
	if info.Mode.IsDir() {
		names, err := s.b.ReadDir(f.path)
		if err != nil {
			return s.rerror(t, tag, errText(err))
		}
		var entries []byte
		for _, nm := range names {
			p := path.Join(f.path, nm)
			if ci, err := s.b.Stat(p); err == nil && len(entries) < maxFileBytes {
				entries = append(entries, stat(p, ci)...)
			}
		}
		f.data, f.isDir = entries, true
	} else {
		data, err := s.b.ReadFile(f.path)
		if err != nil {
			return s.rerror(t, tag, errText(err))
		}
		f.data = data[:min(len(data), maxFileBytes)]
	}
	f.open = true
	q := qidOf(f.path, info)
	iounit := s.msize - ioHdrSz
	s.note(t + " # " + f.path)
	s.note(fmt.Sprintf("Ropen tag %d qid %s iounit %d", tag, qidText(q), iounit))
	return reply(tOpen+1, tag, func(e *encoder) {
		e.qid(q)
		e.u32(iounit)
	})
}

// refuse answers a request to change the export.
func (s *conn) refuse(t string, tag uint16, n uint32) []byte {
	f, ok := s.fids[n]
	switch {
	case !ok:
		return s.rerror(t, tag, eNoFid)
	case f.open && strings.HasPrefix(t, "Tcreate"):
		return s.rerror(t, tag, eMode)
	default:
		return s.rerror(t, tag, ePerm)
	}
}

func (s *conn) write(t string, tag uint16, n uint32) []byte {
	f, ok := s.fids[n]
	switch {
	case !ok:
		return s.rerror(t, tag, eNoFid)
	case !f.open:
		return s.rerror(t, tag, eMode)
	default: // every open fid is open for reading
		return s.rerror(t, tag, eAccess)
	}
}

func (s *conn) readMsg(d *decoder, tag uint16) []byte {
	n, off, count := d.u32(), d.u64(), d.u32()
	t := fmt.Sprintf("Tread tag %d fid %d offset %d count %d", tag, n, off, count)
	f, ok := s.fids[n]
	switch {
	case !ok:
		return s.rerror(t, tag, eNoFid)
	case !f.open:
		return s.rerror(t, tag, eMode)
	case count > s.msize-ioHdrSz:
		return s.rerror(t, tag, eCount)
	case off > 1<<62:
		return s.rerror(t, tag, eNegOffset)
	case s.served >= maxServed:
		return s.rerror(t, tag, "i/o count too large")
	default:
	}
	var data []byte
	if f.isDir {
		if off != f.dirOff && off != 0 {
			return s.rerror(t, tag, eSeekDir)
		}
		start := min(int(off), len(f.data))
		end := start
		for end < len(f.data) {
			size := int(binary.LittleEndian.Uint16(f.data[end:])) + 2
			if end+size-start > int(count) {
				break
			}
			end += size
		}
		data = f.data[start:end]
		f.dirOff = uint64(end)
	} else if off < uint64(len(f.data)) {
		data = f.data[off:min(uint64(len(f.data)), off+uint64(count))]
	}
	s.served += int64(len(data))
	if s.trans.Len() < maxTranscript {
		s.note(t)
		s.note(fmt.Sprintf("Rread tag %d count %d", tag, len(data)))
	}
	return reply(tRead+1, tag, func(e *encoder) {
		e.u32(uint32(len(data))) //nolint:gosec // bounded by count
		e.b = append(e.b, data...)
	})
}

func (s *conn) statMsg(d *decoder, tag uint16) []byte {
	n := d.u32()
	t := fmt.Sprintf("Tstat tag %d fid %d", tag, n)
	f, ok := s.fids[n]
	if !ok {
		return s.rerror(t, tag, eNoFid)
	}
	info, err := s.b.Stat(f.path)
	if err != nil {
		return s.rerror(t, tag, errText(err))
	}
	st := stat(f.path, info)
	s.note(t + " # " + f.path)
	s.note(fmt.Sprintf("Rstat tag %d stat %s %s %s %o %d", tag, quote(path.Base(f.path)), quote(info.Owner),
		quote(info.Group), info.Mode.Perm(), info.Size))
	return reply(tStat+1, tag, func(e *encoder) {
		e.u16(uint16(len(st))) //nolint:gosec // short
		e.b = append(e.b, st...)
	})
}

// errText words a backend error as emu does.
func errText(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return eNotExist
	case errors.Is(err, fs.ErrPermission):
		return ePerm
	case errors.Is(err, errNotDir) || strings.Contains(err.Error(), "not a directory"):
		return eNotDir
	default:
		return err.Error()
	}
}

func qidText(q qid) string {
	t := ""
	if q.typ&qtDir != 0 {
		t = "d"
	}
	return fmt.Sprintf("(%016x 0 %s)", q.path, t)
}

// quote quotes s as Plan 9's %q does: when it is empty or holds a space,
// control character, or quote.
func quote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == '\'' || r == 0x7f }) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
