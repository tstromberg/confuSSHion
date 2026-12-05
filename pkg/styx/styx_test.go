package styx

import (
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"net"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

// memFS is a Backend over a map of paths to contents; names ending in /
// are directories.
type memFS map[string]string

func (m memFS) Stat(name string) (Info, error) {
	if body, ok := m[name]; ok {
		return Info{Mode: 0o644, Size: int64(len(body)), Owner: "inferno", Group: "inferno", MTime: time.Unix(1776792546, 0)}, nil
	}
	if _, ok := m[strings.TrimSuffix(name, "/")+"/"]; ok || name == "/" {
		return Info{Mode: fs.ModeDir | 0o775, Owner: "inferno", Group: "inferno"}, nil
	}
	return Info{}, fs.ErrNotExist
}

func (m memFS) ReadDir(name string) ([]string, error) {
	var out []string
	for p := range m {
		if q := strings.TrimSuffix(p, "/"); path.Dir(q) == name && q != name {
			out = append(out, path.Base(q))
		}
	}
	slices.Sort(out)
	return out, nil
}

func (m memFS) ReadFile(name string) ([]byte, error) {
	if body, ok := m[name]; ok {
		return []byte(body), nil
	}
	return nil, fs.ErrNotExist
}

var testFS = memFS{
	"/dev/":          "",
	"/dev/sysname":   "virgil",
	"/dis/":          "",
	"/dis/ls.dis":    "\xc0\x0c\x80\x30",
	"/lib/":          "",
	"/lib/ndb/":      "",
	"/lib/ndb/local": "database=\n",
}

// client speaks 9P2000 to a Serve running on the other end of a pipe.
type client struct {
	t    *testing.T
	c    net.Conn
	done chan Session
}

func newClient(t *testing.T) *client {
	t.Helper()
	a, b := net.Pipe()
	cl := &client{t: t, c: a, done: make(chan Session, 1)}
	go func() {
		cl.done <- Serve(context.Background(), b, testFS, "/")
		_ = b.Close() //nolint:errcheck // test pipe
	}()
	t.Cleanup(func() { _ = a.Close() }) //nolint:errcheck // test pipe
	return cl
}

type msg struct{ b []byte }

func (m *msg) u8(v uint8) *msg   { m.b = append(m.b, v); return m }
func (m *msg) u16(v uint16) *msg { m.b = binary.LittleEndian.AppendUint16(m.b, v); return m }
func (m *msg) u32(v uint32) *msg { m.b = binary.LittleEndian.AppendUint32(m.b, v); return m }
func (m *msg) u64(v uint64) *msg { m.b = binary.LittleEndian.AppendUint64(m.b, v); return m }
func (m *msg) str(s string) *msg { m.u16(uint16(len(s))); m.b = append(m.b, s...); return m }

func tmsg(typ uint8, tag uint16) *msg {
	m := &msg{b: make([]byte, 4)}
	return m.u8(typ).u16(tag)
}

// rpc sends m and returns the reply's type and body.
func (cl *client) rpc(m *msg) (typ uint8, body []byte) {
	cl.t.Helper()
	binary.LittleEndian.PutUint32(m.b, uint32(len(m.b)))
	_ = cl.c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test pipe
	if _, err := cl.c.Write(m.b); err != nil {
		cl.t.Fatalf("write: %v", err)
	}
	var hdr [7]byte
	if _, err := io.ReadFull(cl.c, hdr[:]); err != nil {
		cl.t.Fatalf("read reply: %v", err)
	}
	body = make([]byte, binary.LittleEndian.Uint32(hdr[:])-7)
	if _, err := io.ReadFull(cl.c, body); err != nil {
		cl.t.Fatalf("read reply body: %v", err)
	}
	return hdr[4], body
}

func str(b []byte) string { return string(b[2 : 2+binary.LittleEndian.Uint16(b)]) }

// wantError checks that the reply is Rerror with ename.
func (cl *client) wantError(m *msg, ename string) {
	cl.t.Helper()
	typ, body := cl.rpc(m)
	if typ != tError+1 || str(body) != ename {
		cl.t.Errorf("reply %d %q, want Rerror %q", typ, body, ename)
	}
}

func (cl *client) version(msize uint32, v string) (gotMsize uint32, gotVersion string) {
	cl.t.Helper()
	typ, body := cl.rpc(tmsg(tVersion, noTag).u32(msize).str(v))
	if typ != tVersion+1 {
		cl.t.Fatalf("Tversion reply %d %q", typ, body)
	}
	return binary.LittleEndian.Uint32(body), str(body[4:])
}

func (cl *client) attach(fid uint32) {
	cl.t.Helper()
	if typ, body := cl.rpc(tmsg(tAttach, 1).u32(fid).u32(noFid).str("glenda").str("")); typ != tAttach+1 || body[0] != qtDir {
		cl.t.Fatalf("Tattach reply %d %q", typ, body)
	}
}

// walk walks from the root fid, 0, to newfid.
func (cl *client) walk(newfid uint32, names ...string) (typ uint8, body []byte) {
	m := tmsg(tWalk, 2).u32(0).u32(newfid).u16(uint16(len(names)))
	for _, n := range names {
		m.str(n)
	}
	return cl.rpc(m)
}

func TestVersion(t *testing.T) {
	cl := newClient(t)
	cl.wantError(tmsg(tAttach, 1).u32(0).u32(noFid).str("glenda").str(""), eNoVersion)
	if msize, v := cl.version(1<<20, "9P2000.u"); msize != maxMsize || v != "9P2000" {
		t.Errorf("Tversion 9P2000.u = %d %q", msize, v)
	}
	if _, v := cl.version(8216, "Styx"); v != "unknown" {
		t.Errorf("Tversion Styx = %q, want unknown", v)
	}
	cl.wantError(tmsg(tVersion, noTag).u32(32).str("9P2000"), eSmallMsize)
	if msize, v := cl.version(8216, "9P2000"); msize != 8216 || v != "9P2000" {
		t.Errorf("Tversion 9P2000 = %d %q", msize, v)
	}
	cl.wantError(tmsg(tAuth, 1).u32(5).str("glenda").str(""), eNoAuth)
}

func TestReadOnlyExport(t *testing.T) {
	cl := newClient(t)
	cl.version(8216, "9P2000")
	cl.attach(0)

	if typ, body := cl.walk(1, "dev", "sysname"); typ != tWalk+1 || binary.LittleEndian.Uint16(body) != 2 {
		t.Fatalf("Twalk dev/sysname = %d %q", typ, body)
	}
	if typ, body := cl.walk(9, "dev", "nope"); typ != tWalk+1 || binary.LittleEndian.Uint16(body) != 1 {
		t.Errorf("partial Twalk = %d %q, want one qid", typ, body)
	}
	cl.wantError(tmsg(tClunk, 3).u32(9), eNoFid) // a partial walk makes no fid
	cl.wantError(tmsg(tWalk, 2).u32(0).u32(9).u16(1).str("nope"), eNotExist)
	cl.wantError(tmsg(tWalk, 2).u32(0).u32(1).u16(0), eDupFid)

	cl.wantError(tmsg(tOpen, 4).u32(1).u8(1), ePerm) // OWRITE
	cl.wantError(tmsg(tOpen, 4).u32(1).u8(0x10), ePerm)
	if typ, body := cl.rpc(tmsg(tOpen, 4).u32(1).u8(0)); typ != tOpen+1 || binary.LittleEndian.Uint32(body[13:]) != 8216-ioHdrSz {
		t.Fatalf("Topen = %d %q", typ, body)
	}
	cl.wantError(tmsg(tWalk, 2).u32(1).u32(2).u16(0), eWalkOpen)
	if typ, body := cl.rpc(tmsg(tRead, 5).u32(1).u64(0).u32(100)); typ != tRead+1 || string(body[4:]) != "virgil" {
		t.Errorf("Tread = %d %q", typ, body)
	}
	if typ, body := cl.rpc(tmsg(tRead, 5).u32(1).u64(3).u32(2)); typ != tRead+1 || string(body[4:]) != "gi" {
		t.Errorf("Tread at 3 = %d %q", typ, body)
	}
	cl.wantError(tmsg(tRead, 5).u32(1).u64(0).u32(9000), eCount)
	cl.wantError(tmsg(tWrite, 6).u32(1).u64(0).u32(1).u8('x'), eAccess)
	cl.wantError(tmsg(tWrite, 6).u32(0).u64(0).u32(1).u8('x'), eMode)
	cl.wantError(tmsg(tCreate, 7).u32(0).str("x").u32(0o644).u8(1), ePerm)
	cl.wantError(tmsg(tWstat, 8).u32(0), ePerm)

	typ, body := cl.rpc(tmsg(tStat, 9).u32(1))
	if typ != tStat+1 {
		t.Fatalf("Tstat = %d %q", typ, body)
	}
	st := body[2:]
	if name := str(st[41:]); name != "sysname" || binary.LittleEndian.Uint64(st[33:]) != 6 {
		t.Errorf("Rstat name %q length %d", name, binary.LittleEndian.Uint64(st[33:]))
	}

	// A directory reads as whole stat entries.
	cl.walk(3, "lib")
	cl.rpc(tmsg(tOpen, 4).u32(3).u8(0))
	typ, body = cl.rpc(tmsg(tRead, 5).u32(3).u64(0).u32(8000))
	if typ != tRead+1 || !strings.Contains(string(body), "ndb") {
		t.Errorf("Tread dir = %d %q", typ, body)
	}
	cl.wantError(tmsg(tRead, 5).u32(3).u64(7).u32(100), eSeekDir)

	cl.wantError(tmsg(tRemove, 10).u32(1), ePerm)
	cl.wantError(tmsg(tClunk, 11).u32(1), eNoFid) // the failed remove clunked it
	if typ, _ := cl.rpc(tmsg(tClunk, 11).u32(3)); typ != tClunk+1 {
		t.Errorf("Tclunk = %d", typ)
	}

	_ = cl.c.Close() //nolint:errcheck // ends the session
	sess := <-cl.done
	if sess.Version != "9P2000" || sess.Uname != "glenda" || sess.Messages < 20 {
		t.Errorf("session = %+v", sess)
	}
	for _, want := range []string{
		"Tattach tag 1 fid 0 afid -1 uname glenda aname ''", "Twalk tag 2 fid 0 newfid 1 nwname 2 dev sysname",
		"Topen tag 4 fid 1 mode 0 # /dev/sysname", "Rerror tag 7 ename 'permission denied'",
	} {
		if !strings.Contains(sess.Transcript, want) {
			t.Errorf("transcript lacks %q:\n%s", want, sess.Transcript)
		}
	}
}

func TestBounds(t *testing.T) {
	t.Run("oversized message", func(t *testing.T) {
		cl := newClient(t)
		cl.version(8216, "9P2000")
		big := tmsg(tWrite, 1).u32(0).u64(0).u32(9000)
		big.b = append(big.b, make([]byte, 9000)...)
		binary.LittleEndian.PutUint32(big.b, uint32(len(big.b)))
		_ = cl.c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test pipe
		go func() { _, _ = cl.c.Write(big.b) }()              //nolint:errcheck // the server hangs up mid-write
		select {
		case sess := <-cl.done:
			if !strings.Contains(sess.Transcript, "message of 9023 bytes, limit 8216") {
				t.Errorf("transcript = %q", sess.Transcript)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("server kept an oversized message's connection")
		}
	})
	t.Run("fids", func(t *testing.T) {
		cl := newClient(t)
		cl.version(8216, "9P2000")
		cl.attach(0)
		for i := uint32(1); i < maxFids; i++ {
			if typ, body := cl.walk(i); typ != tWalk+1 {
				t.Fatalf("Twalk to fid %d = %d %q", i, typ, body)
			}
		}
		cl.wantError(tmsg(tWalk, 2).u32(0).u32(maxFids).u16(0), eTooMany)
	})
	t.Run("walk elements", func(t *testing.T) {
		cl := newClient(t)
		cl.version(8216, "9P2000")
		cl.attach(0)
		m := tmsg(tWalk, 2).u32(0).u32(1).u16(maxWalkElem + 1)
		for range maxWalkElem + 1 {
			m.str("dev")
		}
		binary.LittleEndian.PutUint32(m.b, uint32(len(m.b)))
		_, _ = cl.c.Write(m.b) //nolint:errcheck // the server hangs up
		if sess := <-cl.done; !strings.Contains(sess.Transcript, "protocol error") {
			t.Errorf("transcript = %q", sess.Transcript)
		}
	})
	t.Run("context", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close() //nolint:errcheck // test pipe
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { Serve(ctx, b, testFS, "/"); close(done) }()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Serve outlived its context")
		}
	})
}
