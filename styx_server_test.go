package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// styxCall sends one 9P2000 message of type typ and returns the reply's
// type and body.
func styxCall(t *testing.T, nc net.Conn, typ uint8, fields ...any) (rtyp uint8, body []byte) {
	t.Helper()
	b := []byte{0, 0, 0, 0, typ, 1, 0}
	for _, f := range fields {
		switch v := f.(type) {
		case uint8:
			b = append(b, v)
		case uint16:
			b = binary.LittleEndian.AppendUint16(b, v)
		case uint32:
			b = binary.LittleEndian.AppendUint32(b, v)
		case uint64:
			b = binary.LittleEndian.AppendUint64(b, v)
		case string:
			b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
			b = append(b, v...)
		default:
			t.Fatalf("field %T", f)
		}
	}
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	if _, err := nc.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
	var hdr [7]byte
	if _, err := io.ReadFull(nc, hdr[:]); err != nil {
		t.Fatalf("read: %v", err)
	}
	body = make([]byte, binary.LittleEndian.Uint32(hdr[:])-7)
	if _, err := io.ReadFull(nc, body); err != nil {
		t.Fatalf("read: %v", err)
	}
	return hdr[4], body
}

func dialStyx(t *testing.T, addr string) net.Conn {
	t.Helper()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })                     //nolint:errcheck // test cleanup
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // a test bound
	return nc
}

// TestStyxDecoy mounts the Inferno persona's export as a grid worker would:
// it reads the namespace, including a file the visitor dropped over another
// protocol, cannot write, and is recorded as one Styx session.
func TestStyxDecoy(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	persona, err := inferno.New(nil, inferno.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := holodeck.New(holodeck.Config{Store: st, Env: persona, AuthBehavior: holodeck.AuthSecond})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startStyxDecoy(ctx, h, "", 0, ln)
	if err := h.WriteOverlayFile(ctx, "127.0.0.1:1", "inferno", "/tmp/drop.dis", []byte("inert"), 0o644); err != nil {
		t.Fatal(err)
	}

	nc := dialStyx(t, ln.Addr().String())
	const (
		rVersion = 101
		rAttach  = 105
		rError   = 107
		rWalk    = 111
		rOpen    = 113
		rRead    = 117
	)
	if typ, body := styxCall(t, nc, 100, uint32(8216), "9P2000"); typ != rVersion || !strings.HasSuffix(string(body), "9P2000") {
		t.Fatalf("Tversion = %d %q", typ, body)
	}
	if typ, body := styxCall(t, nc, 104, uint32(0), uint32(0xffffffff), "glenda", ""); typ != rAttach {
		t.Fatalf("Tattach = %d %q", typ, body)
	}
	read := func(fid uint32, names ...string) string {
		t.Helper()
		fields := []any{uint32(0), fid, uint16(len(names))}
		for _, n := range names {
			fields = append(fields, n)
		}
		if typ, body := styxCall(t, nc, 110, fields...); typ != rWalk || int(binary.LittleEndian.Uint16(body)) != len(names) {
			t.Fatalf("Twalk %q = %d %q", names, typ, body)
		}
		if typ, body := styxCall(t, nc, 112, fid, uint8(0)); typ != rOpen {
			t.Fatalf("Topen %q = %d %q", names, typ, body)
		}
		typ, body := styxCall(t, nc, 116, fid, uint64(0), uint32(8000))
		if typ != rRead {
			t.Fatalf("Tread %q = %d %q", names, typ, body)
		}
		return string(body[4:])
	}
	if got := read(1, "lib", "ndb", "services"); !strings.Contains(got, "styx\t\t6666/tcp") {
		t.Errorf("/lib/ndb/services = %q", got)
	}
	if got := read(2, "tmp", "drop.dis"); got != "inert" {
		t.Errorf("dropped file = %q", got)
	}
	if typ, body := styxCall(t, nc, 118, uint32(2), uint64(0), uint32(1), uint8('x')); typ != rError || !strings.Contains(string(body), "not open in suitable mode") {
		t.Errorf("Twrite = %d %q", typ, body)
	}
	_ = nc.Close() //nolint:errcheck // ends the session

	var transcript string
	var sess *store.Session
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && transcript == ""; time.Sleep(20 * time.Millisecond) {
		sessions, err := st.ListSessions(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sessions {
			events, err := st.ListEvents(ctx, s.SID)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range events {
				if ev.Kind == "styx" {
					transcript, sess = ev.Output, s
				}
			}
		}
	}
	if sess == nil {
		t.Fatal("no Styx session recorded")
	}
	if sess.AuthMethod != "styx/glenda" || sess.ClientVersion != "9P2000" || sess.Env != "inferno" || sess.LoginCommand != "Tattach glenda" {
		t.Errorf("session = %+v", sess)
	}
	for _, want := range []string{"Topen tag 1 fid 1 mode 0 # /lib/ndb/services", "Topen tag 1 fid 2 mode 0 # /tmp/drop.dis", "Twrite tag 1 fid 2"} {
		if !strings.Contains(transcript, want) {
			t.Errorf("transcript lacks %q:\n%s", want, transcript)
		}
	}
}

// TestStyxDecoyClosedForOtherPersonas checks that the port acts closed when
// the active persona exports nothing.
func TestStyxDecoyClosedForOtherPersonas(t *testing.T) {
	ctx := t.Context()
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := holodeck.New(holodeck.Config{Env: persona})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startStyxDecoy(ctx, h, "", 0, ln)
	nc := dialStyx(t, ln.Addr().String())
	if _, err := nc.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("read = %v, want EOF", err)
	}
}
