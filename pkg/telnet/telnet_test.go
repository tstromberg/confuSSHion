package telnet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func mustClose(t *testing.T, c io.Closer) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("close: %v", err)
		}
	})
}

func TestNegotiateTTYPEAndNAWS(t *testing.T) {
	serverRaw, clientRaw := net.Pipe()
	mustClose(t, serverRaw)
	mustClose(t, clientRaw)

	srv := NewConn(serverRaw)

	done := make(chan error, 1)
	go func() {
		if err := srv.NegotiateInitial(); err != nil {
			done <- err
			return
		}
		line, err := srv.ReadLine(128, true)
		if err != nil {
			done <- err
			return
		}
		if line != "root" {
			done <- errors.New("unexpected line: " + line)
			return
		}
		done <- nil
	}()

	// Read server initial IAC offer.
	buf := make([]byte, 64)
	if err := clientRaw.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	n, err := clientRaw.Read(buf)
	if err != nil {
		t.Fatalf("read initial IAC: %v", err)
	}
	if !bytes.Contains(buf[:n], []byte{CmdIAC, CmdWILL, OptEcho}) ||
		!bytes.Contains(buf[:n], []byte{CmdIAC, CmdDO, OptTTYPE}) ||
		!bytes.Contains(buf[:n], []byte{CmdIAC, CmdDO, OptNAWS}) {
		t.Fatalf("missing expected initial IAC options: %x", buf[:n])
	}

	// Client accepts ECHO, announces TTYPE & NAWS, sends NAWS dimensions, plus an unknown option.
	clientMsg := []byte{
		CmdIAC, CmdDO, OptEcho,
		CmdIAC, CmdWILL, OptTTYPE,
		CmdIAC, CmdWILL, OptNAWS,
		CmdIAC, CmdSB, OptNAWS, 0, 132, 0, 43, CmdIAC, CmdSE,
		CmdIAC, CmdWILL, 99, // unknown option -> server should reply DONT 99
	}
	if _, err := clientRaw.Write(clientMsg); err != nil {
		t.Fatalf("write client negotiations: %v", err)
	}

	// Server should send SB TTYPE SEND and DONT 99.
	n, err = clientRaw.Read(buf)
	if err != nil {
		t.Fatalf("read server replies: %v", err)
	}
	if !bytes.Contains(buf[:n], []byte{CmdIAC, CmdSB, OptTTYPE, ttypeSEND, CmdIAC, CmdSE}) {
		t.Fatalf("expected TTYPE SEND, got %x", buf[:n])
	}
	if !bytes.Contains(buf[:n], []byte{CmdIAC, CmdDONT, 99}) {
		t.Fatalf("expected DONT 99, got %x", buf[:n])
	}

	// Client replies with TTYPE IS "XTERM-256COLOR" and types "roox\x7ft\r\0" (testing DEL and CR NUL).
	ttypeReply := append([]byte{CmdIAC, CmdSB, OptTTYPE, ttypeIS}, []byte("XTERM-256COLOR")...)
	ttypeReply = append(ttypeReply, CmdIAC, CmdSE)
	ttypeReply = append(ttypeReply, []byte("roox\x7ft\r\x00")...)
	if _, err := clientRaw.Write(ttypeReply); err != nil {
		t.Fatalf("write ttype + user: %v", err)
	}

	// Drain echoed bytes from server until done.
	echoBuf := make([]byte, 128)
	go func() {
		for {
			if _, rErr := clientRaw.Read(echoBuf); rErr != nil {
				return
			}
		}
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server ReadLine")
	}

	if !srv.ClientNegotiatedEcho() {
		t.Error("expected ClientNegotiatedEcho() = true")
	}
	if got := srv.TermType(); got != "xterm-256color" {
		t.Errorf("TermType() = %q, want %q", got, "xterm-256color")
	}
	w, h := srv.WindowSize()
	if w != 132 || h != 43 {
		t.Errorf("WindowSize() = (%d, %d), want (132, 43)", w, h)
	}
}

func TestWriteNVTNewlinesAndEscapeIAC(t *testing.T) {
	serverRaw, clientRaw := net.Pipe()
	mustClose(t, serverRaw)
	mustClose(t, clientRaw)

	srv := NewConn(serverRaw)
	errCh := make(chan error, 1)
	go func() {
		if _, err := srv.Write([]byte("line1\nline2\r\n")); err != nil {
			errCh <- err
			return
		}
		if _, err := srv.Write([]byte{'a', CmdIAC, 'b'}); err != nil {
			errCh <- err
			return
		}
		errCh <- serverRaw.Close()
	}()

	got, err := io.ReadAll(clientRaw)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("server write: %v", wErr)
	}
	want := []byte("line1\r\nline2\r\na\xff\xffb")
	if !bytes.Equal(got, want) {
		t.Errorf("wire output = %x (%q), want %x (%q)", got, got, want, want)
	}
}

func TestRawBotLineEndingsAndBounds(t *testing.T) {
	serverRaw, clientRaw := net.Pipe()
	mustClose(t, serverRaw)
	mustClose(t, clientRaw)

	srv := NewConn(serverRaw)

	errCh := make(chan error, 1)
	go func() {
		if _, err := clientRaw.Write([]byte("admin\r\nsecret\nnext\r\x00")); err != nil {
			errCh <- err
			return
		}
		if _, err := clientRaw.Write([]byte("0123456789abcdef\n")); err != nil {
			errCh <- err
			return
		}
		errCh <- clientRaw.Close()
	}()

	l1, err := srv.ReadLine(32, true)
	if err != nil || l1 != "admin" {
		t.Fatalf("line 1 = (%q, %v), want (%q, nil)", l1, err, "admin")
	}
	l2, err := srv.ReadLine(32, false)
	if err != nil || l2 != "secret" {
		t.Fatalf("line 2 = (%q, %v), want (%q, nil)", l2, err, "secret")
	}
	l3, err := srv.ReadLine(32, true)
	if err != nil || l3 != "next" {
		t.Fatalf("line 3 = (%q, %v), want (%q, nil)", l3, err, "next")
	}
	if _, err := srv.ReadLine(8, true); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("line 4 err = %v, want ErrLineTooLong", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("client write: %v", wErr)
	}
}
