package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// pgConn is a minimal PostgreSQL frontend.
type pgConn struct {
	t  *testing.T
	nc net.Conn
	r  *bufio.Reader
}

func (c *pgConn) send(typ byte, body string) {
	c.t.Helper()
	b := binary.BigEndian.AppendUint32([]byte{typ}, uint32(len(body)+4))
	if _, err := c.nc.Write(append(b, body...)); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// reply reads messages through ReadyForQuery (or an error, when login
// fails), returning the DataRow values and error messages.
func (c *pgConn) reply() (values, errs []string) {
	c.t.Helper()
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
			return values, append(errs, "read: "+err.Error())
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[1:])-4)
		if _, err := io.ReadFull(c.r, body); err != nil {
			c.t.Fatalf("read: %v", err)
		}
		switch hdr[0] {
		case 'D':
			if n := binary.BigEndian.Uint16(body); n > 0 && len(body) >= 6 {
				if l := int32(binary.BigEndian.Uint32(body[2:])); l >= 0 {
					values = append(values, string(body[6:6+l]))
				}
			}
		case 'E':
			for f := range strings.SplitSeq(string(body), "\x00") {
				if strings.HasPrefix(f, "M") {
					errs = append(errs, f[1:])
				}
			}
			if strings.Contains(string(body), "SFATAL") {
				return values, errs
			}
		case 'Z':
			return values, errs
		default:
		}
	}
}

func dialPG(t *testing.T, addr, password string) (c *pgConn, errs []string) {
	t.Helper()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })                     //nolint:errcheck // test cleanup
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // a test bound
	c = &pgConn{t: t, nc: nc, r: bufio.NewReader(nc)}
	body := binary.BigEndian.AppendUint32(nil, 3<<16)
	body = append(body, "user\x00postgres\x00database\x00postgres\x00application_name\x00pgx\x00\x00"...)
	if _, err := nc.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)); err != nil {
		t.Fatal(err)
	}
	var hdr [9]byte // AuthenticationCleartextPassword
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil || hdr[0] != 'R' || binary.BigEndian.Uint32(hdr[5:]) != 3 {
		t.Fatalf("auth request = %v, %v", hdr, err)
	}
	c.send('p', password+"\x00")
	_, errs = c.reply()
	return c, errs
}

// TestPGDecoy runs PGMiner's steps against the Ubuntu persona's server:
// commands run in the visitor's overlay as postgres, dropped files land in
// it, and logins and statements are recorded.
func TestPGDecoy(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{Hostname: "ml-node-01"})
	if err != nil {
		t.Fatal(err)
	}
	h := holodeck.New(holodeck.Config{Store: st, Env: persona, AuthBehavior: holodeck.AuthSecond})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startPGDecoy(ctx, h, "", 0, ln, nil)
	addr := ln.Addr().String()

	// PostgreSQL accepts the first login even when SSH uses AuthSecond, then pins the IP to that credential.
	c, errs := dialPG(t, addr, "postgres")
	if len(errs) > 0 {
		t.Fatalf("first login errors = %q", errs)
	}
	if _, wrongErrs := dialPG(t, addr, "wrongpw"); len(wrongErrs) == 0 || wrongErrs[0] != `password authentication failed for user "postgres"` {
		t.Fatalf("pinned wrong-password errors = %q, want a refusal", wrongErrs)
	}
	for _, q := range []string{"DROP TABLE IF EXISTS abroxu", "CREATE TABLE abroxu(cmd_output text)", "COPY abroxu FROM PROGRAM 'id'"} {
		c.send('Q', q+"\x00")
		if _, errs := c.reply(); len(errs) > 0 {
			t.Fatalf("%s: %q", q, errs)
		}
	}
	c.send('Q', "SELECT cmd_output FROM abroxu\x00")
	if values, errs := c.reply(); len(values) != 1 || !strings.Contains(values[0], "uid=114(postgres)") {
		t.Errorf("command output = %q %q", values, errs)
	}
	c.send('Q', "SELECT lo_export(lo_from_bytea(0, 'touch /tmp/.x'), '/tmp/.pg_drop')\x00")
	if values, errs := c.reply(); len(values) != 1 || values[0] != "1" {
		t.Errorf("lo_export = %q %q", values, errs)
	}
	if data, err := h.ReadOverlayFile(ctx, "127.0.0.1:1", "root", "/tmp/.pg_drop"); err != nil || string(data) != "touch /tmp/.x" {
		t.Errorf("dropped file = %q, %v", data, err)
	}
	c.send('X', "")
	_ = c.nc.Close() //nolint:errcheck // done

	var attempts []store.AuthAttempt
	var sessions []*store.Session
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if attempts, err = st.ListAuthAttemptsAfter(ctx, 0, 10); err != nil {
			t.Fatal(err)
		}
		if sessions, err = st.ListSessions(ctx, 10); err != nil {
			t.Fatal(err)
		}
		if len(sessions) >= 2 { // the COPY command and the transcript
			break
		}
	}
	if len(attempts) != 2 || attempts[0].Method != "pgsql/password" || !attempts[0].Accepted || attempts[0].Secret != "postgres" || attempts[1].Accepted {
		t.Errorf("auth attempts = %+v", attempts)
	}
	var transcript string
	var sqlSession *store.Session
	for _, s := range sessions {
		events, err := st.ListEvents(ctx, s.SID)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.Kind == "sql" && strings.Contains(ev.Output, "-- COPY 1") {
				transcript = ev.Output
				sqlSession = s
			}
		}
	}
	if !strings.Contains(transcript, "COPY abroxu FROM PROGRAM 'id';") || !strings.Contains(transcript, "-- SELECT 1") {
		t.Errorf("no SQL transcript among %d sessions; last = %q", len(sessions), transcript)
	}
	if sqlSession == nil || sqlSession.Password != "postgres" || sqlSession.RXBytes <= 0 || sqlSession.TXBytes <= 0 {
		t.Errorf("sql session metadata = %+v, want password=postgres and non-zero rx/tx bytes", sqlSession)
	}
}

func dialPGAs(t *testing.T, addr, user, database, password string) (c *pgConn, errs []string) {
	t.Helper()
	nc, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })                     //nolint:errcheck // test cleanup
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // a test bound
	c = &pgConn{t: t, nc: nc, r: bufio.NewReader(nc)}
	body := binary.BigEndian.AppendUint32(nil, 3<<16)
	body = append(body, "user\x00"+user+"\x00database\x00"+database+"\x00application_name\x00psql\x00\x00"...)
	if _, err := nc.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)); err != nil {
		t.Fatal(err)
	}
	var hdr [9]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil || hdr[0] != 'R' || binary.BigEndian.Uint32(hdr[5:]) != 3 {
		t.Fatalf("auth request = %v, %v", hdr, err)
	}
	c.send('p', password+"\x00")
	_, errs = c.reply()
	return c, errs
}

// TestPGDecoyRolePasswordAndDatabase checks end-to-end persistence through
// holodeck when a bot creates a backdoor role, rotates postgres's password,
// and creates a new database to reconnect to.
func TestPGDecoyRolePasswordAndDatabase(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{Hostname: "ml-node-01"})
	if err != nil {
		t.Fatal(err)
	}
	h := holodeck.New(holodeck.Config{Store: st, Env: persona, AuthBehavior: holodeck.AuthSecond})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startPGDecoy(ctx, h, "", 0, ln, nil)
	addr := ln.Addr().String()

	c, errs := dialPGAs(t, addr, "postgres", "postgres", "initialpw")
	if len(errs) > 0 {
		t.Fatalf("initial login errors = %q", errs)
	}
	for _, q := range []string{
		`CREATE ROLE "postgres " WITH SUPERUSER LOGIN PASSWORD 'backdoorpw'`,
		`ALTER USER postgres WITH PASSWORD 'rotatedpw'`,
		`CREATE DATABASE readme_to_recover TEMPLATE template0`,
	} {
		c.send('Q', q+"\x00")
		if _, errs := c.reply(); len(errs) > 0 {
			t.Fatalf("%s: %q", q, errs)
		}
	}
	c.send('X', "")
	_ = c.nc.Close() //nolint:errcheck // done

	if _, errs := dialPGAs(t, addr, "postgres", "postgres", "initialpw"); len(errs) == 0 {
		t.Fatal("old postgres password still accepted after ALTER USER")
	}
	if cNew, errs := dialPGAs(t, addr, "postgres", "postgres", "rotatedpw"); len(errs) > 0 {
		t.Fatalf("rotated postgres password rejected: %q", errs)
	} else {
		cNew.send('X', "")
	}
	cBackdoor, errs := dialPGAs(t, addr, "postgres ", "readme_to_recover", "backdoorpw")
	if len(errs) > 0 {
		t.Fatalf("backdoor role login to created DB rejected: %q", errs)
	}
	cBackdoor.send('Q', "SELECT current_user, current_database()\x00")
	if vals, errs := cBackdoor.reply(); len(errs) > 0 || len(vals) == 0 || vals[0] != "postgres " {
		t.Errorf("backdoor query = %q errs=%q", vals, errs)
	}
	cBackdoor.send('X', "")
	_ = cBackdoor.nc.Close() //nolint:errcheck // done
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if sessions, err := st.ListSessions(ctx, 10); err == nil && len(sessions) >= 2 {
			break
		}
	}
}
