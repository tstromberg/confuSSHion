package redis

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Replication limits.
const (
	replWindow   = time.Minute      // how long a replica keeps trying to reach its master
	replRetry    = time.Second      // between connection attempts, as Redis's replication cron
	replIdle     = 20 * time.Second // how long a silent master is waited on during the handshake
	replTransfer = time.Minute      // the longest a payload transfer may take
)

// errUnreachable reports a master the replica could not connect to.
var errUnreachable = errors.New("unreachable")

// follow makes st a replica of master, as REPLICAOF does: in the background,
// it connects, retrying each second while the master is unreachable, runs
// the replica's side of the handshake, and writes the payload the master
// sends where dir and dbfilename point, as a full resynchronization does. A
// later REPLICAOF cancels it. The caller holds the instance lock.
func (c *conn) follow(ctx context.Context, st *client, master string) {
	if st.cancel != nil {
		st.cancel()
	}
	st.gen++
	st.master, st.linkUp = master, false
	ctx, cancel := context.WithTimeout(ctx, replWindow+replTransfer)
	st.cancel = cancel
	gen, auth := st.gen, st.config["masterauth"]
	c.wg.Go(func() {
		defer cancel()
		c.replicate(ctx, st, gen, master, auth)
	})
}

// unfollow ends st's replication, as REPLICAOF NO ONE does. The caller
// holds the instance lock.
func (*conn) unfollow(st *client) {
	if st.cancel != nil {
		st.cancel()
	}
	st.gen++
	st.master, st.linkUp, st.cancel = "", false, nil
}

// replicate syncs st from master and records the outcome.
func (c *conn) replicate(ctx context.Context, st *client, gen int, master, auth string) {
	url := "redis://" + master
	deadline := time.Now().Add(replWindow)
	attempts := 0
	var data []byte
	var err error
	for {
		attempts++
		data, err = c.fullSync(ctx, master, auth)
		if !errors.Is(err, errUnreachable) || errors.Is(err, ErrNoRoute) || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(replRetry):
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		c.b.Upstream(url, fmt.Sprintf("sync failed after %d attempt(s): %v", attempts, err))
		return
	}

	c.i.mu.Lock()
	if st.gen != gen {
		c.i.mu.Unlock()
		c.b.Upstream(url, fmt.Sprintf("received %d bytes after the replica moved on; discarded", len(data)))
		return
	}
	p := c.i.abs(st.config["dir"], st.config["dbfilename"])
	c.i.mu.Unlock()

	// The replica keeps the payload whatever it holds: when it fails to load
	// as an RDB file, the file stays, which is what rogue masters rely on.
	if err := c.b.WriteFile(p, data, url); err != nil {
		c.b.Upstream(url, fmt.Sprintf("received %d bytes; writing %s failed: %v", len(data), p, err))
		return
	}
	c.i.mu.Lock()
	if st.gen == gen {
		// Loading the master's data empties the keyspace first.
		clear(st.keys)
		st.size, st.changes, st.linkUp, st.saved = 0, 0, true, time.Now()
	}
	c.i.mu.Unlock()
	c.b.Upstream(url, fmt.Sprintf("received %d bytes into %s", len(data), p))
	c.runCron(p, []string{string(data)})
}

// fullSync runs the replica's side of the handshake with master and returns
// the payload of the full resynchronization it asks for.
func (c *conn) fullSync(ctx context.Context, master, auth string) ([]byte, error) {
	nc, err := c.b.Dial(ctx, master)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	defer nc.Close()                                          //nolint:errcheck // best-effort close
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() }) //nolint:errcheck // closing ends a blocked read
	defer stop()

	r := bufio.NewReader(nc)
	send := func(args ...string) (string, error) {
		_ = nc.SetDeadline(time.Now().Add(replIdle)) //nolint:errcheck // a failed deadline ends in an I/O error
		var b strings.Builder
		b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")
		for _, a := range args {
			b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
		}
		if _, err := io.WriteString(nc, b.String()); err != nil {
			return "", err
		}
		return replyLine(r)
	}

	rep, err := send("PING")
	if err != nil {
		return nil, fmt.Errorf("PING: %w", err)
	}
	if auth != "" {
		if rep, err = send("AUTH", auth); err != nil {
			return nil, fmt.Errorf("AUTH: %w", err)
		}
		if strings.HasPrefix(rep, "-") {
			return nil, fmt.Errorf("AUTH: master replied %q", rep)
		}
	} else if strings.HasPrefix(rep, "-NOAUTH") || strings.HasPrefix(rep, "-NOPERM") {
		return nil, fmt.Errorf("PING: master replied %q", rep)
	}
	// Errors to REPLCONF are ignored, as Redis ignores them.
	if c.i.atLeast(2, 8) {
		if _, err := send("REPLCONF", "listening-port", strconv.Itoa(Port)); err != nil {
			return nil, fmt.Errorf("REPLCONF: %w", err)
		}
	}
	if c.i.atLeast(4, 0) {
		if _, err := send("REPLCONF", "capa", "eof", "capa", "psync2"); err != nil {
			return nil, fmt.Errorf("REPLCONF: %w", err)
		}
	}

	if c.i.atLeast(2, 8) {
		rep, err := send("PSYNC", "?", "-1")
		switch {
		case err != nil:
			return nil, fmt.Errorf("PSYNC: %w", err)
		case strings.HasPrefix(rep, "+CONTINUE"):
			return nil, errors.New("master continued a partial resync; nothing to receive")
		case strings.HasPrefix(rep, "+FULLRESYNC"):
			return readPayload(nc, r)
		case !strings.HasPrefix(rep, "-ERR"):
			return nil, fmt.Errorf("PSYNC: master replied %q", rep)
		}
		// A master without PSYNC gets SYNC, as Redis falls back to it.
	}
	_ = nc.SetDeadline(time.Now().Add(replIdle)) //nolint:errcheck // a failed deadline ends in an I/O error
	if _, err := io.WriteString(nc, "SYNC\r\n"); err != nil {
		return nil, fmt.Errorf("SYNC: %w", err)
	}
	return readPayload(nc, r)
}

// replyLine reads one reply line, clipped for the record.
func replyLine(r *bufio.Reader) (string, error) {
	line, err := readLine(r, maxInline)
	if err != nil {
		return "", err
	}
	return line[:min(len(line), 256)], nil
}

// readPayload reads the bulk payload of a full resynchronization: a length
// header, or the EOF marker a diskless master sends, then the data. Bare
// newlines before it are the keepalives a master sends while it prepares.
func readPayload(nc net.Conn, r *bufio.Reader) ([]byte, error) {
	var hdr string
	for hdr == "" {
		_ = nc.SetDeadline(time.Now().Add(replIdle)) //nolint:errcheck // a failed deadline ends in an I/O error
		line, err := readLine(r, 128)
		if err != nil {
			return nil, fmt.Errorf("payload header: %w", err)
		}
		hdr = line
	}
	_ = nc.SetDeadline(time.Now().Add(replTransfer)) //nolint:errcheck // a failed deadline ends in an I/O error
	if !strings.HasPrefix(hdr, "$") {
		return nil, fmt.Errorf("payload header %q", hdr[:min(len(hdr), 64)])
	}
	if mark, ok := strings.CutPrefix(hdr, "$EOF:"); ok {
		if len(mark) != 40 {
			return nil, fmt.Errorf("payload EOF marker of %d bytes", len(mark))
		}
		return readUntilMark(r, []byte(mark))
	}
	n, err := strconv.Atoi(hdr[1:])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("payload header %q", hdr[:min(len(hdr), 64)])
	}
	if n > maxWrittenSize {
		return nil, fmt.Errorf("payload of %d bytes is over the %d byte limit", n, maxWrittenSize)
	}
	data := make([]byte, n)
	if got, err := io.ReadFull(r, data); err != nil {
		return nil, fmt.Errorf("payload: %w after %d of %d bytes", err, got, n)
	}
	return data, nil
}

// readUntilMark reads data up to the marker that ends it.
func readUntilMark(r *bufio.Reader, mark []byte) ([]byte, error) {
	var data []byte
	chunk := make([]byte, 32<<10)
	for !bytes.HasSuffix(data, mark) {
		if len(data) > maxWrittenSize+len(mark) {
			return nil, fmt.Errorf("payload is over the %d byte limit", maxWrittenSize)
		}
		n, err := r.Read(chunk)
		data = append(data, chunk[:n]...)
		if err != nil && !bytes.HasSuffix(data, mark) {
			return nil, fmt.Errorf("payload: %w after %d bytes", err, len(data))
		}
	}
	return data[:len(data)-len(mark)], nil
}
