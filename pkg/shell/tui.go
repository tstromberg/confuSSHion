package shell

import (
	"context"
	"io"
	"slices"
	"sync"

	"golang.org/x/term"
)

const (
	defaultTermCols = 80
	defaultTermRows = 24
)

// RawMux coordinates a single interactive io.ReadWriter between term.Terminal
// (direct cooked reads when idle) and an active full-screen TUI command (lazy
// 1-byte raw reads on demand). No background goroutine runs when no TUI is
// active, so nested shells (such as IBM i CALL QP2TERM) return cleanly to their
// parent reader without stealing bytes.
type RawMux struct {
	rw       io.ReadWriter
	resizeCh chan struct{}
	cond     *sync.Cond
	rawCh    chan byte     // non-nil while a TUI owns raw input; holds one byte
	rawAck   chan struct{} // closed on Release; signaled to request the next 1-byte read
	cooked   []byte        // typed while a program ran, for whoever reads next
	seen     int           // how much of cooked a Watch has gone through
	mu       sync.Mutex    // guards the above, from cond on, and the below
	reading  bool          // true while a 1-byte rawReadLoop goroutine is running
	eof      bool
}

// NewRawMux returns a RawMux for the terminal rw.
func NewRawMux(rw io.ReadWriter) *RawMux {
	m := &RawMux{
		rw:       rw,
		resizeCh: make(chan struct{}, 1),
	}
	m.cond = sync.NewCond(&m.mu)
	return m
}

// Read implements io.Reader for term.Terminal's cooked line-editing input.
func (m *RawMux) Read(p []byte) (int, error) {
	m.mu.Lock()
	for len(m.cooked) == 0 && m.reading && !m.eof {
		m.cond.Wait()
	}
	if len(m.cooked) > 0 {
		n := copy(p, m.cooked)
		m.cooked, m.seen = m.cooked[n:], max(m.seen-n, 0)
		m.mu.Unlock()
		return n, nil
	}
	if m.eof {
		m.mu.Unlock()
		return 0, io.EOF
	}
	m.mu.Unlock()
	return m.rw.Read(p)
}

// Write implements io.Writer for term.Terminal output.
func (m *RawMux) Write(p []byte) (int, error) { return m.rw.Write(p) }

func (m *RawMux) rawReadLoop(ch chan byte, ack chan struct{}) {
	var b [1]byte
	for {
		if _, ok := <-ack; !ok {
			m.mu.Lock()
			m.reading = false
			m.cond.Broadcast()
			m.mu.Unlock()
			return
		}
		n, err := m.rw.Read(b[:])
		for n == 0 && err == nil {
			n, err = m.rw.Read(b[:])
		}
		m.mu.Lock()
		if m.rawCh != nil {
			// Possibly another TUI's, acquired while this read was in flight.
			ch, ack = m.rawCh, m.rawAck
		}
		if err != nil {
			m.eof = true
			m.reading = false
			if m.rawCh != nil {
				close(ch)
				m.rawCh = nil
			}
			m.cond.Broadcast()
			m.mu.Unlock()
			return
		}
		if m.rawCh != nil && len(m.cooked) == 0 {
			select {
			case ch <- b[0]:
				m.mu.Unlock()
				continue
			default:
			}
		}
		// A finite TUI released while this single read was in flight, or has
		// not got to what was typed before: keep the byte for cooked mode or
		// for RequestNext, in that order.
		m.cooked = append(m.cooked, b[0])
		if m.rawCh != nil {
			m.mu.Unlock()
			continue
		}
		m.reading = false
		m.cond.Broadcast()
		m.mu.Unlock()
		return
	}
}

func (m *RawMux) notifyResize() {
	select {
	case m.resizeCh <- struct{}{}:
	default:
	}
}

// RawSession gives an interactive command (such as top, prstat, or topas)
// unbuffered single-keystroke input, raw ANSI output bypassing term.Terminal
// and command-transcript capture, and live window-resize notifications.
//
// After consuming a key from Keys that does not exit the TUI, callers must
// invoke RequestNext() to arm the next 1-byte read. Leaving RequestNext()
// uncalled on quit ensures the reader goroutine exits immediately without
// starting another Read on the underlying connection.
type RawSession struct {
	Keys   <-chan byte
	Resize <-chan struct{}

	sh       *Shell
	mux      *RawMux
	ch       chan byte
	ack      chan struct{}
	released bool
}

// RequestNext arms the next 1-byte raw read after the caller has processed a
// key from Keys and intends to stay in raw mode.
func (r *RawSession) RequestNext() {
	r.mux.mu.Lock()
	if !r.released && r.mux.rawCh == r.ch {
		r.mux.next(r.ch, r.ack)
	}
	r.mux.mu.Unlock()
}

// next hands the owner of ch a byte typed before, or has one read. The caller
// holds m.mu.
func (m *RawMux) next(ch chan byte, ack chan struct{}) {
	if len(m.cooked) > 0 {
		select {
		case ch <- m.cooked[0]:
			m.cooked, m.seen = m.cooked[1:], max(m.seen-1, 0)
		default: // there is one already
		}
		return
	}
	select {
	case ack <- struct{}{}:
	default:
	}
}

// Write sends raw bytes (such as ANSI escape sequences) directly to the client
// terminal, bypassing term.Terminal's LF->CRLF wrapper and command output capture.
func (r *RawSession) Write(p []byte) (int, error) { return r.mux.rw.Write(p) }

// WriteString writes s directly to the client terminal.
func (r *RawSession) WriteString(s string) (int, error) { return io.WriteString(r.mux.rw, s) }

// Size returns the current terminal width and height in cells.
func (r *RawSession) Size() (cols, rows int) { return r.sh.WindowSize() }

// Release returns terminal input routing back to the interactive shell.
func (r *RawSession) Release() {
	if r.released {
		return
	}
	r.released = true
	r.mux.mu.Lock()
	if r.mux.rawCh == r.ch {
		select {
		case b, ok := <-r.ch:
			if ok {
				r.mux.cooked = append([]byte{b}, r.mux.cooked...)
			}
		default:
		}
		r.mux.rawCh = nil
	}
	close(r.ack)
	r.mux.cond.Broadcast()
	r.mux.mu.Unlock()
}

// AcquireRawTTY switches an interactive TTY session into raw single-keystroke
// mode for the duration of a foreground command. Returns (nil, false) when
// stdout is redirected/piped or the shell is not attached to a raw TTY.
func (p *Proc) AcquireRawTTY() (*RawSession, bool) {
	if p.Sh == nil || !p.Terminal() {
		return nil, false
	}
	m := p.Sh.rawMux
	if m == nil {
		return nil, false
	}
	raw := m.acquire()
	if raw == nil {
		return nil, false
	}
	raw.sh = p.Sh
	return raw, true
}

// acquire switches to raw mode. It returns nil if the input has ended or is
// in use.
func (m *RawMux) acquire() *RawSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.eof || m.rawCh != nil {
		return nil
	}
	ch := make(chan byte, 1)
	ack := make(chan struct{}, 1)
	m.rawCh, m.rawAck = ch, ack
	switch {
	case !m.reading:
		m.next(ch, ack)
		m.reading = true
		go m.rawReadLoop(ch, ack)
	case len(m.cooked) > 0:
		m.next(ch, ack)
	default: // the read still in flight is for this session
	}
	return &RawSession{
		Keys:   ch,
		Resize: m.resizeCh,
		mux:    m,
		ch:     ch,
		ack:    ack,
	}
}

// Watch returns a context that ends when the user types Ctrl-C, and a function
// that stops watching and reports whether that happened. key is called for
// everything typed, which is left for the next Read unless key takes it.
// Ctrl-C drops what was typed before.
func (m *RawMux) Watch(ctx context.Context, key func(b byte) (taken bool)) (watched context.Context, stop func() bool) {
	m.mu.Lock()
	typed := slices.Clone(m.cooked[:m.seen])
	m.cooked, m.seen = m.cooked[m.seen:], 0
	m.mu.Unlock()
	// What came between two Watches goes to key now.
	giveBack := func() {
		m.mu.Lock()
		m.cooked, m.seen = append(typed, m.cooked...), len(typed)
		m.mu.Unlock()
	}
	raw := m.acquire()
	if raw == nil {
		giveBack()
		return ctx, func() bool { return false }
	}
	ctx, cancel := context.WithCancel(ctx)
	hit := false
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case b, ok := <-raw.Keys:
				if !ok { // no more input, though the client may still listen
					return
				}
				taken := key(b)
				if b == 0x03 {
					hit, typed = true, nil
					cancel()
					return
				}
				if !taken {
					typed = append(typed, b)
				}
				raw.RequestNext()
			}
		}
	}()
	return ctx, func() bool {
		close(quit)
		<-done
		cancel()
		raw.Release()
		giveBack()
		return hit
	}
}

// RecordOutput appends plain-text output to the session's command transcript
// capture buffer without writing to the live terminal. Full-screen TUI
// commands call this once with a clean snapshot so session logs remain
// readable instead of filling with ANSI redraw sequences.
func (p *Proc) RecordOutput(s string) {
	if p.Sh == nil || p.Sh.capOut == nil || s == "" {
		return
	}
	_, _ = io.WriteString(p.Sh.capOut, s) //nolint:errcheck // best-effort transcript capture
}

type winSize struct {
	mu   sync.Mutex
	cols int
	rows int
}

// Resize updates the shell's tracked terminal dimensions and notifies any
// active interactive TUI and term.Terminal instance.
func (s *Shell) Resize(cols, rows int) {
	if s.win == nil {
		s.win = &winSize{}
	}
	s.win.mu.Lock()
	if cols > 0 {
		s.win.cols = cols
		s.Cols = cols
	}
	if rows > 0 {
		s.win.rows = rows
		s.Rows = rows
	}
	curCols, curRows := s.win.cols, s.win.rows
	tt := s.TTY
	mux := s.rawMux
	s.win.mu.Unlock()

	if termTT, ok := tt.(*term.Terminal); ok && curCols > 0 && curRows > 0 {
		_ = termTT.SetSize(curCols, curRows) //nolint:errcheck // best-effort resize
	}
	if mux != nil {
		mux.notifyResize()
	}
}

// WindowSize returns the active terminal dimensions, falling back to 80x24.
func (s *Shell) WindowSize() (cols, rows int) {
	if s.win != nil {
		s.win.mu.Lock()
		cols, rows = s.win.cols, s.win.rows
		s.win.mu.Unlock()
	}
	if cols <= 0 {
		cols = s.Cols
	}
	if rows <= 0 {
		rows = s.Rows
	}
	if cols <= 0 {
		cols = defaultTermCols
	}
	if rows <= 0 {
		rows = defaultTermRows
	}
	return cols, rows
}
