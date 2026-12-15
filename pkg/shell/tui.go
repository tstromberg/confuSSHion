package shell

import (
	"io"
	"sync"

	"golang.org/x/term"
)

const (
	defaultTermCols = 80
	defaultTermRows = 24
)

// rawMux coordinates a single interactive io.ReadWriter between term.Terminal
// (direct cooked reads when idle) and an active full-screen TUI command (lazy
// 1-byte raw reads on demand). No background goroutine runs when no TUI is
// active, so nested shells (such as IBM i CALL QP2TERM) return cleanly to their
// parent reader without stealing bytes.
type rawMux struct {
	rw       io.ReadWriter
	resizeCh chan struct{}

	mu      sync.Mutex
	cond    *sync.Cond
	cooked  []byte        // at most 1 byte saved if a finite TUI exited mid-read
	rawCh   chan byte     // non-nil while a TUI owns raw input
	rawAck  chan struct{} // closed on Release; signaled to request the next 1-byte read
	reading bool          // true while a 1-byte rawReadLoop goroutine is running
	eof     bool
}

func newRawMux(rw io.ReadWriter) *rawMux {
	m := &rawMux{
		rw:       rw,
		resizeCh: make(chan struct{}, 1),
	}
	m.cond = sync.NewCond(&m.mu)
	return m
}

// Read implements io.Reader for term.Terminal's cooked line-editing input.
func (m *rawMux) Read(p []byte) (int, error) {
	m.mu.Lock()
	for len(m.cooked) == 0 && m.reading && !m.eof {
		m.cond.Wait()
	}
	if len(m.cooked) > 0 {
		n := copy(p, m.cooked)
		m.cooked = m.cooked[n:]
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
func (m *rawMux) Write(p []byte) (int, error) { return m.rw.Write(p) }

func (m *rawMux) rawReadLoop(ch chan byte, ack chan struct{}) {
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
		m.mu.Lock()
		if err != nil {
			m.eof = true
			m.reading = false
			if m.rawCh == ch {
				close(ch)
				m.rawCh = nil
			}
			m.cond.Broadcast()
			m.mu.Unlock()
			return
		}
		if n > 0 {
			if m.rawCh == ch {
				ch <- b[0]
				m.mu.Unlock()
				continue
			}
			// A finite TUI released while this single read was in flight:
			// hand the byte back to cooked mode and exit the goroutine.
			m.cooked = append(m.cooked, b[0])
			m.reading = false
			m.cond.Broadcast()
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

func (m *rawMux) notifyResize() {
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
	mux      *rawMux
	ch       chan byte
	ack      chan struct{}
	released bool
}

// RequestNext arms the next 1-byte raw read after the caller has processed a
// key from Keys and intends to stay in raw mode.
func (r *RawSession) RequestNext() {
	r.mux.mu.Lock()
	if !r.released && r.mux.rawCh == r.ch {
		select {
		case r.ack <- struct{}{}:
		default:
		}
	}
	r.mux.mu.Unlock()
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
				r.mux.cooked = append(r.mux.cooked, b)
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
	if !p.Terminal() || p.Sh == nil || p.Sh.rawMux == nil {
		return nil, false
	}
	m := p.Sh.rawMux
	m.mu.Lock()
	if m.eof || m.rawCh != nil || m.reading {
		m.mu.Unlock()
		return nil, false
	}
	ch := make(chan byte, 1)
	ack := make(chan struct{}, 1)
	m.rawCh = ch
	m.rawAck = ack
	if len(m.cooked) > 0 {
		b := m.cooked[0]
		m.cooked = m.cooked[1:]
		ch <- b
	} else {
		ack <- struct{}{}
	}
	m.reading = true
	go m.rawReadLoop(ch, ack)
	m.mu.Unlock()
	return &RawSession{
		Keys:   ch,
		Resize: m.resizeCh,
		sh:     p.Sh,
		mux:    m,
		ch:     ch,
		ack:    ack,
	}, true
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
