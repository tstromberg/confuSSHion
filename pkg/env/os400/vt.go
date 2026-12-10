package os400

import (
	"fmt"
	"io"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// The IBM i Telnet server maps each 5250 display to a VT100 screen of 24
// rows of 80 columns for clients that do not run a 5250 emulator: fields at
// fixed positions, the message line at the bottom, function keys as escape
// sequences.
const (
	screenRows = 24
	msgRow     = 24
)

// key is what a keystroke means to a display.
type key int

const (
	keyNone key = iota
	keyChar
	keyEnter
	keyTab
	keyBackspace
	keyF3
	keyF12
)

// vt drives a Telnet client as a VT100 display. It reads one byte at a time,
// so that nothing typed ahead is held back from a shell started later on
// the same terminal.
type vt struct {
	t      env.TelnetTerminal
	in     [1]byte
	lastCR bool // the last byte was CR, so a following LF or NUL is part of it
}

// newVT returns a display on t. afterCR says the previous reader on t
// stopped at a CR, whose LF may still be in flight.
func newVT(t env.TelnetTerminal) *vt {
	return &vt{t: t}
}

func at(row, col int) string {
	return fmt.Sprintf("\x1b[%d;%dH", row, col)
}

// screen is a display being composed.
type screen struct{ b strings.Builder }

func newScreen() *screen {
	s := &screen{}
	s.b.WriteString("\x1b[0m\x1b[H\x1b[2J")
	return s
}

func (s *screen) text(row, col int, text string) {
	s.b.WriteString(at(row, col))
	s.b.WriteString(text)
}

// input draws an input field: underlined, as IBM i shows them in VT mode.
func (s *screen) input(f *inField) {
	s.b.WriteString(at(f.row, f.col) + "\x1b[4m" + strings.Repeat(" ", f.width) + "\x1b[0m")
}

func (v *vt) show(s *screen) error {
	_, err := io.WriteString(v.t, s.b.String())
	return err
}

func (v *vt) write(s string) error {
	_, err := io.WriteString(v.t, s)
	return err
}

func (v *vt) readByte() (byte, error) {
	for {
		n, err := v.t.Read(v.in[:])
		if n == 1 {
			return v.in[0], nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// readKey returns the next keystroke. Enter is CR, CR LF, CR NUL, or a bare
// LF; F3 and F12 come as VT220 sequences, VT100 PF keys, or IBM's ESC digit
// mapping (ESC 3 is F3).
func (v *vt) readKey() (key, byte, error) {
	for {
		b, err := v.readByte()
		if err != nil {
			return keyNone, 0, err
		}
		cr := v.lastCR
		v.lastCR = b == '\r'
		switch {
		case cr && (b == '\n' || b == 0):
			continue
		case b == '\r' || b == '\n':
			return keyEnter, 0, nil
		case b == '\t':
			return keyTab, 0, nil
		case b == 0x7f || b == 0x08:
			return keyBackspace, 0, nil
		case b == 0x1b:
			k, err := v.escape()
			return k, 0, err
		case b >= 0x20 && b < 0x7f:
			return keyChar, b, nil
		default:
		}
	}
}

// escape reads the rest of an escape sequence.
func (v *vt) escape() (key, error) {
	b, err := v.readByte()
	if err != nil {
		return keyNone, err
	}
	switch b {
	case '3':
		return keyF3, nil
	case '[', 'O':
		seq := []byte{b}
		for len(seq) < 8 {
			c, err := v.readByte()
			if err != nil {
				return keyNone, err
			}
			seq = append(seq, c)
			if c >= 0x40 && c <= 0x7e && len(seq) > 1 {
				break
			}
		}
		switch string(seq) {
		case "OR", "[13~", "[R":
			return keyF3, nil
		case "[24~":
			return keyF12, nil
		default:
			return keyNone, nil
		}
	default:
		return keyNone, nil
	}
}

// inField is an input field on a display.
type inField struct {
	val        []byte
	row, col   int
	width, max int
	secret     bool // not displayed, as passwords
	upper      bool // names: IBM i folds them to upper case
}

func (f *inField) String() string { return string(f.val) }

// edit takes keystrokes into fields, starting in fields[*cur], until a key
// that submits or leaves the display. Tab moves to the next field.
func (v *vt) edit(fields []*inField, cur *int) (key, error) {
	place := func() error {
		f := fields[*cur]
		return v.write(at(f.row, f.col+min(len(f.val), f.width-1)))
	}
	if err := place(); err != nil {
		return keyNone, err
	}
	for {
		k, b, err := v.readKey()
		if err != nil {
			return keyNone, err
		}
		f := fields[*cur]
		switch k {
		case keyChar:
			if len(f.val) >= f.max {
				continue
			}
			if f.upper && b >= 'a' && b <= 'z' {
				b -= 'a' - 'A'
			}
			f.val = append(f.val, b)
			if !f.secret && len(f.val) <= f.width {
				err = v.write(string(b))
			}
		case keyBackspace:
			if len(f.val) == 0 {
				continue
			}
			f.val = f.val[:len(f.val)-1]
			if !f.secret && len(f.val) < f.width {
				err = v.write("\b\x1b[4m \x1b[0m\b")
			}
		case keyTab:
			*cur = (*cur + 1) % len(fields)
			err = place()
		case keyNone:
		default:
			return k, nil
		}
		if err != nil {
			return keyNone, err
		}
	}
}

// pager shows lines a page at a time between a fixed heading and footer,
// as IBM i displays list output: Enter pages forward and leaves after the
// last page, F3 or F12 leave at once.
func (v *vt) pager(heading, lines, footer []string) error {
	per := screenRows - 4 - len(heading)
	for start := 0; ; start += per {
		s := newScreen()
		for i, h := range heading {
			s.text(1+i, 1, h)
		}
		end := min(start+per, len(lines))
		for i, l := range lines[start:end] {
			s.text(1+len(heading)+i, 1, l)
		}
		more := "Bottom"
		if end < len(lines) {
			more = "More..."
		}
		s.text(screenRows-3, 80-len(more), more)
		for i, f := range footer {
			s.text(screenRows-2+i, 1, f)
		}
		if err := v.show(s); err != nil {
			return err
		}
		for {
			k, _, err := v.readKey()
			if err != nil {
				return err
			}
			if k == keyF3 || k == keyF12 || k == keyEnter && end >= len(lines) {
				return nil
			}
			if k == keyEnter {
				break
			}
		}
	}
}
