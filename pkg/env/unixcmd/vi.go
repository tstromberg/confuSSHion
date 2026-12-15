package unixcmd

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// ViFlavor selects OS-authentic messages and version output for vi(1)/vim(1).
type ViFlavor int

const (
	// ViVim matches Vim 9.x on Linux distros, macOS, and Haiku.
	ViVim ViFlavor = iota
	// ViBSD matches nvi on FreeBSD, DragonFly BSD, OpenBSD, and NetBSD.
	ViBSD
	// ViClassic matches SVR4/POSIX vi on Solaris, AIX, UnixWare, IRIX, ULTRIX, UNICOS, z/OS, and PASE.
	ViClassic
	// ViBusyBox matches BusyBox vi on OpenWrt and Wolfi.
	ViBusyBox
)

type viMode int

const (
	viNormal viMode = iota
	viInsert
	viCommand
	viSearch
)

type viKeyKind int

const (
	viKeyRune viKeyKind = iota
	viKeyEsc
	viKeyEnter
	viKeyBackspace
	viKeyDelete
	viKeyTab
	viKeyUp
	viKeyDown
	viKeyLeft
	viKeyRight
	viKeyHome
	viKeyEnd
	viKeyPageUp
	viKeyPageDown
	viKeyCtrlC
	viKeyCtrlD
	viKeyCtrlF
	viKeyCtrlB
	viKeyCtrlG
	viKeyCtrlL
	viKeyCtrlU
)

type viKey struct {
	kind viKeyKind
	r    rune
}

type viSnapshot struct {
	lines []string
	row   int
	col   int
}

type viEditor struct {
	proc         *shell.Proc
	raw          *shell.RawSession
	lines        []string
	yank         []string
	undo         []viSnapshot
	filename     string
	status       string
	lastSavedMsg string
	searchPat    string
	cmdBuf       []rune
	pendingBytes []byte
	flavor       ViFlavor
	mode         viMode
	fileMode     fs.FileMode
	row          int
	col          int
	topLine      int
	leftCol      int
	count        int
	pendingOp    byte // 'g', 'd', 'y', 'c', 'r', 'Z'
	dirty        bool
	readOnly     bool
	isDir        bool
	showNumbers  bool
	statusErr    bool
	quit         bool
}

// Vi returns a VFS-backed interactive vi(1)/vim(1)/view(1) command handler.
func Vi(flavor ViFlavor) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		return runVi(ctx, p, flavor)
	}
}

func runVi(ctx context.Context, p *shell.Proc, flavor ViFlavor) int {
	readOnly := len(p.Args) > 0 && path.Base(p.Args[0]) == "view"
	filename := ""
	startLine := 0
	jumpEnd := false
	endOpts := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && arg == "--version" && flavor == ViVim {
			p.Printf("VIM - Vi IMproved 9.1 (2024 Jan 02)\nIncluded patches: 1-496\nCompiled by distribution\n")
			return 0
		}
		if !endOpts && strings.HasPrefix(arg, "+") {
			rest := arg[1:]
			if rest == "" || rest == "$" {
				jumpEnd = true
			} else if n, err := strconv.Atoi(rest); err == nil && n > 0 {
				startLine = n
			}
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if (arg == "-c" || arg == "-t" || arg == "-u") && i+1 < len(p.Args) {
				i++
				continue
			}
			if strings.ContainsRune(arg[1:], 'R') {
				readOnly = true
			}
			continue
		}
		if filename == "" {
			filename = arg
		}
	}

	ed := &viEditor{
		proc:     p,
		flavor:   flavor,
		filename: filename,
		fileMode: 0o644,
		readOnly: readOnly,
		lines:    []string{""},
	}
	ed.loadFile()
	if jumpEnd {
		ed.row = max(len(ed.lines)-1, 0)
	} else if startLine > 0 {
		ed.row = min(startLine-1, max(len(ed.lines)-1, 0))
	}

	raw, ok := p.AcquireRawTTY()
	if !ok {
		if flavor == ViVim {
			p.Errorf("Vim: Warning: Output is not to a terminal")
		}
		return 0
	}
	defer raw.Release()
	ed.raw = raw

	viCtx, cancel := context.WithTimeout(ctx, maxMonitorDuration)
	defer cancel()

	_, _ = raw.WriteString("\x1b[?1049h\x1b[H\x1b[2J") //nolint:errcheck // best-effort alt-screen enter
	defer func() {
		_, _ = raw.WriteString("\x1b[?25h\x1b[?1049l") //nolint:errcheck // best-effort alt-screen restore
		if ed.lastSavedMsg != "" {
			p.RecordOutput(ed.lastSavedMsg + "\n")
		}
	}()

	ed.render()

	armed := true
	for !ed.quit {
		if len(ed.pendingBytes) > 0 {
			b := ed.pendingBytes[0]
			ed.pendingBytes = ed.pendingBytes[1:]
			key, nowArmed := ed.readViKey(b)
			armed = nowArmed
			ed.handleKey(key)
			if ed.quit {
				return 0
			}
			ed.render()
			continue
		}
		if !armed {
			raw.RequestNext()
			armed = true
		}
		select {
		case <-viCtx.Done():
			return 0
		case <-raw.Resize:
			ed.render()
		case b, ok := <-raw.Keys:
			if !ok {
				return 0
			}
			armed = false
			key, nowArmed := ed.readViKey(b)
			armed = nowArmed
			ed.handleKey(key)
			if ed.quit {
				return 0
			}
			ed.render()
		}
	}
	return 0
}

func (e *viEditor) loadFile() {
	if e.filename == "" {
		e.status = ""
		return
	}
	abs := e.proc.Abs(e.filename)
	st, statErr := e.proc.Sh.FS.Stat(abs)
	if statErr != nil {
		e.status = fmt.Sprintf("%q [New File]", e.filename)
		return
	}
	if st.Mode.IsDir() {
		e.isDir = true
		e.readOnly = true
		e.status = fmt.Sprintf("%q is a directory", e.filename)
		e.statusErr = true
		return
	}
	if st.Mode.Perm() != 0 {
		e.fileMode = st.Mode.Perm()
	}
	data, err := e.proc.Sh.FS.ReadFileLimit(abs, 1<<20)
	if err != nil {
		e.readOnly = true
		e.status = fmt.Sprintf("%q [Permission Denied]", e.filename)
		e.statusErr = true
		return
	}
	if len(data) == 0 {
		e.lines = []string{""}
	} else {
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		text = strings.TrimSuffix(text, "\n")
		e.lines = strings.Split(text, "\n")
	}
	e.status = e.formatFileStats(e.filename, len(e.lines), len(data), false)
	if e.readOnly {
		e.status += " [readonly]"
	}
}

func (e *viEditor) formatFileStats(name string, lineCount, byteCount int, written bool) string {
	switch e.flavor {
	case ViBSD, ViClassic:
		return fmt.Sprintf("%q %d lines, %d characters", name, lineCount, byteCount)
	case ViBusyBox:
		if written {
			return fmt.Sprintf("%q %dL, %dC", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%q %dL, %dC", name, lineCount, byteCount)
	default:
		if written {
			return fmt.Sprintf("%q %dL, %dB written", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%q %dL, %dB", name, lineCount, byteCount)
	}
}

func (e *viEditor) writeFile(target string, force bool) bool {
	if target == "" {
		target = e.filename
	}
	if target == "" {
		e.setError("E32: No file name")
		return false
	}
	if e.isDir && target == e.filename {
		e.setError(fmt.Sprintf("%q is a directory", target))
		return false
	}
	if e.readOnly && !force {
		e.setError("E45: 'readonly' option is set (add ! to override)")
		return false
	}
	var payload []byte
	if len(e.lines) == 1 && e.lines[0] == "" && !e.dirty {
		payload = nil
	} else {
		payload = []byte(strings.Join(e.lines, "\n") + "\n")
	}
	abs := e.proc.Abs(target)
	if err := e.proc.Sh.FS.WriteFile(abs, payload, e.fileMode, false); err != nil {
		e.setError(fmt.Sprintf("E212: Can't open file for writing: %v", err))
		return false
	}
	e.filename = target
	e.dirty = false
	e.isDir = false
	e.statusErr = false
	e.status = e.formatFileStats(target, len(e.lines), len(payload), true)
	e.lastSavedMsg = e.status
	return true
}

func (e *viEditor) setError(msg string) {
	e.status = msg
	e.statusErr = true
}

func (e *viEditor) pushUndo() {
	snap := viSnapshot{
		lines: append([]string(nil), e.lines...),
		row:   e.row,
		col:   e.col,
	}
	if len(e.undo) >= 64 {
		e.undo = e.undo[1:]
	}
	e.undo = append(e.undo, snap)
}

func (e *viEditor) popUndo() {
	if len(e.undo) == 0 {
		e.status = "Already at oldest change"
		e.statusErr = false
		return
	}
	snap := e.undo[len(e.undo)-1]
	e.undo = e.undo[:len(e.undo)-1]
	e.lines = snap.lines
	e.row = snap.row
	e.col = snap.col
	e.dirty = len(e.undo) > 0
	e.clampCursor(false)
	e.status = ""
	e.statusErr = false
}

func (e *viEditor) handleKey(k viKey) {
	switch e.mode {
	case viNormal:
		e.handleNormal(k)
	case viInsert:
		e.handleInsert(k)
	case viCommand, viSearch:
		e.handleCommandLine(k)
	}
}

func (e *viEditor) takeCount() int {
	n := e.count
	e.count = 0
	if n <= 0 {
		return 1
	}
	return n
}

func (e *viEditor) handleNormal(k viKey) {
	e.statusErr = false
	if e.pendingOp != 0 {
		op := e.pendingOp
		e.pendingOp = 0
		if e.handlePendingOp(op, k) {
			return
		}
	}

	if k.kind == viKeyRune && k.r >= '0' && k.r <= '9' {
		if k.r != '0' || e.count > 0 {
			e.count = min(e.count*10+int(k.r-'0'), 10000)
			return
		}
	}

	switch k.kind {
	case viKeyEsc, viKeyCtrlC:
		e.count = 0
		e.status = ""
		return
	case viKeyLeft:
		e.moveLeft(e.takeCount())
	case viKeyRight:
		e.moveRight(e.takeCount(), false)
	case viKeyUp:
		e.moveUp(e.takeCount())
	case viKeyDown, viKeyEnter:
		e.moveDown(e.takeCount())
	case viKeyHome:
		e.count = 0
		e.col = 0
	case viKeyEnd:
		e.count = 0
		e.col = max(runeLen(e.curLine())-1, 0)
	case viKeyPageDown, viKeyCtrlF:
		_, rows := e.raw.Size()
		e.moveDown(max(rows-2, 1) * e.takeCount())
	case viKeyPageUp, viKeyCtrlB:
		_, rows := e.raw.Size()
		e.moveUp(max(rows-2, 1) * e.takeCount())
	case viKeyCtrlD:
		_, rows := e.raw.Size()
		e.moveDown(max((rows-1)/2, 1) * e.takeCount())
	case viKeyCtrlU:
		_, rows := e.raw.Size()
		e.moveUp(max((rows-1)/2, 1) * e.takeCount())
	case viKeyCtrlG:
		e.count = 0
		pct := (e.row + 1) * 100 / max(len(e.lines), 1)
		mod := ""
		if e.dirty {
			mod = " [Modified]"
		}
		e.status = fmt.Sprintf("%q%s line %d of %d --%d%%--", e.filename, mod, e.row+1, len(e.lines), pct)
	case viKeyCtrlL:
		e.count = 0
		_, _ = e.raw.WriteString("\x1b[2J") //nolint:errcheck // best-effort full redraw
	case viKeyDelete:
		e.deleteCharUnder(e.takeCount())
	case viKeyBackspace:
		e.moveLeft(e.takeCount())
	case viKeyRune:
		e.handleNormalRune(k.r)
	default:
	}
}

func (e *viEditor) handlePendingOp(op byte, k viKey) bool {
	if k.kind == viKeyEsc || k.kind == viKeyCtrlC {
		e.count = 0
		return true
	}
	if k.kind != viKeyRune {
		e.count = 0
		return true
	}
	switch op {
	case 'g':
		if k.r == 'g' {
			target := e.count
			e.count = 0
			if target <= 0 {
				target = 1
			}
			e.row = min(target-1, max(len(e.lines)-1, 0))
			e.col = 0
			return true
		}
	case 'd':
		if k.r == 'd' {
			e.deleteLines(e.takeCount())
			return true
		}
		if k.r == '$' {
			e.deleteToEOL()
			return true
		}
	case 'y':
		if k.r == 'y' {
			e.yankLines(e.takeCount())
			return true
		}
	case 'c':
		if k.r == 'c' {
			e.changeLine()
			return true
		}
		if k.r == '$' {
			e.deleteToEOL()
			e.enterInsert(e.col)
			return true
		}
	case 'r':
		e.replaceChar(k.r)
		return true
	case 'Z':
		e.count = 0
		if k.r == 'Z' {
			if !e.dirty || e.writeFile(e.filename, false) {
				e.quit = true
			}
			return true
		}
		if k.r == 'Q' {
			e.quit = true
			return true
		}
	default:
	}
	e.count = 0
	return true
}

func (e *viEditor) handleNormalRune(r rune) {
	switch r {
	case 'h':
		e.moveLeft(e.takeCount())
	case 'j':
		e.moveDown(e.takeCount())
	case 'k':
		e.moveUp(e.takeCount())
	case 'l', ' ':
		e.moveRight(e.takeCount(), false)
	case '0':
		e.col = 0
	case '^':
		e.col = firstNonBlank(e.curLine())
	case '$':
		e.col = max(runeLen(e.curLine())-1, 0)
	case 'w':
		e.moveWordForward(e.takeCount())
	case 'b':
		e.moveWordBackward(e.takeCount())
	case 'G':
		if e.count > 0 {
			e.row = min(e.count-1, max(len(e.lines)-1, 0))
			e.count = 0
		} else {
			e.row = max(len(e.lines)-1, 0)
		}
		e.col = firstNonBlank(e.curLine())
	case 'g', 'd', 'y', 'c', 'r', 'Z':
		e.pendingOp = byte(r)
	case 'i':
		e.count = 0
		e.enterInsert(e.col)
	case 'I':
		e.count = 0
		e.enterInsert(firstNonBlank(e.curLine()))
	case 'a':
		e.count = 0
		if runeLen(e.curLine()) > 0 {
			e.enterInsert(e.col + 1)
		} else {
			e.enterInsert(0)
		}
	case 'A':
		e.count = 0
		e.enterInsert(runeLen(e.curLine()))
	case 'o':
		e.count = 0
		e.pushUndo()
		e.lines = insertString(e.lines, e.row+1, "")
		e.row++
		e.dirty = true
		e.enterInsert(0)
	case 'O':
		e.count = 0
		e.pushUndo()
		e.lines = insertString(e.lines, e.row, "")
		e.dirty = true
		e.enterInsert(0)
	case 'x':
		e.deleteCharUnder(e.takeCount())
	case 'X':
		e.deleteCharBefore(e.takeCount())
	case 'D':
		e.count = 0
		e.deleteToEOL()
	case 'C':
		e.count = 0
		e.deleteToEOL()
		e.enterInsert(e.col)
	case 'J':
		e.count = 0
		e.joinLine()
	case 'p':
		e.count = 0
		e.pasteLines(true)
	case 'P':
		e.count = 0
		e.pasteLines(false)
	case 'u':
		e.count = 0
		e.popUndo()
	case ':':
		e.count = 0
		e.mode = viCommand
		e.cmdBuf = nil
		e.status = ""
	case '/':
		e.count = 0
		e.mode = viSearch
		e.cmdBuf = nil
		e.status = ""
	case 'n':
		e.count = 0
		e.searchNext(true)
	case 'N':
		e.count = 0
		e.searchNext(false)
	default:
		e.count = 0
	}
}

func (e *viEditor) enterInsert(col int) {
	e.pushUndo()
	e.mode = viInsert
	e.col = max(min(col, runeLen(e.curLine())), 0)
	if e.flavor == ViClassic {
		e.status = "INSERT MODE"
	} else {
		e.status = "-- INSERT --"
	}
	e.statusErr = false
}

func (e *viEditor) handleInsert(k viKey) {
	switch k.kind {
	case viKeyEsc, viKeyCtrlC:
		e.mode = viNormal
		e.status = ""
		if e.col > 0 {
			e.col--
		}
		e.clampCursor(false)
	case viKeyLeft:
		e.moveLeft(1)
	case viKeyRight:
		e.moveRight(1, true)
	case viKeyUp:
		e.moveUp(1)
		e.clampCursor(true)
	case viKeyDown:
		e.moveDown(1)
		e.clampCursor(true)
	case viKeyHome:
		e.col = 0
	case viKeyEnd:
		e.col = runeLen(e.curLine())
	case viKeyEnter:
		rs := []rune(e.curLine())
		before := string(rs[:min(e.col, len(rs))])
		after := string(rs[min(e.col, len(rs)):])
		e.lines[e.row] = before
		e.lines = insertString(e.lines, e.row+1, after)
		e.row++
		e.col = 0
		e.dirty = true
	case viKeyBackspace:
		if e.col > 0 {
			rs := []rune(e.curLine())
			idx := min(e.col, len(rs))
			e.lines[e.row] = string(append(rs[:idx-1], rs[idx:]...))
			e.col = idx - 1
			e.dirty = true
		} else if e.row > 0 {
			prev := e.lines[e.row-1]
			newCol := runeLen(prev)
			e.lines[e.row-1] = prev + e.lines[e.row]
			e.lines = append(e.lines[:e.row], e.lines[e.row+1:]...)
			e.row--
			e.col = newCol
			e.dirty = true
		}
	case viKeyDelete:
		rs := []rune(e.curLine())
		if e.col < len(rs) {
			e.lines[e.row] = string(append(rs[:e.col], rs[e.col+1:]...))
			e.dirty = true
		} else if e.row+1 < len(e.lines) {
			e.lines[e.row] += e.lines[e.row+1]
			e.lines = append(e.lines[:e.row+1], e.lines[e.row+2:]...)
			e.dirty = true
		}
	case viKeyTab:
		e.insertRune('\t')
	case viKeyRune:
		e.insertRune(k.r)
	default:
	}
}

func (e *viEditor) insertRune(r rune) {
	rs := []rune(e.curLine())
	idx := min(e.col, len(rs))
	next := make([]rune, 0, len(rs)+1)
	next = append(next, rs[:idx]...)
	next = append(next, r)
	next = append(next, rs[idx:]...)
	e.lines[e.row] = string(next)
	e.col = idx + 1
	e.dirty = true
}

func (e *viEditor) handleCommandLine(k viKey) {
	switch k.kind {
	case viKeyEsc, viKeyCtrlC:
		e.mode = viNormal
		e.cmdBuf = nil
		e.status = ""
	case viKeyBackspace:
		if len(e.cmdBuf) == 0 {
			e.mode = viNormal
			e.status = ""
			return
		}
		e.cmdBuf = e.cmdBuf[:len(e.cmdBuf)-1]
	case viKeyEnter:
		cmd := string(e.cmdBuf)
		wasSearch := e.mode == viSearch
		e.mode = viNormal
		e.cmdBuf = nil
		if wasSearch {
			if cmd != "" {
				e.searchPat = cmd
			}
			e.searchNext(true)
		} else {
			e.execExCommand(cmd)
		}
	case viKeyRune:
		if len(e.cmdBuf) < 256 {
			e.cmdBuf = append(e.cmdBuf, k.r)
		}
	default:
	}
}

func (e *viEditor) execExCommand(raw string) {
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return
	}
	if cmd == "$" {
		e.row = max(len(e.lines)-1, 0)
		e.col = 0
		return
	}
	if n, err := strconv.Atoi(cmd); err == nil && n > 0 {
		e.row = min(n-1, max(len(e.lines)-1, 0))
		e.col = 0
		return
	}
	verb, rest, _ := strings.Cut(cmd, " ")
	arg := strings.TrimSpace(rest)
	force := strings.HasSuffix(verb, "!")
	baseVerb := strings.TrimSuffix(verb, "!")

	switch baseVerb {
	case "q", "quit":
		if e.dirty && !force {
			e.setError("E37: No write since last change (add ! to override)")
			return
		}
		e.quit = true
	case "w", "write":
		e.writeFile(arg, force)
	case "wq", "x", "xit":
		if baseVerb == "wq" || e.dirty || arg != "" {
			if !e.writeFile(arg, force) {
				return
			}
		}
		e.quit = true
	case "set":
		switch arg {
		case "nu", "number":
			e.showNumbers = true
		case "nonu", "nonumber":
			e.showNumbers = false
		default:
		}
	default:
		e.setError("E492: Not an editor command: " + cmd)
	}
}

func (e *viEditor) searchNext(forward bool) {
	if e.searchPat == "" {
		e.setError("E35: No previous regular expression")
		return
	}
	n := len(e.lines)
	step := 1
	if !forward {
		step = -1
	}
	for offset := 1; offset <= n; offset++ {
		idx := (e.row + offset*step + n) % n
		if pos := strings.Index(e.lines[idx], e.searchPat); pos >= 0 {
			e.row = idx
			e.col = utf8.RuneCountInString(e.lines[idx][:pos])
			e.status = "/" + e.searchPat
			if (forward && idx < e.row) || (!forward && idx > e.row) {
				e.status = "search hit BOTTOM, continuing at TOP"
			}
			return
		}
	}
	e.setError("E486: Pattern not found: " + e.searchPat)
}

func (e *viEditor) curLine() string {
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	e.row = max(min(e.row, len(e.lines)-1), 0)
	return e.lines[e.row]
}

func (e *viEditor) clampCursor(insertMode bool) {
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	e.row = max(min(e.row, len(e.lines)-1), 0)
	maxCol := runeLen(e.lines[e.row])
	if !insertMode {
		maxCol = max(maxCol-1, 0)
	}
	e.col = max(min(e.col, maxCol), 0)
}

func (e *viEditor) moveLeft(n int) { e.col = max(e.col-n, 0) }
func (e *viEditor) moveUp(n int)   { e.row = max(e.row-n, 0); e.clampCursor(e.mode == viInsert) }
func (e *viEditor) moveDown(n int) {
	e.row = min(e.row+n, max(len(e.lines)-1, 0))
	e.clampCursor(e.mode == viInsert)
}
func (e *viEditor) moveRight(n int, insertMode bool) {
	e.col += n
	e.clampCursor(insertMode)
}

func (e *viEditor) moveWordForward(n int) {
	for range n {
		rs := []rune(e.curLine())
		i := e.col
		for i < len(rs) && rs[i] != ' ' && rs[i] != '\t' {
			i++
		}
		for i < len(rs) && (rs[i] == ' ' || rs[i] == '\t') {
			i++
		}
		if i < len(rs) {
			e.col = i
		} else if e.row+1 < len(e.lines) {
			e.row++
			e.col = firstNonBlank(e.curLine())
		}
	}
}

func (e *viEditor) moveWordBackward(n int) {
	for range n {
		rs := []rune(e.curLine())
		i := min(e.col, len(rs))
		if i == 0 && e.row > 0 {
			e.row--
			rs = []rune(e.curLine())
			i = len(rs)
		}
		for i > 0 && (rs[i-1] == ' ' || rs[i-1] == '\t') {
			i--
		}
		for i > 0 && rs[i-1] != ' ' && rs[i-1] != '\t' {
			i--
		}
		e.col = i
	}
}

func (e *viEditor) deleteCharUnder(n int) {
	rs := []rune(e.curLine())
	if len(rs) == 0 || e.col >= len(rs) {
		return
	}
	e.pushUndo()
	end := min(e.col+n, len(rs))
	e.lines[e.row] = string(append(rs[:e.col], rs[end:]...))
	e.dirty = true
	e.clampCursor(false)
}

func (e *viEditor) deleteCharBefore(n int) {
	if e.col == 0 {
		return
	}
	e.pushUndo()
	rs := []rune(e.curLine())
	start := max(e.col-n, 0)
	e.lines[e.row] = string(append(rs[:start], rs[e.col:]...))
	e.col = start
	e.dirty = true
	e.clampCursor(false)
}

func (e *viEditor) deleteToEOL() {
	rs := []rune(e.curLine())
	if e.col >= len(rs) {
		return
	}
	e.pushUndo()
	e.lines[e.row] = string(rs[:e.col])
	e.dirty = true
	e.clampCursor(false)
}

func (e *viEditor) deleteLines(n int) {
	e.pushUndo()
	end := min(e.row+n, len(e.lines))
	e.yank = append([]string(nil), e.lines[e.row:end]...)
	e.lines = append(e.lines[:e.row], e.lines[end:]...)
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	e.dirty = true
	e.clampCursor(false)
}

func (e *viEditor) yankLines(n int) {
	end := min(e.row+n, len(e.lines))
	e.yank = append([]string(nil), e.lines[e.row:end]...)
	if len(e.yank) == 1 {
		e.status = "1 line yanked"
	} else {
		e.status = fmt.Sprintf("%d lines yanked", len(e.yank))
	}
}

func (e *viEditor) pasteLines(below bool) {
	if len(e.yank) == 0 {
		return
	}
	e.pushUndo()
	idx := e.row
	if below {
		idx = e.row + 1
	}
	next := make([]string, 0, len(e.lines)+len(e.yank))
	next = append(next, e.lines[:idx]...)
	next = append(next, e.yank...)
	next = append(next, e.lines[idx:]...)
	e.lines = next
	e.row = idx
	e.col = firstNonBlank(e.curLine())
	e.dirty = true
}

func (e *viEditor) changeLine() {
	e.pushUndo()
	e.lines[e.row] = ""
	e.dirty = true
	e.enterInsert(0)
}

func (e *viEditor) replaceChar(r rune) {
	rs := []rune(e.curLine())
	if e.col >= len(rs) {
		return
	}
	e.pushUndo()
	rs[e.col] = r
	e.lines[e.row] = string(rs)
	e.dirty = true
}

func (e *viEditor) joinLine() {
	if e.row+1 >= len(e.lines) {
		return
	}
	e.pushUndo()
	cur := e.lines[e.row]
	next := strings.TrimLeft(e.lines[e.row+1], " \t")
	joinCol := runeLen(cur)
	if cur != "" && next != "" {
		e.lines[e.row] = cur + " " + next
	} else {
		e.lines[e.row] = cur + next
	}
	e.lines = append(e.lines[:e.row+1], e.lines[e.row+2:]...)
	e.col = joinCol
	e.dirty = true
}

func (e *viEditor) render() {
	cols, rows := e.raw.Size()
	if cols < 16 {
		cols = 80
	}
	if rows < 4 {
		rows = 24
	}
	textRows := rows - 1
	gutter := 0
	if e.showNumbers {
		gutter = max(len(strconv.Itoa(len(e.lines)))+1, 4)
	}
	viewCols := max(cols-gutter, 8)

	if e.row < e.topLine {
		e.topLine = e.row
	} else if e.row >= e.topLine+textRows {
		e.topLine = e.row - textRows + 1
	}
	dispCol := visualCol(e.curLine(), e.col)
	if dispCol < e.leftCol {
		e.leftCol = dispCol
	} else if dispCol >= e.leftCol+viewCols {
		e.leftCol = dispCol - viewCols + 1
	}

	var buf bytes.Buffer
	buf.Grow(cols*rows + 256)
	buf.WriteString("\x1b[?25l\x1b[H")
	for i := range textRows {
		idx := e.topLine + i
		if idx < len(e.lines) {
			if gutter > 0 {
				fmt.Fprintf(&buf, "%*d ", gutter-1, idx+1)
			}
			expanded := expandTabs(e.lines[idx])
			buf.WriteString(sliceRunes(expanded, e.leftCol, viewCols))
		} else {
			buf.WriteByte('~')
		}
		buf.WriteString("\x1b[K\r\n")
	}

	// Bottom status / ex command line.
	curRow := e.row - e.topLine + 1
	curCol := gutter + (dispCol - e.leftCol) + 1
	switch e.mode {
	case viCommand, viSearch:
		prefix := ":"
		if e.mode == viSearch {
			prefix = "/"
		}
		line := prefix + string(e.cmdBuf)
		if runeLen(line) > cols-1 {
			line = sliceRunes(line, runeLen(line)-(cols-1), cols-1)
		}
		buf.WriteString(line)
		buf.WriteString("\x1b[K")
		curRow = rows
		curCol = runeLen(line) + 1
	default:
		left := e.status
		ruler := fmt.Sprintf("%d,%d", e.row+1, e.col+1)
		if e.flavor == ViClassic || e.flavor == ViBusyBox {
			ruler = ""
		}
		if e.statusErr && left != "" {
			buf.WriteString("\x1b[7m")
			buf.WriteString(truncateRunes(left, cols))
			buf.WriteString("\x1b[0m\x1b[K")
		} else {
			avail := cols
			if ruler != "" && cols > len(ruler)+2 {
				avail = cols - len(ruler) - 1
			}
			shown := truncateRunes(left, avail)
			buf.WriteString(shown)
			if ruler != "" && cols > len(ruler)+2 {
				pad := cols - runeLen(shown) - len(ruler)
				if pad > 0 {
					buf.WriteString(strings.Repeat(" ", pad))
				}
				buf.WriteString(ruler)
			}
			buf.WriteString("\x1b[K")
		}
	}
	fmt.Fprintf(&buf, "\x1b[%d;%dH\x1b[?25h", curRow, curCol)
	_, _ = e.raw.Write(buf.Bytes()) //nolint:errcheck // best-effort redraw
}

func (e *viEditor) readViKey(first byte) (viKey, bool) {
	switch first {
	case 0x02:
		return viKey{kind: viKeyCtrlB}, false
	case 0x03:
		return viKey{kind: viKeyCtrlC}, false
	case 0x04:
		return viKey{kind: viKeyCtrlD}, false
	case 0x06:
		return viKey{kind: viKeyCtrlF}, false
	case 0x07:
		return viKey{kind: viKeyCtrlG}, false
	case 0x08, 0x7f:
		return viKey{kind: viKeyBackspace}, false
	case 0x09:
		return viKey{kind: viKeyTab}, false
	case 0x0c:
		return viKey{kind: viKeyCtrlL}, false
	case 0x0d, 0x0a:
		return viKey{kind: viKeyEnter}, false
	case 0x15:
		return viKey{kind: viKeyCtrlU}, false
	case 0x1b:
		return e.readViEscape()
	default:
		if first >= 0x20 && first < 0x7f {
			return viKey{kind: viKeyRune, r: rune(first)}, false
		}
		if first >= 0xc0 {
			return e.readViUTF8(first)
		}
		return viKey{kind: viKeyEsc}, false
	}
}

func (e *viEditor) readViEscape() (viKey, bool) {
	e.raw.RequestNext()
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case b2, ok := <-e.raw.Keys:
		if !ok {
			return viKey{kind: viKeyEsc}, false
		}
		if b2 != '[' && b2 != 'O' {
			// Fast Esc followed immediately by a command byte (e.g. "\x1b:wq!"):
			// preserve b2 for the next iteration.
			e.pendingBytes = append(e.pendingBytes, b2)
			return viKey{kind: viKeyEsc}, false
		}
		var seq []byte
		for range 8 {
			e.raw.RequestNext()
			timer.Reset(15 * time.Millisecond)
			select {
			case c, ok := <-e.raw.Keys:
				if !ok {
					return viKey{kind: viKeyEsc}, false
				}
				seq = append(seq, c)
				if c >= 0x40 && c <= 0x7e {
					return decodeViCSI(seq), false
				}
			case <-timer.C:
				return viKey{kind: viKeyEsc}, true
			}
		}
		return viKey{kind: viKeyEsc}, false
	case <-timer.C:
		return viKey{kind: viKeyEsc}, true
	}
}

func decodeViCSI(seq []byte) viKey {
	switch string(seq) {
	case "A":
		return viKey{kind: viKeyUp}
	case "B":
		return viKey{kind: viKeyDown}
	case "C":
		return viKey{kind: viKeyRight}
	case "D":
		return viKey{kind: viKeyLeft}
	case "H", "1~":
		return viKey{kind: viKeyHome}
	case "F", "4~":
		return viKey{kind: viKeyEnd}
	case "3~":
		return viKey{kind: viKeyDelete}
	case "5~":
		return viKey{kind: viKeyPageUp}
	case "6~":
		return viKey{kind: viKeyPageDown}
	default:
		return viKey{kind: viKeyEsc}
	}
}

func (e *viEditor) readViUTF8(first byte) (viKey, bool) {
	need := 2
	switch {
	case first&0xf0 == 0xf0:
		need = 4
	case first&0xe0 == 0xe0:
		need = 3
	default:
	}
	buf := []byte{first}
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	for len(buf) < need {
		e.raw.RequestNext()
		timer.Reset(15 * time.Millisecond)
		select {
		case c, ok := <-e.raw.Keys:
			if !ok {
				return viKey{kind: viKeyRune, r: utf8.RuneError}, false
			}
			buf = append(buf, c)
		case <-timer.C:
			return viKey{kind: viKeyRune, r: utf8.RuneError}, true
		}
	}
	r, _ := utf8.DecodeRune(buf)
	return viKey{kind: viKeyRune, r: r}, false
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func firstNonBlank(s string) int {
	for i, r := range []rune(s) {
		if r != ' ' && r != '\t' {
			return i
		}
	}
	return 0
}

func insertString(s []string, idx int, val string) []string {
	idx = max(min(idx, len(s)), 0)
	s = append(s, "")
	copy(s[idx+1:], s[idx:])
	s[idx] = val
	return s
}

func expandTabs(s string) string {
	if !strings.ContainsRune(s, '\t') {
		return s
	}
	var sb strings.Builder
	col := 0
	for _, r := range s {
		if r == '\t' {
			spaces := 8 - (col % 8)
			sb.WriteString(strings.Repeat(" ", spaces))
			col += spaces
		} else {
			sb.WriteRune(r)
			col++
		}
	}
	return sb.String()
}

func visualCol(s string, runeCol int) int {
	col := 0
	i := 0
	for _, r := range s {
		if i == runeCol {
			break
		}
		if r == '\t' {
			col += 8 - (col % 8)
		} else {
			col++
		}
		i++
	}
	return col
}

func sliceRunes(s string, start, width int) string {
	rs := []rune(s)
	if start >= len(rs) {
		return ""
	}
	end := min(start+width, len(rs))
	return string(rs[start:end])
}
