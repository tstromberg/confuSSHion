package unixcmd

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// ViFlavor selects OS-authentic messages, splash screen, and feature set for vi(1)/vim(1).
type ViFlavor int

const (
	// ViVim matches Vim 9.x on Linux distros, macOS, Haiku, and optional vim packages.
	ViVim ViFlavor = iota
	// ViBSD matches nvi on FreeBSD, DragonFly BSD, OpenBSD, and NetBSD.
	ViBSD
	// ViClassic matches SVR4/POSIX vi on Solaris, AIX, UnixWare, IRIX, ULTRIX, z/OS, and PASE.
	ViClassic
	// ViBusyBox matches BusyBox vi on OpenWrt and Wolfi.
	ViBusyBox
)

type viMode int

const (
	viNormal viMode = iota
	viInsert
	viVisual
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
	viKeyCtrlR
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
	redo         []viSnapshot
	cmdBuf       []rune
	pendingBytes []byte
	filename     string
	status       string
	lastSavedMsg string
	searchPat    string
	flavor       ViFlavor
	mode         viMode
	row          int
	col          int
	topLine      int
	leftCol      int
	count        int
	visStartRow  int
	visStartCol  int
	fileMode     fs.FileMode
	pendingOp    byte // 'g', 'd', 'y', 'c', 'r', 'Z'
	dirty        bool
	readOnly     bool
	warnedRO     bool
	isDir        bool
	showNumbers  bool
	showRuler    bool
	showSplash   bool
	wrap         bool
	yankLinewise bool
	visLine      bool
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
		proc:       p,
		flavor:     flavor,
		filename:   filename,
		fileMode:   0o644,
		readOnly:   readOnly,
		showRuler:  flavor == ViVim,
		showSplash: flavor == ViVim && filename == "",
		wrap:       true,
		lines:      []string{""},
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
		if e.flavor == ViBSD {
			e.status = "new file: line 1"
		} else {
			e.status = ""
		}
		return
	}
	abs := e.proc.Abs(e.filename)
	st, statErr := e.proc.Sh.FS.Stat(abs)
	if statErr != nil {
		e.status = e.msgNewFile(e.filename)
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
	if !e.readOnly && e.proc.Sh.FS.Access(abs, 2) != nil {
		e.readOnly = true
	}
	if len(data) == 0 {
		e.lines = []string{""}
	} else {
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		text = strings.TrimSuffix(text, "\n")
		e.lines = strings.Split(text, "\n")
	}
	e.status = e.formatFileStats(e.filename, len(e.lines), len(data), false, e.readOnly)
}

func (e *viEditor) formatFileStats(name string, lineCount, byteCount int, written, readOnly bool) string {
	switch e.flavor {
	case ViBSD:
		if readOnly && !written {
			return fmt.Sprintf("%s: readonly, %d lines, %d characters", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%s: %d lines, %d characters", name, lineCount, byteCount)
	case ViClassic:
		if readOnly && !written {
			return fmt.Sprintf("%q [Read only] %d lines, %d characters", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%q %d lines, %d characters", name, lineCount, byteCount)
	case ViBusyBox:
		if readOnly && !written {
			return fmt.Sprintf("%q [Readonly] %dL, %dC", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%q %dL, %dC", name, lineCount, byteCount)
	default:
		if written {
			return fmt.Sprintf("%q %dL, %dB written", name, lineCount, byteCount)
		}
		if readOnly {
			return fmt.Sprintf("%q [readonly] %dL, %dB", name, lineCount, byteCount)
		}
		return fmt.Sprintf("%q %dL, %dB", name, lineCount, byteCount)
	}
}

func (e *viEditor) msgNewFile(name string) string {
	switch e.flavor {
	case ViBSD:
		return fmt.Sprintf("%s: new file: line 1", name)
	case ViClassic, ViBusyBox:
		return fmt.Sprintf("%q [New file]", name)
	default:
		return fmt.Sprintf("%q [New File]", name)
	}
}

func (e *viEditor) msgInsertMode() string {
	switch e.flavor {
	case ViClassic:
		return "INSERT MODE"
	case ViBusyBox:
		return ""
	default:
		return "-- INSERT --"
	}
}

func (e *viEditor) msgReadOnlyWarning() string {
	switch e.flavor {
	case ViBSD:
		return "File is a read-only file"
	case ViClassic:
		return "WARNING: FILE IS READ ONLY"
	case ViBusyBox:
		return "Read only file"
	default:
		return "W10: Warning: Changing a readonly file"
	}
}

func (e *viEditor) msgReadOnlyWriteError() string {
	switch e.flavor {
	case ViBSD:
		return "File is read-only; use ! to override"
	case ViClassic:
		return "File is read only"
	case ViBusyBox:
		return "Read only file, not written"
	default:
		return "E45: 'readonly' option is set (add ! to override)"
	}
}

func (e *viEditor) msgDirtyQuitError() string {
	switch e.flavor {
	case ViBSD:
		return "File modified since last complete write; write or use :q! to override"
	case ViClassic:
		return "No write since last change (:quit! overrides)"
	case ViBusyBox:
		return "No write since last change (:q! overrides)"
	default:
		return "E37: No write since last change (add ! to override)"
	}
}

func (e *viEditor) msgWriteError(target string, err error) string {
	switch e.flavor {
	case ViBSD:
		return fmt.Sprintf("%s: %v", target, err)
	case ViClassic:
		return fmt.Sprintf("%q %v", target, err)
	case ViBusyBox:
		return fmt.Sprintf("Can't write to %s", target)
	default:
		return fmt.Sprintf("E212: Can't open file for writing: %v", err)
	}
}

func (e *viEditor) msgNoFileName() string {
	switch e.flavor {
	case ViBSD:
		return "No file name"
	case ViClassic, ViBusyBox:
		return "No current filename"
	default:
		return "E32: No file name"
	}
}

func (e *viEditor) msgPatternNotFound(pat string) string {
	switch e.flavor {
	case ViBSD, ViClassic, ViBusyBox:
		return "Pattern not found"
	default:
		return "E486: Pattern not found: " + pat
	}
}

func (e *viEditor) msgUnknownCommand(cmd string) string {
	switch e.flavor {
	case ViBSD:
		return cmd + ": not an editor command"
	case ViClassic:
		return cmd + ": Not an editor command"
	case ViBusyBox:
		return "Not an editor command: " + cmd
	default:
		return "E492: Not an editor command: " + cmd
	}
}

func (e *viEditor) maybeWarnReadOnly() {
	if e.readOnly && !e.warnedRO {
		e.warnedRO = true
		e.status = e.msgReadOnlyWarning()
		e.statusErr = e.flavor == ViVim
	}
}

func (e *viEditor) writeFile(target string, force bool) bool {
	if target == "" {
		target = e.filename
	}
	if target == "" {
		e.setError(e.msgNoFileName())
		return false
	}
	if e.isDir && target == e.filename {
		e.setError(fmt.Sprintf("%q is a directory", target))
		return false
	}
	if e.readOnly && !force {
		e.setError(e.msgReadOnlyWriteError())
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
		e.setError(e.msgWriteError(target, err))
		return false
	}
	e.filename = target
	e.dirty = false
	e.isDir = false
	e.showSplash = false
	e.statusErr = false
	e.status = e.formatFileStats(target, len(e.lines), len(payload), true, false)
	e.lastSavedMsg = e.status
	return true
}

func (e *viEditor) setError(msg string) {
	e.status = msg
	e.statusErr = true
}

func (e *viEditor) pushUndo() {
	e.showSplash = false
	snap := viSnapshot{
		lines: append([]string(nil), e.lines...),
		row:   e.row,
		col:   e.col,
	}
	if len(e.undo) >= 64 {
		e.undo = e.undo[1:]
	}
	e.undo = append(e.undo, snap)
	e.redo = nil
}

func (e *viEditor) popUndo() {
	if len(e.undo) == 0 {
		switch e.flavor {
		case ViBSD:
			e.status = "Already at the beginning of the undo history"
		case ViClassic, ViBusyBox:
			e.status = "Nothing to undo"
		default:
			e.status = "Already at oldest change"
		}
		e.statusErr = false
		return
	}
	cur := viSnapshot{
		lines: append([]string(nil), e.lines...),
		row:   e.row,
		col:   e.col,
	}
	if len(e.redo) >= 64 {
		e.redo = e.redo[1:]
	}
	e.redo = append(e.redo, cur)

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

func (e *viEditor) popRedo() {
	if len(e.redo) == 0 {
		e.status = "Already at newest change"
		e.statusErr = false
		return
	}
	cur := viSnapshot{
		lines: append([]string(nil), e.lines...),
		row:   e.row,
		col:   e.col,
	}
	if len(e.undo) >= 64 {
		e.undo = e.undo[1:]
	}
	e.undo = append(e.undo, cur)

	snap := e.redo[len(e.redo)-1]
	e.redo = e.redo[:len(e.redo)-1]
	e.lines = snap.lines
	e.row = snap.row
	e.col = snap.col
	e.dirty = true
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
	case viVisual:
		e.handleVisual(k)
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
		e.showFileInfo()
	case viKeyCtrlL:
		e.count = 0
		_, _ = e.raw.WriteString("\x1b[2J") //nolint:errcheck // best-effort full redraw
	case viKeyCtrlR:
		e.count = 0
		switch e.flavor {
		case ViVim:
			e.popRedo()
		case ViBSD:
			_, _ = e.raw.WriteString("\x1b[2J") //nolint:errcheck // nvi redraws screen on Ctrl-R
		default:
		}
	case viKeyDelete:
		e.deleteCharUnder(e.takeCount())
	case viKeyBackspace:
		e.moveLeft(e.takeCount())
	case viKeyRune:
		e.handleNormalRune(k.r)
	default:
	}
}

func (e *viEditor) showFileInfo() {
	pct := (e.row + 1) * 100 / max(len(e.lines), 1)
	name := e.filename
	if name == "" {
		name = "[No Name]"
	}
	if e.flavor == ViBSD {
		state := "unmodified"
		if e.dirty {
			state = "modified"
		}
		if e.readOnly {
			state += ", readonly"
		}
		e.status = fmt.Sprintf("%s: %s: line %d of %d [%d%%]", name, state, e.row+1, len(e.lines), pct)
		return
	}
	var tags strings.Builder
	if e.readOnly {
		tags.WriteString(" [readonly]")
	}
	if e.dirty {
		tags.WriteString(" [Modified]")
	}
	e.status = fmt.Sprintf("%q%s line %d of %d --%d%%--", name, tags.String(), e.row+1, len(e.lines), pct)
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
		switch k.r {
		case 'd':
			e.deleteLines(e.takeCount())
			return true
		case '$':
			e.count = 0
			e.deleteToEOL()
			return true
		case 'w', 'W':
			e.deleteWord(e.takeCount(), false)
			return true
		case 'e', 'E':
			e.deleteWordEnd(e.takeCount(), false)
			return true
		default:
		}
	case 'y':
		if k.r == 'y' {
			e.yankLines(e.takeCount())
			return true
		}
	case 'c':
		switch k.r {
		case 'c':
			e.count = 0
			e.changeLine()
			return true
		case '$':
			e.count = 0
			e.deleteToEOL()
			e.enterInsert(e.col, false)
			return true
		case 'w', 'W':
			e.deleteWord(e.takeCount(), true)
			return true
		case 'e', 'E':
			e.deleteWordEnd(e.takeCount(), true)
			return true
		default:
		}
	case 'r':
		e.count = 0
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
	case 'w', 'W':
		e.moveWordForward(e.takeCount())
	case 'e', 'E':
		e.moveWordEnd(e.takeCount())
	case 'b', 'B':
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
	case 'v', 'V':
		e.count = 0
		e.showSplash = false
		if e.flavor != ViVim {
			if e.flavor == ViBSD {
				e.setError(fmt.Sprintf("The %c command is unknown", r))
			} else {
				_, _ = e.raw.WriteString("\a") //nolint:errcheck // classic/busybox vi bell
			}
			return
		}
		e.mode = viVisual
		e.visLine = r == 'V'
		e.visStartRow = e.row
		e.visStartCol = e.col
		if e.visLine {
			e.status = "-- VISUAL LINE --"
		} else {
			e.status = "-- VISUAL --"
		}
		e.statusErr = false
	case 'i':
		e.count = 0
		e.enterInsert(e.col, true)
	case 'I':
		e.count = 0
		e.enterInsert(firstNonBlank(e.curLine()), true)
	case 'a':
		e.count = 0
		if runeLen(e.curLine()) > 0 {
			e.enterInsert(e.col+1, true)
		} else {
			e.enterInsert(0, true)
		}
	case 'A':
		e.count = 0
		e.enterInsert(runeLen(e.curLine()), true)
	case 'o':
		e.count = 0
		e.pushUndo()
		e.lines = insertString(e.lines, e.row+1, "")
		e.row++
		e.dirty = true
		e.enterInsert(0, false)
	case 'O':
		e.count = 0
		e.pushUndo()
		e.lines = insertString(e.lines, e.row, "")
		e.dirty = true
		e.enterInsert(0, false)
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
		e.enterInsert(e.col, false)
	case 'J':
		e.count = 0
		e.joinLine()
	case 'p':
		e.count = 0
		e.paste(true)
	case 'P':
		e.count = 0
		e.paste(false)
	case 'u':
		e.count = 0
		e.popUndo()
	case ':':
		e.count = 0
		e.showSplash = false
		e.mode = viCommand
		e.cmdBuf = nil
		e.status = ""
	case '/':
		e.count = 0
		e.showSplash = false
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

func (e *viEditor) handleVisual(k viKey) {
	if e.pendingOp == 'g' {
		e.pendingOp = 0
		if k.kind == viKeyRune && k.r == 'g' {
			e.row = 0
			e.col = 0
		}
		return
	}
	switch k.kind {
	case viKeyEsc, viKeyCtrlC:
		e.mode = viNormal
		e.status = ""
	case viKeyLeft:
		e.moveLeft(1)
	case viKeyRight:
		e.moveRight(1, false)
	case viKeyUp:
		e.moveUp(1)
	case viKeyDown, viKeyEnter:
		e.moveDown(1)
	case viKeyHome:
		e.col = 0
	case viKeyEnd:
		e.col = max(runeLen(e.curLine())-1, 0)
	case viKeyPageDown, viKeyCtrlF:
		_, rows := e.raw.Size()
		e.moveDown(max(rows-2, 1))
	case viKeyPageUp, viKeyCtrlB:
		_, rows := e.raw.Size()
		e.moveUp(max(rows-2, 1))
	case viKeyCtrlD:
		_, rows := e.raw.Size()
		e.moveDown(max((rows-1)/2, 1))
	case viKeyCtrlU:
		_, rows := e.raw.Size()
		e.moveUp(max((rows-1)/2, 1))
	case viKeyDelete:
		e.deleteVisual(false)
	case viKeyRune:
		e.handleVisualRune(k.r)
	default:
	}
}

func (e *viEditor) handleVisualRune(r rune) {
	switch r {
	case 'h':
		e.moveLeft(1)
	case 'j':
		e.moveDown(1)
	case 'k':
		e.moveUp(1)
	case 'l', ' ':
		e.moveRight(1, false)
	case '0':
		e.col = 0
	case '^':
		e.col = firstNonBlank(e.curLine())
	case '$':
		e.col = max(runeLen(e.curLine())-1, 0)
	case 'w', 'W':
		e.moveWordForward(1)
	case 'e', 'E':
		e.moveWordEnd(1)
	case 'b', 'B':
		e.moveWordBackward(1)
	case 'G':
		e.row = max(len(e.lines)-1, 0)
		e.col = firstNonBlank(e.curLine())
	case 'g':
		e.pendingOp = 'g'
	case 'o':
		e.row, e.visStartRow = e.visStartRow, e.row
		e.col, e.visStartCol = e.visStartCol, e.col
	case 'v':
		if !e.visLine {
			e.mode = viNormal
			e.status = ""
		} else {
			e.visLine = false
			e.status = "-- VISUAL --"
		}
	case 'V':
		if e.visLine {
			e.mode = viNormal
			e.status = ""
		} else {
			e.visLine = true
			e.status = "-- VISUAL LINE --"
		}
	case 'd', 'x':
		e.deleteVisual(false)
	case 'c', 's':
		e.deleteVisual(true)
	case 'y':
		e.yankVisual()
	case ':':
		e.mode = viCommand
		e.cmdBuf = []rune("'<,'>")
		e.status = ""
	default:
	}
}

func (e *viEditor) enterInsert(col int, saveUndo bool) {
	e.showSplash = false
	if saveUndo {
		e.pushUndo()
	}
	e.mode = viInsert
	e.col = max(min(col, runeLen(e.curLine())), 0)
	if e.readOnly && !e.warnedRO {
		e.warnedRO = true
		e.status = e.msgReadOnlyWarning()
		e.statusErr = e.flavor == ViVim
		return
	}
	e.status = e.msgInsertMode()
	e.statusErr = false
}

func (e *viEditor) clearInsertWarning() {
	if e.statusErr || (e.warnedRO && e.status == e.msgReadOnlyWarning()) {
		e.status = e.msgInsertMode()
		e.statusErr = false
	}
}

func (e *viEditor) handleInsert(k viKey) {
	switch k.kind {
	case viKeyEsc, viKeyCtrlC:
		e.mode = viNormal
		e.status = ""
		e.statusErr = false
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
		e.clearInsertWarning()
		rs := []rune(e.curLine())
		before := string(rs[:min(e.col, len(rs))])
		after := string(rs[min(e.col, len(rs)):])
		e.lines[e.row] = before
		e.lines = insertString(e.lines, e.row+1, after)
		e.row++
		e.col = 0
		e.dirty = true
	case viKeyBackspace:
		e.clearInsertWarning()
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
		e.clearInsertWarning()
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
		e.clearInsertWarning()
		e.insertRune('\t')
	case viKeyRune:
		e.clearInsertWarning()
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
	if e.tryExecSubstitute(cmd) {
		return
	}
	verb, rest, _ := strings.Cut(cmd, " ")
	arg := strings.TrimSpace(rest)
	force := strings.HasSuffix(verb, "!")
	baseVerb := strings.TrimSuffix(verb, "!")

	switch baseVerb {
	case "q", "quit":
		if e.dirty && !force {
			e.setError(e.msgDirtyQuitError())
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
		e.execSet(arg)
	default:
		e.setError(e.msgUnknownCommand(cmd))
	}
}

func (e *viEditor) execSet(arg string) {
	for tok := range strings.FieldsSeq(arg) {
		switch tok {
		case "nu", "number":
			e.showNumbers = true
		case "nonu", "nonumber":
			e.showNumbers = false
		case "wrap":
			e.wrap = true
			e.leftCol = 0
		case "nowrap":
			e.wrap = false
		case "ru", "ruler":
			e.showRuler = true
		case "noru", "noruler":
			e.showRuler = false
		case "ro", "readonly":
			e.readOnly = true
		case "noro", "noreadonly":
			e.readOnly = false
		default:
		}
	}
}

func (e *viEditor) tryExecSubstitute(cmd string) bool {
	startRow, endRow, rest, ok := e.parseExRange(cmd)
	if !ok {
		return false
	}
	var body string
	switch {
	case strings.HasPrefix(rest, "substitute") && len(rest) > len("substitute") && isSubDelim(rest[len("substitute")]):
		body = rest[len("substitute"):]
	case strings.HasPrefix(rest, "s") && len(rest) > 1 && isSubDelim(rest[1]):
		body = rest[1:]
	default:
		return false
	}

	pat, repl, flags, ok := parseSubArgs(body)
	if !ok {
		e.setError(e.msgUnknownCommand(cmd))
		return true
	}
	if pat == "" {
		pat = e.searchPat
	}
	if pat == "" {
		e.setError("E35: No previous regular expression")
		return true
	}
	e.searchPat = pat

	global := strings.ContainsRune(flags, 'g')
	ignoreCase := strings.ContainsRune(flags, 'i') && !strings.ContainsRune(flags, 'I')
	expr := pat
	if ignoreCase {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		e.setError(e.msgPatternNotFound(pat))
		return true
	}

	startRow = max(min(startRow, len(e.lines)-1), 0)
	endRow = max(min(endRow, len(e.lines)-1), startRow)

	updated := append([]string(nil), e.lines...)
	totalSubs := 0
	changedLines := 0
	lastRow := e.row
	for i := startRow; i <= endRow; i++ {
		next, n := applySubLine(re, updated[i], repl, global)
		if n > 0 {
			updated[i] = next
			totalSubs += n
			changedLines++
			lastRow = i
		}
	}
	if totalSubs == 0 {
		e.setError(e.msgPatternNotFound(pat))
		return true
	}

	e.pushUndo()
	e.lines = updated
	e.row = lastRow
	e.col = firstNonBlank(e.curLine())
	e.dirty = true
	e.statusErr = false
	subWord := "substitutions"
	if totalSubs == 1 {
		subWord = "substitution"
	}
	lineWord := "lines"
	if changedLines == 1 {
		lineWord = "line"
	}
	e.status = fmt.Sprintf("%d %s on %d %s", totalSubs, subWord, changedLines, lineWord)
	e.maybeWarnReadOnly()
	return true
}

func (e *viEditor) parseExRange(cmd string) (int, int, string, bool) {
	if strings.HasPrefix(cmd, "%") {
		return 0, max(len(e.lines)-1, 0), strings.TrimSpace(cmd[1:]), true
	}
	if strings.HasPrefix(cmd, "'<,'>") {
		s, end := min(e.visStartRow, e.row), max(e.visStartRow, e.row)
		return s, end, strings.TrimSpace(cmd[5:]), true
	}
	if strings.HasPrefix(cmd, "s") && len(cmd) > 1 && isSubDelim(cmd[1]) {
		return e.row, e.row, cmd, true
	}
	if strings.HasPrefix(cmd, "substitute") && len(cmd) > len("substitute") && isSubDelim(cmd[len("substitute")]) {
		return e.row, e.row, cmd, true
	}
	// Parse optional line1[,line2] prefix before s<delim>.
	sIdx := strings.IndexByte(cmd, 's')
	if sIdx <= 0 || sIdx+1 >= len(cmd) {
		return 0, 0, "", false
	}
	rangePart := strings.TrimSpace(cmd[:sIdx])
	rest := cmd[sIdx:]
	if left, right, hasComma := strings.Cut(rangePart, ","); hasComma {
		r1, ok1 := e.parseLineAddr(strings.TrimSpace(left))
		r2, ok2 := e.parseLineAddr(strings.TrimSpace(right))
		if !ok1 || !ok2 {
			return 0, 0, "", false
		}
		if r1 > r2 {
			r1, r2 = r2, r1
		}
		return r1, r2, rest, true
	}
	r1, ok1 := e.parseLineAddr(rangePart)
	if !ok1 {
		return 0, 0, "", false
	}
	return r1, r1, rest, true
}

func (e *viEditor) parseLineAddr(tok string) (int, bool) {
	switch tok {
	case ".":
		return e.row, true
	case "$":
		return max(len(e.lines)-1, 0), true
	default:
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 {
			return 0, false
		}
		return min(n-1, max(len(e.lines)-1, 0)), true
	}
}

func isSubDelim(b byte) bool {
	if b <= ' ' || b >= 0x7f {
		return false
	}
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return false
	}
	return b != '\\' && b != '"' && b != '|'
}

func parseSubArgs(body string) (string, string, string, bool) {
	if len(body) < 2 {
		return "", "", "", false
	}
	delim := body[0]
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 1; i < len(body); i++ {
		ch := body[i]
		if escaped {
			if ch == delim {
				cur.WriteByte(ch)
			} else {
				cur.WriteByte('\\')
				cur.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == delim && len(parts) < 2 {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	if len(parts) < 2 {
		return "", "", "", false
	}
	flags := ""
	if len(parts) >= 3 {
		flags = parts[2]
	}
	return parts[0], parts[1], flags, true
}

func applySubLine(re *regexp.Regexp, line, repl string, global bool) (string, int) {
	limit := 1
	if global {
		limit = -1
	}
	matches := re.FindAllStringIndex(line, limit)
	if len(matches) == 0 {
		return line, 0
	}
	var sb strings.Builder
	last := 0
	for _, m := range matches {
		sb.WriteString(line[last:m[0]])
		sb.WriteString(expandSubReplacement(repl, line[m[0]:m[1]]))
		last = m[1]
	}
	sb.WriteString(line[last:])
	return sb.String(), len(matches)
}

func expandSubReplacement(repl, matched string) string {
	if !strings.ContainsAny(repl, "&\\") {
		return repl
	}
	var sb strings.Builder
	for i := 0; i < len(repl); i++ {
		if repl[i] == '\\' && i+1 < len(repl) {
			i++
			switch repl[i] {
			case 't':
				sb.WriteByte('\t')
			default:
				sb.WriteByte(repl[i])
			}
			continue
		}
		if repl[i] == '&' {
			sb.WriteString(matched)
			continue
		}
		sb.WriteByte(repl[i])
	}
	return sb.String()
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
	origRow := e.row
	for offset := 1; offset <= n; offset++ {
		idx := (origRow + offset*step + n) % n
		if pos := strings.Index(e.lines[idx], e.searchPat); pos >= 0 {
			e.row = idx
			e.col = utf8.RuneCountInString(e.lines[idx][:pos])
			e.status = "/" + e.searchPat
			if forward && idx < origRow {
				e.status = "search hit BOTTOM, continuing at TOP"
			} else if !forward && idx > origRow {
				e.status = "search hit TOP, continuing at BOTTOM"
			}
			return
		}
	}
	e.setError(e.msgPatternNotFound(e.searchPat))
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
	case 0x12:
		return viKey{kind: viKeyCtrlR}, false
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
