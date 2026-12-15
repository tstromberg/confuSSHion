package unixcmd

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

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

func viCharClass(r rune) int {
	if r == ' ' || r == '\t' {
		return 0
	}
	if r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) {
		return 1
	}
	return 2
}

func (e *viEditor) moveWordForward(n int) {
	for range n {
		rs := []rune(e.curLine())
		i := e.col
		if i < len(rs) {
			cls := viCharClass(rs[i])
			if cls != 0 {
				for i < len(rs) && viCharClass(rs[i]) == cls {
					i++
				}
			}
			for i < len(rs) && viCharClass(rs[i]) == 0 {
				i++
			}
		}
		if i < len(rs) {
			e.col = i
		} else if e.row+1 < len(e.lines) {
			e.row++
			e.col = firstNonBlank(e.curLine())
		}
	}
}

func (e *viEditor) moveWordEnd(n int) {
	for range n {
		rs := []rune(e.curLine())
		i := e.col + 1
		for {
			for i < len(rs) && viCharClass(rs[i]) == 0 {
				i++
			}
			if i < len(rs) {
				cls := viCharClass(rs[i])
				for i+1 < len(rs) && viCharClass(rs[i+1]) == cls {
					i++
				}
				e.col = i
				break
			}
			if e.row+1 >= len(e.lines) {
				e.col = max(len(rs)-1, 0)
				break
			}
			e.row++
			rs = []rune(e.curLine())
			i = 0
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
		for i > 0 && viCharClass(rs[i-1]) == 0 {
			i--
		}
		if i > 0 {
			cls := viCharClass(rs[i-1])
			for i > 0 && viCharClass(rs[i-1]) == cls {
				i--
			}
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
	e.yank = []string{string(rs[e.col:end])}
	e.yankLinewise = false
	e.lines[e.row] = string(append(rs[:e.col], rs[end:]...))
	e.dirty = true
	e.clampCursor(false)
	e.maybeWarnReadOnly()
}

func (e *viEditor) deleteCharBefore(n int) {
	if e.col == 0 {
		return
	}
	e.pushUndo()
	rs := []rune(e.curLine())
	start := max(e.col-n, 0)
	e.yank = []string{string(rs[start:e.col])}
	e.yankLinewise = false
	e.lines[e.row] = string(append(rs[:start], rs[e.col:]...))
	e.col = start
	e.dirty = true
	e.clampCursor(false)
	e.maybeWarnReadOnly()
}

func (e *viEditor) deleteToEOL() {
	rs := []rune(e.curLine())
	if e.col >= len(rs) {
		return
	}
	e.pushUndo()
	e.yank = []string{string(rs[e.col:])}
	e.yankLinewise = false
	e.lines[e.row] = string(rs[:e.col])
	e.dirty = true
	e.clampCursor(false)
	e.maybeWarnReadOnly()
}

func (e *viEditor) deleteWord(count int, change bool) {
	rs := []rune(e.curLine())
	if len(rs) == 0 || e.col >= len(rs) {
		if change {
			e.enterInsert(e.col, true)
		}
		return
	}
	end := e.col
	for i := 0; i < count && end < len(rs); i++ {
		cls := viCharClass(rs[end])
		for end < len(rs) && viCharClass(rs[end]) == cls {
			end++
		}
		if cls != 0 && (!change || i < count-1) {
			for end < len(rs) && viCharClass(rs[end]) == 0 {
				end++
			}
		}
	}
	e.pushUndo()
	e.yank = []string{string(rs[e.col:end])}
	e.yankLinewise = false
	e.lines[e.row] = string(append(rs[:e.col], rs[end:]...))
	e.dirty = true
	if change {
		e.enterInsert(e.col, false)
	} else {
		e.clampCursor(false)
		e.maybeWarnReadOnly()
	}
}

func (e *viEditor) deleteWordEnd(count int, change bool) {
	rs := []rune(e.curLine())
	if len(rs) == 0 || e.col >= len(rs) {
		if change {
			e.enterInsert(e.col, true)
		}
		return
	}
	end := e.col
	for i := 0; i < count && end < len(rs); i++ {
		for end < len(rs) && viCharClass(rs[end]) == 0 {
			end++
		}
		if end < len(rs) {
			cls := viCharClass(rs[end])
			for end < len(rs) && viCharClass(rs[end]) == cls {
				end++
			}
		}
	}
	e.pushUndo()
	e.yank = []string{string(rs[e.col:end])}
	e.yankLinewise = false
	e.lines[e.row] = string(append(rs[:e.col], rs[end:]...))
	e.dirty = true
	if change {
		e.enterInsert(e.col, false)
	} else {
		e.clampCursor(false)
		e.maybeWarnReadOnly()
	}
}

func (e *viEditor) deleteLines(n int) {
	e.pushUndo()
	end := min(e.row+n, len(e.lines))
	e.yank = append([]string(nil), e.lines[e.row:end]...)
	e.yankLinewise = true
	e.lines = append(e.lines[:e.row], e.lines[end:]...)
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	e.dirty = true
	e.clampCursor(false)
	e.maybeWarnReadOnly()
}

func (e *viEditor) yankLines(n int) {
	end := min(e.row+n, len(e.lines))
	e.yank = append([]string(nil), e.lines[e.row:end]...)
	e.yankLinewise = true
	if len(e.yank) == 1 {
		e.status = "1 line yanked"
	} else {
		e.status = fmt.Sprintf("%d lines yanked", len(e.yank))
	}
}

func (e *viEditor) visualBounds() (int, int, int, int) {
	sr, sc, er, ec := e.visStartRow, e.visStartCol, e.row, e.col
	if sr > er || (sr == er && sc > ec) {
		sr, er = er, sr
		sc, ec = ec, sc
	}
	sr = max(min(sr, len(e.lines)-1), 0)
	er = max(min(er, len(e.lines)-1), 0)
	if e.visLine {
		sc = 0
		ec = max(runeLen(e.lines[er])-1, 0)
	}
	return sr, sc, er, ec
}

func (e *viEditor) yankVisual() {
	sr, sc, er, ec := e.visualBounds()
	if e.visLine {
		e.yank = append([]string(nil), e.lines[sr:er+1]...)
		e.yankLinewise = true
		if len(e.yank) == 1 {
			e.status = "1 line yanked"
		} else {
			e.status = fmt.Sprintf("%d lines yanked", len(e.yank))
		}
	} else {
		e.yank = e.extractCharRange(sr, sc, er, ec)
		e.yankLinewise = false
		e.status = ""
	}
	e.row = sr
	e.col = sc
	e.mode = viNormal
	e.clampCursor(false)
}

func (e *viEditor) deleteVisual(change bool) {
	sr, sc, er, ec := e.visualBounds()
	e.pushUndo()
	if e.visLine {
		count := er - sr + 1
		e.yank = append([]string(nil), e.lines[sr:er+1]...)
		e.yankLinewise = true
		if change {
			next := make([]string, 0, len(e.lines)-count+1)
			next = append(next, e.lines[:sr]...)
			next = append(next, "")
			next = append(next, e.lines[er+1:]...)
			e.lines = next
			e.row = sr
			e.col = 0
			e.dirty = true
			e.enterInsert(0, false)
			return
		}
		e.lines = append(e.lines[:sr], e.lines[er+1:]...)
		if len(e.lines) == 0 {
			e.lines = []string{""}
		}
		e.row = sr
		e.col = 0
		e.dirty = true
		e.mode = viNormal
		e.clampCursor(false)
		if count > 1 {
			e.status = fmt.Sprintf("%d fewer lines", count)
		} else {
			e.status = ""
		}
		e.maybeWarnReadOnly()
		return
	}

	e.yank = e.extractCharRange(sr, sc, er, ec)
	e.yankLinewise = false
	first := []rune(e.lines[sr])
	last := []rune(e.lines[er])
	startIdx := min(sc, len(first))
	endIdx := min(ec+1, len(last))
	merged := string(first[:startIdx]) + string(last[endIdx:])
	next := make([]string, 0, len(e.lines)-(er-sr))
	next = append(next, e.lines[:sr]...)
	next = append(next, merged)
	next = append(next, e.lines[er+1:]...)
	e.lines = next
	e.row = sr
	e.col = startIdx
	e.dirty = true
	if change {
		e.enterInsert(e.col, false)
	} else {
		e.mode = viNormal
		e.status = ""
		e.clampCursor(false)
		e.maybeWarnReadOnly()
	}
}

func (e *viEditor) extractCharRange(sr, sc, er, ec int) []string {
	if sr == er {
		rs := []rune(e.lines[sr])
		s := min(sc, len(rs))
		end := min(ec+1, len(rs))
		return []string{string(rs[s:end])}
	}
	out := make([]string, 0, er-sr+1)
	first := []rune(e.lines[sr])
	out = append(out, string(first[min(sc, len(first)):]))
	for r := sr + 1; r < er; r++ {
		out = append(out, e.lines[r])
	}
	last := []rune(e.lines[er])
	out = append(out, string(last[:min(ec+1, len(last))]))
	return out
}

func (e *viEditor) paste(after bool) {
	if len(e.yank) == 0 {
		return
	}
	e.pushUndo()
	if e.yankLinewise {
		idx := e.row
		if after {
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
		e.maybeWarnReadOnly()
		return
	}
	rs := []rune(e.curLine())
	pos := min(e.col, len(rs))
	if after && pos < len(rs) {
		pos++
	}
	before := string(rs[:pos])
	suffix := string(rs[pos:])
	if len(e.yank) == 1 {
		e.lines[e.row] = before + e.yank[0] + suffix
		e.col = max(pos+runeLen(e.yank[0])-1, 0)
	} else {
		mid := make([]string, 0, len(e.yank))
		mid = append(mid, before+e.yank[0])
		mid = append(mid, e.yank[1:len(e.yank)-1]...)
		mid = append(mid, e.yank[len(e.yank)-1]+suffix)
		next := make([]string, 0, len(e.lines)+len(mid)-1)
		next = append(next, e.lines[:e.row]...)
		next = append(next, mid...)
		next = append(next, e.lines[e.row+1:]...)
		e.lines = next
		e.col = pos
	}
	e.dirty = true
	e.clampCursor(false)
	e.maybeWarnReadOnly()
}

func (e *viEditor) changeLine() {
	e.pushUndo()
	e.lines[e.row] = ""
	e.dirty = true
	e.enterInsert(0, false)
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
	e.maybeWarnReadOnly()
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
	e.maybeWarnReadOnly()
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
