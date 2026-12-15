package unixcmd

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

var vimSplashFull = []string{
	"VIM - Vi IMproved",
	"",
	"version 9.1.496",
	"by Bram Moolenaar et al.",
	"Vim is open source and freely distributable",
	"",
	"Help poor children in Uganda!",
	"type  :help iccf<Enter>       for information",
	"",
	"type  :q<Enter>               to exit",
	"type  :help<Enter>  or  <F1>  for on-line help",
	"type  :help version9<Enter>   for version info",
}

var vimSplashCompact = []string{
	"VIM - Vi IMproved",
	"version 9.1.496",
	"by Bram Moolenaar et al.",
	"type  :q<Enter>               to exit",
	"type  :help<Enter>  or  <F1>  for on-line help",
}

func (e *viEditor) lineVisualRows(idx, viewCols, dispCol int) int {
	n := runeLen(expandTabs(e.lines[idx]))
	if n == 0 {
		return 1
	}
	rows := (n + viewCols - 1) / viewCols
	if idx == e.row && e.mode == viInsert && dispCol >= n && n%viewCols == 0 {
		rows++
	}
	return rows
}

func (e *viEditor) visualHighlightCols(idx int, expandedLen int) (int, int) {
	if e.mode != viVisual {
		return -1, -1
	}
	sr, sc, er, ec := e.visualBounds()
	if idx < sr || idx > er {
		return -1, -1
	}
	if e.visLine {
		return 0, max(expandedLen, 1)
	}
	hlStart := 0
	if idx == sr {
		hlStart = visualCol(e.lines[idx], sc)
	}
	hlEnd := max(expandedLen, 1)
	if idx == er {
		hlEnd = max(visualCol(e.lines[idx], ec+1), hlStart+1)
	}
	return hlStart, hlEnd
}

func writeHighlightedSlice(buf *bytes.Buffer, expanded []rune, start, width, hlStart, hlEnd int) {
	segStart := min(start, len(expanded))
	segEnd := min(start+width, len(expanded))
	seg := expanded[segStart:segEnd]
	if hlStart < 0 || hlEnd <= start || hlStart >= start+width {
		buf.WriteString(string(seg))
		return
	}
	// If highlighting an empty line (or trailing highlight on a short visual-line row),
	// ensure at least one highlighted space is visible on the first segment.
	if len(seg) == 0 && start == 0 {
		buf.WriteString("\x1b[7m \x1b[0m")
		return
	}
	relStart := max(hlStart-start, 0)
	relEnd := min(hlEnd-start, len(seg))
	if relStart >= relEnd {
		buf.WriteString(string(seg))
		return
	}
	buf.WriteString(string(seg[:relStart]))
	buf.WriteString("\x1b[7m")
	buf.WriteString(string(seg[relStart:relEnd]))
	buf.WriteString("\x1b[0m")
	buf.WriteString(string(seg[relEnd:]))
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
	dispCol := visualCol(e.curLine(), e.col)

	var buf bytes.Buffer
	buf.Grow(cols*rows + 256)
	buf.WriteString("\x1b[?25l\x1b[H")

	var curRow, curCol int
	if e.wrap {
		curRow, curCol = e.renderWrapped(&buf, cols, textRows, gutter, viewCols, dispCol)
	} else {
		curRow, curCol = e.renderUnwrapped(&buf, cols, textRows, gutter, viewCols, dispCol)
	}

	e.renderStatusLine(&buf, cols, rows, textRows, &curRow, &curCol)
	fmt.Fprintf(&buf, "\x1b[%d;%dH\x1b[?25h", curRow, curCol)
	_, _ = e.raw.Write(buf.Bytes()) //nolint:errcheck // best-effort redraw
}

func (e *viEditor) renderWrapped(buf *bytes.Buffer, cols, textRows, gutter, viewCols, dispCol int) (int, int) {
	if e.row < e.topLine {
		e.topLine = e.row
	}
	curSub := dispCol / viewCols
	curVisRow := curSub
	for i := e.topLine; i < e.row; i++ {
		curVisRow += e.lineVisualRows(i, viewCols, dispCol)
	}
	for curVisRow >= textRows && e.topLine < e.row {
		curVisRow -= e.lineVisualRows(e.topLine, viewCols, dispCol)
		e.topLine++
	}
	firstSkip := 0
	if e.topLine == e.row && curVisRow >= textRows {
		firstSkip = curVisRow - (textRows - 1)
	}

	splash, splashTop := e.activeSplash(cols, textRows)
	curRow, curCol := 1, gutter+1
	screenRow := 0
	idx := e.topLine
	for screenRow < textRows {
		if idx >= len(e.lines) {
			writeTildeOrSplash(buf, cols, screenRow, splash, splashTop)
			buf.WriteString("\x1b[K\r\n")
			screenRow++
			continue
		}
		expanded := []rune(expandTabs(e.lines[idx]))
		totalSub := e.lineVisualRows(idx, viewCols, dispCol)
		hlStart, hlEnd := e.visualHighlightCols(idx, len(expanded))
		startSub := 0
		if idx == e.topLine {
			startSub = firstSkip
		}
		for sub := startSub; sub < totalSub && screenRow < textRows; sub++ {
			if gutter > 0 {
				if sub == 0 {
					fmt.Fprintf(buf, "%*d ", gutter-1, idx+1)
				} else {
					buf.WriteString(strings.Repeat(" ", gutter))
				}
			}
			writeHighlightedSlice(buf, expanded, sub*viewCols, viewCols, hlStart, hlEnd)
			buf.WriteString("\x1b[K\r\n")
			if idx == e.row && sub == curSub {
				curRow = screenRow + 1
				curCol = min(gutter+(dispCol-sub*viewCols)+1, cols)
			}
			screenRow++
		}
		idx++
	}
	return curRow, curCol
}

func (e *viEditor) renderUnwrapped(buf *bytes.Buffer, cols, textRows, gutter, viewCols, dispCol int) (int, int) {
	if e.row < e.topLine {
		e.topLine = e.row
	} else if e.row >= e.topLine+textRows {
		e.topLine = e.row - textRows + 1
	}
	if dispCol < e.leftCol {
		e.leftCol = dispCol
	} else if dispCol >= e.leftCol+viewCols {
		e.leftCol = dispCol - viewCols + 1
	}

	splash, splashTop := e.activeSplash(cols, textRows)
	for i := range textRows {
		idx := e.topLine + i
		if idx < len(e.lines) {
			if gutter > 0 {
				fmt.Fprintf(buf, "%*d ", gutter-1, idx+1)
			}
			expanded := []rune(expandTabs(e.lines[idx]))
			hlStart, hlEnd := e.visualHighlightCols(idx, len(expanded))
			writeHighlightedSlice(buf, expanded, e.leftCol, viewCols, hlStart, hlEnd)
		} else {
			writeTildeOrSplash(buf, cols, i, splash, splashTop)
		}
		buf.WriteString("\x1b[K\r\n")
	}
	curRow := e.row - e.topLine + 1
	curCol := min(gutter+(dispCol-e.leftCol)+1, cols)
	return curRow, curCol
}

func (e *viEditor) activeSplash(cols, textRows int) ([]string, int) {
	if !e.showSplash || e.flavor != ViVim || e.filename != "" {
		return nil, 0
	}
	if len(e.lines) != 1 || e.lines[0] != "" || cols < 48 {
		return nil, 0
	}
	if textRows >= len(vimSplashFull)+2 {
		top := max((textRows-len(vimSplashFull))/2, 1)
		return vimSplashFull, top
	}
	if textRows >= len(vimSplashCompact)+2 {
		top := max((textRows-len(vimSplashCompact))/2, 1)
		return vimSplashCompact, top
	}
	return nil, 0
}

func writeTildeOrSplash(buf *bytes.Buffer, cols, screenRow int, splash []string, splashTop int) {
	buf.WriteByte('~')
	if splash == nil {
		return
	}
	si := screenRow - splashTop
	if si < 0 || si >= len(splash) {
		return
	}
	msg := splash[si]
	if msg == "" {
		return
	}
	pad := max((cols-len(msg))/2-1, 1)
	buf.WriteString(strings.Repeat(" ", pad))
	buf.WriteString(truncateRunes(msg, max(cols-1-pad, 0)))
}

func (e *viEditor) renderStatusLine(buf *bytes.Buffer, cols, rows, textRows int, curRow, curCol *int) {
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
		*curRow = rows
		*curCol = runeLen(line) + 1
	default:
		left := e.status
		if left == "" && e.flavor == ViBusyBox {
			left = e.busyBoxStatus()
		}
		ruler := e.formatRuler(textRows)
		if e.statusErr && left != "" {
			buf.WriteString("\x1b[7m")
			buf.WriteString(truncateRunes(left, cols))
			buf.WriteString("\x1b[0m\x1b[K")
			return
		}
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

func (e *viEditor) formatRuler(textRows int) string {
	if !e.showRuler {
		return ""
	}
	pos := fmt.Sprintf("%d,%d", e.row+1, e.col+1)
	if e.flavor != ViVim {
		return pos
	}
	var pct string
	switch {
	case len(e.lines) <= textRows && e.topLine == 0:
		pct = "All"
	case e.topLine == 0:
		pct = "Top"
	case e.topLine+textRows >= len(e.lines):
		pct = "Bot"
	default:
		p := e.topLine * 100 / max(len(e.lines)-textRows, 1)
		pct = fmt.Sprintf("%2d%%", min(max(p, 1), 99))
	}
	return fmt.Sprintf("%-10s %3s", pos, pct)
}

func (e *viEditor) busyBoxStatus() string {
	modeChar := "-"
	if e.mode == viInsert {
		modeChar = "I"
	}
	name := e.filename
	if name == "" {
		name = "No file"
	}
	var tags string
	if e.readOnly {
		tags += " [Readonly]"
	}
	if e.dirty {
		tags += " [Modified]"
	}
	pct := (e.row + 1) * 100 / max(len(e.lines), 1)
	return fmt.Sprintf("%s %s%s %d/%d %d%%", modeChar, name, tags, e.row+1, len(e.lines), pct)
}
