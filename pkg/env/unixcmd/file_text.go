package unixcmd

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Text classes of encoding.c's text_chars: never text, plain ASCII text,
// ISO-8859 text, and non-ISO extended ASCII.
const (
	textNo = iota
	textASCII
	textISO
	textExt
)

// textClass is text_chars for release rel; 5.48 made SUB (^Z) text.
func textClass(c byte, rel int) int {
	switch {
	case c >= 7 && c <= 13, c == 0x1b, c >= 0x20 && c <= 0x7e, c == 0x1a && rel >= 548:
		return textASCII
	case c == 0x85, c >= 0xa0:
		return textISO
	case c >= 0x80:
		return textExt
	default:
		return textNo
	}
}

// fileText is file_encoding's verdict: the encoding's name and the text
// decoded into runes, or binary.
type fileText struct {
	code   string
	runes  []rune
	binary bool
}

// fileEncoding is file_encoding.
func fileEncoding(rel int, d []byte) fileText {
	if rel >= 538 && len(d) > 64<<10 {
		d = d[:64<<10] // FILE_ENCODING_MAX
	}
	newer := rel >= 541
	all := func(ok func(int) bool) bool {
		for _, c := range d {
			if !ok(textClass(c, rel)) {
				return false
			}
		}
		return true
	}
	bytesAsRunes := func() []rune {
		r := make([]rune, len(d))
		for i, c := range d {
			r[i] = rune(c)
		}
		return r
	}
	switch {
	case all(func(k int) bool { return k == textASCII }):
		if rel >= 532 && bytes.HasPrefix(d, []byte("+/v")) && len(d) > 3 && strings.IndexByte("89+/", d[3]) >= 0 {
			return fileText{code: pick(newer, "Unicode text, UTF-7", "UTF-7 Unicode"), runes: bytesAsRunes()}
		}
		return fileText{code: "ASCII", runes: bytesAsRunes()}
	case len(d) > 3 && bytes.HasPrefix(d, []byte("\xef\xbb\xbf")):
		if r, level := fileUTF8(rel, d[3:]); level > 0 {
			return fileText{code: pick(newer, "Unicode text, UTF-8 (with BOM)", "UTF-8 Unicode (with BOM)"), runes: r}
		}
	default:
	}
	if r, level := fileUTF8(rel, d); level > 1 {
		return fileText{code: pick(newer, "Unicode text, UTF-8", "UTF-8 Unicode"), runes: r}
	}
	if r, bigEndian, ok := fileUTF16(rel, d); ok {
		if newer {
			return fileText{code: "Unicode text, UTF-16, " + pick(bigEndian, "big-endian", "little-endian"), runes: r}
		}
		return fileText{code: pick(bigEndian, "Big-endian UTF-16 Unicode", "Little-endian UTF-16 Unicode"), runes: r}
	}
	if all(func(k int) bool { return k == textASCII || k == textISO }) {
		return fileText{code: "ISO-8859", runes: bytesAsRunes()}
	}
	if all(func(k int) bool { return k != textNo }) {
		return fileText{code: "Non-ISO extended-ASCII", runes: bytesAsRunes()}
	}
	return fileText{binary: true}
}

func pick(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

// fileUTF8 is file_looks_utf8: -1 for invalid UTF-8, 0 for UTF-8 with
// control characters, 1 for plain ASCII, and 2 with multibyte sequences.
// A sequence the buffer cuts short still counts.
func fileUTF8(rel int, d []byte) (runes []rune, level int) {
	var out []rune
	ctrl, multibyte := false, false
	for i := 0; i < len(d); {
		c := d[i]
		if c < 0x80 {
			ctrl = ctrl || textClass(c, rel) != textASCII
			out = append(out, rune(c))
			i++
			continue
		}
		r, n := utf8.DecodeRune(d[i:])
		if r == utf8.RuneError && n <= 1 {
			if !utf8.FullRune(d[i:]) && c >= 0xc2 && c <= 0xf4 {
				break // cut short by the end of the buffer
			}
			return nil, -1
		}
		out = append(out, r)
		multibyte = true
		i += n
	}
	switch {
	case ctrl:
		return out, 0
	case multibyte:
		return out, 2
	default:
		return out, 1
	}
}

// fileUTF16 is looks_ucs16: a byte order mark, then 16-bit units whose
// ASCII ones are all text.
func fileUTF16(rel int, d []byte) (runes []rune, bigEndian, ok bool) {
	if len(d) < 2 || len(d)%2 != 0 {
		return nil, false, false
	}
	bigEndian = d[0] == 0xfe && d[1] == 0xff
	if !bigEndian && (d[0] != 0xff || d[1] != 0xfe) {
		return nil, false, false
	}
	var out []rune
	for i := 2; i+1 < len(d); i += 2 {
		u := rune(d[i]) | rune(d[i+1])<<8
		if bigEndian {
			u = rune(d[i])<<8 | rune(d[i+1])
		}
		if u == 0xfffe || (u < 128 && textClass(byte(u), rel) != textASCII) { //nolint:gosec // u < 128
			return nil, false, false
		}
		out = append(out, u)
	}
	return out, bigEndian, true
}

// textMagic is the TEXTTEST soft magic followed by file_ascmagic, or
// "data" when the bytes are not text.
func (c FileConfig) textMagic(d []byte) string {
	for len(d) > 1 && d[len(d)-1] == 0 {
		d = d[:len(d)-1] // trim_nuls
	}
	enc := fileEncoding(c.Release, d)
	if enc.binary || len(d) <= 1 {
		return "data"
	}
	soft := fileTextSoft(c.Release, d)
	if c.Release < 532 {
		if soft != "" {
			return soft
		}
		return fileASCII503(d, enc)
	}

	var b strings.Builder
	executable := false
	switch {
	case soft == "":
	case strings.HasSuffix(soft, " text"):
		b.WriteString(strings.TrimSuffix(soft, " text") + ", ")
	case strings.HasSuffix(soft, " text executable"):
		b.WriteString(strings.TrimSuffix(soft, " text executable") + ", ")
		executable = true
	default:
		b.WriteString(soft + ", ")
	}
	b.WriteString(enc.code + " text")
	if executable {
		b.WriteString(" executable")
	}
	lines := scanLines(enc.runes)
	if c.Release >= 548 && lines.seenCR && lines.cr == 0 && lines.crlf == 0 {
		lines.cr++ // a lone final CR
	}
	if lines.long > 0 {
		if c.Release >= 541 {
			fmt.Fprintf(&b, ", with very long lines (%d)", lines.long)
		} else {
			b.WriteString(", with very long lines")
		}
	}
	b.WriteString(lines.terminators())
	return b.String()
}

// textLines is what file_ascmagic counts.
type textLines struct {
	crlf, lf, cr, nel int
	long              int // the longest line past MAXLINELEN (300)
	escapes, overs    bool
	seenCR            bool
}

func scanLines(runes []rune) textLines {
	var t textLines
	lastEnd := -1
	for i, r := range runes {
		if r == '\n' {
			if t.seenCR {
				t.crlf++
			} else {
				t.lf++
			}
			lastEnd = i
		} else if t.seenCR {
			t.cr++
		}
		t.seenCR = r == '\r'
		if t.seenCR {
			lastEnd = i
		}
		if r == 0x85 {
			t.nel++
			lastEnd = i
		}
		if i > lastEnd+300 {
			t.long = max(t.long, i-lastEnd)
		}
		t.escapes = t.escapes || r == 0x1b
		t.overs = t.overs || r == '\b'
	}
	return t
}

// terminators reports line terminators other than LF, or their absence,
// with escapes and overstriking.
func (t textLines) terminators() string {
	var b strings.Builder
	if t.crlf+t.cr+t.nel > 0 || t.lf == 0 {
		b.WriteString(", with")
		if t.crlf+t.cr+t.nel+t.lf == 0 {
			b.WriteString(" no")
		}
		var parts []string
		for _, p := range []struct {
			name string
			n    int
		}{{"CRLF", t.crlf}, {"CR", t.cr}, {"LF", t.lf}, {"NEL", t.nel}} {
			if p.n > 0 {
				parts = append(parts, " "+p.name)
			}
		}
		b.WriteString(strings.Join(parts, ","))
		b.WriteString(" line terminators")
	}
	if t.escapes {
		b.WriteString(", with escape sequences")
	}
	if t.overs {
		b.WriteString(", with overstriking")
	}
	return b.String()
}

// fileASCII503 is file 5.03's ascmagic: names.h's token guesses at a
// subtype in place of text soft magic.
func fileASCII503(d []byte, enc fileText) string {
	subtype := ""
	tokens := []struct{ word, kind string }{
		{"msgid", "PO (gettext message catalogue)"},
		{"dnl", "M4 macro language pre-processor"},
		{"import", "Java program"},
		{`"libhdr"`, "BCPL program"},
		{`"LIBHDR"`, "BCPL program"},
		{"//", "C++ program"},
		{"template", "C++ program"},
		{"virtual", "C++ program"},
		{"class", "C++ program"},
		{"public:", "C++ program"},
		{"private:", "C++ program"},
		{"/*", "C program"},
		{"#include", "C program"},
		{"char", "C program"},
		{"The", "English"},
		{"the", "English"},
		{"double", "C program"},
		{"extern", "C program"},
		{"float", "C program"},
		{"struct", "C program"},
		{"union", "C program"},
		{"CFLAGS", "make commands"},
		{"LDFLAGS", "make commands"},
		{"all:", "make commands"},
		{".PRECIOUS", "make commands"},
		{".ascii", "assembler program"},
		{".asciiz", "assembler program"},
		{".byte", "assembler program"},
		{".even", "assembler program"},
		{".globl", "assembler program"},
		{".text", "assembler program"},
		{"clr", "assembler program"},
		{"(input,", "Pascal program"},
		{"program", "Pascal program"},
		{"record", "Pascal program"},
		{"dcl", "PL/1 program"},
		{"Received:", "mail"},
		{">From", "mail"},
		{"Return-Path:", "mail"},
		{"Cc:", "mail"},
		{"Newsgroups:", "news"},
		{"Path:", "news"},
		{"Organization:", "news"},
		{"href=", "HTML document"},
		{"HREF=", "HTML document"},
		{"<body", "HTML document"},
		{"<BODY", "HTML document"},
		{"<html", "HTML document"},
		{"<HTML", "HTML document"},
		{"<!--", "HTML document"},
	}
words:
	for w := range strings.FieldsSeq(string(enc.runes)) {
		for _, t := range tokens {
			if w == t.word {
				subtype = t.kind
				break words
			}
		}
	}
	var b strings.Builder
	b.WriteString(enc.code)
	if subtype != "" {
		b.WriteString(" " + subtype)
	}
	b.WriteString(" text")
	t := scanLines(enc.runes)
	if t.long > 0 {
		b.WriteString(", with very long lines")
	}
	if t.seenCR && len(d) < 256<<10 {
		t.cr++ // a final CR, as 5.03 counted it
	}
	b.WriteString(t.terminators())
	return b.String()
}

// fileShells are the commands magic's interpreter paths, matched as whole
// words after "#!" and optional blanks.
var fileShells = []struct{ path, desc string }{
	{"/bin/sh", "POSIX shell script text executable"},
	{"/bin/csh", "C shell script text executable"},
	{"/bin/ksh", "Korn shell script text executable"},
	{"/bin/tcsh", "Tenex C shell script text executable"},
	{"/usr/bin/tcsh", "Tenex C shell script text executable"},
	{"/usr/local/tcsh", "Tenex C shell script text executable"},
	{"/usr/local/bin/tcsh", "Tenex C shell script text executable"},
	{"/bin/zsh", "Paul Falstad's zsh script text executable"},
	{"/usr/bin/zsh", "Paul Falstad's zsh script text executable"},
	{"/usr/local/bin/zsh", "Paul Falstad's zsh script text executable"},
	{"/usr/bin/env zsh", "Paul Falstad's zsh script text executable"},
	{"/bin/ash", "Neil Brown's ash script text executable"},
	{"/usr/bin/ash", "Neil Brown's ash script text executable"},
	{"/usr/local/bin/ash", "Neil Brown's ash script text executable"},
	{"/usr/local/bin/ae", "Neil Brown's ae script text executable"},
	{"/bin/nawk", "new awk script text executable"},
	{"/usr/bin/nawk", "new awk script text executable"},
	{"/usr/local/bin/nawk", "new awk script text executable"},
	{"/bin/gawk", "GNU awk script text executable"},
	{"/usr/bin/gawk", "GNU awk script text executable"},
	{"/usr/local/bin/gawk", "GNU awk script text executable"},
	{"/bin/awk", "awk script text executable"},
	{"/usr/bin/awk", "awk script text executable"},
	{"/bin/rc", "Plan 9 rc shell script text executable"},
	{"/bin/bash", "Bourne-Again shell script text executable"},
	{"/usr/bin/bash", "Bourne-Again shell script text executable"},
	{"/usr/local/bash", "Bourne-Again shell script text executable"},
	{"/usr/local/bin/bash", "Bourne-Again shell script text executable"},
	{"/usr/bin/env bash", "Bourne-Again shell script text executable"},
	{"/bin/env bash", "Bourne-Again shell script text executable"},
	{"/bin/dash", "Dash shell script text executable"},
	{"/usr/bin/dash", "Dash shell script text executable"},
	{"/usr/local/bin/fish", "fish shell script text executable"},
	{"/usr/bin/fish", "fish shell script text executable"},
	{"/usr/bin/env fish", "fish shell script text executable"},
	{"/bin/lua", "Lua script text executable"},
	{"/usr/bin/lua", "Lua script text executable"},
	{"/usr/bin/env lua", "Lua script text executable"},
	{"/bin/env lua", "Lua script text executable"},
}

// fileScriptPrefixes are interpreter rules matched as prefixes, as search
// rules match.
var fileScriptPrefixes = []struct{ path, desc string }{
	{"/usr/bin/python", "Python script text executable"},
	{"/usr/local/bin/python", "Python script text executable"},
	{"/usr/bin/env python", "Python script text executable"},
	{"/usr/bin/ruby", "Ruby script text executable"},
	{"/usr/local/bin/ruby", "Ruby script text executable"},
	{"/usr/bin/env ruby", "Ruby script text executable"},
	{"/usr/local/bin/php", "PHP script text executable"},
	{"/usr/bin/php", "PHP script text executable"},
	{"/usr/bin/tclsh", "Tcl/Tk script text executable"},
	{"/usr/bin/texlua", "LuaTex script text executable"},
	{"/usr/bin/luatex", "LuaTex script text executable"},
	{"/usr/bin/stap", "Systemtap script text executable"},
	{"/sbin/openrc-run", "OpenRC script text executable"},
}

var fileBlanks = regexp.MustCompile(`[ \t]+`)

// fileTextSoft is the TEXTTEST soft magic a shell user meets: interpreter
// lines, markup, and source code. Rules are tried strongest first.
func fileTextSoft(rel int, d []byte) string {
	if line, ok := bytes.CutPrefix(d, []byte("#!")); ok {
		line, _, _ = bytes.Cut(line, []byte("\n"))
		interp := fileBlanks.ReplaceAllString(strings.TrimLeft(string(line), " \t"), " ")
		for _, s := range fileShells {
			if rest, ok := strings.CutPrefix(interp, s.path); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\r') {
				if rel < 535 && strings.Contains(s.desc, "fish") || rel < 548 && strings.Contains(s.desc, "Lua") {
					break
				}
				return s.desc
			}
		}
		for _, s := range fileScriptPrefixes {
			if strings.HasPrefix(interp, s.path) {
				return s.desc
			}
		}
		for _, node := range []string{"/bin/node", "/usr/bin/node", "/bin/nodejs", "/usr/bin/nodejs", "/usr/bin/env node"} {
			if strings.HasPrefix(string(line), node) || strings.HasPrefix(interp, node) {
				return "Node.js script executable"
			}
		}
		if rest, ok := strings.CutPrefix(interp, "/usr/bin/env"); ok {
			if rest = strings.TrimSpace(fileStringT([]byte(rest))); rest != "" {
				return "a " + rest + " script text executable"
			}
			return "a"
		}
		return "a " + fileStringT([]byte(interp)) + " script text executable"
	}
	head := d[:min(len(d), 4096+64)]
	lower := bytes.ToLower(head)
	switch {
	case bytes.HasPrefix(lower, []byte("<?php")), bytes.HasPrefix(d, []byte("<?\n")), bytes.HasPrefix(d, []byte("<?\r")):
		return "PHP script text"
	case bytes.HasPrefix(d, []byte(`<?xml version="`)):
		if len(d) > 15 && d[15] != 0 {
			return "XML " + string(d[15:min(len(d), 18)]) + " document text"
		}
		return "XML"
	case bytes.HasPrefix(lower, []byte("<?xml")):
		return "XML document text"
	}
	for _, tag := range []string{
		"<!doctype html", "<html>", "<head>", "<head ", "<title>", "<title ", "<html ",
		"<script>", "<script ", "<style>", "<style ", "<table>", "<table ", "<a href=",
	} {
		if bytes.Contains(lower, []byte(tag)) {
			return "HTML document text"
		}
	}
	if s := fileSourceText(d[:min(len(d), 8192)]); s != "" {
		return s
	}
	switch {
	case bytes.Contains(lower, []byte("<!doctype")), bytes.Contains(lower, []byte("<!--")):
		return "exported SGML document text"
	default:
		return ""
	}
}

// fileSourceRules are c-lang's and python's regexes over lines.
var fileSourceRules = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?m)^#include`), "C source text"},
	{regexp.MustCompile(`(?m)^#\s*pragma`), "C source text"},
	{regexp.MustCompile(`(?ms)^#\s*(if|ifn)def.*^#\s*(endif$|define)`), "C source text"}, //nolint:gocritic // the second ^ is a later line's start
	{regexp.MustCompile(`(?m)^\s*extern\s+`), "C source text"},
	{regexp.MustCompile(`(?m)^struct\s+`), "C source text"},
	{regexp.MustCompile(`(?m)^union\s+`), "C source text"},
	{regexp.MustCompile(`(?m)^namespace\s+[_[:alpha:]]{1,30}\s*\{`), "C++ source text"},
	{regexp.MustCompile(`(?m)^using[[:space:]]+(namespace )?std(::)?[[:alpha:]]*[[:space:]]*;`), "C++ source text"},
	{regexp.MustCompile(`(?m)^from[ \t]+([A-Za-z0-9_]|\.)+[ \t]+import.*$`), "Python script text executable"},
	{regexp.MustCompile(`(?m)^import [_[:alpha:]]+ as [[:alpha:]]\s*$`), "Python script text executable"},
	{regexp.MustCompile(`(?s)if __name__.{0,64}['"]__main__['"]`), "Python script text executable"},
	{regexp.MustCompile(`(?s)def __init__.{0,64}self`), "Python script text executable"},
	{regexp.MustCompile(`(?m)^class [_[:alpha:]]+(\(.*\))? *:([ \t]+pass)?$`), "Python script text executable"},
}

func fileSourceText(d []byte) string {
	for _, r := range fileSourceRules {
		if r.re.Match(d) {
			return r.desc
		}
	}
	return ""
}
