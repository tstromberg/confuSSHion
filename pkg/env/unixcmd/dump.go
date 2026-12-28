package unixcmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// DumpCommands returns GNU coreutils od, vim's xxd, and util-linux hexdump
// and hd, by name, for Linux userlands. Each runs only where its binary is in
// the persona's file tree. Their output matches od 9.12, xxd 2023-10-25 and
// hexdump 2.42 byte for byte for the options they take; options they do not
// take go to the LLM.
func DumpCommands() map[string]shell.Command {
	return map[string]shell.Command{"od": Od, "xxd": Xxd, "hexdump": Hexdump, "hd": Hexdump}
}

// dumpErrText words a file error as the C library would.
func dumpErrText(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	default:
		return err.Error()
	}
}

// readDumpInput reads the named files, or stdin for none or "-", end to end,
// reporting each one it cannot read as "prog: name: reason".
func readDumpInput(p *shell.Proc, prog string, files []string) (data []byte, failed int) {
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		var b []byte
		var err error
		if name == "-" {
			b, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			b, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			p.Errorf("%s: %s: %s", prog, name, dumpErrText(err))
			failed++
			continue
		}
		data = append(data, b...)
	}
	return data, failed
}

// parseDumpSize parses a byte count or offset as GNU and util-linux do:
// decimal, 0x hex or 0 octal, with an optional b, k, K, m, M or G multiplier.
func parseDumpSize(s string) (int64, bool) {
	mult := int64(1)
	for _, suf := range []struct {
		s string
		m int64
	}{
		{"KiB", 1 << 10},
		{"MiB", 1 << 20},
		{"GiB", 1 << 30},
		{"kB", 1000},
		{"KB", 1000},
		{"MB", 1000 * 1000},
		{"b", 512},
		{"k", 1 << 10},
		{"K", 1 << 10},
		{"m", 1 << 20},
		{"M", 1 << 20},
		{"G", 1 << 30},
	} {
		if rest, ok := strings.CutSuffix(s, suf.s); ok && rest != "" && !strings.HasPrefix(strings.ToLower(s), "0x") {
			s, mult = rest, suf.m
			break
		}
	}
	n, err := strconv.ParseInt(s, 0, 64)
	if err != nil || n < 0 || n > math.MaxInt64/mult {
		return 0, false
	}
	return n * mult, true
}

// window returns data from skip for at most limit bytes (all for limit < 0).
func window(data []byte, skip, limit int64) []byte {
	data = data[min(skip, int64(len(data))):]
	if limit >= 0 && limit < int64(len(data)) {
		data = data[:limit]
	}
	return data
}

// odSpec is one od output type: kind a, c, d, o, u or x of size bytes,
// printed in width digits, plus pad spare columns per line that align it with
// the widest type; z appends the bytes as text.
type odSpec struct {
	size  int
	width int
	pad   int
	kind  byte
	z     bool
}

var odNames = [...]string{
	"nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff", "cr", "so", "si",
	"dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em", "sub", "esc", "fs", "gs", "rs", "us", "sp",
}

// odCharName renders b for od -c, as hexdump -c does too.
func odCharName(b byte) string {
	switch b {
	case 0:
		return `\0`
	case '\a':
		return `\a`
	case '\b':
		return `\b`
	case '\f':
		return `\f`
	case '\n':
		return `\n`
	case '\r':
		return `\r`
	case '\t':
		return `\t`
	case '\v':
		return `\v`
	}
	if b >= 0x20 && b < 0x7f {
		return string(rune(b))
	}
	return fmt.Sprintf("%03o", b)
}

func (s *odSpec) field(b []byte) string {
	switch s.kind {
	case 'c':
		return odCharName(b[0])
	case 'a':
		c := b[0] & 0x7f
		switch {
		case int(c) < len(odNames):
			return odNames[c]
		case c == 0x7f:
			return "del"
		default:
			return string(rune(c))
		}
	default:
	}
	var u uint64
	switch s.size {
	case 1:
		u = uint64(b[0])
	case 2:
		u = uint64(binary.LittleEndian.Uint16(b))
	case 4:
		u = uint64(binary.LittleEndian.Uint32(b))
	default:
		u = binary.LittleEndian.Uint64(b)
	}
	switch s.kind {
	case 'o':
		return fmt.Sprintf("%0*o", s.width, u)
	case 'x':
		return fmt.Sprintf("%0*x", s.width, u)
	case 'u':
		return strconv.FormatUint(u, 10)
	default: // 'd': sign-extend from size bytes
		shift := 64 - 8*uint(s.size)
		return strconv.FormatInt(int64(u<<shift)>>shift, 10) //nolint:gosec // two's complement, as intended
	}
}

// parseOdType parses one -t argument into specs. A floating point type, which
// od takes but this does not, reports unsupported.
func parseOdType(t string) (specs []odSpec, bad byte, unsupported bool) {
	widths := map[byte]map[int]int{
		'o': {1: 3, 2: 6, 4: 11, 8: 22},
		'u': {1: 3, 2: 5, 4: 10, 8: 20},
		'd': {1: 4, 2: 6, 4: 11, 8: 20},
		'x': {1: 2, 2: 4, 4: 8, 8: 16},
	}
	for i := 0; i < len(t); {
		kind := t[i]
		i++
		switch kind {
		case 'a', 'c':
			specs = append(specs, odSpec{kind: kind, size: 1, width: 3})
		case 'd', 'o', 'u', 'x':
			size := 4
			if i < len(t) {
				switch c := t[i]; {
				case c == 'C':
					size, i = 1, i+1
				case c == 'S':
					size, i = 2, i+1
				case c == 'I':
					size, i = 4, i+1
				case c == 'L':
					size, i = 8, i+1
				case c >= '0' && c <= '9':
					j := i
					for j < len(t) && t[j] >= '0' && t[j] <= '9' {
						j++
					}
					n, err := strconv.Atoi(t[i:j])
					if err != nil || widths[kind][n] == 0 {
						return nil, 0, true
					}
					size, i = n, j
				default:
				}
			}
			specs = append(specs, odSpec{kind: kind, size: size, width: widths[kind][size]})
		case 'f':
			return nil, 0, true
		default:
			return nil, kind, false
		}
		if i < len(t) && t[i] == 'z' {
			specs[len(specs)-1].z = true
			i++
		}
	}
	return specs, 0, false
}

// odOpts are the od options Od takes.
type odOpts struct {
	specs   []odSpec
	skip    int64
	limit   int64
	perLine int
	radix   byte
	all     bool
	bsd     bool
}

// odLong maps od's long options that take a value to their short forms.
var odLong = map[string]byte{"format": 't', "address-radix": 'A', "skip-bytes": 'j', "read-bytes": 'N'}

// odOld maps od's traditional options to the types they stand for.
var odOld = map[byte]string{'a': "a", 'b': "o1", 'c': "c", 'd': "u2", 'i': "dI", 'l': "dL", 'o': "o2", 's': "d2", 'x': "x2"}

// Od implements GNU coreutils od(1).
func Od(ctx context.Context, p *shell.Proc) int {
	return runOd(ctx, p, odOpts{limit: -1, perLine: 16, radix: 'o'})
}

// BSDOd implements FreeBSD's od(1) for integer and character formats.
func BSDOd(ctx context.Context, p *shell.Proc) int {
	return runOd(ctx, p, odOpts{limit: -1, perLine: 16, radix: 'o', bsd: true})
}

func runOd(ctx context.Context, p *shell.Proc, o odOpts) int {
	var files []string
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		used, rc := 0, 0
		switch {
		case arg == "--":
			files = append(files, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(arg, "--"):
			if o.bsd {
				return o.usage(p, "illegal option -- %s", arg[2:])
			}
			used, rc = o.long(p, arg, args[i+1:])
		case len(arg) < 2 || arg[0] != '-':
			files = append(files, arg)
		default:
			used, rc = o.short(p, arg, args[i+1:])
		}
		if rc < 0 {
			return p.Delegate(ctx)
		}
		if rc > 0 {
			return rc
		}
		i += used
	}
	if len(o.specs) == 0 {
		o.specs = mustOdType("o2")
	}
	if o.perLine <= 0 {
		o.perLine = 16
	}

	data, failed := readDumpInput(p, "od", files)
	if failed > 0 && failed == max(len(files), 1) {
		return 1
	}
	if o.bsd && o.skip > int64(len(data)) {
		p.Errorf("od: cannot skip past end of input")
		return 1
	}
	writeOd(p, window(data, o.skip, o.limit), o)
	if failed > 0 {
		return 1
	}
	return 0
}

// usage reports an option error in the selected dialect.
func (o *odOpts) usage(p *shell.Proc, format string, a ...any) int {
	if o.bsd {
		p.Errorf("od: "+format, a...)
		p.Errorf("usage: od [-aBbcDdeFfHhIiLlOosvXx] [-A base] [-j skip] [-N length] [-t type] [file ...]")
		return 1
	}
	p.Errorf("od: "+format+"\nTry 'od --help' for more information.", a...)
	return 1
}

// odBadNumber reports v, the value of option name, as no count, as gnulib's
// xstrtol_fatal does: a number followed by anything else has a bad suffix.
func odBadNumber(p *shell.Proc, name, v string) int {
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		p.Errorf("od: invalid suffix in %s argument ‘%s’", name, v)
	} else {
		p.Errorf("od: invalid %s argument ‘%s’", name, v)
	}
	return 1
}

// long applies the long option arg, whose value may be the first of rest.
// It returns how many of rest it used, and 0 to go on, 1 to exit 1, or -1 to
// hand the command to the LLM.
func (o *odOpts) long(p *shell.Proc, arg string, rest []string) (used, rc int) {
	name, val, hasVal := strings.Cut(arg[2:], "=")
	switch name {
	case "output-duplicates":
		o.all = true
		return 0, 0
	case "width":
		return 0, o.width(p, "--width", val, hasVal)
	default:
	}
	opt, ok := odLong[name]
	if !ok {
		return 0, o.usage(p, "unrecognized option '%s'", arg)
	}
	if !hasVal {
		if len(rest) == 0 {
			return 0, o.usage(p, "option '--%s' requires an argument", name)
		}
		val, used = rest[0], 1
	}
	return used, o.set(p, opt, "--"+name, val)
}

// short applies the cluster of short options arg, as long does.
func (o *odOpts) short(p *shell.Proc, arg string, rest []string) (used, rc int) {
	for j := 1; j < len(arg); j++ {
		opt := arg[j]
		t := odOld[opt]
		if o.bsd {
			switch opt {
			case 'B':
				t = "o2"
			case 'D':
				t = "u4"
			case 'h':
				t = "x2"
			case 'H', 'X':
				t = "x4"
			case 'I', 'L':
				t = "dL"
			case 'O':
				t = "o4"
			case 'e', 'F', 'f':
				return 0, -1
			}
		}
		if t != "" {
			o.specs = append(o.specs, mustOdType(t)...)
			continue
		}
		switch opt {
		case 'v':
			o.all = true
		case 'w':
			if o.bsd {
				return 0, o.usage(p, "illegal option -- %c", opt)
			}
			return 0, o.width(p, "-w", arg[j+1:], j+1 < len(arg))
		case 'A', 'j', 'N', 't':
			v := arg[j+1:]
			if v == "" {
				if len(rest) == 0 {
					return 0, o.usage(p, "option requires an argument -- '%c'", opt)
				}
				v, used = rest[0], 1
			}
			return used, o.set(p, opt, "-"+string(opt), v)
		default:
			if o.bsd {
				return 0, o.usage(p, "illegal option -- %c", opt)
			}
			return 0, o.usage(p, "invalid option -- '%c'", opt)
		}
	}
	return 0, 0
}

// width applies -w: 32 bytes a line, or v's count if it has one.
func (o *odOpts) width(p *shell.Proc, name, v string, has bool) int {
	o.perLine = 32
	if !has {
		return 0
	}
	n, ok := parseDumpSize(v)
	if !ok {
		return odBadNumber(p, name, v)
	}
	o.perLine = int(n)
	return 0
}

// set applies the option opt, spelled name, with value v, returning as long.
func (o *odOpts) set(p *shell.Proc, opt byte, name, v string) int {
	switch opt {
	case 'A':
		if len(v) != 1 || strings.IndexByte("doxn", v[0]) < 0 {
			if o.bsd {
				p.Errorf("od: %s: invalid address base", v)
				return 1
			}
			p.Errorf("od: invalid output address radix '%s'; it must be one character from [doxn]", v)
			return 1
		}
		o.radix = v[0]
	case 'j', 'N':
		n, ok := parseDumpSize(v)
		if o.bsd && (!ok || (opt == 'N' && n == 0)) {
			reason := "invalid skip amount"
			if opt == 'N' {
				reason = "invalid length"
			}
			p.Errorf("od: %s: %s", v, reason)
			return 1
		}
		if !ok {
			return odBadNumber(p, name, v)
		}
		if opt == 'j' {
			o.skip = n
		} else {
			o.limit = n
		}
	default: // 't'
		specs, bad, unsupported := parseOdType(v)
		if unsupported {
			return -1
		}
		if o.bsd && (bad != 0 || strings.Contains(v, "z") || v == "") {
			p.Errorf("od: %s: invalid type string", v)
			return 1
		}
		if bad != 0 {
			p.Errorf("od: invalid character '%c' in type string ‘%s’", bad, v)
			return 1
		}
		o.specs = append(o.specs, specs...)
	}
	return 0
}

func mustOdType(t string) []odSpec {
	s, _, _ := parseOdType(t)
	return s
}

// writeOd prints data as od does, aligning the specs' columns as od.c's
// write_block and print_N do.
func writeOd(p *shell.Proc, data []byte, o odOpts) {
	specs, radix, base, perLine, all := o.specs, o.radix, o.skip, o.perLine, o.all
	blockWidth := 0
	for _, s := range specs {
		blockWidth = max(blockWidth, (s.width+1)*(perLine/s.size))
	}
	for i := range specs {
		specs[i].pad = blockWidth - specs[i].width*(perLine/specs[i].size)
	}
	addr := func(off int64) string {
		switch radix {
		case 'x':
			if o.bsd {
				return fmt.Sprintf("%07x", off)
			}
			return fmt.Sprintf("%06x", off)
		case 'd':
			return fmt.Sprintf("%07d", off)
		case 'n':
			return ""
		default:
			return fmt.Sprintf("%07o", off)
		}
	}
	var b strings.Builder
	var prev []byte
	starred := false
	for off := 0; off < len(data); off += perLine {
		line := data[off:min(off+perLine, len(data))]
		if !all && len(line) == perLine && prev != nil && bytes.Equal(line, prev) {
			if !starred {
				b.WriteString("*\n")
				starred = true
			}
			continue
		}
		prev, starred = line, false
		block := make([]byte, perLine)
		copy(block, line)
		lead := addr(base + int64(off))
		for si, s := range specs {
			if o.bsd {
				if si > 0 || radix == 'n' {
					b.WriteString("         ")
				} else {
					b.WriteString(lead + "  ")
				}
				s.writeBSDRow(&b, block, len(line))
				continue
			}
			if si == 0 {
				b.WriteString(lead)
			} else {
				b.WriteString(strings.Repeat(" ", len(lead)))
			}
			fields := perLine / s.size
			blank := (perLine - len(line)) / s.size
			padLeft := s.pad
			for i := fields; i > blank; i-- {
				next := s.pad * (i - 1) / fields
				k := fields - i
				fmt.Fprintf(&b, "%*s", padLeft-next+s.width, s.field(block[k*s.size:(k+1)*s.size]))
				padLeft = next
			}
			if s.z {
				b.WriteString(strings.Repeat(" ", blank*s.width+s.pad*blank/fields))
				b.WriteString("  >")
				for _, c := range line {
					if c < 0x20 || c >= 0x7f {
						c = '.'
					}
					b.WriteByte(c)
				}
				b.WriteByte('<')
			}
			b.WriteByte('\n')
		}
	}
	if radix != 'n' {
		b.WriteString(addr(base + int64(len(data))))
		b.WriteByte('\n')
	}
	p.Printf("%s", b.String())
}

func (s odSpec) writeBSDRow(out *strings.Builder, block []byte, count int) {
	width := 4 * s.size
	character := s.kind == 'a' || s.kind == 'c'
	for i := 0; i < len(block); i += s.size {
		lastCharacter := character && i == len(block)-1
		if i >= count {
			padding := width
			if lastCharacter {
				padding--
			}
			out.WriteString(strings.Repeat(" ", padding))
			continue
		}
		value := s.field(block[i : i+s.size])
		if character {
			fmt.Fprintf(out, "%3s", value)
			if !lastCharacter {
				out.WriteByte(' ')
			}
		} else {
			fmt.Fprintf(out, "%*s", width, value)
		}
	}
	out.WriteByte('\n')
}

// hexdumpFormats are util-linux hexdump's canned formats: the address width
// for lines, each field's width, the bytes a field shows, and how.
var hexdumpFormats = map[byte]struct {
	render      func([]byte) string
	unit, width int
}{
	'x': {func(b []byte) string { return fmt.Sprintf("%04x", binary.LittleEndian.Uint16(b)) }, 2, 8},
	'd': {func(b []byte) string { return fmt.Sprintf("%05d", binary.LittleEndian.Uint16(b)) }, 2, 8},
	'o': {func(b []byte) string { return fmt.Sprintf("%06o", binary.LittleEndian.Uint16(b)) }, 2, 8},
	'b': {func(b []byte) string { return fmt.Sprintf("%03o", b[0]) }, 1, 4},
	'c': {func(b []byte) string { return odCharName(b[0]) }, 1, 4},
	// The default format: two-byte hex without the -x padding.
	0: {func(b []byte) string { return fmt.Sprintf("%04x", binary.LittleEndian.Uint16(b)) }, 2, 5},
}

// hexdumpOpts are the hexdump options Hexdump takes.
type hexdumpOpts struct {
	formats   []byte // canned formats, by option letter
	skip      int64
	limit     int64
	canonical bool
	all       bool
}

// Hexdump implements util-linux hexdump(1), and hd(1), which is hexdump -C.
func Hexdump(ctx context.Context, p *shell.Proc) int {
	o := hexdumpOpts{limit: -1, canonical: path.Base(p.Args[0]) == "hd"}
	files, rc := o.parse(p, p.Args[1:])
	if rc < 0 {
		return p.Delegate(ctx)
	}
	if rc > 0 {
		return rc
	}
	data, failed := readDumpInput(p, "hexdump", files)
	if failed > 0 && failed == max(len(files), 1) {
		p.Errorf("hexdump: all input file arguments failed")
		return 1
	}
	data = window(data, o.skip, o.limit)
	if len(data) == 0 {
		return 0
	}
	if len(o.formats) == 0 && !o.canonical {
		o.formats = []byte{0}
	}
	p.Printf("%s", writeHexdump(data, &o))
	if failed > 0 {
		return 1
	}
	return 0
}

// parse applies args, returning the files they name and 0 to go on, 1 to
// exit 1, or -1 to hand the command to the LLM.
func (o *hexdumpOpts) parse(p *shell.Proc, args []string) (files []string, rc int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return append(files, args[i+1:]...), 0
		case arg == "--canonical":
			o.canonical = true
		case arg == "--no-squeezing":
			o.all = true
		case strings.HasPrefix(arg, "--"):
			return nil, -1
		case len(arg) < 2 || arg[0] != '-':
			files = append(files, arg)
		default:
			used, rc := o.short(p, arg, args[i+1:])
			if rc != 0 {
				return nil, rc
			}
			i += used
		}
	}
	return files, 0
}

// short applies the cluster of short options arg, whose value may be the
// first of rest, returning how many of rest it used and a code as parse.
func (o *hexdumpOpts) short(p *shell.Proc, arg string, rest []string) (used, rc int) {
	for j := 1; j < len(arg); j++ {
		switch opt := arg[j]; opt {
		case 'C':
			o.canonical = true
		case 'b', 'c', 'd', 'o', 'x':
			o.formats = append(o.formats, opt)
		case 'v':
			o.all = true
		case 'n', 's':
			v := arg[j+1:]
			if v == "" {
				if len(rest) == 0 {
					p.Errorf("hexdump: option requires an argument -- '%c'\nTry 'hexdump --help' for more information.", opt)
					return 0, 1
				}
				v, used = rest[0], 1
			}
			n, ok := parseDumpSize(v)
			if !ok {
				p.Errorf("hexdump: invalid %s argument: '%s'", map[byte]string{'n': "length", 's': "offset"}[opt], v)
				return 0, 1
			}
			if opt == 'n' {
				o.limit = n
			} else {
				o.skip = n
			}
			return used, 0
		default: // -e and -f formats, and anything else
			return 0, -1
		}
	}
	return 0, 0
}

// writeHexdump renders data, which starts at o.skip, in o's formats.
func writeHexdump(data []byte, o *hexdumpOpts) string {
	var out strings.Builder
	var prev []byte
	starred := false
	for off := 0; off < len(data); off += 16 {
		line := data[off:min(off+16, len(data))]
		if !o.all && len(line) == 16 && prev != nil && bytes.Equal(line, prev) {
			if !starred {
				out.WriteString("*\n")
				starred = true
			}
			continue
		}
		prev, starred = line, false
		at := o.skip + int64(off)
		if o.canonical {
			writeCanonical(&out, at, line)
		}
		block := make([]byte, 16)
		copy(block, line)
		for _, f := range o.formats {
			hf := hexdumpFormats[f]
			fmt.Fprintf(&out, "%07x", at)
			for k := 0; k < 16; k += hf.unit {
				if k < len(line) {
					fmt.Fprintf(&out, "%*s", hf.width, hf.render(block[k:k+hf.unit]))
				} else {
					out.WriteString(strings.Repeat(" ", hf.width))
				}
			}
			out.WriteByte('\n')
		}
	}
	if o.canonical {
		fmt.Fprintf(&out, "%08x\n", o.skip+int64(len(data)))
	} else {
		fmt.Fprintf(&out, "%07x\n", o.skip+int64(len(data)))
	}
	return out.String()
}

// writeCanonical writes one hexdump -C line.
func writeCanonical(b *strings.Builder, at int64, line []byte) {
	fmt.Fprintf(b, "%08x  ", at)
	for k := range 16 {
		if k < len(line) {
			fmt.Fprintf(b, "%02x ", line[k])
		} else {
			b.WriteString("   ")
		}
		if k == 7 {
			b.WriteByte(' ')
		}
	}
	b.WriteString(" |")
	for _, c := range line {
		if c < 0x20 || c >= 0x7f {
			c = '.'
		}
		b.WriteByte(c)
	}
	b.WriteString("|\n")
}

const xxdUsage = `Usage:
       xxd [options] [infile [outfile]]
    or
       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]
Options:
    -a          toggle autoskip: A single '*' replaces nul-lines. Default off.
    -b          binary digit dump (incompatible with -ps). Default hex.
    -C          capitalize variable names in C include file style (-i).
    -c cols     format <cols> octets per line. Default 16 (-i: 12, -ps: 30).
    -E          show characters in EBCDIC. Default ASCII.
    -e          little-endian dump (incompatible with -ps,-i,-r).
    -g bytes    number of octets per group in normal output. Default 2 (-e: 4).
    -h          print this summary.
    -i          output in C include file style.
    -l len      stop after <len> octets.
    -n name     set the variable name used in C include output (-i).
    -o off      add <off> to the displayed file position.
    -ps         output in postscript plain hexdump style.
    -r          reverse operation: convert (or patch) hexdump into binary.
    -r -s off   revert with <off> added to file positions found in hexdump.
    -d          show offset in decimal instead of hex.
    -s [+][-]seek  start at <seek> bytes abs. (or +: rel.) infile offset.
    -u          use upper case hex letters.
    -v          show version: "xxd 2023-10-25 by Juergen Weigert et al.".`

// xxdOpts are the xxd options Xxd takes.
type xxdOpts struct {
	name                    string
	cols, group             int
	seek, limit, offset     int64
	bits, little, upper     bool
	plain, include, revert  bool
	capital, decimal, skips bool
}

// Xxd implements vim's xxd(1).
func Xxd(ctx context.Context, p *shell.Proc) int {
	opts := xxdOpts{cols: -1, group: -1, limit: -1}
	files, rc := opts.parse(p, p.Args[1:])
	if rc < 0 {
		return p.Delegate(ctx)
	}
	if rc == xxdAnswered {
		return 0
	}
	if rc > 0 || len(files) > 2 {
		p.Errorf("%s", xxdUsage)
		return 1
	}
	in := files[:min(len(files), 1)]
	data, failed := readDumpInput(p, "xxd", in)
	if failed > 0 {
		return 2
	}

	var out []byte
	if opts.revert {
		out = xxdRevert(data, opts)
	} else {
		name := ""
		if len(in) == 1 && in[0] != "-" {
			name = in[0]
		}
		out = []byte(xxdDump(window(data, opts.seek, opts.limit), name, opts))
	}
	if len(files) == 2 && files[1] != "-" {
		if err := p.Sh.FS.WriteFile(p.Abs(files[1]), out, 0o644, false); err != nil {
			p.Errorf("xxd: %s: %s", files[1], dumpErrText(err))
			return 3
		}
		return 0
	}
	p.Printf("%s", out)
	return 0
}

// xxdAnswered is the code parse returns after answering -v.
const xxdAnswered = 2

// parse applies args, returning the files they name and 0 to go on, 1 for a
// usage error, xxdAnswered, or -1 to hand the command to the LLM.
func (o *xxdOpts) parse(p *shell.Proc, args []string) (files []string, rc int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return append(files, args[i+1:]...), 0
		}
		if len(arg) < 2 || arg[0] != '-' {
			files = append(files, arg)
			continue
		}
		opt := strings.TrimLeft(arg, "-")
		switch {
		case opt == "" || xxdAbbrev(opt, "help"): // usage, exit 1
			return nil, 1
		case xxdAbbrev(opt, "version"):
			p.Errorf("xxd 2023-10-25 by Juergen Weigert et al.")
			return nil, xxdAnswered
		default:
		}
		used, rc := o.option(opt, args[i+1:])
		if rc != 0 {
			return nil, rc
		}
		i += used
	}
	return files, 0
}

// option applies one option, without its dashes, whose value may be the first
// of rest, returning how many of rest it used and a code as parse. xxd
// matches each option by prefix, as -p, -ps and -plain, and takes a value
// attached (-c8) or as the next argument (-c 8, -cols 8).
func (o *xxdOpts) option(opt string, rest []string) (used, rc int) {
	is := func(long string) bool { return xxdAbbrev(opt, long) }
	switch {
	case opt == "C" || len(opt) > 1 && is("capitalize"):
		o.capital = true
	case strings.IndexByte("cglso", opt[0]) >= 0:
		long := map[byte]string{'c': "cols", 'g': "groupsize", 'l': "len", 's': "seek", 'o': "offset"}[opt[0]]
		v := opt[1:]
		if v == "" || strings.HasPrefix(long[1:], v) {
			if len(rest) == 0 {
				return 0, 1
			}
			v, used = rest[0], 1
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(v, "+"), 0, 64)
		if err != nil || n < 0 {
			return 0, 1
		}
		o.setNumber(opt[0], n)
	case opt == "n" || is("name"):
		if len(rest) == 0 {
			return 0, 1
		}
		o.name, used = rest[0], 1
	case is("autoskip"):
		o.skips = !o.skips
	case is("bits"):
		o.bits = true
	case opt == "e":
		o.little = true
	case is("include"):
		o.include = true
	case opt == "d":
		o.decimal = true
	case is("uppercase"):
		o.upper = true
	case is("revert"):
		o.revert = true
	case opt == "ps" || is("postscript") || is("plain"):
		o.plain = true
	case opt == "E" || opt == "R":
		return 0, -1
	default:
		return 0, 1
	}
	return used, 0
}

// xxdAbbrev reports whether opt abbreviates the option long.
func xxdAbbrev(opt, long string) bool {
	return strings.HasPrefix(long, opt)
}

// setNumber stores the value of -c, -g, -l, -s or -o.
func (o *xxdOpts) setNumber(opt byte, n int64) {
	switch opt {
	case 'c':
		o.cols = int(n)
	case 'g':
		o.group = int(n)
	case 'l':
		o.limit = n
	case 's':
		o.seek = n
	default:
		o.offset = n
	}
}

// xxdHex writes c's two hex digits from digits.
func xxdHex(out *strings.Builder, digits string, c byte) {
	out.WriteByte(digits[c>>4])
	out.WriteByte(digits[c&15])
}

// xxdDump renders data in o's output style; name is the input file, if any.
func xxdDump(data []byte, name string, o xxdOpts) string {
	digits := "0123456789abcdef"
	if o.upper {
		digits = "0123456789ABCDEF"
	}
	switch {
	case o.plain:
		return xxdPlain(data, digits, o)
	case o.include:
		return xxdInclude(data, digits, name, o)
	default:
		return xxdNormal(data, digits, o)
	}
}

// xxdPlain renders xxd -p: bare hex, 30 bytes a line.
func xxdPlain(data []byte, digits string, o xxdOpts) string {
	cols := o.cols
	if cols <= 0 {
		cols = 30
	}
	var out strings.Builder
	for i, c := range data {
		xxdHex(&out, digits, c)
		if (i+1)%cols == 0 || i == len(data)-1 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

// xxdInclude renders xxd -i: a C array named for the input file.
func xxdInclude(data []byte, digits, name string, o xxdOpts) string {
	cols := o.cols
	if cols <= 0 {
		cols = 12
	}
	ident := o.name
	if ident == "" && name != "" {
		var id strings.Builder
		if name[0] >= '0' && name[0] <= '9' {
			id.WriteString("__")
		}
		for _, r := range name {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
				id.WriteRune(r)
			} else {
				id.WriteByte('_')
			}
		}
		ident = id.String()
	}
	if o.capital {
		ident = strings.ToUpper(ident)
	}
	var out strings.Builder
	if ident != "" {
		fmt.Fprintf(&out, "unsigned char %s[] = {\n", ident)
	}
	for i, c := range data {
		if i%cols == 0 {
			out.WriteString("  ")
		}
		out.WriteString("0x")
		xxdHex(&out, digits, c)
		switch {
		case i == len(data)-1:
			out.WriteByte('\n')
		case (i+1)%cols == 0:
			out.WriteString(",\n")
		default:
			out.WriteString(", ")
		}
	}
	if ident != "" {
		fmt.Fprintf(&out, "};\nunsigned int %s_len = %d;\n", ident, len(data))
	}
	return out.String()
}

// xxdNormal renders xxd's default lines: offset, grouped hex, and text.
func xxdNormal(data []byte, digits string, o xxdOpts) string {
	cols, group, width := o.cols, o.group, 2
	if o.bits {
		width = 8
	}
	switch {
	case cols <= 0 && o.bits:
		cols = 6
	case cols <= 0:
		cols = 16
	default:
	}
	switch {
	case group < 0 && o.bits:
		group = 1
	case group < 0 && o.little:
		group = 4
	case group < 0:
		group = 2
	case group == 0:
		group = cols
	default:
	}
	areaWidth := cols*width + (cols+group-1)/group
	zero := make([]byte, cols)
	var out strings.Builder
	starred := false
	for off := 0; off < len(data); off += cols {
		line := data[off:min(off+cols, len(data))]
		last := off+cols >= len(data)
		if o.skips && !last && off > 0 && bytes.Equal(line, zero) && bytes.Equal(data[off-cols:off], zero) {
			if !starred {
				out.WriteString("*\n")
				starred = true
			}
			continue
		}
		starred = false
		at := o.seek + o.offset + int64(off)
		if o.decimal {
			fmt.Fprintf(&out, "%08d: ", at)
		} else {
			fmt.Fprintf(&out, "%08x: ", at)
		}
		var hex strings.Builder
		for g := 0; g < len(line); g += group {
			chunk := line[g:min(g+group, len(line))]
			for k := range chunk {
				c := chunk[k]
				if o.little {
					c = chunk[len(chunk)-1-k]
				}
				if o.bits {
					fmt.Fprintf(&hex, "%08b", c)
				} else {
					xxdHex(&hex, digits, c)
				}
			}
			hex.WriteByte(' ')
		}
		fmt.Fprintf(&out, "%-*s ", areaWidth, hex.String())
		for _, c := range line {
			if c < 0x20 || c >= 0x7f {
				c = '.'
			}
			out.WriteByte(c)
		}
		out.WriteByte('\n')
	}
	return out.String()
}

// xxdRevert turns a hex dump back into bytes: plain hex with -p, otherwise
// xxd's own lines, each placed at its offset.
func xxdRevert(data []byte, o xxdOpts) []byte {
	unhex := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	decode := func(s string) []byte {
		var out []byte
		var hi byte
		half := false
		for i := range len(s) {
			v, ok := unhex(s[i])
			if !ok {
				continue
			}
			if half {
				out = append(out, hi<<4|v)
			} else {
				hi = v
			}
			half = !half
		}
		return out
	}
	if o.plain {
		return decode(string(data))
	}
	var out []byte
	for line := range strings.Lines(string(data)) {
		addr, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		at, err := strconv.ParseInt(strings.TrimSpace(addr), 16, 64)
		if err != nil {
			continue
		}
		hex, _, _ := strings.Cut(strings.TrimPrefix(rest, " "), "  ")
		b := decode(hex)
		end := int(at+o.seek) + len(b)
		if at+o.seek < 0 || end > vfs.MaxBytes {
			continue
		}
		if end > len(out) {
			out = append(out, make([]byte, end-len(out))...)
		}
		copy(out[at+o.seek:], b)
	}
	return out
}
