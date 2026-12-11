package unixcmd

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// cHex formats v as C's %#x does: "0" for zero, 0x-prefixed otherwise.
func cHex(v uint64) string {
	if v == 0 {
		return "0"
	}
	return fmt.Sprintf("%#x", v)
}

// fileTar is is_tar: a 512-byte header whose checksum holds.
func fileTar(d []byte) string {
	if len(d) < 512 {
		return ""
	}
	h := d[:512]
	if name, _, ok := bytes.Cut(h[:100], []byte{0}); ok && bytes.HasSuffix(name, []byte("/gpkg-1")) {
		return ""
	}
	field := h[148:156]
	i := 0
	for i < len(field) && (field[i] == ' ' || field[i] == '\t' || field[i] == '\n') {
		i++
	}
	if i == len(field) {
		return ""
	}
	want := 0
	for ; i < len(field) && field[i] >= '0' && field[i] <= '7'; i++ {
		want = want<<3 | int(field[i]-'0')
	}
	if i < len(field) && field[i] != 0 && field[i] != ' ' && field[i] != '\t' && field[i] != '\n' {
		return ""
	}
	sum := 0
	for j, c := range h {
		if j >= 148 && j < 156 {
			c = ' '
		}
		sum += int(c)
	}
	if sum != want {
		return ""
	}
	switch magic := h[257:265]; {
	case string(magic) == "ustar  \x00":
		return "POSIX tar archive (GNU)"
	case bytes.HasPrefix(magic, []byte("ustar\x00")):
		return "POSIX tar archive"
	default:
		return "tar archive"
	}
}

// fileJSON is is_json: an object, or a value holding an array, that fills
// the file (5.45 and later) or merely begins it (before). A second value
// starting as the first did makes newline-delimited JSON.
func fileJSON(rel int, d []byte) string {
	trimmed := bytes.TrimLeft(d, " \t\r\n")
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var v json.RawMessage
	if dec.Decode(&v) != nil {
		return ""
	}
	if rel < 545 {
		return "JSON data"
	}
	rest := bytes.TrimLeft(trimmed[dec.InputOffset():], " \t\r\n")
	if len(rest) == 0 {
		return "JSON text data"
	}
	if rest[0] != trimmed[0] {
		return ""
	}
	for dec.More() {
		if dec.Decode(&v) != nil {
			return ""
		}
	}
	return "New Line Delimited JSON text data"
}

// fileJPEG is the jpeg magic: the JFIF header, then the segment walk that
// names the frame type and size.
func fileJPEG(d []byte) string {
	var b fileDesc
	b.add("JPEG image data")
	if len(d) >= 18 && string(d[6:10]) == "JFIF" {
		b.add(fmt.Sprintf("\b, JFIF standard %d.%02d", d[11], d[12]))
		switch d[13] {
		case 0:
			b.add("\b, aspect ratio")
		case 1:
			b.add("\b, resolution (DPI)")
		case 2:
			b.add("\b, resolution (DPCM)")
		default:
		}
		b.add(fmt.Sprintf("\b, density %dx%d", binary.BigEndian.Uint16(d[14:]), binary.BigEndian.Uint16(d[16:])))
		b.add(fmt.Sprintf("\b, segment length %d", binary.BigEndian.Uint16(d[4:])))
		if len(d) >= 20 && d[18] != 0 {
			b.add(fmt.Sprintf("\b, thumbnail %dx%d", d[18], d[19]))
		}
	}
	if len(d) >= 6 {
		jpegSegment(&b, d, 4+int(binary.BigEndian.Uint16(d[4:])), 0)
	}
	return b.String()
}

// jpegSegment is the jpeg_segment subroutine. A frame header recurses into
// the segments after it before printing itself, as the magic does.
func jpegSegment(b *fileDesc, d []byte, at, depth int) {
	if depth > 50 || at+4 > len(d) {
		return
	}
	marker := binary.BigEndian.Uint16(d[at:])
	next := at + 2 + int(binary.BigEndian.Uint16(d[at+2:]))
	switch {
	case marker == 0xfffe:
		n := int(binary.BigEndian.Uint16(d[at+2:])) - 2
		if n >= 0 && at+4+n <= len(d) {
			b.add("\b, comment: \"" + fileCopyStr(d[at+4:at+4+n], 127) + "\"")
		}
	case marker >= 0xffc0 && marker <= 0xffc2:
		jpegSegment(b, d, next, depth+1)
		if at+10 <= len(d) {
			kind := []string{"baseline", "extended sequential", "progressive"}[marker-0xffc0]
			b.add(fmt.Sprintf("\b, %s, precision %d, %dx%d, components %d", kind, d[at+4],
				binary.BigEndian.Uint16(d[at+7:]), binary.BigEndian.Uint16(d[at+5:]), d[at+9]))
		}
	case marker == 0xffc4, marker&0xffe0 == 0xffe0,
		marker&0xffd0 == 0xffd0 && marker&0xffe0 != 0xffe0:
		jpegSegment(b, d, next, depth+1)
	default:
	}
}

var filePDFCount = regexp.MustCompile(`/Count[^0-9\n]*(\d+)`)

func filePDF(rel int, d []byte) string {
	var b fileDesc
	b.add("PDF document")
	if len(d) >= 8 {
		b.add(fmt.Sprintf("\b, version %c.%c", d[5], d[7]))
	}
	if rel < 539 || len(d) <= 8 {
		return b.String()
	}
	if rel >= 545 {
		if m := filePDFCount.FindSubmatch(d[8:]); m != nil {
			b.add("\b, " + string(m[1]) + " page(s)")
		}
	}
	if bytes.Contains(d[8:min(len(d), 8+512+len("/Filter/FlateDecode/"))], []byte("/Filter/FlateDecode/")) {
		if rel >= 545 {
			b.add("(zip deflate encoded)")
		} else {
			b.add("(password protected)")
		}
	}
	return b.String()
}

// sqliteApps names the application IDs the sql magic knows.
var sqliteApps = map[uint32]string{
	0x0f055112: "(Fossil checkout)", 0x0f055113: "(Fossil global configuration)",
	0x0f055111: "(Fossil repository)", 0x42654462: "(Bentley Systems BeSQLite Database)",
	0x42654c6e: "(Bentley Systems Localization File)", 0x47504b47: "(OGC GeoPackage file)",
	0x47503130: "(OGC GeoPackage version 1.0 file)", 0x45737269: "(Esri Spatially-Enabled Database)",
	0x4d504258: "(MBTiles tileset)", 0x5cde09ef: "(Maple Workbook)", 0x41554459: "(Audacity Project)",
	0x6a035744: "(TeXnicard card database)",
}

// fileSQLite is the sql magic for "SQLite format 3". Where the 5.45 rules
// want a page size and find none, the rule has matched without printing,
// and file says "data".
func fileSQLite(rel int, data []byte) string {
	if len(data) < 100 {
		data = append(append([]byte(nil), data...), make([]byte, 100-len(data))...)
	}
	u32 := func(at int) uint32 { return binary.BigEndian.Uint32(data[at:]) }
	var desc fileDesc
	appID, userVersion := u32(68), u32(60)
	if rel < 545 {
		desc.add("SQLite 3.x database")
		if name, ok := sqliteApps[appID]; ok {
			desc.add(name)
		} else {
			if appID != 0 {
				desc.add(fmt.Sprintf("\b, application id %d", appID))
			}
			if userVersion != 0 {
				desc.add(fmt.Sprintf("\b, user version %d", int32(userVersion))) //nolint:gosec // %d of a belong
			}
		}
		desc.add(fmt.Sprintf("\b, last written using SQLite version %d", int32(u32(96)))) //nolint:gosec // as above
		return desc.String()
	}
	pageSize := binary.BigEndian.Uint16(data[16:])
	if pageSize == 0 {
		return "data"
	}
	desc.add("SQLite 3.x database")
	switch name, ok := sqliteApps[appID]; {
	case userVersion == 0x5f4d544e:
		desc.add("(Monotone source repository)")
	case ok:
		desc.add(name)
	case appID != 0:
		desc.add(fmt.Sprintf("\b, application id %d", appID))
	default:
	}
	if userVersion != 0 {
		desc.add(fmt.Sprintf("\b, user version %d", int32(userVersion))) //nolint:gosec // %d of a belong
		if rel >= 546 {
			desc.add("(" + cHex(uint64(userVersion)) + ")")
		}
	}
	desc.add(fmt.Sprintf("\b, last written using SQLite version %d", int32(u32(96)))) //nolint:gosec // as above
	if pageSize != 4096 {
		switch {
		case rel >= 546 && pageSize == 1:
			desc.add("\b, page size 65536")
		default:
			desc.add(fmt.Sprintf("\b, page size %d", pageSize))
		}
	}
	for _, f := range []struct {
		name string
		at   int
		def  byte
	}{
		{"writer version", 18, 1},
		{"read version", 19, 1},
		{"unused bytes", 20, 0},
		{"maximum payload", 21, 64},
		{"minimum payload", 22, 32},
		{"leaf payload", 23, 32},
	} {
		if data[f.at] != f.def {
			desc.add(fmt.Sprintf("\b, %s %d", f.name, data[f.at]))
		}
	}
	desc.add(fmt.Sprintf("\b, file counter %d", u32(24)))
	desc.add(fmt.Sprintf("\b, database pages %d", u32(28)))
	if v := u32(32); v != 0 {
		desc.add(fmt.Sprintf("\b, 1st free page %d", v))
	}
	if v := u32(36); v != 0 {
		desc.add(fmt.Sprintf("\b, free pages %d", v))
	}
	desc.add("\b, cookie " + cHex(uint64(u32(40))))
	desc.add(fmt.Sprintf("\b, schema %d", u32(44)))
	if v := u32(48); v != 0 {
		desc.add(fmt.Sprintf("\b, cache page size %d", v))
	}
	if v := u32(52); v != 0 {
		desc.add(fmt.Sprintf("\b, largest root page %d", v))
	}
	switch enc := u32(56); enc {
	case 1:
		desc.add("\b, UTF-8")
	case 2:
		desc.add("\b, UTF-16 little endian")
	case 3:
		desc.add("\b, UTF-16 big endian")
	default:
		desc.add("\b, unknown " + cHex(uint64(enc)) + " encoding")
	}
	if v := u32(64); v != 0 {
		desc.add(fmt.Sprintf("\b, vacuum mode %d", v))
	}
	if v := binary.BigEndian.Uint64(data[72:]); v != 0 {
		desc.add("\b, reserved " + cHex(v))
	}
	desc.add(fmt.Sprintf("\b, version-valid-for %d", u32(92)))
	return desc.String()
}

// fileMZ is the msdos magic for a plain MS-DOS executable. Windows PE and
// its many relatives are left to the model.
func fileMZ(rel int, in fileInput) (string, error) {
	d := in.data
	if len(d) < 0x40 || rel < 545 {
		return "", unmodeledError{}
	}
	lfanew := int64(binary.LittleEndian.Uint32(d[0x3c:]))
	if binary.LittleEndian.Uint16(d[0x18:]) >= 0x40 || strings.HasPrefix(string(in.readAt(lfanew, 4)), "PE\x00\x00") {
		return "", unmodeledError{}
	}
	return "MS-DOS executable, MZ for MS-DOS", nil
}
