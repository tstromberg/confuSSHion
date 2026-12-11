package unixcmd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// unmodeledError marks content in a format libmagic names and this port
// does not, which the command hands to the model rather than call "data".
type unmodeledError struct{}

func (unmodeledError) Error() string { return "file: format not modeled" }

// fileUnmodeledMagic are the leading bytes of formats left to the model.
var fileUnmodeledMagic = [][]byte{
	[]byte("Rar!\x1a\x07"),       // RAR
	[]byte("7z\xbc\xaf\x27\x1c"), // 7-zip
	[]byte("\xca\xfe\xba\xbe"),   // Mach-O universal or Java class
	[]byte("\xcf\xfa\xed\xfe"),   // Mach-O 64-bit
	[]byte("\xce\xfa\xed\xfe"),   // Mach-O 32-bit
	[]byte("\xed\xab\xee\xdb"),   // RPM
	[]byte("!<arch>\n"),          // ar, Debian packages
	[]byte("070701"),             // cpio
	[]byte("070707"),             // cpio
	[]byte("hsqs"),               // squashfs
	[]byte("\x04\x22\x4d\x18"),   // LZ4
	[]byte("\x5d\x00\x00"),       // LZMA
}

// binaryMagic is file_softmagic's BINTEST pass: the rules whose patterns
// are not text. It returns "" when none matches.
func (c FileConfig) binaryMagic(in fileInput) (string, error) {
	data := in.data
	rel := c.Release
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		h := data
		if len(h) < 64 {
			h = append(append([]byte(nil), h...), make([]byte, 64-len(h))...)
		}
		hdr := slices.Clone(h[:64]) // what the elf magic reads, which a stub may adjust
		detail, exec := c.readELF(fileInput{at: in.at, path: in.path, origin: in.origin, data: h, size: in.size, mode: in.mode, base: in.base}, hdr)
		return c.elfMagic(hdr, exec) + detail, nil
	case bytes.HasPrefix(data, []byte("\x1f\x8b")):
		return fileGzip(rel, in), nil
	case bytes.HasPrefix(data, []byte("BZh")):
		s := "bzip2 compressed data"
		if len(data) > 3 && data[3] > '0' {
			s += fmt.Sprintf(", block size = %c00k", data[3])
		}
		return s, nil
	case bytes.HasPrefix(data, []byte("\xfd7zXZ\x00")):
		if rel < 545 {
			return "XZ compressed data", nil
		}
		s := "XZ compressed data, checksum"
		if len(data) > 7 {
			s += map[byte]string{0: " NONE", 1: " CRC32", 4: " CRC64", 0xa: " SHA-256"}[data[7]&0xf]
		}
		return s, nil
	case len(data) >= 6 && binary.LittleEndian.Uint32(data) == 0xfd2fb528:
		return "Zstandard compressed data (v0.8+)" + zstdDictionary(data[4:]), nil
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return fileZip(rel, in)
	case bytes.HasPrefix(data, []byte("PK\x05\x06")):
		return "Zip archive data (empty)", nil
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")) && len(data) >= 29:
		color := map[byte]string{0: "grayscale,", 2: "\b/color RGB,", 3: "colormap,", 4: "gray+alpha,", 6: "\b/color RGBA,"}[data[25]]
		var b fileDesc
		b.add(fmt.Sprintf("PNG image data, %d x", int32(binary.BigEndian.Uint32(data[16:])))) //nolint:gosec // printed signed, as magic's %d does
		b.add(fmt.Sprintf("%d,", int32(binary.BigEndian.Uint32(data[20:]))))                  //nolint:gosec // as above
		b.add(fmt.Sprintf("%d-bit", data[24]))
		b.add(color)
		b.add(map[byte]string{0: "non-interlaced", 1: "interlaced"}[data[28]])
		return b.String(), nil
	case bytes.HasPrefix(data, []byte("GIF8")):
		var b fileDesc
		b.add("GIF image data")
		if len(data) >= 6 && (string(data[4:6]) == "7a" || string(data[4:6]) == "9a") {
			b.add("\b, version 8" + string(data[4:6]) + ",")
		}
		if len(data) >= 10 {
			if w := binary.LittleEndian.Uint16(data[6:]); w > 0 {
				b.add(fmt.Sprintf("%d x", w))
			}
			if h := binary.LittleEndian.Uint16(data[8:]); h > 0 {
				b.add(strconv.Itoa(int(h)))
			}
		}
		return b.String(), nil
	case len(data) >= 4 && binary.BigEndian.Uint32(data)&0xffffff00 == 0xffd8ff00:
		return fileJPEG(data), nil
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return filePDF(rel, data), nil
	case bytes.HasPrefix(data, []byte("SQLite format 3\x00")):
		return fileSQLite(rel, data), nil
	case bytes.HasPrefix(data, []byte("MZ")):
		return fileMZ(rel, in)
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0xfeedfeed:
		return "Java KeyStore", nil
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0xcececece:
		return "Java JCE KeyStore", nil
	default:
	}
	if s := fileKeyMagic(data); s != "" {
		return s, nil
	}
	if s := fileBinaryScript(data); s != "" {
		return s, nil
	}
	for _, m := range fileUnmodeledMagic {
		if bytes.HasPrefix(data, m) {
			return "", unmodeledError{}
		}
	}
	return "", nil
}

// fileKeyMagic is the ssl and ssh magic: plain string rules, so binary
// tests whose verdicts carry no text encoding.
func fileKeyMagic(d []byte) string {
	for _, k := range []struct{ prefix, desc string }{
		{"-----BEGIN CERTIFICATE-----", "PEM certificate"},
		{"-----BEGIN CERTIFICATE REQ", "PEM certificate request"},
		{"-----BEGIN RSA PRIVATE", "PEM RSA private key"},
		{"-----BEGIN DSA PRIVATE", "PEM DSA private key"},
		{"-----BEGIN EC PRIVATE", "PEM EC private key"},
		{"-----BEGIN ECDSA PRIVATE", "PEM ECDSA private key"},
		{"-----BEGIN RSA PUBLIC KEY-----", "PEM RSA public key"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key"},
		{"-----BEGIN PRIVATE KEY-----", "OpenSSH private key (no password)"},
		{"-----BEGIN ENCRYPTED PRIVATE KEY-----", "OpenSSH private key (with password)"},
		{"-----BEGIN PUBLIC KEY-----", "OpenSSH public key"},
		{"ssh-dss ", "OpenSSH DSA public key"},
		{"ssh-rsa ", "OpenSSH RSA public key"},
		{"ecdsa-sha2-nistp256", "OpenSSH ECDSA public key"},
		{"sk-ecdsa-sha2-nistp256@openssh.com", "OpenSSH U2F ECDSA public key"},
		{"ecdsa-sha2-nistp384", "OpenSSH ECDSA public key"},
		{"ecdsa-sha2-nistp521", "OpenSSH ECDSA public key"},
		{"ssh-ed25519", "OpenSSH ED25519 public key"},
		{"sk-ssh-ed25519@openssh.com", "OpenSSH U2F ED25519 public key"},
	} {
		if bytes.HasPrefix(d, []byte(k.prefix)) {
			return k.desc
		}
	}
	return ""
}

// filePerlShebang is the perl magic's first-line test, a regex reached
// through a plain "#!" string rule and so a binary test.
var filePerlShebang = regexp.MustCompile(`^#!.*/bin/perl(\s.*)*$`)

// fileBinaryScript is the interpreter rules written as plain strings:
// Perl's, and the Nix store paths of NixOS scripts.
func fileBinaryScript(d []byte) string {
	if !bytes.HasPrefix(d, []byte("#!")) {
		return ""
	}
	line, _, _ := bytes.Cut(d, []byte("\n"))
	switch {
	case bytes.HasPrefix(d, []byte("#!/usr/bin/env perl")), bytes.HasPrefix(d, []byte("#! /usr/bin/env perl")),
		filePerlShebang.Match(line):
		return "Perl script text executable"
	case bytes.HasPrefix(d, []byte("#!/nix/store/")):
		return "a " + fileStringT(line[2:]) + " script text executable"
	default:
		return ""
	}
}

// fileStringT is a string/T value as magic prints it: to the line's end,
// trimmed, at most MAXstring (128) bytes.
func fileStringT(b []byte) string {
	if i := bytes.IndexAny(b, "\r\n\x00"); i >= 0 {
		b = b[:i]
	}
	if len(b) > 127 {
		b = b[:127]
	}
	return string(bytes.TrimSpace(b))
}

func fileGzip(rel int, in fileInput) string {
	d := in.data
	if len(d) < 10 {
		return "gzip compressed data"
	}
	var b fileDesc
	b.add("gzip compressed data")
	switch {
	case d[2] < 8:
		b.add("\b, reserved method")
	case d[2] > 8:
		b.add("\b, unknown method")
	default:
	}
	flags := d[3]
	if flags&0x01 != 0 {
		b.add("\b, ASCII")
	}
	if flags&0x02 != 0 {
		b.add("\b, has CRC")
	}
	if flags&0x04 != 0 {
		b.add("\b, extra field")
	}
	if flags&0x0c == 0x08 {
		name := d[10:]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		b.add("\b, was \"" + fileCopyStr(name, 127) + "\"")
	}
	if flags&0x10 != 0 {
		b.add("\b, has comment")
	}
	if flags&0x20 != 0 {
		b.add("\b, encrypted")
	}
	if t := int32(binary.LittleEndian.Uint32(d[4:])); t > 0 { //nolint:gosec // ledate is signed
		b.add("\b, last modified: " + time.Unix(int64(t), 0).UTC().Format("Mon Jan _2 15:04:05 2006"))
	}
	switch d[8] {
	case 2:
		b.add("\b, max compression")
	case 4:
		b.add("\b, max speed")
	default:
	}
	osNames := []string{
		"FAT filesystem (MS-DOS, OS/2, NT)", "Amiga", "VMS", "Unix", "VM/CMS", "Atari",
		"HPFS filesystem (OS/2, NT)", "MacOS", "Z-System", "CP/M", "TOPS/20", "NTFS filesystem (NT)",
		"QDOS", "Acorn RISCOS",
	}
	if int(d[9]) < len(osNames) {
		b.add("\b, from " + osNames[d[9]])
	}
	if tail := in.readAt(in.size-4, 4); len(tail) == 4 && (rel >= 545 || in.size > 48) {
		b.add(fmt.Sprintf("\b, original size modulo 2^32 %d", binary.LittleEndian.Uint32(tail)))
	} else if rel < 545 {
		b.add("\b, truncated")
	}
	return b.String()
}

func zstdDictionary(d []byte) string {
	at := 2
	if d[0]&0x20 != 0 {
		at = 1
	}
	s := ", Dictionary ID:"
	switch d[0] & 3 {
	case 0:
		return s + " None"
	case 1:
		return s + fmt.Sprintf(" %d", d[at])
	case 2:
		if len(d) >= at+2 {
			return s + fmt.Sprintf(" %d", binary.LittleEndian.Uint16(d[at:]))
		}
	default:
		if len(d) >= at+4 {
			return s + fmt.Sprintf(" %d", binary.LittleEndian.Uint32(d[at:]))
		}
	}
	return s
}

// fileZip is the archive magic's rules for a zip's first local header.
func fileZip(rel int, in fileInput) (string, error) {
	d := in.data
	if len(d) < 30 {
		return "", unmodeledError{}
	}
	if rel >= 548 {
		// 5.48 reads a central directory entry found near the start.
		if i := bytes.Index(d[:min(len(d), 1024+4)], []byte("PK\x01\x02")); i >= 0 && i < 1024 {
			if s := zipCentral(in.readAt(int64(i), 46)); s != "" {
				return s, nil
			}
		}
	}
	nameLen := int(binary.LittleEndian.Uint16(d[26:]))
	name := d[30:min(len(d), 30+nameLen)]
	extra := in.readAt(int64(30+nameLen), 2)
	switch {
	case rel >= 545 && string(name) == "META-INF/MANIFEST.MF":
		tail := in.readAt(in.size-512, 512)
		for _, apk := range []struct{ marker, desc string }{
			{"resources.arsc", "Android package (APK), with MANIFEST.MF and resources.arsc"},
			{"classes.dex", "Android package (APK), with MANIFEST.MF and classes.dex"},
			{"lib/armeabi", "Android package (APK), with MANIFEST.MF and armeabi lib"},
			{"res/drawable", "Android package (APK), with MANIFEST.MF and drawables"},
		} {
			if bytes.Contains(tail, []byte(apk.marker)) {
				return apk.desc, nil
			}
		}
		return "Java archive data (JAR)", nil
	case len(extra) == 2 && binary.LittleEndian.Uint16(extra) == 0xcafe:
		return "Java archive data (JAR)", nil
	case bytes.HasPrefix(d[26:], []byte("\x08\x00\x00\x00mimetype")):
		// OpenDocument, EPUB, and the other self-describing zips.
		return "", unmodeledError{}
	default:
	}
	s := "Zip archive data"
	v := d[4]
	switch {
	case rel >= 539:
		s += fmt.Sprintf(", at least v%d.%d to extract", v/10, v%10)
	default:
		ver, ok := map[byte]string{
			9: "v0.9", 10: "v1.0", 11: "v1.1", 20: "v2.0", 21: "v2.1", 25: "v2.5", 27: "v2.7", 45: "v4.5",
			46: "v4.6", 50: "v5.0", 51: "v5.1", 52: "v5.2", 61: "v6.1", 62: "v6.2", 63: "v6.3",
		}[v]
		if ok && d[5] == 0 {
			s += ", at least " + ver + " to extract"
		} else if rel >= 535 {
			s += fmt.Sprintf(", at least v?[%#x] to extract", binary.LittleEndian.Uint16(d[4:]))
		}
	}
	if rel >= 545 {
		s += ", compression method=" + zipMethod(binary.LittleEndian.Uint16(d[8:]))
	}
	return s, nil
}

// zipHosts names the "version made by" systems of the zip magic.
var zipHosts = map[byte]string{
	1: "Amiga", 2: "OpenVMS", 3: "UNIX", 4: "VM/CMS", 5: "Atari ST", 6: "OS/2", 7: "Macintosh",
	8: "Z-System", 9: "CP/M", 10: "Windows NTFS", 11: "MVS", 12: "VSE", 13: "Acorn Risc", 14: "VFAT",
	15: "alternate MVS", 16: "BeOS", 17: "Tandem", 18: "OS/400", 19: "OS X",
}

// zipCentral is the zipcd subroutine of file 5.48 over a central
// directory entry.
func zipCentral(e []byte) string {
	if len(e) < 46 {
		return ""
	}
	var b fileDesc
	b.add("Zip archive data")
	b.add(fmt.Sprintf("\b, made by v%d.%d", e[4]/10, e[4]%10))
	b.add(zipHosts[e[5]])
	b.add(fmt.Sprintf("\b, extract using at least v%d.%d", e[6]/10, e[6]%10))
	dosTime, dosDate := binary.LittleEndian.Uint16(e[12:]), binary.LittleEndian.Uint16(e[14:])
	t := time.Date(1980+int(dosDate>>9), time.Month(dosDate>>5&0xf), int(dosDate&0x1f),
		int(dosTime>>11), int(dosTime>>5&0x3f), int(dosTime&0x1f)*2, 0, time.UTC)
	b.add("\b, last modified " + t.Format("Jan 02 2006"))
	b.add(t.Format("15:04:05"))
	if size := binary.LittleEndian.Uint32(e[24:]); size != 0xffffffff {
		b.add(fmt.Sprintf("\b, uncompressed size %d", size))
	}
	b.add("\b, method=" + zipMethod(binary.LittleEndian.Uint16(e[10:])))
	return b.String()
}

func zipMethod(m uint16) string {
	name, ok := map[uint16]string{
		0: "store", 1: "Shrinking", 6: "Imploding", 7: "Tokenizing", 8: "deflate", 9: "deflate64",
		10: "Library imploding", 12: "bzip2", 14: "lzma", 16: "CMPSC (IBM z/OS)", 18: "IBM TERSE",
		19: "IBM LZ77 (z/Architecture)", 20: "Zstd (deprecated)", 93: "Zstd", 94: "MP3", 95: "xz",
		96: "Jpeg", 97: "WavPack", 98: "PPMd", 99: "AES Encrypted",
	}[m]
	if !ok {
		return fmt.Sprintf("[%#x]", m)
	}
	return name
}
