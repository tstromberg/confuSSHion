package ingest

import (
	"bytes"
	"encoding/binary"
	"path"
	"strings"
	"unicode/utf8"
)

// DetectFileType inspects magic bytes and filename to produce a concise,
// human-readable file type (e.g. "ELF 64-bit x86_64", "POSIX shell script",
// "HTML document") without storing or serving raw malware bytes.
func DetectFileType(filename string, data []byte) string {
	if len(data) == 0 {
		return "empty"
	}
	if len(data) >= 20 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return detectELF(data)
	}
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return "PE/DOS executable"
	}
	if len(data) >= 4 {
		switch {
		case bytes.Equal(data[:4], []byte{0xfe, 0xed, 0xfa, 0xce}),
			bytes.Equal(data[:4], []byte{0xce, 0xfa, 0xed, 0xfe}):
			return "Mach-O 32-bit executable"
		case bytes.Equal(data[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}),
			bytes.Equal(data[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}):
			return "Mach-O 64-bit executable"
		case bytes.Equal(data[:4], []byte{0xca, 0xfe, 0xba, 0xbe}):
			return "Mach-O universal / Java class"
		case bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}):
			return "ZIP archive"
		case bytes.Equal(data[:2], []byte{0x1f, 0x8b}):
			return "gzip compressed data"
		case bytes.Equal(data[:3], []byte{'B', 'Z', 'h'}):
			return "bzip2 compressed data"
		case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
			return "XZ compressed data"
		case len(data) >= 265 && bytes.Equal(data[257:262], []byte("ustar")):
			return "POSIX tar archive"
		default:
		}
	}

	if ft := detectTextType(filename, data); ft != "" {
		return ft
	}
	return "binary data"
}

func detectELF(data []byte) string {
	bits := "ELF"
	switch data[4] {
	case 1:
		bits = "ELF 32-bit"
	case 2:
		bits = "ELF 64-bit"
	default:
	}
	var machine uint16
	switch data[5] {
	case 1: // little-endian
		machine = binary.LittleEndian.Uint16(data[18:20])
	case 2: // big-endian
		machine = binary.BigEndian.Uint16(data[18:20])
	default:
		return bits
	}
	switch machine {
	case 3:
		return bits + " x86"
	case 8:
		return bits + " MIPS"
	case 20:
		return bits + " PowerPC"
	case 21:
		return bits + " PowerPC64"
	case 2, 18, 43:
		return bits + " SPARC"
	case 40:
		return bits + " ARM"
	case 62:
		return bits + " x86_64"
	case 183:
		return bits + " ARM64"
	case 243:
		return bits + " RISC-V"
	default:
		return bits
	}
}

func detectTextType(filename string, data []byte) string {
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if !utf8.Valid(sample) || bytes.IndexByte(sample, 0) >= 0 {
		return ""
	}
	trimmed := strings.TrimSpace(string(sample))
	lower := strings.ToLower(trimmed)

	if strings.HasPrefix(trimmed, "#!") {
		firstLine, _, _ := strings.Cut(trimmed, "\n")
		fl := strings.ToLower(firstLine)
		switch {
		case strings.Contains(fl, "python"):
			return "Python script"
		case strings.Contains(fl, "perl"):
			return "Perl script"
		case strings.Contains(fl, "bash"):
			return "Bash script"
		case strings.Contains(fl, "php"):
			return "PHP script"
		case strings.Contains(fl, "sh"):
			return "POSIX shell script"
		default:
			return "script (" + strings.TrimSpace(firstLine) + ")"
		}
	}
	if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") || strings.Contains(lower, "<title>404") {
		return "HTML document"
	}
	if strings.HasPrefix(lower, "<?xml") {
		return "XML document"
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return "JSON text"
	}
	if strings.HasPrefix(trimmed, "ssh-rsa ") || strings.HasPrefix(trimmed, "ssh-ed25519 ") || strings.HasPrefix(trimmed, "ecdsa-sha2-") {
		return "SSH public key"
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return "PEM key/certificate"
	}

	switch strings.ToLower(path.Ext(filename)) {
	case ".sh":
		return "shell script"
	case ".py":
		return "Python script"
	case ".pl":
		return "Perl script"
	case ".c", ".h":
		return "C source"
	case ".go":
		return "Go source"
	case ".ps1":
		return "PowerShell script"
	default:
		return "ASCII/UTF-8 text"
	}
}
