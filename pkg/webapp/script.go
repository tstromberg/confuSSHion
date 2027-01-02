package webapp

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// MinScriptBytes is the smallest extracted script body worth uploading as a
	// standalone sample (just above Holodeck's 32-byte sample threshold).
	MinScriptBytes = 33

	// MaxScriptBytes bounds any decompressed or decoded script artifact.
	MaxScriptBytes = 1 << 20
	// maxBlobBytes bounds the base64 text of a binary.
	maxBlobBytes = 8 << 20

	// maxSubArtifacts bounds nested sub-scripts extracted from a single body.
	maxSubArtifacts = 8

	// maxInlineDepth bounds recursion when unwrapping nested shell -c wrappers.
	maxInlineDepth = 4
)

var (
	// quotedStringLit matches single-, double-, or backtick-quoted literals
	// long enough to carry an embedded script.
	quotedStringLit = regexp.MustCompile(`'((?:[^'\\]|\\.){33,})'|"((?:[^"\\]|\\.){33,})"|` + "`((?:[^`\\\\]|\\\\.){33,})`")

	// shellBase64Pipe matches base64 blobs piped into a decoder and shell/interpreter.
	shellBase64Pipe = regexp.MustCompile(
		`(?i)(?:echo|printf)(?:\s+|\$\{IFS\})(?:-[neE]+\s+)?(?:['"]%s['"]\s+)?['"]?([A-Za-z0-9+/=_-]{44,})['"]?\s*\|\s*` +
			`(?:[a-z0-9_./-]*base64(?:\s+|\$\{IFS\})(?:-d|--decode)|openssl\s+enc\s+-d\s+-base64)`,
	)

	// shellHereBase64 matches base64 -d <<< '<b64>' piped to a shell.
	shellHereBase64 = regexp.MustCompile(`(?i)base64(?:\s+|\$\{IFS\})(?:-d|--decode)\s*<<<\s*['"]?([A-Za-z0-9+/=_-]{44,})['"]?`)

	scriptUnescape = strings.NewReplacer(
		`\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\'`, `'`,
	)
)

// RecordScript records data as an HTTP upload artifact when it meets the script
// size bounds, and also extracts and records any embedded sub-scripts.
func RecordScript(r *http.Request, name string, data []byte) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < MinScriptBytes || len(data) > MaxScriptBytes {
		return
	}
	RecordArtifact(r, name, data)
	RecordEmbeddedScripts(r, name, data)
}

// RecordEmbeddedScripts extracts nested scripts (such as embedded Python
// strings or base64-wrapped payloads) from data and records each separately.
func RecordEmbeddedScripts(r *http.Request, parentName string, data []byte) {
	for _, sub := range ExtractEmbeddedScripts(parentName, data) {
		RecordArtifact(r, sub.Name, sub.Data)
	}
}

// ExtractEmbeddedScripts scans a script body for nested scripts embedded in
// string literals (such as Python, PHP, or shebang scripts inside JS) and
// returns each unique sub-script as a separate Artifact. Base64 literals
// embedded inside a script are left intact for the scanner to analyze as part
// of the script itself.
func ExtractEmbeddedScripts(parentName string, data []byte) []Artifact {
	if len(data) < MinScriptBytes || len(data) > MaxScriptBytes {
		return nil
	}
	stem := artifactStem(parentName)
	seen := map[[32]byte]bool{sha256.Sum256(data): true}
	var out []Artifact
	counts := map[string]int{}

	add := func(kind, ext string, body []byte) {
		if len(out) >= maxSubArtifacts {
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) < MinScriptBytes || len(body) > MaxScriptBytes {
			return
		}
		sum := sha256.Sum256(body)
		if seen[sum] {
			return
		}
		seen[sum] = true
		key := kind + ext
		counts[key]++
		suffix := ""
		if counts[key] > 1 {
			suffix = fmt.Sprintf("-%d", counts[key])
		}
		out = append(out, Artifact{
			Name: stem + "-" + kind + suffix + ext,
			Data: body,
		})
	}

	src := string(data)

	// Embedded Python, PHP, or shebang scripts inside quoted/template literals.
	for _, match := range quotedStringLit.FindAllStringSubmatch(src, maxSubArtifacts*4) {
		raw := match[1]
		if raw == "" {
			raw = match[2]
		}
		if raw == "" {
			raw = match[3]
		}
		unescaped := []byte(scriptUnescape.Replace(raw))
		if len(bytes.TrimSpace(unescaped)) < MinScriptBytes || !isPrintableUTF8(unescaped) {
			continue
		}
		switch {
		case looksLikePython(unescaped):
			add("embedded", ".py", unescaped)
		case looksLikePHP(unescaped):
			add("embedded", ".php", unescaped)
		case looksLikeShebangScript(unescaped):
			add("embedded", SniffScriptExt(unescaped, ".sh"), unescaped)
		default:
		}
	}

	return out
}

// DecodeBase64Blob decodes data when the entire blob is pure base64 text
// (ignoring whitespace) and decodes to printable UTF-8 text, a compressed
// script, or a known binary format (ELF/PE/Mach-O/archive). Scripts that
// merely embed a base64 literal return ok=false so the script itself is
// uploaded intact.
func DecodeBase64Blob(name string, data []byte) (Artifact, bool) {
	if len(data) < 44 || len(data) > maxBlobBytes || LooksLikeScript(data) || !isPureBase64(data) {
		return Artifact{}, false
	}
	compact := strings.Join(strings.Fields(string(data)), "")
	if len(compact) < 44 || len(compact)%4 == 1 {
		return Artifact{}, false
	}
	var decoded []byte
	var err error
	for _, enc := range base64EncodingsFor(compact) {
		decoded, err = enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			break
		}
	}
	if err != nil || len(decoded) < MinScriptBytes {
		return Artifact{}, false
	}
	stem := artifactStem(name)
	if len(decoded) <= MaxScriptBytes && isPrintableUTF8(decoded) {
		return Artifact{Name: stem + SniffScriptExt(decoded, ".txt"), Data: decoded}, true
	}
	if art, ok := DecompressScript(name, decoded); ok {
		return art, true
	}
	if ext, ok := binaryMagicExt(decoded); ok {
		return Artifact{Name: stem + ext, Data: decoded}, true
	}
	return Artifact{}, false
}

func isPureBase64(data []byte) bool {
	nonWS := 0
	hasStd := false
	hasURL := false
	for _, b := range data {
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '=':
			nonWS++
		case b == '+' || b == '/':
			hasStd = true
			nonWS++
		case b == '-' || b == '_':
			hasURL = true
			nonWS++
		case b == ' ' || b == '\t' || b == '\r' || b == '\n':
		default:
			return false
		}
	}
	if hasStd && hasURL {
		return false
	}
	return nonWS >= 44
}

func base64EncodingsFor(compact string) []*base64.Encoding {
	if strings.ContainsAny(compact, "-_") {
		return []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding}
	}
	return []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding}
}

func binaryMagicExt(data []byte) (string, bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		return ".elf", true
	case bytes.HasPrefix(data, []byte("MZ")):
		return ".exe", true
	case bytes.HasPrefix(data, []byte("\x1f\x8b")):
		return ".gz", true
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return ".zip", true
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return ".pdf", true
	case bytes.HasPrefix(data, []byte("\x00asm")):
		return ".wasm", true
	case bytes.HasPrefix(data, []byte("\xfd7zXZ\x00")):
		return ".xz", true
	case bytes.HasPrefix(data, []byte("BZh")):
		return ".bz2", true
	case bytes.HasPrefix(data, []byte("\xfe\xed\xfa\xce")),
		bytes.HasPrefix(data, []byte("\xfe\xed\xfa\xcf")),
		bytes.HasPrefix(data, []byte("\xce\xfa\xed\xfe")),
		bytes.HasPrefix(data, []byte("\xcf\xfa\xed\xfe")):
		return ".macho", true
	default:
		return "", false
	}
}

// DecompressScript attempts bounded gzip, zlib, and raw-deflate decompression
// of an opaque binary blob. It returns a script Artifact only when
// decompression succeeds cleanly and produces printable script text.
func DecompressScript(name string, data []byte) (Artifact, bool) {
	if len(data) < 8 || len(data) > MaxScriptBytes || isPrintableUTF8(data) {
		return Artifact{}, false
	}
	var out []byte
	var ok bool
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		out, ok = tryGzipDecompress(data)
	}
	if !ok {
		out, ok = tryZlibDecompress(data)
	}
	if !ok {
		out, ok = tryRawDeflateDecompress(data)
	}
	if !ok || len(bytes.TrimSpace(out)) < MinScriptBytes || !isPrintableUTF8(out) || !LooksLikeScript(out) {
		return Artifact{}, false
	}
	ext := SniffScriptExt(out, ".txt")
	stem := artifactStem(name)
	return Artifact{Name: stem + ext, Data: out}, true
}

// ExtractInlineShellScripts extracts inline script bodies from a shell command
// line (such as python3 -c, node -e, perl -e, php -r, ruby -e, or piped
// base64-decoded scripts) without executing anything. When includeShell is
// true, non-trivial sh/bash/dash/ash/zsh -c arguments are also extracted as
// inline.sh artifacts (appropriate when the command arrived via a non-shell
// transport such as HTTP); when false, shell-within-shell one-liners are
// skipped as standalone artifacts while still inspecting their bodies for
// nested non-shell interpreters or base64-piped payloads.
func ExtractInlineShellScripts(cmd string, includeShell bool) []Artifact {
	trimmed := strings.TrimSpace(cmd)
	if len(trimmed) < MinScriptBytes {
		return nil
	}
	seen := map[[32]byte]bool{}
	var out []Artifact
	counts := map[string]int{}

	add := func(base, ext string, body []byte) {
		if len(out) >= maxSubArtifacts {
			return
		}
		if len(bytes.TrimSpace(body)) < MinScriptBytes || len(body) > MaxScriptBytes || !isPrintableUTF8(body) {
			return
		}
		sum := sha256.Sum256(body)
		if seen[sum] {
			return
		}
		seen[sum] = true
		key := base + ext
		counts[key]++
		suffix := ""
		if counts[key] > 1 {
			suffix = fmt.Sprintf("-%d", counts[key])
		}
		name := base + suffix + ext
		out = append(out, Artifact{Name: name, Data: body})
		for _, nested := range ExtractEmbeddedScripts(name, body) {
			if len(out) >= maxSubArtifacts {
				break
			}
			nsum := sha256.Sum256(nested.Data)
			if seen[nsum] {
				continue
			}
			seen[nsum] = true
			out = append(out, nested)
		}
	}

	var scan func(src string, depth int)
	scan = func(src string, depth int) {
		if depth >= maxInlineDepth || len(out) >= maxSubArtifacts {
			return
		}
		trimmedSrc := strings.TrimSpace(src)
		if len(trimmedSrc) < MinScriptBytes {
			return
		}

		// 1. Base64-encoded scripts piped through base64 -d / openssl.
		for _, decoded := range extractBase64PipeScripts(trimmedSrc) {
			add("inline-b64", SniffScriptExt(decoded, ".sh"), decoded)
		}

		// 2. Interpreter inline flags (python -c, node -e, perl -e, php -r, ruby -e, and optionally sh -c).
		toks := splitShellTokens(trimmedSrc)
		for idx := range toks {
			prog := path.Base(toks[idx])
			ext, flagOK := inlineInterpreter(prog)
			if !flagOK {
				continue
			}
			body, found := findInlineFlagArg(toks[idx+1:], prog)
			if !found {
				continue
			}
			data := []byte(body)
			if ext == ".sh" {
				if !includeShell || !isNonTrivialShellScript(data) {
					scan(body, depth+1)
					continue
				}
			}
			add("inline", ext, data)
		}
	}

	scan(trimmed, 0)
	return out
}

func inlineInterpreter(prog string) (ext string, ok bool) {
	switch {
	case prog == "python" || prog == "python2" || prog == "python3" || strings.HasPrefix(prog, "python3."):
		return ".py", true
	case prog == "node" || prog == "nodejs":
		return ".js", true
	case prog == "perl":
		return ".pl", true
	case prog == "php" || strings.HasPrefix(prog, "php8") || strings.HasPrefix(prog, "php7"):
		return ".php", true
	case prog == "ruby":
		return ".rb", true
	case prog == "sh" || prog == "bash" || prog == "dash" || prog == "ash" || prog == "zsh":
		return ".sh", true
	default:
		return "", false
	}
}

func findInlineFlagArg(args []string, prog string) (string, bool) {
	for i := range args {
		tok := args[i]
		if tok == "|" || tok == ";" || tok == "&&" || tok == "||" || tok == "&" {
			return "", false
		}
		switch {
		case isInlineFlag(prog, tok):
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case !strings.HasPrefix(tok, "-"):
			// Hit a script filename before an inline flag.
			return "", false
		default:
		}
	}
	return "", false
}

func isInlineFlag(prog, flag string) bool {
	switch {
	case prog == "node" || prog == "nodejs":
		return flag == "-e" || flag == "--eval" || flag == "-p" || flag == "--print"
	case prog == "perl":
		return flag == "-e" || flag == "-E"
	case prog == "php" || strings.HasPrefix(prog, "php8") || strings.HasPrefix(prog, "php7"):
		return flag == "-r"
	case prog == "ruby":
		return flag == "-e"
	default:
		return flag == "-c"
	}
}

func isNonTrivialShellScript(data []byte) bool {
	if len(bytes.TrimSpace(data)) < MinScriptBytes {
		return false
	}
	s := string(data)
	return strings.ContainsAny(s, "\n;|`") ||
		strings.Contains(s, "$(") ||
		strings.Contains(s, "&&") ||
		strings.Contains(s, "||") ||
		looksLikeShebangScript(data)
}

func extractBase64PipeScripts(src string) [][]byte {
	var out [][]byte
	for _, re := range []*regexp.Regexp{shellBase64Pipe, shellHereBase64} {
		for _, match := range re.FindAllStringSubmatch(src, maxSubArtifacts) {
			decoded, ok := decodeBase64Script(match[1])
			if ok {
				out = append(out, decoded)
			}
		}
	}
	return out
}

func decodeBase64Script(raw string) ([]byte, bool) {
	compact := strings.Join(strings.Fields(raw), "")
	if len(compact) < 32 {
		return nil, false
	}
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			break
		}
	}
	if err != nil || len(decoded) == 0 || len(decoded) > MaxScriptBytes {
		return nil, false
	}
	// If base64 decoded into compressed bytes, unwrap them too.
	if !isPrintableUTF8(decoded) {
		if art, ok := DecompressScript("decoded", decoded); ok {
			return art.Data, true
		}
		return nil, false
	}
	if len(bytes.TrimSpace(decoded)) < MinScriptBytes || !LooksLikeScript(decoded) {
		return nil, false
	}
	return decoded, true
}

// splitShellTokens performs a lightweight POSIX-style tokenization of cmd so
// quoted inline script arguments (python3 -c '...', node -e "...") stay intact.
func splitShellTokens(cmd string) []string {
	var toks []string
	var cur strings.Builder
	inTok := false
	flush := func() {
		if inTok {
			toks = append(toks, cur.String())
			cur.Reset()
			inTok = false
		}
	}
	for pos := 0; pos < len(cmd); pos++ {
		ch := cmd[pos]
		switch ch {
		case ' ', '\t', '\r', '\n':
			flush()
		case ';':
			flush()
			toks = append(toks, ";")
		case '|', '&':
			flush()
			if pos+1 < len(cmd) && cmd[pos+1] == ch {
				toks = append(toks, cmd[pos:pos+2])
				pos++
			} else {
				toks = append(toks, string(ch))
			}
		case '\'':
			inTok = true
			pos++
			for pos < len(cmd) && cmd[pos] != '\'' {
				cur.WriteByte(cmd[pos])
				pos++
			}
		case '"':
			inTok = true
			pos++
			for pos < len(cmd) && cmd[pos] != '"' {
				if cmd[pos] == '\\' && pos+1 < len(cmd) {
					next := cmd[pos+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						cur.WriteByte(next)
						pos += 2
						continue
					}
				}
				cur.WriteByte(cmd[pos])
				pos++
			}
		case '$':
			if strings.HasPrefix(cmd[pos:], "${IFS}") {
				flush()
				pos += len("${IFS}") - 1
				continue
			}
			inTok = true
			cur.WriteByte(ch)
		case '\\':
			inTok = true
			if pos+1 < len(cmd) {
				pos++
				cur.WriteByte(cmd[pos])
			}
		default:
			inTok = true
			cur.WriteByte(ch)
		}
	}
	flush()
	return toks
}

func tryGzipDecompress(data []byte) ([]byte, bool) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer gr.Close() //nolint:errcheck // read-only in-memory reader
	return readBoundedAll(gr)
}

func tryZlibDecompress(data []byte) ([]byte, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close() //nolint:errcheck // read-only in-memory reader
	return readBoundedAll(zr)
}

func tryRawDeflateDecompress(data []byte) ([]byte, bool) {
	fr := flate.NewReader(bytes.NewReader(data))
	defer fr.Close() //nolint:errcheck // read-only in-memory reader
	return readBoundedAll(fr)
}

func readBoundedAll(r io.Reader) ([]byte, bool) {
	out, err := io.ReadAll(io.LimitReader(r, MaxScriptBytes+1))
	if err != nil || len(out) == 0 || len(out) > MaxScriptBytes {
		return nil, false
	}
	return out, true
}

func artifactStem(name string) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	if base == "" || base == "." || base == "/" || base == ".." {
		return "script"
	}
	ext := path.Ext(base)
	if ext != "" && len(ext) <= 6 && len(base) > len(ext) {
		return strings.TrimSuffix(base, ext)
	}
	return base
}

func isPrintableUTF8(data []byte) bool {
	if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return false
	}
	printable := 0
	total := 0
	for _, rn := range string(data) {
		total++
		if rn == '\n' || rn == '\r' || rn == '\t' || (rn >= 0x20 && rn != 0x7f) {
			printable++
		}
	}
	return total > 0 && printable*10 >= total*9
}

// LooksLikeJS reports whether data resembles executable JavaScript source
// rather than an inert probe string.
func LooksLikeJS(data []byte) bool {
	s := string(data)
	for _, marker := range []string{
		"require(", "getBuiltinModule", "child_process", "globalThis",
		"process.", "Function(", "function(", "=>", "async (", "async(",
		"Buffer.from", "Object.assign", "new Error(",
		"const ", "let ", "var ",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// LooksLikeScript reports whether data resembles source code or a script in a
// common scripting or configuration language.
func LooksLikeScript(data []byte) bool {
	return looksLikeShebangScript(data) ||
		looksLikePHP(data) ||
		looksLikeJSP(data) ||
		looksLikePython(data) ||
		LooksLikeJS(data) ||
		looksLikeShell(data) ||
		looksLikePerl(data) ||
		looksLikeYAML(data)
}

// SniffScriptExt returns a file extension suited to data's language, or
// fallback when no specific language matches.
func SniffScriptExt(data []byte, fallback string) string {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("#!")) {
		firstLine, _, _ := bytes.Cut(trimmed, []byte("\n"))
		lower := strings.ToLower(string(firstLine))
		switch {
		case strings.Contains(lower, "python"):
			return ".py"
		case strings.Contains(lower, "node"):
			return ".js"
		case strings.Contains(lower, "perl"):
			return ".pl"
		case strings.Contains(lower, "php"):
			return ".php"
		case strings.Contains(lower, "ruby"):
			return ".rb"
		case strings.Contains(lower, "sh"):
			return ".sh"
		default:
		}
	}
	switch {
	case looksLikePHP(trimmed):
		return ".php"
	case looksLikeJSP(trimmed):
		return ".jsp"
	case LooksLikeJS(trimmed):
		return ".js"
	case looksLikePython(trimmed):
		return ".py"
	case looksLikePerl(trimmed):
		return ".pl"
	case looksLikeShell(trimmed):
		return ".sh"
	case looksLikeYAML(trimmed):
		return ".yml"
	default:
		return fallback
	}
}

func looksLikeShebangScript(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("#!/"))
}

func looksLikePHP(data []byte) bool {
	s := string(data)
	return strings.Contains(s, "<?php") || strings.Contains(s, "<?=")
}

func looksLikeJSP(data []byte) bool {
	s := string(data)
	return strings.Contains(s, "<%@") || (strings.Contains(s, "<%") && strings.Contains(s, "%>"))
}

func looksLikePython(data []byte) bool {
	s := string(data)
	hasImport := strings.Contains(s, "import ") || strings.Contains(s, "__import__(")
	for _, marker := range []string{
		"urllib.request", "os.environ", "subprocess.", "os.system(",
		"os.popen(", "socket.socket(", "def ", "raise Exception(",
		"from kestra import", "exec(", "import os", "import sys",
	} {
		if strings.Contains(s, marker) && (hasImport || strings.Contains(s, "def ") || strings.Contains(s, "urllib.")) {
			return true
		}
	}
	return false
}

func looksLikeShell(data []byte) bool {
	s := string(data)
	hits := 0
	for _, marker := range []string{
		"wget ", "curl ", "chmod ", "/bin/sh", "/bin/bash", "export ",
		"/dev/tcp/", "base64 ", "nohup ", "crontab", "systemctl ",
		"mkdir ", "rm -", "cat ", "echo ", "printf ",
	} {
		if strings.Contains(s, marker) {
			hits++
			if hits >= 2 || strings.Contains(s, "\n") || strings.Contains(s, "|") || strings.Contains(s, ";") {
				return true
			}
		}
	}
	return false
}

func looksLikePerl(data []byte) bool {
	s := string(data)
	return strings.Contains(s, "use Socket") || strings.Contains(s, "use IO::Socket") ||
		(strings.Contains(s, "my $") && strings.Contains(s, ";"))
}

func looksLikeYAML(data []byte) bool {
	s := string(data)
	return strings.Contains(s, "\n") &&
		(strings.Contains(s, "services:") || strings.Contains(s, "tasks:") || strings.Contains(s, "apiVersion:"))
}
