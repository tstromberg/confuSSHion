package posixcmd

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // simulates Solaris md5sum/openssl md5
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // simulates Solaris sha1sum/openssl sha1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const solarisOpenSSLVersion = "OpenSSL 1.0.1h 5 Jun 2014"

func newHasher(alg string) (hash.Hash, string, bool) {
	switch strings.ToLower(alg) {
	case "md5":
		return md5.New(), "MD5", true //nolint:gosec // simulates Solaris md5 utility
	case "sha1", "sha-1":
		return sha1.New(), "SHA1", true //nolint:gosec // simulates Solaris sha1 utility
	case "sha256", "sha-256":
		return sha256.New(), "SHA256", true
	case "sha512", "sha-512":
		return sha512.New(), "SHA512", true
	default:
		return nil, "", false
	}
}

// cmdChecksum implements Solaris /usr/bin/sha256sum, sha512sum, sha1sum, and
// md5sum.
func cmdChecksum(_ context.Context, proc *shell.Proc) int {
	prog := path.Base(proc.Path)
	alg := strings.TrimSuffix(prog, "sum")
	checkMode := false
	var files []string
	for _, arg := range proc.Args[1:] {
		switch arg {
		case "-c", "--check":
			checkMode = true
		case "-b", "--binary", "-t", "--text", "--status", "--quiet", "--warn":
		default:
			if strings.HasPrefix(arg, "-") && arg != "-" {
				continue
			}
			files = append(files, arg)
		}
	}
	if checkMode {
		return runChecksumVerify(proc, prog, alg, files)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		data, err := readInputOrFile(proc, name)
		if err != nil {
			proc.Errorf("%s: %s: %s", prog, name, vfsErrMsg(err))
			status = 1
			continue
		}
		h, _, ok := newHasher(alg)
		if !ok {
			proc.Errorf("%s: unsupported algorithm", prog)
			return 1
		}
		_, _ = h.Write(data)
		proc.Printf("%s  %s\n", hex.EncodeToString(h.Sum(nil)), name)
	}
	return status
}

func runChecksumVerify(proc *shell.Proc, prog, alg string, files []string) int {
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, listFile := range files {
		raw, err := readInputOrFile(proc, listFile)
		if err != nil {
			proc.Errorf("%s: %s: %s", prog, listFile, vfsErrMsg(err))
			status = 1
			continue
		}
		for line := range strings.Lines(string(raw)) {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			wantHex := strings.ToLower(fields[0])
			target := strings.TrimPrefix(fields[1], "*")
			data, err := proc.Sh.FS.ReadFile(proc.Abs(target))
			if err != nil {
				proc.Printf("%s: FAILED open or read\n", target)
				status = 1
				continue
			}
			h, _, _ := newHasher(alg)
			_, _ = h.Write(data)
			if hex.EncodeToString(h.Sum(nil)) == wantHex {
				proc.Printf("%s: OK\n", target)
			} else {
				proc.Printf("%s: FAILED\n", target)
				status = 1
			}
		}
	}
	return status
}

// cmdDigest implements Solaris /usr/bin/digest (-a <alg> [-v] [file...]).
func cmdDigest(_ context.Context, proc *shell.Proc) int {
	alg := ""
	verbose := false
	listAlgs := false
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-l":
			listAlgs = true
		case arg == "-v":
			verbose = true
		case arg == "-a" && i+1 < len(proc.Args):
			i++
			alg = proc.Args[i]
		case strings.HasPrefix(arg, "-a") && len(arg) > 2:
			alg = arg[2:]
		default:
			files = append(files, arg)
		}
	}
	if listAlgs {
		proc.Printf("sha1\nmd5\nsha256\nsha384\nsha512\n")
		return 0
	}
	h, label, ok := newHasher(alg)
	if !ok {
		proc.Errorf("usage: digest -l | [-v] -a <algorithm> [file ...]")
		return 1
	}
	if len(files) == 0 {
		data, err := readInputOrFile(proc, "-")
		if err != nil {
			proc.Errorf("digest: %s", vfsErrMsg(err))
			return 1
		}
		_, _ = h.Write(data)
		proc.Printf("%s\n", hex.EncodeToString(h.Sum(nil)))
		return 0
	}
	status := 0
	for _, name := range files {
		data, err := readInputOrFile(proc, name)
		if err != nil {
			proc.Errorf("digest: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		h.Reset()
		_, _ = h.Write(data)
		sum := hex.EncodeToString(h.Sum(nil))
		if verbose || len(files) > 1 {
			proc.Printf("%s (%s) = %s\n", strings.ToLower(label), name, sum)
		} else {
			proc.Printf("%s\n", sum)
		}
	}
	return status
}

// cmdBase64 implements /usr/bin/base64 (encoding and -d/--decode).
func cmdBase64(_ context.Context, p *shell.Proc) int { return runBase64(p, false) }

// CmdBusyBoxBase64 implements BusyBox base64, which decodes differently.
func CmdBusyBoxBase64(_ context.Context, p *shell.Proc) int { return runBase64(p, true) }

func runBase64(proc *shell.Proc, busybox bool) int {
	decode, garbage := false, busybox
	wrap := 76
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-d" || arg == "-D" || arg == "--decode":
			decode = true
		case (arg == "-w" || arg == "--wrap") && i+1 < len(proc.Args):
			i++
			if n, err := strconv.Atoi(proc.Args[i]); err == nil && n >= 0 {
				wrap = n
			}
		case strings.HasPrefix(arg, "-w") && len(arg) > 2:
			if n, err := strconv.Atoi(arg[2:]); err == nil && n >= 0 {
				wrap = n
			}
		case arg == "-i" || arg == "--ignore-garbage":
			garbage = true
		default:
			if strings.HasPrefix(arg, "-") && arg != "-" {
				continue
			}
			files = append(files, arg)
		}
	}
	target := "-"
	if len(files) > 0 {
		target = files[0]
	}
	data, err := readInputOrFile(proc, target)
	if err != nil {
		proc.Errorf("base64: %s: %s", target, vfsErrMsg(err))
		return 1
	}
	if decode {
		out, ok := decodeBase64(data, garbage, !busybox)
		writeBytes(proc.Stdout, out)
		switch {
		case ok:
			return 0
		case busybox:
			proc.Errorf("base64: truncated input")
		default:
			proc.Errorf("base64: invalid input")
		}
		return 1
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	writeWrappedBase64(proc.Stdout, encoded, wrap)
	return 0
}

// decodeBase64 returns what data decodes to up to the first mistake, and
// whether there was none. Characters that base64 does not use are skipped if
// garbage is set. What an incomplete group at the end holds counts if tail is.
func decodeBase64(data []byte, garbage, tail bool) (out []byte, ok bool) {
	var group [4]byte
	n, ended := 0, false
	for _, c := range data {
		switch {
		case c == '\n':
			continue
		case c == '=' && n >= 2:
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			ended = n > 0 && group[n-1] == '='
		case garbage:
			continue
		default:
			ended = true
		}
		if ended {
			break
		}
		group[n] = c
		if n++; n == len(group) {
			out, _ = base64.StdEncoding.AppendDecode(out, group[:]) //nolint:errcheck // checked above
			n = 0
		}
	}
	if tail && n > 1 {
		out, _ = base64.RawStdEncoding.AppendDecode(out, bytes.TrimRight(group[:n], "=")) //nolint:errcheck // as above
	}
	return out, n == 0 && !ended
}

func writeWrappedBase64(w io.Writer, encoded string, wrap int) {
	if wrap <= 0 || len(encoded) <= wrap {
		writeBytes(w, []byte(encoded+"\n"))
		return
	}
	for i := 0; i < len(encoded); i += wrap {
		end := min(i+wrap, len(encoded))
		writeBytes(w, []byte(encoded[i:end]+"\n"))
	}
}

// cmdOpenSSL implements common Solaris 11.2 OpenSSL 1.0.1h subcommands
// (version, dgst/sha256/sha512/sha1/md5, base64, enc -base64, rand),
// delegating exotic subcommands (x509, s_client, genrsa, etc.) to the LLM.
func cmdOpenSSL(ctx context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 2 {
		proc.Errorf("OpenSSL> ")
		return 0
	}
	sub := proc.Args[1]
	switch sub {
	case "version":
		if len(proc.Args) > 2 && proc.Args[2] == "-a" {
			proc.Printf("%s\nbuilt on: Fri Jun 20 14:12:08 UTC 2014\nplatform: solaris64-sparcv9-cc\nOPENSSLDIR: \"/etc/openssl\"\n",
				solarisOpenSSLVersion)
		} else {
			proc.Printf("%s\n", solarisOpenSSLVersion)
		}
		return 0
	case "dgst", "sha256", "sha512", "sha1", "md5":
		return runOpenSSLDgst(proc, sub)
	case "base64":
		return runOpenSSLEncBase64(proc, proc.Args[2:])
	case "enc":
		for _, a := range proc.Args[2:] {
			if a == "-base64" || a == "-a" {
				return runOpenSSLEncBase64(proc, proc.Args[2:])
			}
		}
		if proc.Sh.Unknown != nil {
			return proc.Sh.Unknown(ctx, proc)
		}
		proc.Errorf("openssl: unsupported enc cipher")
		return 1
	case "rand":
		return runOpenSSLRand(proc)
	default:
		if proc.Sh.Unknown != nil {
			return proc.Sh.Unknown(ctx, proc)
		}
		proc.Errorf("openssl:Error: '%s' is an invalid command.", sub)
		return 1
	}
}

func runOpenSSLDgst(proc *shell.Proc, sub string) int {
	alg := sub
	if alg == "dgst" {
		alg = "sha256"
	}
	reverseFmt := false
	var files []string
	for _, arg := range proc.Args[2:] {
		switch arg {
		case "-md5":
			alg = "md5"
		case "-sha1":
			alg = "sha1"
		case "-sha256":
			alg = "sha256"
		case "-sha512":
			alg = "sha512"
		case "-r":
			reverseFmt = true
		case "-hex":
		default:
			if strings.HasPrefix(arg, "-") {
				continue
			}
			files = append(files, arg)
		}
	}
	h, label, ok := newHasher(alg)
	if !ok {
		proc.Errorf("openssl dgst: unknown option")
		return 1
	}
	if len(files) == 0 {
		data, err := readInputOrFile(proc, "-")
		if err != nil {
			proc.Errorf("openssl: %s", vfsErrMsg(err))
			return 1
		}
		_, _ = h.Write(data)
		proc.Printf("(stdin)= %s\n", hex.EncodeToString(h.Sum(nil)))
		return 0
	}
	status := 0
	for _, name := range files {
		data, err := readInputOrFile(proc, name)
		if err != nil {
			proc.Errorf("%s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		h.Reset()
		_, _ = h.Write(data)
		sum := hex.EncodeToString(h.Sum(nil))
		if reverseFmt {
			proc.Printf("%s *%s\n", sum, name)
		} else {
			proc.Printf("%s(%s)= %s\n", label, name, sum)
		}
	}
	return status
}

func runOpenSSLEncBase64(proc *shell.Proc, args []string) int {
	decode := false
	inFile := "-"
	outFile := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-d":
			decode = true
		case "-in":
			if i+1 < len(args) {
				i++
				inFile = args[i]
			}
		case "-out":
			if i+1 < len(args) {
				i++
				outFile = args[i]
			}
		default:
		}
	}
	data, err := readInputOrFile(proc, inFile)
	if err != nil {
		proc.Errorf("openssl: %s: %s", inFile, vfsErrMsg(err))
		return 1
	}
	var out []byte
	if decode {
		cleaned := bytes.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		out, err = base64.StdEncoding.DecodeString(string(cleaned))
		if err != nil {
			proc.Errorf("error reading input file")
			return 1
		}
	} else {
		var buf bytes.Buffer
		writeWrappedBase64(&buf, base64.StdEncoding.EncodeToString(data), 64)
		out = buf.Bytes()
	}
	if outFile != "" {
		if err := proc.Sh.FS.WriteFile(proc.Abs(outFile), out, 0o644, false); err != nil {
			proc.Errorf("openssl: %s: %s", outFile, vfsErrMsg(err))
			return 1
		}
		return 0
	}
	writeBytes(proc.Stdout, out)
	return 0
}

func runOpenSSLRand(proc *shell.Proc) int {
	asHex := false
	asB64 := false
	numBytes := 0
	for _, arg := range proc.Args[2:] {
		switch arg {
		case "-hex":
			asHex = true
		case "-base64":
			asB64 = true
		default:
			if n, err := strconv.Atoi(arg); err == nil && n > 0 {
				numBytes = min(n, 4096)
			}
		}
	}
	if numBytes <= 0 {
		proc.Errorf("Usage: rand [options] num")
		return 1
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return 1
	}
	switch {
	case asHex:
		proc.Printf("%s\n", hex.EncodeToString(buf))
	case asB64:
		proc.Printf("%s\n", base64.StdEncoding.EncodeToString(buf))
	default:
		writeBytes(proc.Stdout, buf)
	}
	return 0
}

func readInputOrFile(proc *shell.Proc, name string) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(proc.Stdin, 16<<20))
	}
	return proc.Sh.FS.ReadFile(proc.Abs(name))
}
