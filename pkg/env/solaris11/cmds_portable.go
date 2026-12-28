package solaris11

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // simulated md5(1) tool
	"crypto/sha1" //nolint:gosec // simulated sha1(1) tool
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func cmdTee(_ context.Context, p *shell.Proc) int {
	appendMode := false
	var files []string
	for _, arg := range p.Args[1:] {
		if arg == "-a" || arg == "--append" {
			appendMode = true
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		files = append(files, arg)
	}
	var data []byte
	if p.Stdin != nil {
		raw, err := io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		if err != nil {
			p.Errorf("tee: %v", err)
			return 1
		}
		data = raw
	}
	if len(data) > 0 {
		_, _ = p.Stdout.Write(data) //nolint:errcheck // best-effort output
	}
	status := 0
	for _, f := range files {
		if f == "-" {
			_, _ = p.Stdout.Write(data) //nolint:errcheck // best-effort output
			continue
		}
		if err := p.Sh.FS.WriteFile(p.Abs(f), data, 0o644, appendMode); err != nil {
			p.Errorf("tee: %s: %s", f, vfsErrMsg(err))
			status = 1
		}
	}
	return status
}

func cmdPrintenv(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 1 {
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			p.Printf("%s=%s\n", k, p.Env[k])
		}
		return 0
	}
	status := 0
	for _, name := range p.Args[1:] {
		if val, ok := p.Env[name]; ok {
			p.Printf("%s\n", val)
		} else {
			status = 1
		}
	}
	return status
}

func cmdDu(_ context.Context, proc *shell.Proc) int {
	summary := false
	human := false
	bytesMode := false
	allFiles := false
	var targets []string
	for _, arg := range proc.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' && !strings.HasPrefix(arg, "--") {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 's':
					summary = true
				case 'h':
					human = true
				case 'b':
					bytesMode = true
				case 'a':
					allFiles = true
				default: // -k, -c, -x, -L and the rest are accepted and ignored
				}
			}
			continue
		}
		switch arg {
		case "--summarize":
			summary = true
		case "--human-readable":
			human = true
		case "--bytes":
			bytesMode = true
		case "--all":
			allFiles = true
		default:
			if !strings.HasPrefix(arg, "-") {
				targets = append(targets, arg)
			}
		}
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}

	formatSize := func(sz int64) string {
		if bytesMode {
			return strconv.FormatInt(sz, 10)
		}
		kb := (sz + 1023) / 1024
		if kb == 0 && sz > 0 {
			kb = 1
		}
		if !human {
			return strconv.FormatInt(kb, 10)
		}
		switch {
		case kb >= 1024*1024:
			return fmt.Sprintf("%.1fG", float64(kb)/(1024*1024))
		case kb >= 1024:
			return fmt.Sprintf("%.1fM", float64(kb)/1024)
		default:
			return fmt.Sprintf("%dK", kb)
		}
	}

	var walkSize func(abs, disp string, depth int) int64
	walkSize = func(abs, disp string, depth int) int64 {
		node, err := proc.Sh.FS.Lstat(abs)
		if err != nil {
			return 0
		}
		if !node.Mode.IsDir() {
			sz := max(node.Size, int64(0))
			if allFiles && !summary && depth > 0 {
				proc.Printf("%s\t%s\n", formatSize(sz), disp)
			}
			return sz
		}
		total := int64(4096)
		names, err := proc.Sh.FS.ReadDir(abs)
		if err == nil {
			for _, name := range names {
				childAbs := path.Join(abs, name)
				childDisp := path.Join(disp, name)
				if disp == "." {
					childDisp = "./" + name
				}
				total += walkSize(childAbs, childDisp, depth+1)
			}
		}
		if !summary && depth > 0 {
			proc.Printf("%s\t%s\n", formatSize(total), disp)
		}
		return total
	}

	status := 0
	for _, tgt := range targets {
		abs := proc.Abs(tgt)
		if _, err := proc.Sh.FS.Lstat(abs); err != nil {
			proc.Errorf("du: cannot access '%s': %s", tgt, vfsErrMsg(err))
			status = 1
			continue
		}
		total := walkSize(abs, tgt, 0)
		proc.Printf("%s\t%s\n", formatSize(total), tgt)
	}
	return status
}

func cmdMktemp(_ context.Context, proc *shell.Proc) int {
	makeDir := false
	dryRun := false
	baseDir := ""
	useTmpDir := false
	tmpl := ""
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-d" || arg == "--directory":
			makeDir = true
		case arg == "-u" || arg == "--dry-run":
			dryRun = true
		case arg == "-q" || arg == "--quiet":
		case arg == "-t":
			useTmpDir = true
		case arg == "-p" && i+1 < len(proc.Args):
			i++
			baseDir = proc.Args[i]
		case strings.HasPrefix(arg, "--tmpdir="):
			baseDir = arg[len("--tmpdir="):]
		case arg == "--tmpdir":
			useTmpDir = true
		case strings.HasPrefix(arg, "-"):
			for _, ch := range arg[1:] {
				switch ch {
				case 'd':
					makeDir = true
				case 'u':
					dryRun = true
				case 't':
					useTmpDir = true
				default:
				}
			}
		default:
			tmpl = arg
		}
	}
	if baseDir == "" {
		if tmp := proc.Env["TMPDIR"]; tmp != "" {
			baseDir = tmp
		} else {
			baseDir = "/tmp"
		}
	}
	if tmpl == "" {
		tmpl = path.Join(baseDir, "tmp.XXXXXXXXXX")
	} else if !strings.Contains(tmpl, "/") && (useTmpDir || baseDir != "") {
		tmpl = path.Join(baseDir, tmpl)
	}

	// Deterministic pseudo-random suffix from PID + timestamp so repeated calls
	// inside a session produce distinct names.
	seed := uint64(time.Now().UnixNano() ^ int64(proc.PID)*2654435761) //nolint:gosec // bits reinterpreted on purpose: a name seed
	for attempt := range uint64(32) {
		cand := mktempFill(tmpl, seed^(attempt*1013904223))
		abs := proc.Abs(cand)
		if _, err := proc.Sh.FS.Lstat(abs); err == nil {
			continue
		}
		if !dryRun {
			var err error
			if makeDir {
				err = proc.Sh.FS.Mkdir(abs, 0o700)
			} else {
				err = proc.Sh.FS.WriteFile(abs, nil, 0o600, false)
			}
			if err != nil {
				proc.Errorf("mktemp: failed to create %s: %s", cand, vfsErrMsg(err))
				return 1
			}
		}
		proc.Printf("%s\n", cand)
		return 0
	}
	proc.Errorf("mktemp: too many templates")
	return 1
}

// mktempFill replaces the X's of a mktemp template with letters drawn from
// the xorshift state x.
func mktempFill(t string, x uint64) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := []byte(t)
	start, end := mktempXRun(t)
	for i := start; i < end; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = alphabet[x%uint64(len(alphabet))]
	}
	return string(b)
}

// mktempXRun locates the X's to replace in a mktemp template: its trailing
// run of three or more, else the last such run in its basename, else the
// (short or empty) trailing run.
func mktempXRun(t string) (start, end int) {
	end = len(t)
	start = end
	for start > 0 && t[start-1] == 'X' {
		start--
	}
	if end-start >= 3 {
		return start, end
	}
	bestS, bestE := -1, -1
	for i := strings.LastIndexByte(t, '/') + 1; i < len(t); {
		if t[i] != 'X' {
			i++
			continue
		}
		j := i
		for j < len(t) && t[j] == 'X' {
			j++
		}
		if j-i >= 3 {
			bestS, bestE = i, j
		}
		i = j
	}
	if bestS >= 0 {
		return bestS, bestE
	}
	return start, end
}

// locateMatch reports whether path full matches any locate pattern: a glob
// against the whole path or its basename, or else a substring.
func locateMatch(full string, patterns []string, ignoreCase, baseOnly bool) bool {
	hay := full
	if baseOnly {
		hay = path.Base(full)
	}
	if ignoreCase {
		hay = strings.ToLower(hay)
	}
	for _, needle := range patterns {
		if ignoreCase {
			needle = strings.ToLower(needle)
		}
		if !strings.ContainsAny(needle, "*?[") {
			if strings.Contains(hay, needle) {
				return true
			}
			continue
		}
		if ok, err := path.Match(needle, hay); err == nil && ok {
			return true
		}
		if ok, err := path.Match(needle, path.Base(hay)); err == nil && ok {
			return true
		}
	}
	return false
}

// atoiLenient is strconv.Atoi without its error: text that is not a number
// is 0, and a number out of range is clamped.
func atoiLenient(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	return n
}

func cmdRealpath(_ context.Context, p *shell.Proc) int {
	noSymlinks := false
	mustExist := false
	var paths []string
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-s", "--no-symlinks":
			noSymlinks = true
		case "-e", "--canonicalize-existing":
			mustExist = true
		case "-m", "--canonicalize-missing", "-q", "--quiet":
		default:
			if !strings.HasPrefix(arg, "-") {
				paths = append(paths, arg)
			}
		}
	}
	if len(paths) == 0 {
		p.Errorf("realpath: missing operand")
		return 1
	}
	status := 0
	for _, arg := range paths {
		abs := p.Abs(arg)
		if noSymlinks {
			if mustExist {
				if _, err := p.Sh.FS.Lstat(abs); err != nil {
					p.Errorf("realpath: %s: %s", arg, vfsErrMsg(err))
					status = 1
					continue
				}
			}
			p.Printf("%s\n", abs)
			continue
		}
		realPath, err := p.Sh.FS.Real(abs)
		if err != nil {
			if mustExist {
				p.Errorf("realpath: %s: %s", arg, vfsErrMsg(err))
				status = 1
				continue
			}
			// Canonicalize longest existing prefix.
			cur := abs
			var tail []string
			for cur != "/" && cur != "." {
				if r, rErr := p.Sh.FS.Real(cur); rErr == nil {
					slices.Reverse(tail)
					realPath = path.Join(append([]string{r}, tail...)...)
					break
				}
				tail = append(tail, path.Base(cur))
				cur = path.Dir(cur)
			}
			if realPath == "" {
				realPath = abs
			}
		}
		p.Printf("%s\n", realPath)
	}
	return status
}

func cmdLocate(_ context.Context, p *shell.Proc) int {
	ignoreCase := false
	countOnly := false
	baseOnly := false
	limit := 0
	var patterns []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-i" || arg == "--ignore-case":
			ignoreCase = true
		case arg == "-c" || arg == "--count":
			countOnly = true
		case arg == "-b" || arg == "--basename":
			baseOnly = true
		case (arg == "-l" || arg == "-n" || arg == "--limit") && i+1 < len(p.Args):
			i++
			limit = atoiLenient(p.Args[i])
		case strings.HasPrefix(arg, "-"):
		default:
			patterns = append(patterns, arg)
		}
	}
	if len(patterns) == 0 {
		return 1
	}

	matchPath := func(full string) bool {
		return locateMatch(full, patterns, ignoreCase, baseOnly)
	}

	var matches []string
	const maxVisited = 6000
	visited := 0
	var walk func(dir string)
	walk = func(dir string) {
		if visited >= maxVisited || (limit > 0 && len(matches) >= limit) {
			return
		}
		names, err := p.Sh.FS.ReadDir(dir)
		if err != nil {
			return
		}
		for _, name := range names {
			if visited >= maxVisited || (limit > 0 && len(matches) >= limit) {
				return
			}
			visited++
			full := path.Join(dir, name)
			if matchPath(full) {
				matches = append(matches, full)
			}
			if st, err := p.Sh.FS.Lstat(full); err == nil && st.Mode.IsDir() {
				// Skip pseudo filesystems for speed & realism (updatedb prunes /proc /sys /dev).
				if full == "/proc" || full == "/sys" || full == "/dev" {
					continue
				}
				walk(full)
			}
		}
	}
	walk("/")

	if countOnly {
		p.Printf("%d\n", len(matches))
		if len(matches) == 0 {
			return 1
		}
		return 0
	}
	for _, m := range matches {
		p.Printf("%s\n", m)
	}
	if len(matches) == 0 {
		return 1
	}
	return 0
}

func cmdSync(_ context.Context, _ *shell.Proc) int { return 0 }

func cmdClear(_ context.Context, p *shell.Proc) int {
	p.Printf("\x1b[H\x1b[2J\x1b[3J")
	return 0
}

func cmdTTY(_ context.Context, p *shell.Proc) int {
	silent := false
	for _, arg := range p.Args[1:] {
		if arg == "-s" || arg == "--silent" || arg == "--quiet" {
			silent = true
		}
	}
	if p.Terminal() {
		if !silent {
			p.Printf("/dev/pts/0\n")
		}
		return 0
	}
	if !silent {
		p.Printf("not a tty\n")
	}
	return 1
}

func cmdStty(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 1 {
		p.Printf("speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n")
		return 0
	}
	switch p.Args[1] {
	case "size":
		p.Printf("24 80\n")
	case "-a":
		p.Printf("speed 38400 baud; rows 24; columns 80; line = 0;\n" +
			"intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;\n" +
			"-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n" +
			"icrnl ixon -ixoff -iuclc -ixany -imaxbel iutf8\n" +
			"opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0\n" +
			"isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt echoctl echoke\n")
	case "-g":
		p.Printf("500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n")
	default:
		// Accept mode toggles (e.g. stty -echo, stty raw, stty cols 200).
	}
	return 0
}

func cmdUsers(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	p.Printf("%s\n", user)
	return 0
}

func cmdHostid(_ context.Context, p *shell.Proc) int {
	host := p.Env["HOSTNAME"]
	if host == "" {
		host = "localhost"
	}
	sum := sha256.Sum256([]byte(host))
	p.Printf("%02x%02x%02x%02x\n", sum[0], sum[1], sum[2], sum[3])
	return 0
}

func cmdTac(_ context.Context, p *shell.Proc) int {
	files := p.Args[1:]
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, f := range files {
		data, err := readInput(p, f)
		if err != nil {
			p.Errorf("tac: failed to open '%s' for reading: %s", f, vfsErrMsg(err))
			status = 1
			continue
		}
		var lines []string
		for raw := range strings.Lines(string(data)) {
			lines = append(lines, raw)
		}
		for _, line := range slices.Backward(lines) {
			p.Printf("%s", line)
			if !strings.HasSuffix(line, "\n") {
				p.Printf("\n")
			}
		}
	}
	return status
}

func cmdRev(_ context.Context, p *shell.Proc) int {
	files := p.Args[1:]
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, f := range files {
		data, err := readInput(p, f)
		if err != nil {
			p.Errorf("rev: cannot open %s: %s", f, vfsErrMsg(err))
			status = 1
			continue
		}
		for raw := range strings.Lines(string(data)) {
			hasNL := strings.HasSuffix(raw, "\n")
			r := []rune(strings.TrimSuffix(raw, "\n"))
			slices.Reverse(r)
			if hasNL {
				p.Printf("%s\n", string(r))
			} else {
				p.Printf("%s", string(r))
			}
		}
	}
	return status
}

func cmdNl(_ context.Context, p *shell.Proc) int {
	style := "t" // non-empty lines by default
	sep := "\t"
	width := 6
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-b" && i+1 < len(p.Args):
			i++
			style = p.Args[i]
		case strings.HasPrefix(arg, "-b") && len(arg) > 2:
			style = arg[2:]
		case arg == "-s" && i+1 < len(p.Args):
			i++
			sep = p.Args[i]
		case arg == "-w" && i+1 < len(p.Args):
			i++
			if w, err := strconv.Atoi(p.Args[i]); err == nil && w > 0 {
				width = w
			}
		case strings.HasPrefix(arg, "-") && arg != "-":
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	n := 0
	for _, f := range files {
		data, err := readInput(p, f)
		if err != nil {
			p.Errorf("nl: %s: %s", f, vfsErrMsg(err))
			status = 1
			continue
		}
		for raw := range strings.Lines(string(data)) {
			line := strings.TrimSuffix(raw, "\n")
			number := style == "a" || (style == "t" && line != "")
			if number {
				n++
				p.Printf("%*d%s%s\n", width, n, sep, line)
			} else {
				p.Printf("%*s%s%s\n", width, "", sep, line)
			}
		}
	}
	return status
}

func cmdYes(_ context.Context, p *shell.Proc) int {
	word := "y"
	if len(p.Args) > 1 {
		word = strings.Join(p.Args[1:], " ")
	}
	// Cap output so `yes | head -n 5` works cleanly without exhausting memory.
	const maxLines = 1024
	for range maxLines {
		p.Printf("%s\n", word)
	}
	return 0
}

func cmdCmp(_ context.Context, p *shell.Proc) int {
	silent := false
	var files []string
	for _, arg := range p.Args[1:] {
		if arg == "-s" || arg == "--quiet" || arg == "--silent" {
			silent = true
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		files = append(files, arg)
	}
	if len(files) < 2 {
		p.Errorf("cmp: missing operand")
		return 2
	}
	a, err := readInput(p, files[0])
	if err != nil {
		if !silent {
			p.Errorf("cmp: %s: %s", files[0], vfsErrMsg(err))
		}
		return 2
	}
	b, err := readInput(p, files[1])
	if err != nil {
		if !silent {
			p.Errorf("cmp: %s: %s", files[1], vfsErrMsg(err))
		}
		return 2
	}
	if bytes.Equal(a, b) {
		return 0
	}
	if !silent {
		line := 1
		n := min(len(a), len(b))
		for i := range n {
			if a[i] != b[i] {
				p.Printf("%s %s differ: byte %d, line %d\n", files[0], files[1], i+1, line)
				return 1
			}
			if a[i] == '\n' {
				line++
			}
		}
		if len(a) < len(b) {
			p.Errorf("cmp: EOF on %s after byte %d", files[0], len(a))
		} else {
			p.Errorf("cmp: EOF on %s after byte %d", files[1], len(b))
		}
	}
	return 1
}

func cmdDiff(_ context.Context, proc *shell.Proc) int {
	brief := false
	unified := false
	ignoreCase := false
	var files []string
	for _, arg := range proc.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' && !strings.HasPrefix(arg, "--") {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'q':
					brief = true
				case 'u':
					unified = true
				case 'i':
					ignoreCase = true
				default:
				}
			}
			continue
		}
		switch arg {
		case "--brief":
			brief = true
		case "--unified":
			unified = true
		case "--ignore-case":
			ignoreCase = true
		default:
			if !strings.HasPrefix(arg, "-") || arg == "-" {
				files = append(files, arg)
			}
		}
	}
	if len(files) < 2 {
		proc.Errorf("diff: missing operand")
		return 2
	}
	a, err := readInput(proc, files[0])
	if err != nil {
		proc.Errorf("diff: %s: %s", files[0], vfsErrMsg(err))
		return 2
	}
	b, err := readInput(proc, files[1])
	if err != nil {
		proc.Errorf("diff: %s: %s", files[1], vfsErrMsg(err))
		return 2
	}
	eq := bytes.Equal(a, b)
	if !eq && ignoreCase {
		eq = bytes.EqualFold(a, b)
	}
	if eq {
		return 0
	}
	if brief {
		proc.Printf("Files %s and %s differ\n", files[0], files[1])
		return 1
	}
	aLines := strings.Split(strings.TrimSuffix(string(a), "\n"), "\n")
	bLines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(a) == 0 {
		aLines = nil
	}
	if len(b) == 0 {
		bLines = nil
	}
	if unified {
		proc.Printf("--- %s\n+++ %s\n@@ -1,%d +1,%d @@\n", files[0], files[1], len(aLines), len(bLines))
		for _, l := range aLines {
			proc.Printf("-%s\n", l)
		}
		for _, l := range bLines {
			proc.Printf("+%s\n", l)
		}
		return 1
	}
	for _, l := range aLines {
		proc.Printf("< %s\n", l)
	}
	proc.Printf("---\n")
	for _, l := range bLines {
		proc.Printf("> %s\n", l)
	}
	return 1
}

func cmdExpr(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) == 0 {
		p.Errorf("expr: missing operand")
		return 2
	}
	if len(args) == 1 {
		p.Printf("%s\n", args[0])
		if args[0] == "" || args[0] == "0" {
			return 1
		}
		return 0
	}
	if len(args) == 2 && args[0] == "length" {
		n := len([]rune(args[1]))
		p.Printf("%d\n", n)
		if n == 0 {
			return 1
		}
		return 0
	}
	if len(args) == 4 && args[0] == "substr" {
		pos, err1 := strconv.Atoi(args[2])
		length, err2 := strconv.Atoi(args[3])
		if err1 != nil || err2 != nil || pos < 1 || length <= 0 {
			p.Printf("\n")
			return 1
		}
		r := []rune(args[1])
		if pos-1 >= len(r) {
			p.Printf("\n")
			return 1
		}
		end := min(pos-1+length, len(r))
		sub := string(r[pos-1 : end])
		p.Printf("%s\n", sub)
		return 0
	}
	if len(args) == 3 {
		return exprBinary(p, args[0], args[1], args[2])
	}
	p.Errorf("expr: syntax error")
	return 2
}

// exprBinary evaluates `expr LHS OP RHS`: a regex match, integer arithmetic
// or comparison, or else a string comparison.
func exprBinary(p *shell.Proc, lhs, op, rhs string) int {
	if op == ":" {
		return exprMatch(p, lhs, rhs)
	}
	a, errA := strconv.ParseInt(lhs, 10, 64)
	b, errB := strconv.ParseInt(rhs, 10, 64)
	if errA == nil && errB == nil {
		res, msg := exprArith(op, a, b)
		if msg != "" {
			p.Errorf("%s", msg)
			return 2
		}
		p.Printf("%d\n", res)
		if res == 0 {
			return 1
		}
		return 0
	}
	var truth bool
	switch op {
	case "=", "==":
		truth = lhs == rhs
	case "!=":
		truth = lhs != rhs
	case "<":
		truth = lhs < rhs
	case "<=":
		truth = lhs <= rhs
	case ">":
		truth = lhs > rhs
	case ">=":
		truth = lhs >= rhs
	default:
		p.Errorf("expr: non-integer argument")
		return 2
	}
	if truth {
		p.Printf("1\n")
		return 0
	}
	p.Printf("0\n")
	return 1
}

// exprMatch evaluates `expr STRING : REGEX`, anchored at the start: the first
// group if there is one, else the length of the match.
func exprMatch(p *shell.Proc, lhs, rhs string) int {
	re, err := regexp.Compile("^" + rhs)
	if err != nil {
		p.Errorf("expr: %v", err)
		return 2
	}
	m := re.FindStringSubmatch(lhs)
	if m == nil {
		p.Printf("0\n")
		return 1
	}
	if len(m) > 1 {
		p.Printf("%s\n", m[1])
		if m[1] == "" || m[1] == "0" {
			return 1
		}
		return 0
	}
	p.Printf("%d\n", len(m[0]))
	if m[0] == "" {
		return 1
	}
	return 0
}

// exprArith applies an integer operator, returning an error message for
// division by zero or an unknown operator.
func exprArith(op string, a, b int64) (res int64, errMsg string) {
	truth := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	switch op {
	case "+":
		return a + b, ""
	case "-":
		return a - b, ""
	case "*":
		return a * b, ""
	case "/", "%":
		if b == 0 {
			return 0, "expr: division by zero"
		}
		if op == "/" {
			return a / b, ""
		}
		return a % b, ""
	case "=", "==":
		return truth(a == b), ""
	case "!=":
		return truth(a != b), ""
	case "<":
		return truth(a < b), ""
	case "<=":
		return truth(a <= b), ""
	case ">":
		return truth(a > b), ""
	case ">=":
		return truth(a >= b), ""
	default:
		return 0, fmt.Sprintf("expr: syntax error: unexpected argument '%s'", op)
	}
}

func cmdSSHKeygen(_ context.Context, proc *shell.Proc) int {
	keyType := "ed25519"
	outFile := ""
	comment := ""
	removeHost := ""
	findHost := ""
	showFP := false
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-t" && i+1 < len(proc.Args):
			i++
			keyType = proc.Args[i]
		case arg == "-f" && i+1 < len(proc.Args):
			i++
			outFile = proc.Args[i]
		case arg == "-C" && i+1 < len(proc.Args):
			i++
			comment = proc.Args[i]
		case (arg == "-N" || arg == "-b" || arg == "-P") && i+1 < len(proc.Args):
			i++
		case arg == "-R" && i+1 < len(proc.Args):
			i++
			removeHost = proc.Args[i]
		case arg == "-F" && i+1 < len(proc.Args):
			i++
			findHost = proc.Args[i]
		case arg == "-l":
			showFP = true
		case arg == "-q" || arg == "-y" || arg == "-A":
		default:
		}
	}
	home := proc.Env["HOME"]
	if home == "" {
		home = "/root"
	}
	if removeHost != "" {
		khPath := outFile
		if khPath == "" {
			khPath = path.Join(home, ".ssh/known_hosts")
		}
		data, err := proc.Sh.FS.ReadFile(proc.Abs(khPath))
		if err != nil {
			proc.Errorf("Failed to open %s: %s", khPath, vfsErrMsg(err))
			return 255
		}
		var kept []string
		found := false
		for raw := range strings.Lines(string(data)) {
			line := strings.TrimSuffix(raw, "\n")
			if strings.Contains(line, removeHost) {
				found = true
				continue
			}
			kept = append(kept, line)
		}
		if found {
			_ = proc.Sh.FS.WriteFile(proc.Abs(khPath), []byte(strings.Join(kept, "\n")+"\n"), 0o644, false) //nolint:errcheck // best effort
			proc.Printf("# Host %s found: line 1\n%s updated.\n", removeHost, khPath)
		} else {
			proc.Errorf("Host %s not found in %s", removeHost, khPath)
		}
		return 0
	}
	if findHost != "" {
		khPath := outFile
		if khPath == "" {
			khPath = path.Join(home, ".ssh/known_hosts")
		}
		data, err := proc.Sh.FS.ReadFile(proc.Abs(khPath))
		if err != nil {
			return 1
		}
		found := false
		lineNo := 0
		for raw := range strings.Lines(string(data)) {
			lineNo++
			line := strings.TrimSuffix(raw, "\n")
			if strings.Contains(line, findHost) {
				proc.Printf("# Host %s found: line %d\n%s\n", findHost, lineNo, line)
				found = true
			}
		}
		if !found {
			return 1
		}
		return 0
	}
	if showFP && outFile != "" {
		data, err := proc.Sh.FS.ReadFile(proc.Abs(outFile))
		if err != nil {
			proc.Errorf("%s: %s", outFile, vfsErrMsg(err))
			return 255
		}
		sum := sha256.Sum256(data)
		fp := base64.RawStdEncoding.EncodeToString(sum[:])
		proc.Printf("256 SHA256:%s %s (ED25519)\n", fp, outFile)
		return 0
	}
	if outFile == "" {
		outFile = path.Join(home, ".ssh/id_"+keyType)
	}
	if comment == "" {
		user := proc.Sh.FS.User
		if user == "" {
			user = "root"
		}
		host := proc.Env["HOSTNAME"]
		if host == "" {
			host = "localhost"
		}
		comment = user + "@" + host
	}
	absOut := proc.Abs(outFile)
	_ = mkdirAll(proc.Sh.FS, path.Dir(absOut), 0o700) //nolint:errcheck // WriteFile below reports a missing directory
	seed := sha256.Sum256([]byte(absOut + comment + strconv.Itoa(proc.PID)))
	pubRaw := make([]byte, 51)
	copy(pubRaw, []byte{0, 0, 0, 11})
	copy(pubRaw[4:], "ssh-ed25519")
	copy(pubRaw[15:], []byte{0, 0, 0, 32})
	copy(pubRaw[19:], seed[:])
	pubLine := fmt.Sprintf("ssh-%s %s %s\n", keyType, base64.StdEncoding.EncodeToString(pubRaw), comment)
	privBody := "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		base64.StdEncoding.EncodeToString(append(seed[:], seed[:]...)) + "\n" +
		"-----END OPENSSH PRIVATE KEY-----\n"
	if err := proc.Sh.FS.WriteFile(absOut, []byte(privBody), 0o600, false); err != nil {
		proc.Errorf("Saving key %q failed: %s", outFile, vfsErrMsg(err))
		return 1
	}
	_ = proc.Sh.FS.WriteFile(absOut+".pub", []byte(pubLine), 0o644, false) //nolint:errcheck // best effort, like the key
	fp := base64.RawStdEncoding.EncodeToString(seed[:])
	proc.Printf("Generating public/private %s key pair.\n", keyType)
	proc.Printf("Your identification has been saved in %s\n", outFile)
	proc.Printf("Your public key has been saved in %s.pub\n", outFile)
	proc.Printf("The key fingerprint is:\nSHA256:%s %s\n", fp, comment)
	return 0
}

// CmdBSDChecksum implements BSD md5(1), sha1(1), sha256(1), sha512(1)
// (e.g. `MD5 (file) = <hex>`).
func CmdBSDChecksum(_ context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	var algo string
	var newHash func() hash.Hash
	switch tool {
	case "md5":
		algo, newHash = "MD5", md5.New
	case "sha1":
		algo, newHash = "SHA1", sha1.New
	case "sha512":
		algo, newHash = "SHA512", sha512.New
	default:
		algo, newHash = "SHA256", sha256.New
	}
	quiet := false
	reverse := false
	var strVal string
	hasStr := false
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-q":
			quiet = true
		case arg == "-r":
			reverse = true
		case arg == "-s" && i+1 < len(p.Args):
			i++
			strVal = p.Args[i]
			hasStr = true
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	emit := func(label string, data []byte, isStr bool) {
		h := newHash()
		_, _ = h.Write(data)
		digest := hex.EncodeToString(h.Sum(nil))
		switch {
		case quiet:
			p.Printf("%s\n", digest)
		case reverse:
			p.Printf("%s %s\n", digest, label)
		case isStr:
			p.Printf("%s (%q) = %s\n", algo, label, digest)
		case label == "":
			p.Printf("%s\n", digest)
		default:
			p.Printf("%s (%s) = %s\n", algo, label, digest)
		}
	}
	if hasStr {
		emit(strVal, []byte(strVal), true)
		return 0
	}
	if len(files) == 0 {
		data, err := readInput(p, "-")
		if err != nil {
			return 1
		}
		emit("", data, false)
		return 0
	}
	status := 0
	for _, f := range files {
		data, err := readInput(p, f)
		if err != nil {
			p.Errorf("%s: %s: %s", tool, f, vfsErrMsg(err))
			status = 1
			continue
		}
		emit(f, data, false)
	}
	return status
}

// NewSshdCommand returns an OS-authentic sshd(8) command handler supporting
// `-V`, `-t`, and `-T` derived from the persona's SSH banner and sshd_config.
func NewSshdCommand(banner string) shell.Command {
	ver := strings.TrimPrefix(banner, "SSH-2.0-")
	if ver == "" {
		ver = "OpenSSH_9.6p1"
	}
	return func(_ context.Context, p *shell.Proc) int {
		for _, arg := range p.Args[1:] {
			switch arg {
			case "-V":
				p.Errorf("%s, OpenSSL 3.0.13 30 Jan 2024", ver)
				return 0
			case "-t":
				return 0
			case "-T":
				p.Printf("port 22\naddressfamily any\nlistenaddress 0.0.0.0:22\n" +
					"permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication yes\n" +
					"usepam yes\nx11forwarding no\nprintmotd yes\n")
				return 0
			}
		}
		if !p.Sh.FS.Superuser() {
			p.Errorf("sshd re-exec requires execution with an absolute path")
			return 1
		}
		p.Errorf("sshd: no hostkeys available -- exiting.")
		return 1
	}
}

// CmdCronStub handles accidental direct invocation of cron(8)/crond(8).
func CmdCronStub(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if !p.Sh.FS.Superuser() {
		p.Errorf("%s: can't lock /var/run/%s.pid, otherpid may be 812: Permission denied", name, name)
		return 1
	}
	p.Errorf("%s: can't lock /var/run/%s.pid, otherpid may be 812: Resource temporarily unavailable", name, name)
	return 1
}

// NewPingCommand returns an OS-authentic ping(8) handler. Loopback and the
// host's own IPv4 succeed with realistic latency; external hosts time out
// (100% packet loss) since the honeypot has no outbound ICMP.
func NewPingCommand(hostIPv4, style string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		count := 4
		target := ""
		for i := 1; i < len(proc.Args); i++ {
			arg := proc.Args[i]
			switch {
			case strings.HasPrefix(arg, "-c") && (len(arg) > 2 || i+1 < len(proc.Args)):
				v := arg[2:] // -c1 as well as -c 1
				if v == "" {
					i++
					v = proc.Args[i]
				}
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					count = min(n, 5)
				}
			case (arg == "-W" || arg == "-w" || arg == "-i" || arg == "-s" || arg == "-I" || arg == "-t") && i+1 < len(proc.Args):
				i++
			case strings.HasPrefix(arg, "-"):
			default:
				target = arg
			}
		}
		if target == "" {
			switch style {
			case "bsd":
				proc.Errorf("usage: ping [-AaDdfnoQqRrv] [-c count] [-i wait] [-s packetsize] host")
				return 64
			case "solaris":
				proc.Errorf("usage: ping host [timeout]")
				return 1
			case "busybox":
				proc.Errorf("BusyBox v1.36.1 multi-call binary.\n\nUsage: ping [OPTIONS] HOST")
				return 1
			default:
				proc.Errorf("ping: usage error: Destination address required")
				return 2
			}
		}
		resolvedIP, isLocal, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok && style == "linux" && proc.Sh.Resolve != nil {
			proc.Errorf("ping: %s: Name or service not known", target)
			return 2
		}
		switch style {
		case "solaris":
			if isLocal {
				proc.Printf("%s is alive\n", target)
				return 0
			}
			proc.Printf("no answer from %s\n", target)
			return 1
		case "bsd":
			proc.Printf("PING %s (%s): 56 data bytes\n", target, resolvedIP)
			if isLocal {
				for seq := range count {
					proc.Printf("64 bytes from %s: icmp_seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq+1)
				}
				proc.Printf("\n--- %s ping statistics ---\n", target)
				proc.Printf("%d packets transmitted, %d packets received, 0.0%% packet loss\n", count, count)
				proc.Printf("round-trip min/avg/max/stddev = 0.041/0.043/0.045/0.002 ms\n")
				return 0
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, 0 packets received, 100.0%% packet loss\n", count)
			return 2
		case "busybox":
			proc.Printf("PING %s (%s): 56 data bytes\n", target, resolvedIP)
			if isLocal {
				for seq := range count {
					proc.Printf("64 bytes from %s: seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq+1)
				}
				proc.Printf("\n--- %s ping statistics ---\n", target)
				proc.Printf("%d packets transmitted, %d packets received, 0%% packet loss\n", count, count)
				proc.Printf("round-trip min/avg/max = 0.041/0.043/0.045 ms\n")
				return 0
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, 0 packets received, 100%% packet loss\n", count)
			return 1
		default:
		}
		proc.Printf("PING %s (%s) 56(84) bytes of data.\n", target, resolvedIP)
		if isLocal {
			for seq := 1; seq <= count; seq++ {
				proc.Printf("64 bytes from %s: icmp_seq=%d ttl=64 time=0.04%d ms\n", resolvedIP, seq, seq)
			}
			proc.Printf("\n--- %s ping statistics ---\n", target)
			proc.Printf("%d packets transmitted, %d received, 0%% packet loss, time %dms\n", count, count, (count-1)*1000)
			proc.Printf("rtt min/avg/max/mdev = 0.041/0.043/0.045/0.002 ms\n")
			return 0
		}
		proc.Printf("\n--- %s ping statistics ---\n", target)
		proc.Printf("%d packets transmitted, 0 received, 100%% packet loss, time %dms\n", count, (count-1)*1000)
		return 1
	}
}

// NewUltrixPingCommand implements the positional arguments and output of
// ULTRIX ping(8). Repeated probes use the same bounded simulation as other pings.
func NewUltrixPingCommand(hostIPv4 string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		args := proc.Args[1:]
		long := false
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			long = long || strings.ContainsAny(args[0][1:], "ldrv")
			args = args[1:]
		}
		if len(args) == 0 {
			proc.Printf("Usage:  ping [-ldrv] host [data size [npackets]]\n")
			return 1
		}
		target := args[0]
		addr, local, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok || strings.Contains(addr, ":") {
			proc.Printf("%s: unknown host %s\n", proc.Args[0], target)
			return 1
		}
		if !long && len(args) == 1 {
			if local {
				proc.Printf("%s is alive\n", target)
				return 0
			}
			proc.Printf("no answer from %s\n", target)
			return 1
		}
		size, count := 56, 4
		if len(args) >= 2 {
			size, _ = strconv.Atoi(args[1]) //nolint:errcheck // legacy atoi treats malformed sizes as zero
			if size > 4096 {
				proc.Errorf("ping: packet size too large")
				return 1
			}
			if size < 0 {
				proc.Errorf("ping: invalid packet size")
				return 1
			}
		}
		if len(args) >= 3 {
			if n, err := strconv.Atoi(args[2]); err == nil && n > 0 {
				count = min(n, 5)
			}
		}
		proc.Printf("PING %s", target)
		if target != addr {
			proc.Printf(" (%s)", addr)
		}
		proc.Printf(": %d data bytes\n", size)
		received := 0
		if local {
			received = count
			for seq := range count {
				proc.Printf("%d bytes from %s: icmp_seq=%d. ", size+8, addr, seq)
				if size >= 8 {
					proc.Printf("time=0. ms")
				}
				proc.Printf("\n")
			}
		}
		proc.Printf("\n----%s PING Statistics----\n", target)
		proc.Printf("%d packets transmitted, %d packets received, %d%% packet loss\n", count, received, 100*(count-received)/count)
		if received > 0 && size >= 8 {
			proc.Printf("round-trip (ms)  min/avg/max = 0/0/0\n")
		}
		return 0
	}
}

// pingTarget returns the address ping sends to for target, and whether it
// is this host. A name gets the first IPv4 address /etc/hosts or DNS gives
// it, as getaddrinfo(3) sorts them on a host without an IPv6 route, or else
// its first address; ok is false, and the address target, for a name that
// does not resolve.
func pingTarget(ctx context.Context, proc *shell.Proc, target, hostIPv4 string) (addr string, local, ok bool) {
	switch target {
	case "localhost":
		return "127.0.0.1", true, true
	case "127.0.0.1", "::1", hostIPv4:
		return target, true, true
	default:
	}
	found := hostsFor(ctx, proc, etcHosts(proc), "ahosts", target)
	if len(found) == 0 {
		return target, false, false
	}
	addr = found[max(slices.IndexFunc(found, func(e hostEntry) bool { return !strings.Contains(e.ip, ":") }), 0)].ip
	return addr, addr == hostIPv4 || strings.HasPrefix(addr, "127."), true
}

type tracerouteOpts struct {
	pos      []string
	maxHops  int
	pktLen   int
	firstTTL int
	queries  int
	earlyRC  int
	numeric  bool
	done     bool
}

func parseTracerouteArgs(proc *shell.Proc, prog, style string) tracerouteOpts {
	o := tracerouteOpts{maxHops: 30, pktLen: 60, firstTTL: 1, queries: 3}
	switch style {
	case "bsd":
		o.maxHops, o.pktLen = 64, 52
	case "solaris":
		o.maxHops, o.pktLen = 30, 40
	case "busybox":
		o.maxHops, o.pktLen = 30, 46
	default:
	}
	endOpts := false
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case !endOpts && arg == "--":
			endOpts = true
		case endOpts || !strings.HasPrefix(arg, "-") || arg == "-":
			o.pos = append(o.pos, arg)
		case arg == "-V" || arg == "--version":
			if style == "linux" {
				proc.Printf("Modern traceroute for Linux, version 2.1.5\n" +
					"Copyright (c) 2016  Dmitry Butskoy,   License: GPL v2 or any later\n")
				o.done = true
				return o
			}
		case arg == "--help":
			proc.Printf("%s\n", tracerouteUsage(prog, style))
			o.done = true
			return o
		case arg == "-n":
			o.numeric = true
		case strings.HasPrefix(arg, "-m"), strings.HasPrefix(arg, "-q"), strings.HasPrefix(arg, "-f"):
			var v string
			v, i = flagArgValue(proc.Args, i)
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				switch arg[1] {
				case 'm':
					o.maxHops = min(n, 64)
				case 'q':
					o.queries = min(n, 5)
				case 'f':
					o.firstTTL = min(n, 64)
				default:
				}
			}
		case isTracerouteValFlag(arg) && i+1 < len(proc.Args):
			i++
		default:
			if strings.ContainsRune(arg[1:], 'n') {
				o.numeric = true
			}
		}
	}
	return o
}

func flagArgValue(args []string, i int) (val string, next int) {
	if len(args[i]) > 2 {
		return args[i][2:], i
	}
	if i+1 < len(args) {
		return args[i+1], i + 1
	}
	return "", i
}

func isTracerouteValFlag(arg string) bool {
	switch arg {
	case "-w", "-p", "-s", "-i", "-t", "-g", "-z", "-N", "-M", "-O":
		return true
	default:
		return false
	}
}

func validateTraceroutePos(proc *shell.Proc, o *tracerouteOpts, prog, style string) (int, bool) {
	if len(o.pos) == 0 {
		proc.Errorf("%s", tracerouteUsage(prog, style))
		if style == "linux" {
			return 2, false
		}
		return 1, false
	}
	if len(o.pos) > 2 {
		if style == "linux" {
			proc.Errorf("Extra arg `%s' (position 3, argc %d)", o.pos[2], len(proc.Args)-1)
			return 2, false
		}
		proc.Errorf("%s", tracerouteUsage(prog, style))
		return 1, false
	}
	if len(o.pos) == 2 {
		n, err := strconv.Atoi(o.pos[1])
		if err != nil || n < 28 || n > 65000 {
			switch style {
			case "linux":
				proc.Errorf("Cannot handle `packetlen' cmdline arg `%s' on position 2 (argc %d)", o.pos[1], len(proc.Args)-1)
				return 2, false
			case "busybox":
				proc.Errorf("%s: invalid number '%s'", prog, o.pos[1])
				return 1, false
			default:
				proc.Errorf("%s: packet length must be >= 28", prog)
				return 1, false
			}
		}
		o.pktLen = n
	}
	return 0, true
}

// NewTracerouteCommand returns an OS-authentic traceroute(8) / traceroute6(8)
// handler. Loopback, the host's own IPv4, and its default gateway respond on
// hop 1; external hosts show hop 1 (gateway, when known) followed by timed-out
// hops (* * *) since the honeypot has no outbound ICMP/UDP probing.
func NewTracerouteCommand(hostIPv4, gatewayIPv4, style string) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		prog := path.Base(proc.Args[0])
		if prog == "" || prog == "." || prog == "/" {
			prog = "traceroute"
		}
		o := parseTracerouteArgs(proc, prog, style)
		if o.done {
			return o.earlyRC
		}
		if code, ok := validateTraceroutePos(proc, &o, prog, style); !ok {
			return code
		}
		target := o.pos[0]
		resolvedIP, isLocal, ok := pingTarget(ctx, proc, target, hostIPv4)
		if !ok {
			switch style {
			case "linux":
				proc.Errorf("%s: Name or service not known\nCannot handle \"host\" cmdline arg `%s' on position 1 (argc 1)", target, target)
				return 2
			case "busybox":
				proc.Errorf("%s: bad address '%s'", prog, target)
				return 1
			default:
				proc.Errorf("%s: unknown host %s", prog, target)
				return 1
			}
		}
		printTracerouteHops(proc, &o, target, resolvedIP, gatewayIPv4, isLocal)
		return 0
	}
}

func printTracerouteHops(proc *shell.Proc, o *tracerouteOpts, target, resolvedIP, gatewayIPv4 string, isLocal bool) {
	proc.Printf("traceroute to %s (%s), %d hops max, %d byte packets\n", target, resolvedIP, o.maxHops, o.pktLen)
	if o.firstTTL > o.maxHops {
		return
	}
	if isLocal {
		label := resolvedIP
		if !o.numeric {
			hostName := target
			if target == "127.0.0.1" || target == "::1" {
				hostName = "localhost"
			}
			label = fmt.Sprintf("%s (%s)", hostName, resolvedIP)
		}
		proc.Printf("%2d  %s%s\n", o.firstTTL, label, tracerouteRTTs(o.queries, 0.038))
		return
	}
	if gatewayIPv4 != "" && resolvedIP == gatewayIPv4 {
		proc.Printf("%2d  %s%s\n", o.firstTTL, tracerouteHopLabel(gatewayIPv4, o.numeric), tracerouteRTTs(o.queries, 0.412))
		return
	}
	hop := o.firstTTL
	if hop == 1 && gatewayIPv4 != "" && !strings.Contains(resolvedIP, ":") {
		proc.Printf("%2d  %s%s\n", 1, tracerouteHopLabel(gatewayIPv4, o.numeric), tracerouteRTTs(o.queries, 0.412))
		hop = 2
	}
	stars := strings.TrimRight(strings.Repeat("* ", o.queries), " ")
	for ; hop <= o.maxHops; hop++ {
		proc.Printf("%2d  %s\n", hop, stars)
	}
}

func tracerouteHopLabel(ip string, numeric bool) string {
	if numeric {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, ip)
}

func tracerouteRTTs(queries int, base float64) string {
	var b strings.Builder
	for i := range queries {
		fmt.Fprintf(&b, "  %.3f ms", base+float64(i)*0.017)
	}
	return b.String()
}

func tracerouteUsage(prog, style string) string {
	switch style {
	case "bsd":
		return fmt.Sprintf(
			"usage: %s [-dDFInrvx] [-f first_ttl] [-g gateway] [-m max_ttl] [-p port] "+
				"[-q nqueries] [-s src_addr] [-t tos] [-w waittime] host [packetlen]", prog)
	case "solaris":
		return fmt.Sprintf(
			"Usage: %s [-adFIlnSvx] [-f first_ttl] [-g gateway] [-i iface] [-m max_ttl] "+
				"[-p port] [-q nqueries] [-s src_addr] [-t tos] [-w waittime] host [packetlen]", prog)
	case "busybox":
		return fmt.Sprintf(
			"Usage: %s [-FIlnrv] [-f 1ST_TTL] [-m MAXTTL] [-q PROBES] [-p PORT] "+
				"[-t TOS] [-w WAIT_SEC] [-s SRC_IP] [-i IFACE] HOST [BYTES]", prog)
	default:
		return fmt.Sprintf(
			"Usage:\n  %s [ -46dFITnreAUDV ] [ -f first_ttl ] [ -g gate,... ] [ -i device ] "+
				"[ -m max_ttl ] [ -N squeries ] [ -p port ] [ -t tos ] [ -w MAX,HERE,NEAR ] "+
				"[ -q nqueries ] [ -s src_addr ] [ -z sendwait ] host [ packetlen ]", prog)
	}
}

// PortListener describes a listening TCP/UDP socket for lsof(8) and fuser(1).
type PortListener struct {
	Command string
	User    string
	Proto   string // "TCP" or "UDP"
	Addr    string // e.g. "*:ssh" or "*:22"
	Port    int
	PID     int
}

// WebPortListeners converts active webapp daemons into PortListener entries
// for lsof(8) and fuser(1).
func WebPortListeners(daemons []webapp.Daemon) []PortListener {
	ls := webapp.Listeners(webapp.SelectDaemons(daemons, nil))
	out := make([]PortListener, 0, len(ls))
	for i := range ls {
		l := &ls[i]
		out = append(out, PortListener{
			Command: l.Daemon.Comm, User: l.Daemon.User, Proto: "TCP",
			Addr: "*:" + strconv.Itoa(l.Port), Port: l.Port, PID: l.Daemon.PID,
		})
	}
	return out
}

// NewLsofCommand returns a Linux/POSIX lsof(8) handler backed by the persona's
// listening sockets and active virtual processes.
func NewLsofCommand(listeners []PortListener) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		portFilter := 0
		pidFilter := 0
		terse := false
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case arg == "-t":
				terse = true
			case arg == "-i":
				if i+1 < len(p.Args) && !strings.HasPrefix(p.Args[i+1], "-") {
					i++
					portFilter = parseLsofPort(p.Args[i])
				}
			case strings.HasPrefix(arg, "-i") && len(arg) > 2:
				portFilter = parseLsofPort(arg[2:])
			case arg == "-p" && i+1 < len(p.Args):
				i++
				pidFilter = atoiLenient(p.Args[i])
			default:
			}
		}

		var rows []PortListener
		for _, l := range listeners {
			if portFilter > 0 && l.Port != portFilter {
				continue
			}
			if pidFilter > 0 && l.PID != pidFilter {
				continue
			}
			rows = append(rows, l)
		}
		if len(rows) == 0 {
			return 1
		}
		if terse {
			seen := make(map[int]bool)
			for _, r := range rows {
				if !seen[r.PID] {
					seen[r.PID] = true
					p.Printf("%d\n", r.PID)
				}
			}
			return 0
		}
		p.Printf("%-9s %6s %8s %4s %6s %8s %7s %4s %s\n",
			"COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME")
		for _, r := range rows {
			p.Printf("%-9s %6d %8s %4s %6s %8d %7s %4s %s (LISTEN)\n",
				r.Command, r.PID, r.User, "3u", "IPv4", 18420+r.PID, "0t0", r.Proto, r.Addr)
		}
		return 0
	}
}

func parseLsofPort(spec string) int {
	if _, portStr, ok := strings.Cut(spec, ":"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(portStr)); err == nil {
			return n
		}
	}
	return 0
}

// NewFuserCommand returns a fuser(1) handler backed by the persona's listeners
// and virtual processes.
func NewFuserCommand(listeners []PortListener) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		proto := ""
		var targets []string
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			if arg == "-n" && i+1 < len(p.Args) {
				i++
				proto = strings.ToUpper(p.Args[i])
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			targets = append(targets, arg)
		}
		if len(targets) == 0 {
			return 1
		}
		matched := false
		for _, tgt := range targets {
			portStr, tgtProto, hasSlash := strings.Cut(tgt, "/")
			if hasSlash {
				proto = strings.ToUpper(tgtProto)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				continue
			}
			var pids []string
			for _, l := range listeners {
				if l.Port == port && (proto == "" || strings.EqualFold(l.Proto, proto)) {
					pids = append(pids, strconv.Itoa(l.PID))
				}
			}
			if len(pids) > 0 {
				matched = true
				p.Errorf("%s: ", tgt)
				p.Printf(" %s\n", strings.Join(pids, " "))
			}
		}
		if !matched {
			return 1
		}
		return 0
	}
}

// CmdLastlog renders authentic Linux lastlog(8) output from live /etc/passwd.
func CmdLastlog(_ context.Context, p *shell.Proc) int {
	userFilter := ""
	for i := 1; i < len(p.Args); i++ {
		if (p.Args[i] == "-u" || p.Args[i] == "--user") && i+1 < len(p.Args) {
			i++
			userFilter = p.Args[i]
		}
	}
	data, err := p.Sh.FS.ReadFile("/etc/passwd")
	if err != nil {
		return 1
	}
	p.Printf("%-16s %-8s %-16s %s\n", "Username", "Port", "From", "Latest")
	recent := time.Now().UTC().Add(-2 * time.Hour).Format("Mon Jan _2 15:04:05 +0000 2006")
	for raw := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 7 {
			continue
		}
		name, shPath := f[0], f[6]
		if userFilter != "" && name != userFilter {
			continue
		}
		switch {
		case name == "root" || name == p.Sh.FS.User:
			p.Printf("%-16s %-8s %-16s %s\n", name, "pts/0", "10.32.4.2", recent)
		case !strings.Contains(shPath, "nologin") && !strings.Contains(shPath, "false") && !strings.Contains(shPath, "sync"):
			p.Printf("%-16s %-8s %-16s %s\n", name, "pts/1", "10.32.4.2", recent)
		default:
			p.Printf("%-16s                                    **Never logged in**\n", name)
		}
	}
	return 0
}

// Ensure fs import is used cleanly.
var _ fs.FileMode
