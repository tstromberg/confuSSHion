package posixcmd

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5"  //nolint:gosec // simulated md5(1) tool
	"crypto/sha1" //nolint:gosec // simulated sha1(1) tool
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"hash"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	if p.StdinIsTerminal() {
		if !silent {
			p.Printf("/dev/%s\n", cmp.Or(p.Sh.Line, "pts/0"))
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
	expr, fault := regexSyntax{}.translate(rhs)
	if fault != regexOK {
		p.Errorf("expr: %s", fault.gnu())
		return 2
	}
	re, err := regexp.Compile("^(?:" + expr + ")")
	if err != nil {
		p.Errorf("expr: %s", regexUnsupported.gnu())
		return 2
	}
	re.Longest()
	m := re.FindStringSubmatch(lhs)
	switch {
	case m == nil && re.NumSubexp() > 0:
		p.Printf("\n")
		return 1
	case m == nil:
		p.Printf("0\n")
		return 1
	default:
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
