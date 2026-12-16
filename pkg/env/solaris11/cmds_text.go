package solaris11

import (
	"cmp"
	"context"
	"crypto/rand"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func readInput(p *shell.Proc, name string) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
	}
	return p.Sh.FS.ReadFile(p.Abs(name))
}

func splitLinesPreserve(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	var lines []string
	for line := range strings.Lines(string(data)) {
		lines = append(lines, line)
	}
	return lines
}

type headOpts struct {
	nLines  int
	nBytes  int
	quiet   bool
	verbose bool
}

func parseHeadArgs(args []string) (opts headOpts, files []string) {
	opts = headOpts{nLines: 10, nBytes: -1}
	endOpts := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts {
			files = append(files, arg)
			continue
		}
		switch {
		case arg == "-n" && i+1 < len(args):
			i++
			setHeadLines(&opts, args[i])
		case arg == "-c" && i+1 < len(args):
			i++
			setHeadBytes(&opts, args[i])
		case strings.HasPrefix(arg, "--lines="):
			setHeadLines(&opts, strings.TrimPrefix(arg, "--lines="))
		case strings.HasPrefix(arg, "--bytes="):
			setHeadBytes(&opts, strings.TrimPrefix(arg, "--bytes="))
		case arg == "-q" || arg == "--quiet" || arg == "--silent":
			opts.quiet = true
		case arg == "-v" || arg == "--verbose":
			opts.verbose = true
		case len(arg) > 1 && arg[0] == '-' && arg[1] >= '0' && arg[1] <= '9':
			setHeadLines(&opts, arg[1:])
		case strings.HasPrefix(arg, "-n"):
			setHeadLines(&opts, arg[2:])
		case strings.HasPrefix(arg, "-c"):
			setHeadBytes(&opts, arg[2:])
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	return opts, files
}

func setHeadLines(opts *headOpts, s string) {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		opts.nLines = n
		opts.nBytes = -1
	}
}

func setHeadBytes(opts *headOpts, s string) {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		opts.nBytes = n
	}
}

func cmdHead(_ context.Context, p *shell.Proc) int {
	opts, files := parseHeadArgs(p.Args[1:])
	status := 0
	for idx, name := range files {
		if opts.nBytes >= 0 && (name == "/dev/urandom" || name == "/dev/random" || name == "/dev/zero") {
			size := min(opts.nBytes, 1<<20)
			buf := make([]byte, size)
			if name != "/dev/zero" {
				_, _ = rand.Read(buf)
			}
			writeBytes(p.Stdout, buf)
			continue
		}
		data, err := readInput(p, name)
		if err != nil {
			p.Errorf("head: cannot open '%s' for reading: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		if (len(files) > 1 && !opts.quiet) || opts.verbose {
			if idx > 0 {
				p.Printf("\n")
			}
			p.Printf("==> %s <==\n", name)
		}
		if opts.nBytes >= 0 {
			writeBytes(p.Stdout, data[:min(opts.nBytes, len(data))])
			continue
		}
		lines := splitLinesPreserve(data)
		for _, line := range lines[:min(opts.nLines, len(lines))] {
			p.Printf("%s", line)
		}
	}
	return status
}

func cmdTail(_ context.Context, proc *shell.Proc) int {
	nLines := 10
	fromStart := false
	nBytes := -1
	quiet := false
	verbose := false
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-n" && i+1 < len(proc.Args):
			i++
			val := proc.Args[i]
			if rest, ok := strings.CutPrefix(val, "+"); ok {
				fromStart = true
				val = rest
			}
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				nLines = n
				nBytes = -1
			}
		case arg == "-c" && i+1 < len(proc.Args):
			i++
			if n, err := strconv.Atoi(proc.Args[i]); err == nil && n >= 0 {
				nBytes = n
			}
		case arg == "-f", arg == "-F":
			// Print the tail and return without blocking.
		case arg == "-q":
			quiet = true
		case arg == "-v":
			verbose = true
		case len(arg) > 1 && arg[0] == '-' && arg[1] >= '0' && arg[1] <= '9':
			if n, err := strconv.Atoi(arg[1:]); err == nil && n >= 0 {
				nLines = n
			}
		case strings.HasPrefix(arg, "-n"):
			val := arg[2:]
			if rest, ok := strings.CutPrefix(val, "+"); ok {
				fromStart = true
				val = rest
			}
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				nLines = n
			}
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for idx, name := range files {
		data, err := readInput(proc, name)
		if err != nil {
			proc.Errorf("tail: cannot open '%s' for reading: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		if (len(files) > 1 && !quiet) || verbose {
			if idx > 0 {
				proc.Printf("\n")
			}
			proc.Printf("==> %s <==\n", name)
		}
		if nBytes >= 0 {
			start := max(len(data)-nBytes, 0)
			writeBytes(proc.Stdout, data[start:])
			continue
		}
		lines := splitLinesPreserve(data)
		var start int
		if fromStart {
			start = min(max(nLines-1, 0), len(lines))
		} else {
			start = max(len(lines)-nLines, 0)
		}
		for _, line := range lines[start:] {
			proc.Printf("%s", line)
		}
	}
	return status
}

type grepOpts struct {
	ignoreCase bool
	invert     bool
	lineNum    bool
	countOnly  bool
	filesMatch bool
	filesNo    bool
	noFilename bool
	withFile   bool
	quiet      bool
	onlyMatch  bool
	wordMatch  bool
	lineMatch  bool
	fixed      bool
	recursive  bool
	noMessages bool
	maxCount   int
	before     int // -B: lines of leading context
	after      int // -A: lines of trailing context
}

func cmdGrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorSolaris)
}

func cmdEgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorSolaris)
}

func cmdFgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, true, cmdFlavorSolaris)
}

// CmdGNUGrep implements GNU grep(1) with Linux error wording ("grep: <file>: <err>").
func CmdGNUGrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorGNU)
}

// CmdGNUEgrepQuiet implements GNU grep < 3.8 egrep (no obsolescence warning).
func CmdGNUEgrepQuiet(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorGNU)
}

// CmdGNUFgrepQuiet implements GNU grep < 3.8 fgrep (no obsolescence warning).
func CmdGNUFgrepQuiet(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, true, cmdFlavorGNU)
}

// CmdGNUEgrep implements GNU grep >= 3.8's egrep wrapper, which warns to stderr
// that egrep is obsolescent before delegating to grep -E.
func CmdGNUEgrep(ctx context.Context, p *shell.Proc) int {
	p.Errorf("egrep: warning: egrep is obsolescent; using grep -E")
	return runGrep(ctx, p, false, cmdFlavorGNU)
}

// CmdGNUFgrep implements GNU grep >= 3.8's fgrep wrapper, which warns to stderr
// that fgrep is obsolescent before delegating to grep -F.
func CmdGNUFgrep(ctx context.Context, p *shell.Proc) int {
	p.Errorf("fgrep: warning: fgrep is obsolescent; using grep -F")
	return runGrep(ctx, p, true, cmdFlavorGNU)
}

// CmdBSDGrep implements BSD grep(1) with BSD error wording.
func CmdBSDGrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorBSD)
}

// CmdBSDEgrep implements BSD egrep(1) with BSD error wording.
func CmdBSDEgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorBSD)
}

// CmdBSDFgrep implements BSD fgrep(1) with BSD error wording.
func CmdBSDFgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, true, cmdFlavorBSD)
}

// CmdBusyBoxGrep implements BusyBox grep with BusyBox error wording.
func CmdBusyBoxGrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorBusyBox)
}

// CmdBusyBoxEgrep implements BusyBox egrep with BusyBox error wording.
func CmdBusyBoxEgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, false, cmdFlavorBusyBox)
}

// CmdBusyBoxFgrep implements BusyBox fgrep with BusyBox error wording.
func CmdBusyBoxFgrep(ctx context.Context, p *shell.Proc) int {
	return runGrep(ctx, p, true, cmdFlavorBusyBox)
}

func runGrep(_ context.Context, proc *shell.Proc, fixedDefault bool, flavor cmdFlavor) int {
	opts, patterns, files := parseGrepArgs(proc.Args[1:], fixedDefault)
	if len(patterns) == 0 {
		switch flavor {
		case cmdFlavorGNU:
			proc.Errorf("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.")
		case cmdFlavorBSD:
			proc.Errorf("usage: grep [-abcdDEFGHhIiJLlMmnOopqRSsUVvwXxZz] [-A num] [-B num] [-C[num]] [-e pattern] [-f file] [pattern] [file ...]")
		default:
			proc.Errorf("Usage: grep [-c|-l|-q] [-bhinsvw] pattern [file ...]")
		}
		return 2
	}
	re, err := compileGrepRegex(patterns, opts)
	if err != nil {
		proc.Errorf("grep: %v", err)
		return 2
	}

	if len(files) == 0 {
		files = []string{"-"}
	} else if opts.recursive {
		files = expandGrepFiles(proc, files)
	}
	showName := (len(files) > 1 || opts.withFile) && !opts.noFilename
	matchedAny := false
	hadErr := false

	for _, name := range files {
		data, err := readInput(proc, name)
		if err != nil {
			if !opts.quiet && !opts.noMessages {
				if flavor == cmdFlavorSolaris {
					proc.Errorf("grep: can't open %s", name)
				} else {
					proc.Errorf("grep: %s: %s", name, vfsErrMsg(err))
				}
			}
			hadErr = true
			continue
		}
		if grepFile(proc, name, data, re, opts, showName) {
			matchedAny = true
			if opts.quiet {
				return 0
			}
		}
	}
	if hadErr && !matchedAny {
		return 2
	}
	if matchedAny {
		return 0
	}
	return 1
}

func parseGrepArgs(args []string, fixedDefault bool) (opts grepOpts, patterns, files []string) {
	opts = grepOpts{fixed: fixedDefault, maxCount: -1}
	endOpts := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			i = parseGrepLongFlag(arg, args, i, &opts, &patterns)
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			i = parseGrepFlagCluster(arg[1:], args, i, &opts, &patterns)
			continue
		}
		if len(patterns) == 0 {
			patterns = append(patterns, arg)
		} else {
			files = append(files, arg)
		}
	}
	return opts, patterns, files
}

func parseGrepFlagCluster(flags string, args []string, idx int, opts *grepOpts, patterns *[]string) int {
	for j := range len(flags) {
		switch flags[j] {
		case 'i':
			opts.ignoreCase = true
		case 'v':
			opts.invert = true
		case 'n':
			opts.lineNum = true
		case 'c':
			opts.countOnly = true
		case 'l':
			opts.filesMatch = true
		case 'L':
			opts.filesNo = true
		case 'h':
			opts.noFilename = true
		case 'H':
			opts.withFile = true
		case 'q':
			opts.quiet = true
		case 's':
			opts.noMessages = true
		case 'o':
			opts.onlyMatch = true
		case 'w':
			opts.wordMatch = true
		case 'x':
			opts.lineMatch = true
		case 'F':
			opts.fixed = true
		case 'E', 'G':
			opts.fixed = false
		case 'r', 'R':
			opts.recursive = true
		case 'e':
			if j+1 < len(flags) {
				*patterns = append(*patterns, flags[j+1:])
				return idx
			}
			if idx+1 < len(args) {
				idx++
				*patterns = append(*patterns, args[idx])
			}
		case 'A', 'B', 'C':
			n := 0
			if j+1 < len(flags) {
				n, _ = strconv.Atoi(flags[j+1:]) //nolint:errcheck // GNU grep treats a bad count as 0 here
			} else if idx+1 < len(args) {
				idx++
				n, _ = strconv.Atoi(args[idx]) //nolint:errcheck // as above
			}
			setGrepContext(opts, flags[j], n)
			return idx
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			// GNU grep: -NUM is -C NUM.
			end := j
			for end < len(flags) && flags[end] >= '0' && flags[end] <= '9' {
				end++
			}
			n, _ := strconv.Atoi(flags[j:end]) //nolint:errcheck // digits only
			setGrepContext(opts, 'C', n)
			if end == len(flags) {
				return idx
			}
			return parseGrepFlagCluster(flags[end:], args, idx, opts, patterns)
		case 'm':
			if j+1 < len(flags) {
				if n, err := strconv.Atoi(flags[j+1:]); err == nil {
					opts.maxCount = n
				}
				return idx
			}
			if idx+1 < len(args) {
				idx++
				if n, err := strconv.Atoi(args[idx]); err == nil {
					opts.maxCount = n
				}
			}
		default:
		}
	}
	return idx
}

func parseGrepLongFlag(arg string, args []string, idx int, opts *grepOpts, patterns *[]string) int {
	switch {
	case arg == "--ignore-case":
		opts.ignoreCase = true
	case arg == "--invert-match":
		opts.invert = true
	case arg == "--line-number":
		opts.lineNum = true
	case arg == "--count":
		opts.countOnly = true
	case arg == "--files-with-matches":
		opts.filesMatch = true
	case arg == "--files-without-match":
		opts.filesNo = true
	case arg == "--no-filename":
		opts.noFilename = true
	case arg == "--no-messages":
		opts.noMessages = true
	case arg == "--with-filename":
		opts.withFile = true
	case arg == "--quiet" || arg == "--silent":
		opts.quiet = true
	case arg == "--only-matching":
		opts.onlyMatch = true
	case arg == "--word-regexp":
		opts.wordMatch = true
	case arg == "--line-regexp":
		opts.lineMatch = true
	case arg == "--fixed-strings":
		opts.fixed = true
	case arg == "--extended-regexp" || arg == "--basic-regexp":
		opts.fixed = false
	case arg == "--recursive":
		opts.recursive = true
	case strings.HasPrefix(arg, "--regexp="):
		*patterns = append(*patterns, strings.TrimPrefix(arg, "--regexp="))
	case arg == "--regexp" && idx+1 < len(args):
		idx++
		*patterns = append(*patterns, args[idx])
	case strings.HasPrefix(arg, "--max-count="):
		if n, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-count=")); err == nil {
			opts.maxCount = n
		}
	case arg == "--max-count" && idx+1 < len(args):
		idx++
		if n, err := strconv.Atoi(args[idx]); err == nil {
			opts.maxCount = n
		}
	case strings.HasPrefix(arg, "--after-context"), strings.HasPrefix(arg, "--before-context"), strings.HasPrefix(arg, "--context"):
		name, val, hasVal := strings.Cut(arg, "=")
		if !hasVal && idx+1 < len(args) {
			idx++
			val = args[idx]
		}
		n, _ := strconv.Atoi(val) //nolint:errcheck // a bad count is 0
		setGrepContext(opts, map[string]byte{"--after-context": 'A', "--before-context": 'B', "--context": 'C'}[name], n)
	default:
	}
	return idx
}

// setGrepContext records an -A, -B, or -C count; a later flag overrides an
// earlier one for the same side, as in GNU grep.
func setGrepContext(opts *grepOpts, flag byte, n int) {
	switch flag {
	case 'A':
		opts.after = n
	case 'B':
		opts.before = n
	case 'C':
		opts.after, opts.before = n, n
	default:
	}
}

func compileGrepRegex(patterns []string, opts grepOpts) (*regexp.Regexp, error) {
	parts := make([]string, 0, len(patterns))
	for _, pat := range patterns {
		if opts.fixed {
			pat = regexp.QuoteMeta(pat)
		}
		if opts.wordMatch {
			pat = `\b(?:` + pat + `)\b`
		}
		if opts.lineMatch {
			pat = `^(?:` + pat + `)$`
		}
		parts = append(parts, "(?:"+pat+")")
	}
	expr := strings.Join(parts, "|")
	if opts.ignoreCase {
		expr = "(?i)" + expr
	}
	return regexp.Compile(expr)
}

func expandGrepFiles(p *shell.Proc, roots []string) []string {
	var out []string
	var walk func(disp, abs string)
	walk = func(disp, abs string) {
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			out = append(out, disp)
			return
		}
		if !node.Mode.IsDir() {
			out = append(out, disp)
			return
		}
		names, err := p.Sh.FS.ReadDir(abs)
		if err != nil {
			return
		}
		for _, n := range names {
			childDisp := disp + "/" + n
			if disp == "/" {
				childDisp = "/" + n
			}
			walk(childDisp, path.Join(abs, n))
		}
	}
	for _, r := range roots {
		walk(r, p.Abs(r))
	}
	return out
}

func grepFile(p *shell.Proc, name string, data []byte, re *regexp.Regexp, opts grepOpts, showName bool) bool {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(data) == 0 {
		lines = nil
	}
	showContext := (opts.before > 0 || opts.after > 0) && !opts.countOnly && !opts.filesNo && !opts.onlyMatch
	count := 0
	printed := -1  // index of the last line printed, for context
	afterLeft := 0 // trailing context lines still owed
	for idx, line := range lines {
		ok := re.MatchString(line)
		if opts.invert {
			ok = !ok
		}
		if ok && (opts.maxCount <= 0 || count < opts.maxCount) {
			count++
			if opts.quiet {
				return true
			}
			if opts.filesMatch {
				p.Printf("%s\n", name)
				return true
			}
			if opts.countOnly || opts.filesNo {
				continue
			}
			if showContext {
				first := max(idx-opts.before, printed+1)
				if printed >= 0 && first > printed+1 {
					p.Printf("--\n")
				}
				for c := first; c < idx; c++ {
					printGrepLine(p, name, c+1, lines[c], showName, opts.lineNum, '-')
				}
			}
			if opts.onlyMatch && !opts.invert {
				for _, m := range re.FindAllString(line, -1) {
					printGrepLine(p, name, idx+1, m, showName, opts.lineNum, ':')
				}
			} else {
				printGrepLine(p, name, idx+1, line, showName, opts.lineNum, ':')
			}
			printed, afterLeft = idx, opts.after
			continue
		}
		if showContext && afterLeft > 0 {
			printGrepLine(p, name, idx+1, line, showName, opts.lineNum, '-')
			printed = idx
			afterLeft--
			continue
		}
		if opts.maxCount > 0 && count >= opts.maxCount {
			break
		}
	}
	if opts.countOnly {
		if showName {
			p.Printf("%s:%d\n", name, count)
		} else {
			p.Printf("%d\n", count)
		}
	}
	if opts.filesNo && count == 0 {
		p.Printf("%s\n", name)
	}
	return count > 0
}

// printGrepLine prints one output line: sep is ':' after a match and '-'
// after a context line, as GNU grep separates the name and number.
func printGrepLine(p *shell.Proc, name string, lineNum int, text string, showName, showNum bool, sep byte) {
	if showName {
		p.Printf("%s%c", name, sep)
	}
	if showNum {
		p.Printf("%d%c", lineNum, sep)
	}
	p.Printf("%s\n", text)
}

func cmdWc(_ context.Context, p *shell.Proc) int {
	wantL, wantW, wantC := false, false, false
	var files []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'l':
					wantL = true
				case 'w':
					wantW = true
				case 'c', 'm':
					wantC = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	if !wantL && !wantW && !wantC {
		wantL, wantW, wantC = true, true, true
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	var totL, totW, totC int
	status := 0
	for _, name := range files {
		data, err := readInput(p, name)
		if err != nil {
			p.Errorf("wc: cannot open %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		l := strings.Count(string(data), "\n")
		w := len(strings.Fields(string(data)))
		c := len(data)
		totL += l
		totW += w
		totC += c
		printWcRow(p, l, w, c, wantL, wantW, wantC, name)
	}
	if len(files) > 1 {
		printWcRow(p, totL, totW, totC, wantL, wantW, wantC, "total")
	}
	return status
}

func printWcRow(p *shell.Proc, l, w, c int, wantL, wantW, wantC bool, name string) {
	var parts []string
	if wantL {
		parts = append(parts, strconv.Itoa(l))
	}
	if wantW {
		parts = append(parts, strconv.Itoa(w))
	}
	if wantC {
		parts = append(parts, strconv.Itoa(c))
	}
	if name == "-" {
		p.Printf("%s\n", strings.Join(parts, " "))
		return
	}
	p.Printf("%s %s\n", strings.Join(parts, " "), name)
}

func cmdSort(_ context.Context, proc *shell.Proc) int {
	reverse := false
	numeric := false
	unique := false
	foldCase := false
	keyCol := 0
	sep := ""
	outFile := ""
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-t" && i+1 < len(proc.Args):
			i++
			sep = proc.Args[i]
		case arg == "-k" && i+1 < len(proc.Args):
			i++
			kStr, _, _ := strings.Cut(proc.Args[i], ",")
			if n, err := strconv.Atoi(strings.TrimRight(kStr, "nrfb")); err == nil && n > 0 {
				keyCol = n
			}
		case arg == "-o" && i+1 < len(proc.Args):
			i++
			outFile = proc.Args[i]
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				switch arg[j] {
				case 'r':
					reverse = true
				case 'n':
					numeric = true
				case 'u':
					unique = true
				case 'f':
					foldCase = true
				default:
				}
			}
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	var lines []string
	for _, name := range files {
		data, err := readInput(proc, name)
		if err != nil {
			proc.Errorf("sort: can't open %s: %s", name, vfsErrMsg(err))
			return 2
		}
		if len(data) == 0 {
			continue
		}
		for line := range strings.Lines(string(data)) {
			lines = append(lines, strings.TrimSuffix(line, "\n"))
		}
	}
	keyOf := func(s string) string {
		if keyCol <= 0 {
			return s
		}
		var fields []string
		if sep == "" {
			fields = strings.Fields(s)
		} else {
			fields = strings.Split(s, sep)
		}
		if keyCol <= len(fields) {
			return fields[keyCol-1]
		}
		return ""
	}
	slices.SortFunc(lines, func(a, b string) int {
		ka, kb := keyOf(a), keyOf(b)
		var res int
		switch {
		case numeric:
			fa, _ := strconv.ParseFloat(strings.TrimSpace(ka), 64) //nolint:errcheck // non-numeric sorts as 0
			fb, _ := strconv.ParseFloat(strings.TrimSpace(kb), 64) //nolint:errcheck // non-numeric sorts as 0
			res = cmp.Compare(fa, fb)
		case foldCase:
			res = strings.Compare(strings.ToLower(ka), strings.ToLower(kb))
		default:
			res = strings.Compare(ka, kb)
		}
		if res == 0 {
			res = strings.Compare(a, b)
		}
		if reverse {
			return -res
		}
		return res
	})
	if unique {
		lines = slices.Compact(lines)
	}
	var out strings.Builder
	for _, line := range lines {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if outFile != "" {
		if err := proc.Sh.FS.WriteFile(proc.Abs(outFile), []byte(out.String()), 0o644, false); err != nil {
			proc.Errorf("sort: %s: %s", outFile, vfsErrMsg(err))
			return 2
		}
		return 0
	}
	proc.Printf("%s", out.String())
	return 0
}

func cmdUniq(_ context.Context, p *shell.Proc) int {
	count := false
	dupOnly := false
	uniqOnly := false
	ignoreCase := false
	var files []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'c':
					count = true
				case 'd':
					dupOnly = true
				case 'u':
					uniqOnly = true
				case 'i':
					ignoreCase = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	inName := "-"
	if len(files) > 0 {
		inName = files[0]
	}
	data, err := readInput(p, inName)
	if err != nil {
		p.Errorf("uniq: cannot open %s: %s", inName, vfsErrMsg(err))
		return 1
	}
	if len(data) == 0 {
		return 0
	}
	var lines []string
	for line := range strings.Lines(string(data)) {
		lines = append(lines, strings.TrimSuffix(line, "\n"))
	}
	same := func(a, b string) bool {
		if ignoreCase {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	for i := 0; i < len(lines); {
		j := i + 1
		for j < len(lines) && same(lines[i], lines[j]) {
			j++
		}
		run := j - i
		emit := true
		if dupOnly && run < 2 {
			emit = false
		}
		if uniqOnly && run > 1 {
			emit = false
		}
		if emit {
			if count {
				p.Printf("%7d %s\n", run, lines[i])
			} else {
				p.Printf("%s\n", lines[i])
			}
		}
		i = j
	}
	return 0
}

func cmdCut(_ context.Context, proc *shell.Proc) int {
	delim := "\t"
	var fieldSpec, charSpec string
	onlyDelim := false
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-d" && i+1 < len(proc.Args):
			i++
			delim = proc.Args[i]
		case strings.HasPrefix(arg, "-d") && len(arg) > 2:
			delim = arg[2:]
		case arg == "-f" && i+1 < len(proc.Args):
			i++
			fieldSpec = proc.Args[i]
		case strings.HasPrefix(arg, "-f") && len(arg) > 2:
			fieldSpec = arg[2:]
		case (arg == "-c" || arg == "-b") && i+1 < len(proc.Args):
			i++
			charSpec = proc.Args[i]
		case (strings.HasPrefix(arg, "-c") || strings.HasPrefix(arg, "-b")) && len(arg) > 2:
			charSpec = arg[2:]
		case arg == "-s":
			onlyDelim = true
		default:
			files = append(files, arg)
		}
	}
	if fieldSpec == "" && charSpec == "" {
		proc.Errorf("cut: you must specify a list of bytes, characters, or fields")
		return 1
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	spec := fieldSpec
	byChar := false
	if charSpec != "" {
		spec = charSpec
		byChar = true
	}
	ranges := parseCutRanges(spec)
	status := 0
	for _, name := range files {
		data, err := readInput(proc, name)
		if err != nil {
			proc.Errorf("cut: cannot open %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		for line := range strings.Lines(string(data)) {
			body := strings.TrimSuffix(line, "\n")
			if byChar {
				var out strings.Builder
				runes := []rune(body)
				for idx, r := range runes {
					if inCutRanges(idx+1, ranges) {
						out.WriteRune(r)
					}
				}
				proc.Printf("%s\n", out.String())
				continue
			}
			if !strings.Contains(body, delim) {
				if !onlyDelim {
					proc.Printf("%s\n", body)
				}
				continue
			}
			fields := strings.Split(body, delim)
			var selected []string
			for idx, f := range fields {
				if inCutRanges(idx+1, ranges) {
					selected = append(selected, f)
				}
			}
			proc.Printf("%s\n", strings.Join(selected, delim))
		}
	}
	return status
}

type cutRange struct{ lo, hi int }

func parseCutRanges(spec string) []cutRange {
	var out []cutRange
	for part := range strings.SplitSeq(spec, ",") {
		loStr, hiStr, hasDash := strings.Cut(part, "-")
		if !hasDash {
			if n, err := strconv.Atoi(loStr); err == nil && n > 0 {
				out = append(out, cutRange{lo: n, hi: n})
			}
			continue
		}
		lo := 1
		if loStr != "" {
			if n, err := strconv.Atoi(loStr); err == nil && n > 0 {
				lo = n
			}
		}
		hi := 1 << 30
		if hiStr != "" {
			if n, err := strconv.Atoi(hiStr); err == nil && n > 0 {
				hi = n
			}
		}
		out = append(out, cutRange{lo: lo, hi: hi})
	}
	return out
}

func inCutRanges(pos int, ranges []cutRange) bool {
	for _, r := range ranges {
		if pos >= r.lo && pos <= r.hi {
			return true
		}
	}
	return false
}

func cmdTr(_ context.Context, proc *shell.Proc) int {
	del := false
	squeeze := false
	complement := false
	var sets []string
	for _, arg := range proc.Args[1:] {
		if len(sets) == 0 && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'd':
					del = true
				case 's':
					squeeze = true
				case 'c', 'C':
					complement = true
				default:
				}
			}
			continue
		}
		sets = append(sets, arg)
	}
	if len(sets) == 0 {
		proc.Errorf("tr: missing operand")
		return 1
	}
	data, err := io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
	if err != nil {
		return 1
	}
	set1 := expandTrSet(sets[0])
	var set2 []rune
	if len(sets) >= 2 {
		set2 = expandTrSet(sets[1])
	}
	inSet1 := func(r rune) bool {
		has := slices.Contains(set1, r)
		if complement {
			return !has
		}
		return has
	}
	var out strings.Builder
	var lastRune rune
	hasLast := false
	for _, r := range string(data) {
		if del {
			if inSet1(r) {
				continue
			}
			if squeeze && len(set2) > 0 && hasLast && r == lastRune && slices.Contains(set2, r) {
				continue
			}
			out.WriteRune(r)
			lastRune, hasLast = r, true
			continue
		}
		next := r
		if !complement {
			if idx := slices.Index(set1, r); idx >= 0 && len(set2) > 0 {
				next = set2[min(idx, len(set2)-1)]
			}
		} else if inSet1(r) && len(set2) > 0 {
			next = set2[len(set2)-1]
		}
		if squeeze && hasLast && next == lastRune {
			sqSet := set2
			if len(sqSet) == 0 {
				sqSet = set1
			}
			if slices.Contains(sqSet, next) {
				continue
			}
		}
		out.WriteRune(next)
		lastRune, hasLast = next, true
	}
	proc.Printf("%s", out.String())
	return 0
}

func expandTrSet(spec string) []rune {
	var out []rune
	for i := 0; i < len(spec); {
		if strings.HasPrefix(spec[i:], "[:") {
			if end := strings.Index(spec[i:], ":]"); end > 2 {
				class := spec[i+2 : i+end]
				out = append(out, trCharClass(class)...)
				i += end + 2
				continue
			}
		}
		ch, next := parseTrAtom(spec, i)
		if next < len(spec) && spec[next] == '-' && next+1 < len(spec) {
			endCh, afterEnd := parseTrAtom(spec, next+1)
			for r := ch; r <= endCh; r++ {
				out = append(out, r)
			}
			i = afterEnd
			continue
		}
		out = append(out, ch)
		i = next
	}
	return out
}

// parseTrAtom parses one character or backslash escape (including 1–3 digit
// octal escapes such as \000 or \012) starting at spec[i].
func parseTrAtom(spec string, i int) (rune, int) {
	if spec[i] == '\\' && i+1 < len(spec) {
		c := spec[i+1]
		if c >= '0' && c <= '7' {
			val := 0
			j := i + 1
			for count := 0; count < 3 && j < len(spec) && spec[j] >= '0' && spec[j] <= '7'; count++ {
				val = val*8 + int(spec[j]-'0')
				j++
			}
			return rune(val & 0xff), j
		}
		switch c {
		case 'a':
			return '\a', i + 2
		case 'b':
			return '\b', i + 2
		case 'f':
			return '\f', i + 2
		case 'n':
			return '\n', i + 2
		case 'r':
			return '\r', i + 2
		case 't':
			return '\t', i + 2
		case 'v':
			return '\v', i + 2
		default:
			return rune(c), i + 2
		}
	}
	return rune(spec[i]), i + 1
}

func trCharClass(name string) []rune {
	var out []rune
	for r := range rune(128) {
		switch name {
		case "lower":
			if unicode.IsLower(r) {
				out = append(out, r)
			}
		case "upper":
			if unicode.IsUpper(r) {
				out = append(out, r)
			}
		case "digit":
			if unicode.IsDigit(r) {
				out = append(out, r)
			}
		case "alpha":
			if unicode.IsLetter(r) {
				out = append(out, r)
			}
		case "alnum":
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				out = append(out, r)
			}
		case "space":
			if unicode.IsSpace(r) {
				out = append(out, r)
			}
		default:
		}
	}
	return out
}

type sedOp struct {
	re         *regexp.Regexp
	addrRe     *regexp.Regexp
	repl       string
	ySrc       []rune
	yDst       []rune
	lineLo     int
	lineHi     int
	addrLast   bool // `$` address
	hiLast     bool // `N,$` range
	kind       byte // 's', 'd', 'p', 'q', 'y'
	global     bool
	printAfter bool
}

// cmdSed handles common sed scripts (s/// with escapes & backrefs, y///, d, p,
// q, line/$/regex addresses, combined/long flags -n/-e/-i/-E/-r) natively and
// delegates unfamiliar scripts to the LLM fallback.
func cmdSed(ctx context.Context, proc *shell.Proc) int {
	suppress := false
	inPlace := false
	var exprs []string
	var files []string
	endOpts := false
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch {
			case arg == "--quiet" || arg == "--silent":
				suppress = true
			case arg == "--regexp-extended":
			case arg == "--in-place" || strings.HasPrefix(arg, "--in-place="):
				inPlace = true
			case arg == "--expression" && i+1 < len(proc.Args):
				i++
				exprs = append(exprs, proc.Args[i])
			case strings.HasPrefix(arg, "--expression="):
				exprs = append(exprs, arg[len("--expression="):])
			default:
				return proc.Delegate(ctx)
			}
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags := arg[1:]
			for j := 0; j < len(flags); j++ {
				switch flags[j] {
				case 'n':
					suppress = true
				case 'E', 'r':
				case 'i':
					inPlace = true
					// Any remaining suffix on -i (e.g. -i.bak) is the backup extension.
					j = len(flags)
				case 'e':
					if j+1 < len(flags) {
						exprs = append(exprs, flags[j+1:])
						j = len(flags)
						continue
					}
					if i+1 >= len(proc.Args) {
						proc.Errorf("sed: option requires an argument -- 'e'")
						return 2
					}
					i++
					exprs = append(exprs, proc.Args[i])
				default:
					return proc.Delegate(ctx)
				}
			}
			continue
		}
		if len(exprs) == 0 {
			exprs = append(exprs, arg)
		} else {
			files = append(files, arg)
		}
	}
	if len(exprs) == 0 {
		proc.Errorf("sed: no script specified")
		return 2
	}
	ops, ok := parseSedScripts(exprs)
	if !ok {
		return proc.Delegate(ctx)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		data, err := readInput(proc, name)
		if err != nil {
			proc.Errorf("sed: can't read %s: %s", name, vfsErrMsg(err))
			status = 2
			continue
		}
		out := runSedOps(string(data), ops, suppress)
		if inPlace && name != "-" {
			if err := proc.Sh.FS.WriteFile(proc.Abs(name), []byte(out), 0o644, false); err != nil {
				proc.Errorf("sed: %s: %s", name, vfsErrMsg(err))
				status = 2
			}
			continue
		}
		proc.Printf("%s", out)
	}
	return status
}

func parseSedScripts(exprs []string) ([]sedOp, bool) {
	var ops []sedOp
	for _, expr := range exprs {
		for _, raw := range splitSedCommands(expr) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			op, ok := parseOneSedOp(raw)
			if !ok {
				return nil, false
			}
			ops = append(ops, op)
		}
	}
	return ops, len(ops) > 0
}

// splitSedCommands splits a sed script on ';' or '\n' without splitting inside
// s/pat/repl/ or y/src/dst/ or /addr/ delimiters.
func splitSedCommands(expr string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == ';' || c == '\n' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		if c == '/' && strings.TrimSpace(cur.String()) == "" {
			cur.WriteByte(c)
			for i++; i < len(expr); i++ {
				cur.WriteByte(expr[i])
				if expr[i] == '\\' && i+1 < len(expr) {
					i++
					cur.WriteByte(expr[i])
					continue
				}
				if expr[i] == '/' {
					break
				}
			}
			continue
		}
		if (c == 's' || c == 'y') && i+1 < len(expr) {
			prev := strings.TrimSpace(cur.String())
			if prev == "" || isSedAddrPrefix(prev) {
				delim := expr[i+1]
				cur.WriteByte(c)
				cur.WriteByte(delim)
				seps := 0
				for i += 2; i < len(expr); i++ {
					cur.WriteByte(expr[i])
					if expr[i] == '\\' && i+1 < len(expr) {
						i++
						cur.WriteByte(expr[i])
						continue
					}
					if expr[i] != delim {
						continue
					}
					seps++
					if seps == 2 {
						break
					}
				}
				continue
			}
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isSedAddrPrefix(s string) bool {
	if s == "$" {
		return true
	}
	if strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") {
		return true
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && c != ',' && c != '$' && c != ' ' {
			return false
		}
	}
	return true
}

func parseOneSedOp(raw string) (sedOp, bool) {
	var op sedOp
	rest := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(rest, "/"):
		end := -1
		for i := 1; i < len(rest); i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if rest[i] == '/' {
				end = i
				break
			}
		}
		if end < 0 {
			return op, false
		}
		re, err := regexp.Compile(rest[1:end])
		if err != nil {
			return op, false
		}
		op.addrRe = re
		rest = strings.TrimSpace(rest[end+1:])
	case strings.HasPrefix(rest, "$"):
		op.addrLast = true
		rest = strings.TrimSpace(rest[1:])
	case rest != "" && rest[0] >= '0' && rest[0] <= '9':
		idx := 0
		for idx < len(rest) && ((rest[idx] >= '0' && rest[idx] <= '9') || rest[idx] == ',' || rest[idx] == '$') {
			idx++
		}
		addr := rest[:idx]
		rest = strings.TrimSpace(rest[idx:])
		loStr, hiStr, hasComma := strings.Cut(addr, ",")
		lo, err := strconv.Atoi(loStr)
		if err != nil {
			return op, false
		}
		op.lineLo = lo
		op.lineHi = lo
		if hasComma {
			if hiStr == "$" {
				op.hiLast = true
			} else {
				hi, err := strconv.Atoi(hiStr)
				if err != nil {
					return op, false
				}
				op.lineHi = hi
			}
		}
	default:
	}
	switch {
	case rest == "d" || rest == "p" || rest == "q":
		op.kind = rest[0]
		return op, true
	case len(rest) >= 4 && rest[0] == 's':
		delim := rest[1]
		parts, flags, ok := splitSedDelimited(rest[2:], delim)
		pat, repl := parts[0], parts[1]
		if !ok {
			return op, false
		}
		if strings.Contains(flags, "i") || strings.Contains(flags, "I") {
			pat = "(?i)" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return op, false
		}
		op.kind = 's'
		op.re = re
		op.repl = repl
		op.global = strings.Contains(flags, "g")
		op.printAfter = strings.Contains(flags, "p")
		return op, true
	case len(rest) >= 4 && rest[0] == 'y':
		delim := rest[1]
		parts, flags, ok := splitSedDelimited(rest[2:], delim)
		src, dst := parts[0], parts[1]
		if !ok || strings.TrimSpace(flags) != "" {
			return op, false
		}
		sr, dr := []rune(src), []rune(dst)
		if len(sr) != len(dr) {
			return op, false
		}
		op.kind = 'y'
		op.ySrc = sr
		op.yDst = dr
		return op, true
	default:
		return op, false
	}
}

// splitSedDelimited splits "PART1<d>PART2<d>FLAGS", as in s/re/repl/g,
// unescaping \<d> within the parts.
func splitSedDelimited(s string, delim byte) (parts [2]string, flags string, ok bool) {
	var buf [2][]byte
	partIdx := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == delim {
				buf[partIdx] = append(buf[partIdx], delim)
			} else {
				buf[partIdx] = append(buf[partIdx], '\\', next)
			}
			i++
			continue
		}
		if c == delim {
			partIdx++
			if partIdx == 2 {
				return [2]string{string(buf[0]), string(buf[1])}, s[i+1:], true
			}
			continue
		}
		buf[partIdx] = append(buf[partIdx], c)
	}
	return [2]string{}, "", false
}

func expandSedRepl(repl, line string, match []int) string {
	var b strings.Builder
	for i := 0; i < len(repl); i++ {
		if repl[i] == '&' {
			b.WriteString(line[match[0]:match[1]])
			continue
		}
		if repl[i] == '\\' && i+1 < len(repl) {
			next := repl[i+1]
			switch {
			case next >= '1' && next <= '9':
				grp := int(next - '0')
				if grp*2+1 < len(match) && match[grp*2] >= 0 {
					b.WriteString(line[match[grp*2]:match[grp*2+1]])
				}
				i++
				continue
			case next == 'n':
				b.WriteByte('\n')
				i++
				continue
			case next == 't':
				b.WriteByte('\t')
				i++
				continue
			case next == '&' || next == '\\':
				b.WriteByte(next)
				i++
				continue
			default:
			}
		}
		b.WriteByte(repl[i])
	}
	return b.String()
}

func applySedSubst(re *regexp.Regexp, line, repl string, global bool) (string, bool) {
	if !global {
		m := re.FindStringSubmatchIndex(line)
		if m == nil {
			return line, false
		}
		return line[:m[0]] + expandSedRepl(repl, line, m) + line[m[1]:], true
	}
	matches := re.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return line, false
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		out.WriteString(line[last:m[0]])
		out.WriteString(expandSedRepl(repl, line, m))
		last = m[1]
	}
	out.WriteString(line[last:])
	return out.String(), true
}

func runSedOps(input string, ops []sedOp, suppress bool) string {
	var lines []string
	for raw := range strings.Lines(input) {
		lines = append(lines, strings.TrimSuffix(raw, "\n"))
	}
	totalLines := len(lines)
	var out strings.Builder
	for idx, line := range lines {
		lineNum := idx + 1
		isLast := lineNum == totalLines
		deleted := false
		quit := false
		for i := range ops {
			op := &ops[i]
			if !sedMatchesAddr(op, lineNum, isLast, line) {
				continue
			}
			switch op.kind {
			case 'd':
				deleted = true
			case 'p':
				out.WriteString(line)
				out.WriteByte('\n')
			case 'q':
				quit = true
			case 'y':
				var b strings.Builder
				for _, r := range line {
					replaced := r
					for k, sr := range op.ySrc {
						if r == sr {
							replaced = op.yDst[k]
							break
						}
					}
					b.WriteRune(replaced)
				}
				line = b.String()
			case 's':
				next, changed := applySedSubst(op.re, line, op.repl, op.global)
				line = next
				if changed && op.printAfter {
					out.WriteString(line)
					out.WriteByte('\n')
				}
			default:
			}
			if deleted || quit {
				break
			}
		}
		if !deleted && !suppress {
			out.WriteString(line)
			out.WriteByte('\n')
		}
		if quit {
			break
		}
	}
	return out.String()
}

func sedMatchesAddr(op *sedOp, lineNum int, isLast bool, line string) bool {
	if op.addrRe != nil {
		return op.addrRe.MatchString(line)
	}
	if op.addrLast {
		return isLast
	}
	if op.lineLo > 0 {
		if op.hiLast {
			return lineNum >= op.lineLo
		}
		return lineNum >= op.lineLo && lineNum <= op.lineHi
	}
	return true
}
