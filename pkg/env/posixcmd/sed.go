package posixcmd

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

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
	nth        int  // the first match that s replaces, from 1
	global     bool
	printAfter bool
}

// cmdSed handles common sed scripts (s/// with escapes & backrefs, y///, d, p,
// q, line/$/regex addresses, combined/long flags -n/-e/-i/-E/-r) natively and
// delegates unfamiliar scripts to the LLM fallback.
func cmdSed(ctx context.Context, p *shell.Proc) int { return runSed(ctx, p, cmdFlavorSolaris) }

// CmdGNUSed implements GNU sed.
func CmdGNUSed(ctx context.Context, p *shell.Proc) int { return runSed(ctx, p, cmdFlavorGNU) }

// CmdBSDSed implements the BSDs' sed, whose basic regular expressions have
// no \+, \? and \|.
func CmdBSDSed(ctx context.Context, p *shell.Proc) int { return runSed(ctx, p, cmdFlavorBSD) }

// CmdBusyBoxSed implements BusyBox sed.
func CmdBusyBoxSed(ctx context.Context, p *shell.Proc) int { return runSed(ctx, p, cmdFlavorBusyBox) }

func runSed(ctx context.Context, proc *shell.Proc, flavor cmdFlavor) int {
	syn := regexSyntax{sed: true, plain: flavor == cmdFlavorBSD || flavor == cmdFlavorSolaris, bsd: flavor == cmdFlavorBSD}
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
				syn.extended = true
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
					syn.extended = true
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
	ops, err := parseSedScripts(exprs, syn)
	if err != nil {
		if text := err.text(flavor); text != "" {
			proc.Errorf("%s", text)
			return 1
		}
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

// A sedError is why a script was not understood. Without a fault, it may
// still be right.
type sedError struct {
	expr  string // the -e option it is in
	regex string // the faulty one
	gnu   string // what GNU sed says, if it is not about a regular expression
	bsd   string // and the BSDs'
	index int    // of expr, from 1
	end   int    // where the command it is in ends in expr
	fault regexFault
	blank bool // the regular expression is empty, and there is none before it
}

// text returns what the sed of flavor says of e, or "" if that is unknown.
func (e *sedError) text(flavor cmdFlavor) string {
	regex := e.fault != regexOK && e.fault != regexUnsupported
	switch {
	case flavor == cmdFlavorGNU && e.blank:
		return fmt.Sprintf("sed: -e expression #%d, char 0: no previous regular expression", e.index)
	case flavor == cmdFlavorBSD && e.blank:
		return "sed: first RE may not be empty"
	case flavor == cmdFlavorGNU && regex:
		return fmt.Sprintf("sed: -e expression #%d, char %d: %v", e.index, e.end, e.fault.gnu())
	case flavor == cmdFlavorGNU && e.gnu != "":
		return fmt.Sprintf("sed: -e expression #%d, char %d: %s", e.index, e.end, e.gnu)
	case flavor == cmdFlavorBSD && regex:
		return fmt.Sprintf("sed: 1: \"%s\n\": RE error: %s", e.expr, e.fault.bsd())
	case flavor == cmdFlavorBSD && e.bsd != "":
		return fmt.Sprintf("sed: 1: \"%s\n\": %s", e.expr, e.bsd)
	case flavor == cmdFlavorBusyBox && regex:
		return fmt.Sprintf("sed: bad regex '%s': %s", e.regex, e.fault.gnu())
	default:
		return ""
	}
}

func parseSedScripts(exprs []string, syn regexSyntax) ([]sedOp, *sedError) {
	var ops []sedOp
	var last *regexp.Regexp // which an empty one stands for
	for n, expr := range exprs {
		for _, cmd := range splitSedCommands(expr) {
			raw := strings.TrimSpace(cmd.text)
			if raw == "" {
				continue
			}
			op, err := parseOneSedOp(raw, syn, last)
			if err != nil {
				err.expr, err.index, err.end = expr, n+1, cmd.end
				return nil, err
			}
			for _, re := range []*regexp.Regexp{op.addrRe, op.re} {
				if re != nil {
					last = re
				}
			}
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		return nil, &sedError{}
	}
	return ops, nil
}

// bracketEnd returns where the bracket expression at i of s ends, in which
// delimiters are characters like others, or -1 if it does not.
func bracketEnd(s string, i int) int {
	i++
	if i < len(s) && s[i] == '^' {
		i++
	}
	for start := i; i < len(s); i++ {
		if s[i] == ']' && i > start {
			return i + 1
		}
		if s[i] == '[' && i+1 < len(s) && strings.IndexByte(".:=", s[i+1]) >= 0 {
			n := strings.Index(s[i+2:], s[i+1:i+2]+"]")
			if n < 0 {
				return -1
			}
			i += n + 3
		}
	}
	return -1
}

// A sedCommand is one of a script, and where it ends there.
type sedCommand struct {
	text string
	end  int
}

// splitSedCommands splits a sed script on ';' or '\n' without splitting inside
// s/pat/repl/ or y/src/dst/ or /addr/ delimiters.
func splitSedCommands(expr string) []sedCommand {
	var out []sedCommand
	start := 0
	// skip returns where the text after i has had n more delimiters.
	skip := func(i int, delim byte, n int, regex bool) int {
		for i < len(expr) && n > 0 {
			switch {
			case expr[i] == '\\':
				i++
			case expr[i] == delim:
				n--
				regex = false
			case expr[i] == '[' && regex:
				end := bracketEnd(expr, i)
				if end < 0 {
					return len(expr)
				}
				i = end - 1
			default:
			}
			i++
		}
		return min(i, len(expr))
	}
	for i := 0; i < len(expr); {
		c, prev := expr[i], strings.TrimSpace(expr[start:i])
		switch {
		case c == ';' || c == '\n':
			out = append(out, sedCommand{expr[start:i], i})
			i++
			start = i
		case c == '/' && prev == "":
			i = skip(i+1, c, 1, true)
		case c == '\\' && prev == "" && i+1 < len(expr):
			i = skip(i+2, expr[i+1], 1, true)
		case (c == 's' || c == 'y') && i+1 < len(expr) && (prev == "" || isSedAddrPrefix(prev)):
			i = skip(i+2, expr[i+1], 2, c == 's')
		default:
			i++
		}
	}
	if start < len(expr) {
		out = append(out, sedCommand{expr[start:], len(expr)})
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
	if len(s) > 2 && s[0] == '\\' && s[len(s)-1] == s[1] { // \,re,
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

// parseOneSedOp parses one command. last is the regular expression before it.
func parseOneSedOp(raw string, syn regexSyntax, last *regexp.Regexp) (sedOp, *sedError) {
	var op sedOp
	rest := strings.TrimSpace(raw)
	switch {
	case rest[0] == '/', rest[0] == '\\' && len(rest) > 1:
		rest = strings.TrimPrefix(rest, `\`)
		pat, after, ok := cutSedPart(rest[1:], rest[0], true)
		if !ok {
			return op, &sedError{gnu: "unterminated address regex", bsd: "unterminated regular expression"}
		}
		var err *sedError
		if op.addrRe, err = compileSed(pat, syn, false, last); err != nil {
			return op, err
		}
		last = op.addrRe
		rest = strings.TrimSpace(after)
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
			return op, &sedError{}
		}
		op.lineLo = lo
		op.lineHi = lo
		if hasComma {
			if hiStr == "$" {
				op.hiLast = true
			} else {
				hi, err := strconv.Atoi(hiStr)
				if err != nil {
					return op, &sedError{}
				}
				op.lineHi = hi
			}
		}
	default:
	}
	switch {
	case rest == "d" || rest == "p" || rest == "q":
		op.kind = rest[0]
		return op, nil
	case len(rest) >= 2 && rest[0] == 's':
		err := op.parseSubst(rest, syn, last)
		return op, err
	case len(rest) >= 4 && rest[0] == 'y':
		delim := rest[1]
		src, after, ok := cutSedPart(rest[2:], delim, false)
		dst, flags, ok2 := cutSedPart(after, delim, false)
		if !ok || !ok2 || strings.TrimSpace(flags) != "" {
			return op, &sedError{}
		}
		sr, dr := []rune(src), []rune(dst)
		if strings.Contains(src+dst, `\`) {
			return op, &sedError{}
		}
		if len(sr) != len(dr) {
			return op, &sedError{gnu: "strings for `y' command are different lengths", bsd: "transform strings are not the same length"}
		}
		op.kind = 'y'
		op.ySrc = sr
		op.yDst = dr
		return op, nil
	default:
		return op, &sedError{}
	}
}

// compileSed compiles pat, or returns last if it is empty.
func compileSed(pat string, syn regexSyntax, fold bool, last *regexp.Regexp) (*regexp.Regexp, *sedError) {
	if pat == "" {
		if last == nil {
			return nil, &sedError{blank: true}
		}
		return last, nil
	}
	re, fault := syn.compile(pat, fold)
	if fault != regexOK {
		return nil, &sedError{fault: fault, regex: pat}
	}
	return re, nil
}

// parseSubst parses an s command into op.
func (op *sedOp) parseSubst(cmd string, syn regexSyntax, last *regexp.Regexp) *sedError {
	pat, after, ok := cutSedPart(cmd[2:], cmd[1], true)
	repl, flags, ok2 := cutSedPart(after, cmd[1], false)
	if !ok || !ok2 {
		bsd := "unescaped newline inside substitute pattern"
		if !ok && strings.Contains(cmd, "[") {
			bsd = "unbalanced brackets ([])"
		}
		return &sedError{gnu: "unterminated `s' command", bsd: bsd}
	}
	op.nth = 1
	fold, counted := false, false
	for i := 0; i < len(flags); i++ {
		switch c := flags[i]; {
		case syn.bsd && (op.global || counted) && (c == 'g' || c >= '1' && c <= '9'):
			return &sedError{bsd: "more than one number or 'g' in substitute flags"}
		case c == 'g' && op.global:
			return &sedError{gnu: "multiple `g' options to `s' command"}
		case c == 'g':
			op.global = true
		case c == 'p':
			op.printAfter = true
		case c == 'i' || c == 'I':
			fold = true
		case c >= '1' && c <= '9':
			end := i + 1
			for end < len(flags) && flags[end] >= '0' && flags[end] <= '9' {
				end++
			}
			n, err := strconv.Atoi(flags[i:end])
			if err != nil {
				return &sedError{}
			}
			op.nth, i, counted = n, end-1, true
		case c == '0':
			return &sedError{gnu: "number option to `s' command may not be zero", bsd: "bad flag in substitute command: '0'"}
		case strings.IndexByte("wemM }#", c) >= 0:
			return &sedError{}
		default:
			return &sedError{gnu: "unknown option to `s'", bsd: "bad flag in substitute command: '" + string(rune(c)) + "'"}
		}
	}
	var err *sedError
	if op.re, err = compileSed(pat, syn, fold, last); err != nil {
		return err
	}
	for i := 0; i+1 < len(repl); i++ {
		if repl[i] != '\\' {
			continue
		}
		i++
		c := repl[i]
		if c >= '1' && c <= '9' && int(c-'0') > op.re.NumSubexp() {
			ref := `\` + string(rune(c))
			return &sedError{gnu: "invalid reference " + ref + " on `s' command's RHS", bsd: ref + " not defined in the RE"}
		}
		if !syn.plain && strings.IndexByte("ULEul", c) >= 0 {
			return &sedError{} // GNU's change of case
		}
	}
	op.kind, op.repl = 's', repl
	return nil
}

// cutSedPart cuts s at the first delim, as of s/re/repl/g, that is neither
// escaped nor, in a regular expression, in brackets. It unescapes the others.
func cutSedPart(s string, delim byte, regex bool) (part, rest string, ok bool) {
	var out []byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] != delim {
				out = append(out, c)
			}
			out = append(out, s[i])
		case c == delim:
			return string(out), s[i+1:], true
		case c == '[' && regex:
			end := bracketEnd(s, i)
			if end < 0 {
				return "", "", false
			}
			out = append(out, s[i:end]...)
			i = end - 1
		default:
			out = append(out, c)
		}
	}
	return "", "", false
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
			default:
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(repl[i])
	}
	return b.String()
}

// applySedSubst replaces the nth match in line, and those after it if global.
func applySedSubst(op *sedOp, line string) (string, bool) {
	limit := op.nth
	if op.global {
		limit = -1
	}
	matches := op.re.FindAllStringSubmatchIndex(line, limit)
	if len(matches) < op.nth {
		return line, false
	}
	var out strings.Builder
	last := 0
	for _, m := range matches[op.nth-1:] {
		out.WriteString(line[last:m[0]])
		out.WriteString(expandSedRepl(op.repl, line, m))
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
				next, changed := applySedSubst(op, line)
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
