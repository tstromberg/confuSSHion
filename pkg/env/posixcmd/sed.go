package posixcmd

import (
	"context"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"regexp"
	"strconv"
	"strings"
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
