package solaris11

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const maxManOutputBytes = 64 << 10

var solarisManSections = []string{
	"1", "1m", "1s", "1b", "1c", "1f", "1has",
	"2", "3", "3c", "3socket", "3nsl", "3sec", "3m",
	"4", "5", "7", "7d", "7fs", "7i", "7m", "7p",
	"8", "9", "9e", "9f", "9s",
}

// cmdMan implements Solaris 11.2 /usr/bin/man (plus apropos/whatis), reading
// real Solaris troff manual pages directly from /usr/share/man.
func cmdMan(_ context.Context, p *shell.Proc) int {
	prog := path.Base(p.Path)
	apropos := prog == "apropos"
	whatis := prog == "whatis"
	section := ""
	var topics []string

	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-k":
			apropos = true
		case arg == "-f":
			whatis = true
		case arg == "-s" && i+1 < len(p.Args):
			i++
			section = strings.ToLower(p.Args[i])
		case strings.HasPrefix(arg, "-s") && len(arg) > 2:
			section = strings.ToLower(arg[2:])
		case arg == "-a" || arg == "-l" || arg == "-w":
		case strings.HasPrefix(arg, "-"):
		default:
			topics = append(topics, arg)
		}
	}

	if len(topics) == 0 {
		switch {
		case apropos:
			p.Errorf("apropos what?")
		case whatis:
			p.Errorf("whatis what?")
		default:
			p.Errorf("What manual page do you want?")
		}
		return 1
	}

	if apropos {
		return runManSearch(p, topics[0], false)
	}
	if whatis {
		return runManSearch(p, topics[0], true)
	}

	// Support `man <section> <topic>` shorthand (e.g. `man 1m netstat`).
	if section == "" && len(topics) >= 2 && isKnownManSection(strings.ToLower(topics[0])) {
		section = strings.ToLower(topics[0])
		topics = topics[1:]
	}

	status := 0
	for _, topic := range topics {
		manPath, sec, found := findManPage(p.Sh.FS, topic, section)
		if !found {
			if section != "" {
				p.Errorf("No entry for %s in section(s) %s of the manual.", topic, section)
			} else {
				p.Errorf("No manual entry for %s.", topic)
			}
			status = 1
			continue
		}
		raw, err := readManWithIncludes(p.Sh.FS, manPath, 0)
		if err != nil {
			p.Errorf("man: cannot read %s: %s", manPath, vfsErrMsg(err))
			status = 1
			continue
		}
		p.Printf("%s", renderSolarisTroff(raw, topic, sec))
	}
	return status
}

func isKnownManSection(s string) bool {
	return slices.Contains(solarisManSections, s)
}

func findManPage(fsys *vfs.FS, topic, wantSec string) (manPath, sec string, found bool) {
	sections := solarisManSections
	if wantSec != "" {
		sections = []string{wantSec}
	}
	for _, s := range sections {
		cand := fmt.Sprintf("/usr/share/man/man%s/%s.%s", s, topic, s)
		if info, err := fsys.Stat(cand); err == nil && info.Mode.IsRegular() {
			return cand, s, true
		}
	}
	return "", "", false
}

func readManWithIncludes(fsys *vfs.FS, manPath string, depth int) (string, error) {
	if depth > 4 {
		return "", nil
	}
	data, err := fsys.ReadFile(manPath)
	if err != nil {
		return "", err
	}
	text := string(data)
	for line := range strings.Lines(text) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, `.\"`) || strings.HasPrefix(trimmed, `'\"`) {
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, ".so "); ok {
			target := path.Join("/usr/share/man", strings.TrimSpace(rest))
			return readManWithIncludes(fsys, target, depth+1)
		}
		break
	}
	return text, nil
}

func runManSearch(p *shell.Proc, query string, exact bool) int {
	needle := strings.ToLower(query)
	found := 0
	for _, sec := range []string{"1", "1m", "2", "3c", "4", "5"} {
		dir := "/usr/share/man/man" + sec
		entries, err := p.Sh.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		suffix := "." + sec
		for _, name := range entries {
			if !strings.HasSuffix(name, suffix) {
				continue
			}
			topic := strings.TrimSuffix(name, suffix)
			lowerTopic := strings.ToLower(topic)
			if exact {
				if lowerTopic != needle {
					continue
				}
			} else if !strings.Contains(lowerTopic, needle) {
				continue
			}
			summary := extractManSummary(p.Sh.FS, path.Join(dir, name), topic)
			p.Printf("%-24s (%s)\t- %s\n", topic, sec, summary)
			found++
			if found >= 40 {
				return 0
			}
		}
	}
	if found == 0 {
		p.Printf("%s: nothing appropriate\n", query)
		return 1
	}
	return 0
}

func extractManSummary(fsys *vfs.FS, manPath, fallback string) string {
	raw, err := readManWithIncludes(fsys, manPath, 0)
	if err != nil {
		return fallback
	}
	inName := false
	for line := range strings.Lines(raw) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, ".SH NAME") || strings.HasPrefix(trimmed, `.SH "NAME"`) {
			inName = true
			continue
		}
		if !inName {
			continue
		}
		if strings.HasPrefix(trimmed, ".") {
			if strings.HasPrefix(trimmed, ".SH") {
				break
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		cleaned := decodeTroffEscapes(trimmed)
		if _, after, ok := strings.Cut(cleaned, " - "); ok {
			return strings.TrimSpace(after)
		}
		return cleaned
	}
	return fallback
}

type troffRenderer struct {
	title      string
	manual     string
	osLabel    string
	dateLabel  string
	out        strings.Builder
	indent     int
	noFill     bool
	nextTag    bool
	needHeader bool
}

func (tr *troffRenderer) writeIndent() {
	for range tr.indent {
		tr.out.WriteByte(' ')
	}
}

func (tr *troffRenderer) ensureHeader() {
	if tr.needHeader {
		fmt.Fprintf(&tr.out, "%-50s %s\n\n", tr.manual, tr.title)
		tr.needHeader = false
	}
}

func (tr *troffRenderer) blankLine() {
	if tr.out.Len() > 0 && !strings.HasSuffix(tr.out.String(), "\n\n") {
		tr.out.WriteByte('\n')
	}
}

func (tr *troffRenderer) applyMacro(line string) {
	macro, rest := splitTroffMacro(line)
	switch macro {
	case "TH":
		fields := parseTroffArgs(rest)
		if len(fields) >= 2 {
			tr.title = fmt.Sprintf("%s(%s)", fields[0], fields[1])
		}
		if len(fields) >= 3 {
			tr.dateLabel = fields[2]
		}
		if len(fields) >= 4 {
			tr.osLabel = fields[3]
		}
		if len(fields) >= 5 {
			tr.manual = fields[4]
		}
		tr.ensureHeader()
	case "SH":
		tr.ensureHeader()
		tr.indent, tr.noFill, tr.nextTag = 5, false, false
		tr.out.WriteByte('\n')
		tr.out.WriteString(strings.ToUpper(decodeTroffEscapes(stripQuotes(rest))))
		tr.out.WriteByte('\n')
	case "SS":
		tr.indent, tr.noFill, tr.nextTag = 5, false, false
		tr.out.WriteString("\n   ")
		tr.out.WriteString(decodeTroffEscapes(stripQuotes(rest)))
		tr.out.WriteByte('\n')
	case "LP", "PP", "P", "sp", "br":
		tr.nextTag = false
		tr.blankLine()
	case "nf":
		tr.noFill = true
	case "fi":
		tr.noFill = false
	case "RS":
		tr.indent = min(tr.indent+4, 21)
	case "RE":
		tr.indent = max(tr.indent-4, 5)
	case "TP":
		tr.blankLine()
		tr.nextTag = true
	case "IP":
		args := parseTroffArgs(rest)
		tr.blankLine()
		if len(args) > 0 {
			tr.writeIndent()
			tr.out.WriteString(decodeTroffEscapes(args[0]))
			tr.out.WriteByte('\n')
		}
	case "B", "I", "SM", "SB":
		tr.writeIndent()
		tr.out.WriteString(decodeTroffEscapes(stripQuotes(rest)))
		tr.out.WriteByte('\n')
	case "BR", "BI", "IR", "IB", "RB", "RI":
		tr.writeIndent()
		tr.out.WriteString(decodeTroffEscapes(strings.Join(parseTroffArgs(rest), "")))
		tr.out.WriteByte('\n')
	default:
		// Ignore layout-only troff directives (.ne, .mk, .na, .ad, .in, .TS, .TE, etc.).
	}
}

// renderSolarisTroff formats Solaris 11.2 troff/man source into clean plain
// text matching Solaris man(1) terminal presentation.
func renderSolarisTroff(src, topic, sec string) string {
	tr := &troffRenderer{
		title:      fmt.Sprintf("%s(%s)", topic, strings.ToUpper(sec)),
		manual:     "User Commands",
		osLabel:    "SunOS 5.11",
		indent:     5,
		needHeader: true,
	}

	for rawLine := range strings.Lines(src) {
		if tr.out.Len() >= maxManOutputBytes {
			tr.out.WriteString("\n... (output truncated)\n")
			break
		}
		line := strings.TrimRight(rawLine, "\r\n")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, `.\"`) || strings.HasPrefix(trimmed, `'\"`) {
			continue
		}
		if strings.HasPrefix(line, ".") {
			tr.applyMacro(line)
			continue
		}
		if trimmed == "" {
			if tr.noFill {
				tr.out.WriteByte('\n')
			}
			continue
		}
		tr.writeIndent()
		tr.out.WriteString(decodeTroffEscapes(line))
		tr.out.WriteByte('\n')
		tr.nextTag = false
	}

	if tr.dateLabel != "" {
		fmt.Fprintf(&tr.out, "\n%-25s %-25s %s\n", tr.osLabel, tr.dateLabel, tr.title)
	}
	return tr.out.String()
}

func splitTroffMacro(line string) (macro, rest string) {
	body := strings.TrimLeft(line[1:], " \t")
	if idx := strings.IndexAny(body, " \t"); idx >= 0 {
		return body[:idx], strings.TrimSpace(body[idx+1:])
	}
	return body, ""
}

func stripQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseTroffArgs(s string) []string {
	var args []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			start := i
			for i < len(s) && s[i] != '"' {
				i++
			}
			args = append(args, s[start:i])
			if i < len(s) {
				i++
			}
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		args = append(args, s[start:i])
	}
	return args
}

func decodeTroffEscapes(s string) string {
	replacer := strings.NewReplacer(
		`\fB`, "", `\fI`, "", `\fR`, "", `\fP`, "",
		`\f1`, "", `\f2`, "", `\f3`, "", `\f4`, "",
		`\f(CW`, "", `\f(CB`, "", `\f(CI`, "",
		`\s-1`, "", `\s+1`, "", `\s0`, "",
		`\-`, "-", `\\`, `\`, `\ `, " ",
		`\&`, "", `\|`, "", `\^`, "",
		`\(co`, "(c)", `\(em`, "--", `\(en`, "-",
		`\(bu`, "*", `\(lq`, `"`, `\(rq`, `"`, `\(sq`, "[]",
	)
	return replacer.Replace(s)
}
