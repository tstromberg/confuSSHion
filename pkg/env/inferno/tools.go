package inferno

import (
	"context"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The Dis programs a developer, or a curious intruder, reaches for.

// maxWalk bounds du's traversal.
const maxWalk = 4000

// cmdDu is du(1): the kilobytes beneath each directory.
func cmdDu(_ context.Context, s *session, args []string, sio stdio) string {
	all, summary := false, false
	var files []string
	for _, a := range args[1:] {
		switch a {
		case "-a":
			all = true
		case "-s":
			summary = true
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		files = []string{"."}
	}
	seen := 0
	var walk func(shown string, top bool) int64
	walk = func(shown string, top bool) int64 {
		p := s.abs(shown)
		n, err := s.fsys.Stat(p)
		if err != nil {
			wprintf(sio.err, "du: %s: %s\n", shown, s.ioErr(shown, err))
			return 0
		}
		size := (n.Size + 1023) / 1024
		if n.Mode.IsDir() {
			size = 0
			names, _ := s.fsys.ReadDir(p) //nolint:errcheck // an unreadable directory counts as empty
			for _, name := range names {
				seen++
				if seen < maxWalk {
					size += walk(path.Join(shown, name), false)
				}
			}
		}
		if top || !summary && (all || n.Mode.IsDir()) {
			wprintf(sio.out, "%-4d %s\n", size, shown)
		}
		return size
	}
	for _, f := range files {
		walk(f, true)
	}
	return ""
}

// cmdLimbo is limbo(1): it "compiles" each source to a Dis file beside the
// current directory, refusing a source that declares no module.
func cmdLimbo(_ context.Context, s *session, args []string, sio stdio) string {
	var sources []string
	for _, a := range args[1:] {
		if strings.HasSuffix(a, ".b") {
			sources = append(sources, a)
		}
	}
	if len(sources) == 0 {
		wprint(sio.err, "usage: limbo [-CGSacgwe] [-I incdir] [-o outfile] [-{T|t|d} module] [-D debug] file ...\n")
		return "usage"
	}
	for _, src := range sources {
		data, err := s.readFile(s.abs(src))
		if err != nil {
			wprintf(sio.err, "limbo: can't open %s: %s\n", src, s.ioErr(src, err))
			return "errors"
		}
		if !strings.Contains(string(data), "implement ") {
			wprintf(sio.err, "%s:1: syntax error\n", src)
			return "errors"
		}
		out := strings.TrimSuffix(path.Base(src), ".b") + ".dis"
		if i := slices.Index(args, "-o"); i >= 0 && i+1 < len(args) {
			out = args[i+1]
		}
		dis := append(slices.Clone(disMagic), data[:min(len(data), 2048)]...)
		if err := s.fsys.WriteFile(s.abs(out), dis, fs.FileMode(0o664), false); err != nil {
			wprintf(sio.err, "limbo: can't create %s: %s\n", out, s.ioErr(out, err))
			return "errors"
		}
	}
	return ""
}

// cmdMan is man(1) without the formatter's refinements: the page's text,
// its troff requests removed.
func cmdMan(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) < 2 {
		wprint(sio.err, "Usage: man [-bnpPStw] [0-9] page ...\n")
		return "usage"
	}
	name := args[len(args)-1]
	for _, section := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"} {
		data, err := s.readFile("/man/" + section + "/" + path.Base(name))
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			if request, rest, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " "); strings.HasPrefix(request, ".") {
				if ok {
					wprint(sio.out, strings.ReplaceAll(rest, `"`, "")+"\n")
				}
				continue
			}
			wprint(sio.out, line)
		}
		return ""
	}
	wprintf(sio.err, "man: no manual page for %s\n", name)
	return "not found"
}

// cmdQuery is ndb/query(8): the entries of /lib/ndb/local with attr=value,
// or only the value of the attribute named third.
func cmdQuery(_ context.Context, s *session, args []string, sio stdio) string {
	args = args[1:]
	if len(args) >= 2 && args[0] == "-f" {
		args = args[2:]
	}
	if len(args) < 2 {
		wprint(sio.err, "usage: query [-a] [-f dbfile] attr value [rattr]\n")
		return "usage"
	}
	data, err := s.readFile("/lib/ndb/local")
	if err != nil {
		wprintf(sio.err, "ndb/query: can't open /lib/ndb/local: %s\n", s.ioErr("/lib/ndb/local", err))
		return "errors"
	}
	var entries []string
	for line := range strings.Lines(string(data)) {
		switch {
		case strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "":
		case (line[0] == ' ' || line[0] == '\t') && len(entries) > 0:
			entries[len(entries)-1] += " " + strings.TrimSpace(line)
		default:
			entries = append(entries, strings.TrimSpace(line))
		}
	}
	for _, e := range entries {
		fields := strings.Fields(e)
		if !slices.Contains(fields, args[0]+"="+args[1]) {
			continue
		}
		if len(args) < 3 {
			wprint(sio.out, e+"\n")
			return ""
		}
		for _, f := range fields {
			if v, ok := strings.CutPrefix(f, args[2]+"="); ok {
				wprint(sio.out, v+"\n")
				return ""
			}
		}
	}
	return "not found"
}

// cmdPing is ip/ping(8), which the node's firewall leaves unanswered.
func cmdPing(ctx context.Context, s *session, args []string, sio stdio) string {
	if len(args) < 2 {
		wprint(sio.err, "usage: ip/ping [-alq] [-s msgsize] [-i millisecs] [-n #pings] dest\n")
		return "usage"
	}
	s.env.notifyOutbound(args[0], args[1:])
	dest := args[len(args)-1]
	wprintf(sio.out, "sending 32 64 byte messages 1000 ms apart\n")
	env.SleepJitter(ctx, 1200, 1800)
	wprintf(sio.err, "ping: no replies from %s\n", dest)
	return "lost"
}

// cmdDiff is diff(1) for the changed middle of two files, between their
// common first and last lines.
func cmdDiff(_ context.Context, s *session, args []string, sio stdio) string {
	files := slices.DeleteFunc(slices.Clone(args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(files) != 2 {
		wprint(sio.err, "usage: diff [-abcefmnrw] file1 ... file2\n")
		return "usage"
	}
	var lines [2][]string
	for i, f := range files {
		data, err := s.readFile(s.abs(f))
		if err != nil {
			wprintf(sio.err, "diff: cannot open %s: %s\n", f, s.ioErr(f, err))
			return "errors"
		}
		lines[i] = slices.Collect(strings.Lines(string(data)))
	}
	a, b := lines[0], lines[1]
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	a, b = a[pre:], b[pre:]
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	span := func(n int) string {
		if n == 1 {
			return strconv.Itoa(pre + 1)
		}
		return strconv.Itoa(pre+1) + "," + strconv.Itoa(pre+n)
	}
	switch {
	case len(a) == 0 && len(b) == 0:
		return ""
	case len(a) == 0:
		wprint(sio.out, strconv.Itoa(pre)+"a"+span(len(b))+"\n")
	case len(b) == 0:
		wprint(sio.out, span(len(a))+"d"+strconv.Itoa(pre)+"\n")
	default:
		wprint(sio.out, span(len(a))+"c"+span(len(b))+"\n")
	}
	for _, l := range a {
		wprint(sio.out, "< "+strings.TrimSuffix(l, "\n")+"\n")
	}
	if len(a) > 0 && len(b) > 0 {
		wprint(sio.out, "---\n")
	}
	for _, l := range b {
		wprint(sio.out, "> "+strings.TrimSuffix(l, "\n")+"\n")
	}
	return "some"
}
