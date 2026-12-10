package multics

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// listOpts are the parsed arguments of list (list.pl1).
type listOpts struct {
	dir                    string
	sortKey                string // "", or the -sort key: name, dtm, dtu, rec, mode, ct
	stars, exclude         []string
	first                  int
	segs, dirs, links, all bool
	primary, total, noHead bool
	bad                    bool
	// columns
	dtm, dtu, mode, records, names, count bool
	dtcm, colsGiven, brief                bool // -dtcm reads the true dtcm
	rev, sorted                           bool
}

// listDateLen is the width of a list date column, "^<date> ^<time>".
const listDateLen = len("12/31/99 23:59")

func (s *session) listArgs(args []string) listOpts {
	opt := listOpts{dir: s.wdir}
	fail := func(msg, text string) listOpts {
		s.comErr("list", msg, text)
		opt.bad = true
		return opt
	}
	next := func(idx *int) (string, bool) {
		if *idx+1 >= len(args) {
			return "", false
		}
		*idx++
		return args[*idx], true
	}
	for idx := 0; idx < len(args); idx++ {
		switch arg := args[idx]; arg {
		case "-all", "-a":
			opt.all = true
		case "-directory", "-dr", "-dir", "-d":
			opt.dirs = true
		case "-segment", "-sm", "-s", "-file", "-files", "-f", "-fi":
			opt.segs = true
		case "-link", "-links", "-lk", "-l":
			opt.links = true
		case "-branch", "-br", "-b":
			opt.segs, opt.dirs = true, true
		case "-primary", "-pri":
			opt.primary = true
		case "-total", "-totals", "-tt":
			opt.total = true
		case "-no_header", "-nhe", "-nh":
			opt.noHead = true
		case "-brief", "-bf":
			opt.brief, opt.colsGiven = true, true
		case "-mode", "-md":
			opt.mode, opt.colsGiven = true, true
		case "-name", "-names", "-nm":
			opt.names, opt.colsGiven = true, true
		case "-length", "-ln", "-record", "-records", "-rec":
			opt.records, opt.colsGiven = true, true
		case "-count", "-ct":
			opt.count = true
		case "-date_time_contents_modified", "-dtcm":
			if opt.dtm && !opt.dtcm {
				return fail(errInconsistent, arg+" and a previous sort or column argument.")
			}
			opt.dtm, opt.dtcm = true, true
		case "-date_time_modified", "-date_time_entry_modified", "-dtm", "-dtem":
			if opt.dtcm {
				return fail(errInconsistent, arg+" and a previous sort or column argument.")
			}
			opt.dtm = true
		case "-date_time_used", "-dtu":
			opt.dtu = true
		case "-reverse", "-rev", "-rv":
			opt.rev = true
		case "-sort", "-sr":
			opt.sorted = true
			if idx+1 < len(args) {
				switch k := args[idx+1]; k {
				case "name", "names", "nm":
					opt.sortKey, idx = "name", idx+1
				case "dtm", "dtem", "dtcm", "date_time_modified", "date_time_entry_modified", "date_time_contents_modified":
					opt.sortKey, idx = "dtm", idx+1
				case "dtu", "date_time_used":
					opt.sortKey, idx = "dtu", idx+1
				case "rec", "record", "records", "ln", "length":
					opt.sortKey, idx = "rec", idx+1
				case "mode", "md":
					opt.sortKey, idx = "mode", idx+1
				case "ct", "count":
					opt.sortKey, idx = "ct", idx+1
				default:
				}
			}
		case "-first", "-ft":
			v, ok := next(&idx)
			if !ok {
				return fail(errNoArg, "After "+arg+".")
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return fail("", "Illegal character in decimal argument: "+v+".")
			}
			opt.first = n
		case "-exclude", "-ex":
			v, ok := next(&idx)
			if !ok {
				return fail(errNoArg, "After "+arg+".")
			}
			opt.exclude = append(opt.exclude, v)
		case "-pathname", "-pn", "-p":
			v, ok := next(&idx)
			if !ok {
				return fail(errNoArg, "After -pathname.")
			}
			mx, ok := s.resolve("list", v)
			if !ok {
				opt.bad = true
				return opt
			}
			opt.dir = mx
		default:
			if strings.HasPrefix(arg, "-") {
				s.badOpt("list", arg)
				opt.bad = true
				return opt
			}
			mx, ok := s.resolve("list", arg)
			if !ok {
				opt.bad = true
				return opt
			}
			if mx == ">" {
				return fail("The directory is the ROOT.", ">")
			}
			d, e := splitPath(mx)
			opt.dir = d
			opt.stars = append(opt.stars, e)
		}
	}
	if !opt.colsGiven {
		opt.names, opt.mode, opt.records = true, true, true
	}
	if opt.sorted && opt.sortKey == "" {
		switch {
		case opt.dtm:
			opt.sortKey = "dtm"
		case opt.dtu:
			opt.sortKey = "dtu"
		default:
			opt.sortKey = "name"
		}
	}
	return opt
}

// listed is one entry with the times list prints and sorts by.
type listed struct {
	*listEntry

	made, dtm, dtu time.Time
}

func (s *session) cmdList(_ context.Context, args []string) {
	opt := s.listArgs(args)
	if opt.bad {
		return
	}
	s.charge(0.02, 0.09, 1, 14)
	vdir := toVFS(opt.dir)
	n, err := s.fsys.Stat(vdir)
	switch {
	case err != nil:
		s.comErr("list", statusReason(s.fsys, opt.dir, err), opt.dir)
		return
	case !n.Mode.IsDir():
		s.comErr("list", errNotDir, opt.dir)
		return
	default:
	}
	entries := s.readEntries(vdir)
	if _, err := s.fsys.ReadDir(vdir); err != nil {
		s.comErr("list", errIncAccess, opt.dir)
		return
	}
	if len(entries) == 0 {
		wprintf(s.out, "Directory empty: %s\n", opt.dir)
		return
	}
	explicit := opt.segs || opt.dirs || opt.links
	if opt.all || (!explicit && len(opt.stars) > 0 && !slices.ContainsFunc(opt.stars, isStarName)) {
		opt.segs, opt.dirs, opt.links = true, true, true
	} else if !explicit {
		opt.segs = true
	}
	var gotSegs, gotDirs, gotLinks []*listed
	matched := make([]bool, len(opt.stars))
	nd, nl := 0, 0
	for _, le := range entries {
		hit := len(opt.stars) == 0
		for k, st := range opt.stars {
			if le.matches(st) {
				matched[k], hit = true, true
			}
		}
		if hit && slices.ContainsFunc(opt.exclude, le.matches) {
			hit = false
		}
		var group *[]*listed
		switch {
		case !hit:
		case isLink(le.node):
			nl++
			if opt.links {
				group = &gotLinks
			}
		case le.node.Mode.IsDir():
			nd++
			if opt.dirs {
				group = &gotDirs
			}
		case opt.segs:
			group = &gotSegs
		default:
		}
		if group != nil {
			*group = append(*group, s.listing(opt, le))
		}
	}
	for k, st := range opt.stars {
		if matched[k] {
			continue
		}
		if isStarName(st) {
			s.comErr("list", "", errNoMatch+"  "+st)
		} else {
			s.comErr("list", "", "\""+st+"\" not found.")
		}
		s.abort = true
	}
	if len(gotSegs)+len(gotDirs)+len(gotLinks) == 0 {
		if len(opt.stars) == 0 {
			// Nothing of the default type: print the brief totals line.
			wprintf(s.out, "Segs=0;Msfs=0;Dmfs=0;Dirs=%d;Links=%d.\n", nd, nl)
		}
		return
	}
	sum := 0
	for _, le := range gotSegs {
		sum += records(le.node)
	}
	opt.listGroup(s, gotSegs, fmt.Sprintf("Segments = %d, Lengths = %d.", len(gotSegs), sum), true)
	opt.listGroup(s, gotDirs, fmt.Sprintf("Directories = %d.", len(gotDirs)), false)
	opt.listLinks(s, gotLinks)
	if !opt.total && !opt.noHead {
		wprint(s.out, "\n")
	}
}

// listing gathers what list prints about one entry.
func (s *session) listing(opt listOpts, le *listEntry) *listed {
	vp := s.real(le.vpath)
	l := &listed{listEntry: le, made: s.env.dtem(vp, le.node), dtu: s.env.dtu(vp, le.node)}
	l.dtm = l.made
	if opt.dtcm {
		l.dtm = le.node.MTime
	}
	return l
}

// order puts a group in list's order: newest first by creation, as
// hcs_$star_list_ returns entries oldest first and list fills its index
// from the right, or by the -sort key; -reverse turns either around.
func (opt listOpts) order(group []*listed) {
	slices.SortStableFunc(group, func(a, b *listed) int {
		var c int
		switch opt.sortKey {
		case "name":
			c = cmp.Compare(a.names[0], b.names[0])
		case "dtm":
			c = b.dtm.Compare(a.dtm)
		case "dtu":
			c = b.dtu.Compare(a.dtu)
		case "rec":
			c = cmp.Compare(records(b.node), records(a.node))
		case "ct":
			c = cmp.Compare(len(b.names), len(a.names))
		case "mode":
			c = cmp.Compare(a.node.Mode.Perm(), b.node.Mode.Perm())
		default:
			c = b.made.Compare(a.made)
		}
		if c == 0 {
			c = b.made.Compare(a.made)
		}
		return c
	})
	if opt.rev {
		slices.Reverse(group)
	}
}

// listGroup prints the segments or the directories: the heading, then one
// line per entry with its additional names lined up under the primary
// name (set_branch_fmt). Directories have no records column.
func (opt listOpts) listGroup(s *session, group []*listed, heading string, segs bool) {
	if len(group) == 0 {
		return
	}
	if !opt.noHead {
		wprintf(s.out, "\n%s\n\n", heading)
	}
	if opt.total {
		return
	}
	opt.order(group)
	recs := opt.records && segs
	indent := 0
	if opt.dtm {
		indent += listDateLen + 2
	}
	if opt.dtu {
		indent += listDateLen + 2
	}
	if opt.mode {
		indent += 5
	}
	if recs {
		indent += 5
	}
	switch indent {
	case 5:
		if opt.mode {
			indent = 7
		} else {
			indent = 6
		}
	case 0:
		indent = 2
	default:
	}
	for i, le := range group {
		if opt.first > 0 && i >= opt.first {
			break
		}
		// Each column carries the blanks that separate it from the one
		// before, except the first.
		var b strings.Builder
		col := func(sep, text string) {
			if b.Len() > 0 {
				b.WriteString(sep)
			}
			b.WriteString(text)
		}
		if opt.dtm {
			col("  ", listDate(s, le.dtm))
		}
		if opt.dtu {
			col("  ", listDate(s, le.dtu))
		}
		if opt.mode {
			col("  ", s.listMode(le.node))
		}
		if recs {
			col(" ", fmt.Sprintf("%4d", records(le.node)))
		}
		if opt.names {
			col("  ", le.names[0])
		}
		if opt.count && len(le.names) > 1 {
			col("  ", fmt.Sprintf("(%d)", len(le.names)))
		}
		wprintf(s.out, "%s\n", b.String())
		if opt.primary || !opt.names {
			continue
		}
		for _, n := range le.names[1:] {
			wprintf(s.out, "%*s%s\n", indent, "", n)
		}
	}
}

// listLinks prints the links: the date if asked for, the name padded to
// line up the link pathnames, and additional names indented by two, or
// by eighteen under a date.
func (opt listOpts) listLinks(s *session, group []*listed) {
	if len(group) == 0 {
		return
	}
	if !opt.noHead {
		wprintf(s.out, "\n%s\n\n", fmt.Sprintf("Links = %d.", len(group)))
	}
	if opt.total {
		return
	}
	opt.order(group)
	indent := 2
	if opt.dtm {
		indent = 18
	}
	for i, le := range group {
		if opt.first > 0 && i >= opt.first {
			break
		}
		var b strings.Builder
		if opt.dtm {
			b.WriteString(listDate(s, le.dtm) + "  ")
		}
		name := le.names[0]
		if opt.brief {
			b.WriteString(name)
		} else {
			fmt.Fprintf(&b, "%-32s", name)
		}
		if opt.count && len(le.names) > 1 {
			fmt.Fprintf(&b, "  (%3d)", len(le.names))
		} else if opt.count && !opt.brief {
			b.WriteString("         ")
		}
		if !opt.brief {
			b.WriteString("  " + toMultics(le.node.Target))
		}
		wprintf(s.out, "%s\n", b.String())
		if opt.primary {
			continue
		}
		for _, n := range le.names[1:] {
			wprintf(s.out, "%*s%s\n", indent, "", n)
		}
	}
}

// listDate formats a time for a list date column, "^<date> ^<time>":
// "12/10/26 09:42".
func listDate(s *session, t time.Time) string {
	return t.In(s.env.zone).Format("01/02/06 15:04")
}
