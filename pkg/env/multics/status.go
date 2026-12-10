package multics

import (
	"context"
	"math/bits"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// statusItem is one item of information status can print, in the order
// it prints them (LONG_OPTION in status.pl1).
type statusItem uint

const (
	stPrimary statusItem = iota
	stNames
	stType
	stLinkPath
	stUID
	stDTU
	stDTCM
	stDTEM
	stDTD
	stDTVD
	stAuthor
	stBCAuthor
	stLV
	stBitCount
	stRecords
	stCurLength
	stMaxLength
	stMode
	stAccessClass
	stRings
	stSafety
	stCopy
	stAudit
	stIVDS
	stCVDS
	stUsage
	stDamaged
	stSynch
	stEntryBound
	stHighestCI // the last four apply only to Data Management files
	stConcurrency
	stRollback
	stProtected
	stCount
)

// statusSet is a set of status items.
type statusSet uint64

func setOf(items ...statusItem) statusSet {
	var s statusSet
	for _, i := range items {
		s |= 1 << i
	}
	return s
}

func (s statusSet) has(i statusItem) bool { return s&(1<<i) != 0 }

// statusOptions are the control arguments naming one item each.
var statusOptions = [stCount][2]string{
	{"-primary", "-pri"},
	{"-name", "-nm"},
	{"-type", "-tp"},
	{"-link_path", "-lp"},
	{"-unique_id", "-uid"},
	{"-date_time_used", "-dtu"},
	{"-date_time_contents_modified", "-dtcm"},
	{"-date_time_entry_modified", "-dtem"},
	{"-date_time_dumped", "-dtd"},
	{"-date_time_volume_dumped", "-dtvd"},
	{"-author", "-at"},
	{"-bc_author", "-bca"},
	{"-logical_volume", "-lv"},
	{"-bit_count", "-bc"},
	{"-records", "-rec"},
	{"-current_length", "-cl"},
	{"-max_length", "-ml"},
	{"-mode", "-md"},
	{"-access_class", "-acc"},
	{"-ring_brackets", "-rb"},
	{"-safety_switch", "-ssw"},
	{"-copy_switch", "-csw"},
	{"-audit_switch", "-asw"},
	{"-incr_volume_dump_switch", "-ivds"},
	{"-comp_volume_dump_switch", "-cvds"},
	{"-usage_count", "-use"},
	{"-damaged_switch", "-dsw"},
	{"-synchronized_switch", "-synch"},
	{"-entry_bound", "-eb"},
	{"-highest_control_interval", "-hci"},
	{"-concurrency_sw", "-concsw"},
	{"-rollback_sw", "-rlbsw"},
	{"-protected_sw", "-psw"},
}

// The item sets of status.pl1.
var (
	stAll      = statusSet(1)<<stCount - 1
	stDMOnly   = setOf(stHighestCI, stConcurrency, stRollback, stProtected)
	stDefault  = setOf(stNames, stType, stLinkPath, stDTU, stDTCM, stDTEM, stBitCount, stRecords, stMode, stDamaged) | stDMOnly
	stForLinks = setOf(stPrimary, stNames, stType, stLinkPath, stDTEM, stDTD, stDTVD, stAuthor)
	stNonLinks = stAll &^ setOf(stLinkPath)
	stForRoot  = setOf(stPrimary, stNames, stType, stUID, stDTU, stAuthor, stBCAuthor, stLV, stBitCount, stMode,
		stRings, stSafety, stDamaged)
	stAccess  = setOf(stMode, stAccessClass, stRings, stSafety)
	stDates   = setOf(stDTU, stDTCM, stDTEM, stDTD, stDTVD)
	stLengths = setOf(stBitCount, stRecords, stCurLength, stMaxLength)
)

// statusRequest is one status command's parsed arguments.
type statusRequest struct {
	paths            []string
	switches         []string
	opt, explicit    statusSet
	segs, dirs, lnks bool
	all, one, chase  bool
}

func (s *session) statusArgs(args []string) (statusRequest, bool) {
	var r statusRequest
	var access, dates, lengths bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			r.paths = append(r.paths, a)
			continue
		}
		switch a {
		case "-working_dir", "-wd":
			r.paths = append(r.paths, s.wdir)
		case "-chase":
			r.chase = true
		case "-no_chase":
			r.chase = false
		case "-chase_if_possible", "-cip", "-no_chase_if_possible", "-ncip":
		case "-directory", "-dr":
			r.dirs = true
		case "-link", "-lk":
			r.lnks = true
		case "-segment", "-sm":
			r.segs = true
		case "-switch", "-nonstandard_names", "-nsn":
			if i+1 >= len(args) {
				what := "Following -switch."
				if a != "-switch" {
					what = "Need an argument for " + a + "."
				}
				s.comErr("status", errNoArg, what)
				return r, false
			}
			i++
			if a == "-switch" {
				r.switches = append(r.switches, args[i])
			} else {
				r.paths = append(r.paths, args[i])
			}
		case "-device", "-dv":
			r.opt |= setOf(stLV)
		case "-entry_type", "-ettp":
			r.opt |= setOf(stType)
		case "-names":
			r.opt |= setOf(stNames)
		case "-records_used", "-ru":
			r.opt |= setOf(stRecords)
		case "-length", "-lengths", "-ln":
			lengths = true
		case "-access", "-ac":
			access = true
		case "-all", "-a", "-long", "-lg":
			r.all = true
		case "-date", "-dt":
			dates = true
		default:
			found := false
			for i, o := range &statusOptions {
				if a == o[0] || a == o[1] {
					r.opt |= setOf(statusItem(i))
					found = true
				}
			}
			if !found {
				s.badOpt("status", a)
				return r, false
			}
		}
	}
	if !r.segs && !r.dirs && !r.lnks {
		r.segs, r.dirs, r.lnks = true, true, true
	}
	r.explicit = r.opt
	if r.all {
		r.opt = stAll
	}
	if access {
		r.opt |= stAccess
	}
	if dates {
		r.opt |= stDates
	}
	if lengths {
		r.opt |= stLengths
	}
	if r.opt == 0 && len(r.switches) == 0 {
		r.opt = stDefault
	}
	r.one = bits.OnesCount64(uint64(r.opt))+len(r.switches) == 1
	if len(r.paths) == 0 {
		r.paths = []string{s.wdir}
	}
	return r, true
}

// cmdStatus is status (status.pl1): the attributes of entries, one item
// per line, each item only for the kinds of entry it applies to.
func (s *session) cmdStatus(_ context.Context, args []string) {
	r, ok := s.statusArgs(args)
	if !ok {
		return
	}
	for _, p := range r.paths {
		mx, ok := s.resolve("status", p)
		if !ok {
			continue
		}
		if mx == ">" {
			s.charge(0.01, 0.04, 1, 4)
			s.statusEntry(&r, nil, ">", false, len(r.paths) > 1, true)
			continue
		}
		dir, entry := splitPath(mx)
		star := isStarName(entry)
		var ents []*listEntry
		if star {
			for _, le := range s.readEntries(toVFS(dir)) {
				if le.matches(entry) && r.selects(le.node) {
					ents = append(ents, le)
				}
			}
		} else if ents, _, ok = s.expandStar("status", p); !ok {
			continue
		}
		printed := false
		for i, le := range ents {
			s.charge(0.01, 0.04, 1, 4)
			printed = s.statusEntry(&r, le, toMultics(le.vpath), star, len(r.paths) > 1, i == len(ents)-1) || printed
		}
		if star && !printed {
			s.comErr("status", errNoMatch, mx)
		}
	}
}

// selects reports whether an entry is of a kind the request selects.
func (r *statusRequest) selects(n vfs.Node) bool {
	switch {
	case isLink(n):
		return r.lnks
	case n.Mode.IsDir():
		return r.dirs
	default:
		return r.segs
	}
}

// statusLine collects one entry's status output.
type statusLine struct {
	s     *session
	r     *statusRequest
	names []string
	mx    string
	vp    string
	n     vfs.Node
	opt   statusSet // the items that apply to this entry
	// header prints the pathname before the first item.
	header, printed, anything  bool
	star, root, link, dir, mbx bool
}

// item prints one item: the bare value if it is the only item asked for,
// otherwise its label padded to column 21.
func (l *statusLine) item(label, value string) {
	l.path()
	if l.r.one {
		wprintf(l.s.out, "%s\n", value)
		return
	}
	wprintf(l.s.out, "%-20s%s\n", label+":", value)
}

// path prints the pathname heading once, for star matches and multiple
// paths (PRINT_PATHNAME).
func (l *statusLine) path() {
	l.anything = true
	if l.printed {
		return
	}
	l.printed = true
	if !l.header {
		return
	}
	if l.r.one {
		wprintf(l.s.out, "     %s\n", l.mx)
	} else {
		wprintf(l.s.out, "\n%10s%s\n", "", l.mx)
	}
}

// statusSwitch prints a switch the way PRINT_SWITCH does: under -all or
// when not at its default, with the default, otherwise only when asked for.
func (l *statusLine) statusSwitch(name string, explicit, value, deflt bool) {
	l.path()
	v := map[bool]string{true: "on", false: "off"}[value]
	switch {
	case l.r.one:
		wprintf(l.s.out, "%s\n", v)
	case l.r.all || value != deflt:
		suffix := " (default)"
		if value != deflt {
			suffix = " (default = " + map[bool]string{true: "off", false: "on"}[value] + ")"
		}
		wprintf(l.s.out, "%-20s%s%s\n", name+" switch:", v, suffix)
	case explicit:
		wprintf(l.s.out, "%-20s%s\n", name+" switch:", v)
	default:
	}
}

// statusEntry prints the status of one entry, or of the root when le is
// nil, and reports whether it printed anything.
func (s *session) statusEntry(r *statusRequest, le *listEntry, mx string, star, multi, last bool) bool {
	l := &statusLine{s: s, r: r, mx: mx, header: star || multi, star: star, vp: "/", names: []string{">"}, root: le == nil}
	if !l.root {
		l.n, l.vp, l.names = le.node, le.vpath, le.names
		if r.chase && isLink(l.n) {
			if t, err := s.fsys.Stat(l.vp); err == nil {
				l.n = t
			}
		}
	}
	l.link, l.dir = !l.root && isLink(l.n), l.root || l.n.Mode.IsDir()
	l.mbx = !l.root && isMailbox(l.vp, l.n)
	l.opt = r.opt &^ stDMOnly
	switch {
	case l.root:
		if l.opt &= stForRoot; l.opt == 0 {
			return l.wrongType("the root")
		}
	case l.link:
		if l.opt &= stForLinks; l.opt == 0 {
			return l.wrongType("a link")
		}
	default:
		if l.opt &= stNonLinks; l.opt == 0 {
			return l.wrongType("not a Data Management file")
		}
	}
	if !r.one {
		l.path()
		wprint(s.out, "\n")
	}
	l.identity()
	l.dates()
	l.lengths()
	l.access()
	if !l.switches() {
		return false
	}
	if last && !r.one {
		wprint(s.out, "\n")
	}
	return l.anything
}

// wrongType reports, for a named entry, that none of the items asked for
// apply to it.
func (l *statusLine) wrongType(what string) bool {
	if !l.star {
		l.s.comErr("status", "", l.mx+" is "+what+". Control arguments given do not apply.")
	}
	return false
}

// identity prints the names, type, link target and unique identifier.
func (l *statusLine) identity() {
	if l.opt.has(stNames) || l.opt.has(stPrimary) {
		l.path()
		switch {
		case !l.opt.has(stNames):
			l.item("primary name", l.names[0])
		case l.r.one:
			for _, nm := range l.names {
				wprintf(l.s.out, "%s\n", nm)
			}
		default:
			wprintf(l.s.out, "names:    %s\n", l.names[0])
			for _, nm := range l.names[1:] {
				wprintf(l.s.out, "%10s%s\n", "", nm)
			}
		}
	}
	if l.opt.has(stType) {
		typ := "segment"
		switch {
		case l.link:
			typ = "link"
		case l.dir:
			typ = "directory"
		case l.mbx:
			typ = "mailbox"
		default:
		}
		l.item("type", typ)
	}
	if l.opt.has(stLinkPath) && l.link {
		l.item("links to", toMultics(l.n.Target))
	}
	if l.opt.has(stUID) {
		uid := "777777777777"
		if !l.root {
			uid = uniqueID(l.s.real(l.vp))
		}
		l.item("unique id", uid)
	}
}

// dates prints the dates used, modified and dumped.
func (l *statusLine) dates() {
	if l.opt.has(stDTU) {
		t := time.Now()
		if !l.root {
			t = l.s.env.dtu(l.s.real(l.vp), l.n)
		}
		l.item("date used", l.s.env.dateTime(t))
	}
	if l.opt.has(stDTCM) {
		l.item("date modified", l.s.env.dateTime(l.n.MTime))
	}
	if l.opt.has(stDTEM) {
		label := "branch modified"
		if l.link {
			label = "date link modified"
		}
		l.item(label, l.s.env.dateTime(l.s.env.dtem(l.s.real(l.vp), l.n)))
	}
	// Nothing here has been dumped: the dates are zero, printed only when
	// asked for by name.
	if l.opt.has(stDTD) && l.r.explicit.has(stDTD) {
		l.item(map[bool]string{true: "link dumped", false: "date branch dumped"}[l.link], "ZERO")
	}
	if l.opt.has(stDTVD) && l.r.explicit.has(stDTVD) {
		l.item(map[bool]string{true: "link volume dumped", false: "date volume dumped"}[l.link], "ZERO")
	}
}

// lengths prints the author, volume, bit count and lengths.
func (l *statusLine) lengths() {
	author := "Initializer.SysDaemon.z"
	if !l.root && l.n.Owner != "Initializer" && l.n.Owner != "" {
		author = l.n.Owner + "." + l.n.Group + ".a"
	}
	if l.opt.has(stAuthor) {
		l.item("author", author)
	}
	if l.opt.has(stBCAuthor) && l.r.explicit.has(stBCAuthor) {
		l.item("bit count author", author)
	}
	if l.opt.has(stLV) {
		l.item(map[bool]string{true: "sons volume", false: "volume name"}[l.dir], "root")
	}
	if l.opt.has(stBitCount) {
		bc := int64(0)
		if !l.dir {
			bc = l.n.Size * 9
		}
		l.item("bit count", strconv.FormatInt(bc, 10))
	}
	recs := records(l.n)
	if l.dir && !l.root {
		kids, _ := l.s.fsys.ReadDir(l.vp) //nolint:errcheck // an unreadable directory counts as empty
		recs = 1 + len(kids)/30
	}
	if l.opt.has(stRecords) {
		l.item("records used", strconv.Itoa(recs))
	}
	if l.opt.has(stCurLength) && (l.r.explicit.has(stCurLength) || l.r.one) {
		l.item("current length", strconv.Itoa(recs))
	}
	if l.opt.has(stMaxLength) {
		switch {
		case !l.dir:
			l.item("max length", "261120")
		case l.r.explicit.has(stMaxLength):
			d, e := splitPath(l.mx)
			l.s.comErr("status", "", "Unable to get the max length of a directory.  "+d+">"+e)
		default:
		}
	}
}

// access prints the mode, access class, ring brackets and usage count.
func (l *statusLine) access() {
	if l.opt.has(stMode) {
		l.item("mode", l.s.statusMode(l.n, l.root, l.mbx))
	}
	if l.opt.has(stAccessClass) && l.r.explicit.has(stAccessClass) {
		l.item("access class", "system_low")
	}
	if l.opt.has(stRings) {
		switch {
		case l.mbx:
			if l.r.explicit.has(stRings) {
				l.s.comErr("status", "", "The mailbox object type does not support ring brackets.")
			}
		case l.root:
			l.item("ring brackets", "7, 7")
		case l.dir:
			l.item("ring brackets", "4, 4")
		case l.n.Owner == "Initializer":
			l.item("ring brackets", "1, 5, 5")
		default:
			l.item("ring brackets", "4, 4, 4")
		}
	}
	if l.opt.has(stUsage) && l.r.explicit.has(stUsage) {
		if l.dir {
			l.s.comErr("status", "", "Cannot determine the usage count of a directory.")
		} else {
			l.s.comErr("status", errIncAccess, "Unable to get usage count.")
		}
	}
}

// switches prints the switches, reporting false if one asked for by name
// does not apply to a directory.
func (l *statusLine) switches() bool {
	if l.opt.has(stSafety) {
		l.statusSwitch("safety", l.r.explicit.has(stSafety), false, false)
	}
	if !l.mbx {
		for _, sw := range []struct {
			name  string
			item  statusItem
			deflt bool
		}{{"ivds", stIVDS, true}, {"cvds", stCVDS, true}} {
			switch {
			case !l.opt.has(sw.item):
			case l.dir && !l.root:
				if l.r.explicit.has(sw.item) {
					return l.wrongType("a directory")
				}
			default:
				l.statusSwitch(sw.name, l.r.explicit.has(sw.item), sw.deflt, sw.deflt)
			}
		}
		for _, sw := range []struct {
			name string
			item statusItem
		}{{"audit", stAudit}, {"copy", stCopy}, {"damaged", stDamaged}} {
			if l.opt.has(sw.item) {
				l.statusSwitch(sw.name, l.r.explicit.has(sw.item), false, false)
			}
		}
		if l.opt.has(stSynch) {
			if !l.dir {
				l.statusSwitch("synchronized", l.r.explicit.has(stSynch), false, false)
			} else if !l.r.all {
				l.s.comErr("status", "", "Directories do not support the synch switch.  "+l.mx+".")
			}
		}
	}
	for _, sw := range l.r.switches {
		if l.mbx {
			if sw == "safety" {
				l.statusSwitch("safety", true, false, false)
			} else {
				l.s.comErr("status", "", "The "+sw+" switch is not supported by mailboxes.")
			}
			continue
		}
		l.s.comErr("status", "", "Standard objects do not support the "+sw+" switch.")
	}
	if l.opt.has(stEntryBound) && l.r.explicit.has(stEntryBound) {
		if l.dir || l.link {
			l.s.comErr("status", "", "The entry is not a gate.  "+l.mx)
		} else {
			l.s.comErr("status", "", "The entry is not a gate.")
		}
	}
	return true
}

// statusMode is the caller's access to an entry as status prints it:
// "rew" letters for a segment, "sma" for a directory, the extended modes
// of a mailbox, or "null".
func (s *session) statusMode(n vfs.Node, root, mbx bool) string {
	if root {
		return "s"
	}
	if mbx {
		if n.Owner == s.person {
			return "adrosw"
		}
		return "aow"
	}
	m := strings.ReplaceAll(s.listMode(n), " ", "")
	if m == "" {
		return "null"
	}
	return m
}

// mailboxACL is the initial ACL mseg_ gives a mailbox
// (mseg_access_mode_values.incl.pl1).
func mailboxACL(owner string) []aclEntry {
	return []aclEntry{{"adrosw", owner + ".*.*"}, {"aow", "*.SysDaemon.*"}, {"aow", "*.*.*"}}
}

// isMailbox reports whether the VFS path names a mailbox.
func isMailbox(vp string, n vfs.Node) bool {
	return !n.Mode.IsDir() && !isLink(n) && strings.HasSuffix(path.Base(vp), ".mbx")
}
