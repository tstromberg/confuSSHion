package zos

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// access is a RACF access level for a data set profile.
type access int

const (
	accNone access = iota
	accRead
	accUpdate
	accAlter
)

func (a access) String() string {
	return [...]string{"NONE", "READ", "UPDATE", "ALTER"}[a]
}

// dataset is a cataloged MVS data set. Sequential data sets hold data;
// partitioned ones hold members. Only text is kept: z/OS UNIX converts
// EBCDIC to ASCII on the way to an SSH session.
type dataset struct {
	created time.Time
	members map[string]string
	permit  map[string]access // RACF user or group -> access
	name    string
	kind    string // NONVSAM, CLUSTER, GDG
	dsorg   string // PS, PO, VS
	recfm   string
	vol     string
	cat     string
	data    string
	profile string // the covering generic profile, as ICH408I names it
	lrecl   int
	blksize int
	uacc    access
	binary  bool // load library: members are program objects
}

// Errors from data set access, mapped to C runtime messages by callers.
var (
	errNotCataloged = errors.New("not cataloged")
	errNoMember     = errors.New("member not found")
	errNotAuth      = errors.New("not authorized")
	errNeedMember   = errors.New("member required")
	errNotPDS       = errors.New("not partitioned")
	errBadName      = errors.New("invalid data set name")
	errVSAM         = errors.New("vsam")
)

// Per-session data set changes live in the overlay's metadata, outside the
// z/OS UNIX file tree, as the MVS catalog does.
const (
	metaDS      = "zos.ds:"     // + DSN or DSN(MEMBER) -> content, or tombstone
	metaNewDS   = "zos.newds"   // newline list of "DSN DSORG RECFM LRECL BLKSIZE"
	metaNewMem  = "zos.newmem:" // + DSN -> newline list of member names
	metaJobs    = "zos.jobs"    // newline list of "JOBID JOBNAME OWNER"
	metaJobSeq  = "zos.jobseq"
	tombstone   = "\x00deleted"
	maxDSBytes  = 1 << 20
	maxNewNames = 200
)

// dsname is a parsed data set reference such as //'SYS1.PARMLIB(IEASYS00)'.
type dsname struct {
	name   string
	member string
}

func (d dsname) String() string {
	if d.member != "" {
		return d.name + "(" + d.member + ")"
	}
	return d.name
}

// isDSArg reports whether a shell operand names an MVS data set.
func isDSArg(arg string) bool { return strings.HasPrefix(arg, "//") }

// parseDS parses an MVS data set reference as the z/OS shell utilities do:
// after the leading //, a name in single quotes is fully qualified, and an
// unquoted name is prefixed with the user's TSO prefix (the user ID).
func parseDS(ref, user string) (dsname, error) {
	s := strings.TrimPrefix(ref, "//")
	if strings.HasPrefix(s, "'") {
		if !strings.HasSuffix(s, "'") || len(s) < 3 {
			return dsname{}, errBadName
		}
		s = s[1 : len(s)-1]
	} else if user != "" {
		s = user + "." + s
	}
	return parseTSOName(strings.ToUpper(s))
}

// parseTSOName parses NAME or NAME(MEMBER), already fully qualified.
func parseTSOName(s string) (dsname, error) {
	var d dsname
	if i := strings.IndexByte(s, '('); i >= 0 {
		if !strings.HasSuffix(s, ")") {
			return d, errBadName
		}
		d.member = s[i+1 : len(s)-1]
		s = s[:i]
		if !validQualifier(d.member) {
			// GDG relative generations such as (0) or (-1) are not members.
			if _, err := strconv.Atoi(d.member); err != nil {
				return d, errBadName
			}
		}
	}
	if s == "" || len(s) > 44 {
		return d, errBadName
	}
	for q := range strings.SplitSeq(s, ".") {
		if !validQualifier(q) {
			return d, errBadName
		}
	}
	d.name = s
	return d, nil
}

// validQualifier reports whether q is a valid qualifier or member name:
// one to eight characters, starting with a letter or national character.
func validQualifier(q string) bool {
	if q == "" || len(q) > 8 {
		return false
	}
	for i, c := range q {
		switch {
		case c >= 'A' && c <= 'Z', c == '#', c == '@', c == '$':
		case i > 0 && (c >= '0' && c <= '9' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// tsoQuote resolves a TSO data set operand: quoted names are fully
// qualified, others get the user's prefix.
func tsoQuote(op, user string) (dsname, error) {
	op = strings.TrimSpace(op)
	if strings.HasPrefix(op, "'") {
		return parseTSOName(strings.ToUpper(strings.Trim(op, "'")))
	}
	return parseTSOName(strings.ToUpper(user + "." + op))
}

// dsView reads the catalog as one session sees it.
type dsView struct {
	e    *Env
	fsys *vfs.FS
	user string
}

func (e *Env) view(fsys *vfs.FS) dsView {
	return dsView{e: e, fsys: fsys, user: mvsUser(fsys)}
}

// lookup returns the data set called name, or nil.
func (v dsView) lookup(name string) *dataset {
	if val, ok := v.fsys.Meta(metaDS + name); ok && val == tombstone {
		return nil
	}
	if ds, ok := v.e.catalog[name]; ok {
		return ds
	}
	for _, line := range v.newLines() {
		f := strings.Fields(line)
		if len(f) == 5 && f[0] == name {
			lrecl, _ := strconv.Atoi(f[3])   //nolint:errcheck // written by us
			blksize, _ := strconv.Atoi(f[4]) //nolint:errcheck // written by us
			return &dataset{
				name: name, kind: "NONVSAM", dsorg: f[1], recfm: f[2], lrecl: lrecl, blksize: blksize,
				vol: "USR" + strconv.Itoa(1+len(name)%4) + "0" + strconv.Itoa(len(name)%9), cat: userCat,
				created: time.Now().UTC(), profile: hlq(name) + ".**", members: map[string]string{},
			}
		}
	}
	return nil
}

func (v dsView) newLines() []string {
	val, _ := v.fsys.Meta(metaNewDS)
	return strings.FieldsFunc(val, func(r rune) bool { return r == '\n' })
}

// names returns every cataloged data set name, sorted.
func (v dsView) names() []string {
	var out []string
	for n := range v.e.catalog {
		if v.lookup(n) != nil {
			out = append(out, n)
		}
	}
	for _, line := range v.newLines() {
		n, _, _ := strings.Cut(line, " ")
		if v.lookup(n) != nil && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// level returns the data sets whose names begin with the qualifiers of
// level, as LISTCAT LEVEL() selects them.
func (v dsView) level(level string) []string {
	var out []string
	for _, n := range v.names() {
		if n == level || strings.HasPrefix(n, level+".") {
			out = append(out, n)
		}
	}
	return out
}

// members returns the member names of a partitioned data set.
func (v dsView) members(ds *dataset) []string {
	var out []string
	for m := range ds.members {
		if val, ok := v.fsys.Meta(metaDS + ds.name + "(" + m + ")"); !ok || val != tombstone {
			out = append(out, m)
		}
	}
	added, _ := v.fsys.Meta(metaNewMem + ds.name)
	for m := range strings.FieldsSeq(added) {
		if val, ok := v.fsys.Meta(metaDS + ds.name + "(" + m + ")"); ok && val != tombstone && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	slices.Sort(out)
	return out
}

// accessOf returns the RACF access the session user has to ds.
func (v dsView) accessOf(ds *dataset) access {
	if hlq(ds.name) == v.user {
		return accAlter
	}
	u := v.e.racfLookup(v.user)
	best := ds.uacc
	for _, id := range append([]string{u.name, u.group}, u.groups...) {
		if a, ok := ds.permit[id]; ok && a > best {
			best = a
		}
	}
	return best
}

// read returns the content of a sequential data set or a member.
func (v dsView) read(d dsname) (string, *dataset, error) {
	ds := v.lookup(d.name)
	if ds == nil {
		return "", nil, errNotCataloged
	}
	if v.accessOf(ds) < accRead {
		return "", ds, errNotAuth
	}
	switch ds.dsorg {
	case "VS":
		return "", ds, errVSAM
	case "PO":
		if d.member == "" {
			return "", ds, errNeedMember
		}
		if val, ok := v.fsys.Meta(metaDS + d.String()); ok {
			if val == tombstone {
				return "", ds, errNoMember
			}
			return val, ds, nil
		}
		body, ok := ds.members[d.member]
		if !ok {
			return "", ds, errNoMember
		}
		if ds.binary {
			return programObject(d.member), ds, nil
		}
		return body, ds, nil
	default:
		if d.member != "" {
			return "", ds, errNotPDS
		}
		if val, ok := v.fsys.Meta(metaDS + d.name); ok {
			return val, ds, nil
		}
		return ds.data, ds, nil
	}
}

// write stores data in a member or sequential data set, allocating a new
// sequential data set (or, given a member, a new PDS) when none exists,
// as cp does.
func (v dsView) write(d dsname, data string) (*dataset, error) {
	if len(data) > maxDSBytes {
		data = data[:maxDSBytes]
	}
	ds := v.lookup(d.name)
	if ds == nil {
		// Systems programmers may allocate under any high-level qualifier.
		if hlq(d.name) != v.user && v.e.racfLookup(v.user).group != "SYSPROG" {
			return nil, errNotAuth
		}
		dsorg, recfm, lrecl, blksize := "PS", "VB", 1028, 27998
		if d.member != "" {
			dsorg, recfm, lrecl, blksize = "PO", "FB", 80, 27920
		}
		lines := v.newLines()
		if len(lines) >= maxNewNames {
			return nil, errNotAuth
		}
		entry := strings.Join([]string{d.name, dsorg, recfm, strconv.Itoa(lrecl), strconv.Itoa(blksize)}, " ")
		val, _ := v.fsys.Meta(metaNewDS)
		v.fsys.SetMeta(metaNewDS, val+entry+"\n")
		v.fsys.SetMeta(metaDS+d.name, "")
		ds = v.lookup(d.name)
	}
	if v.accessOf(ds) < accUpdate {
		return ds, errNotAuth
	}
	switch ds.dsorg {
	case "VS":
		return ds, errVSAM
	case "PO":
		if d.member == "" {
			return ds, errNeedMember
		}
		if _, base := ds.members[d.member]; !base {
			added, _ := v.fsys.Meta(metaNewMem + d.name)
			if !slices.Contains(strings.Fields(added), d.member) {
				v.fsys.SetMeta(metaNewMem+d.name, added+d.member+"\n")
			}
		}
		v.fsys.SetMeta(metaDS+d.String(), data)
	default:
		if d.member != "" {
			return ds, errNotPDS
		}
		v.fsys.SetMeta(metaDS+d.name, data)
	}
	return ds, nil
}

// remove deletes a data set or member.
func (v dsView) remove(d dsname) error {
	ds := v.lookup(d.name)
	if ds == nil {
		return errNotCataloged
	}
	if v.accessOf(ds) < accAlter && (d.member == "" || v.accessOf(ds) < accUpdate) {
		return errNotAuth
	}
	if d.member != "" {
		if !slices.Contains(v.members(ds), d.member) {
			return errNoMember
		}
		v.fsys.SetMeta(metaDS+d.String(), tombstone)
		return nil
	}
	v.fsys.SetMeta(metaDS+d.name, tombstone)
	return nil
}

// hlq returns the high-level qualifier of a data set name.
func hlq(name string) string {
	q, _, _ := strings.Cut(name, ".")
	return q
}

// programObject is what a member of a load library reads as: a z/OS
// program object header followed by binary text.
func programObject(member string) string {
	head := "\x03\x00\x00\x00IEWPLMH \x00\x00\x00\x01" + member
	return head + strings.Repeat("\x00", 512-len(head))
}

// cRuntimeMessage maps a data set error to the C runtime message z/OS UNIX
// utilities print for it.
func cRuntimeMessage(err error) string {
	switch {
	case errors.Is(err, errNotAuth):
		return "EDC5111I Permission denied."
	case errors.Is(err, errNoMember), errors.Is(err, errNotCataloged):
		return "EDC5049I The specified file name could not be located."
	case errors.Is(err, errBadName), errors.Is(err, errNotPDS):
		return "EDC5047I An Invalid file name was specified as a function parameter."
	case errors.Is(err, errNeedMember):
		return "EDC5123I Is a directory."
	default:
		return "EDC5061I An error occurred when attempting to define a file to the system."
	}
}
