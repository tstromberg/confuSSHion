package multics

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Messages from error_table_ (MR12.8 error_table_.alm) that commands print
// through com_err_.
const (
	errNoEntry      = "Entry not found."
	errNoDir        = "Some directory in path specified does not exist."
	errNotDir       = "Entry is not a directory."
	errBadPath      = "Bad syntax in pathname."
	errEntLong      = "Entry name too long."
	errMode         = "Incorrect access on entry."
	errIncAccess    = "Incorrect access to directory containing entry."
	errNoAppend     = "Append permission missing."
	errNameDup      = "Name duplication."
	errSegNameDup   = "Name already on entry."
	errOldName      = "Name not found."
	errNoName       = "The operation would leave no names on entry."
	errDirSeg       = "This operation is not allowed for a directory."
	errNonDirSeg    = "This operation is not allowed for a segment."
	errFullDir      = "There was an attempt to delete a non-empty directory."
	errBadOpt       = "Specified control argument is not accepted."
	errNoArg        = "Expected argument missing."
	errBadArg       = "Invalid argument."
	errInconsistent = "Inconsistent combination of control arguments."
	errWrongArgs    = "Wrong number of arguments supplied."
	errNoMatch      = "Use of star convention resulted in no match."
	errNoStars      = "Star convention is not allowed."
	errBadACLMode   = "Bad mode specification for ACL."
	errBadAccName   = "The access name specified has an illegal syntax."
	errUserNotACL   = "User-name not on access control list for branch."
	errBadOp        = "Invalid I/O operation."
	errZeroLength   = "Zero length segment."
	errLink         = "This operation is not allowed for a link entry."
)

// nameSlash stands in, inside the VFS, for "/" in Multics entrynames: "/"
// is an ordinary character on Multics, so "cd /tmp" creates a directory
// named "/tmp".
const nameSlash = "∕"

// guestProject is the project unregistered Persons are placed on.
const guestProject = "Guest"

type account struct {
	person, project, gecos string
	uid                    int
}

// accounts are the registered Persons and their default projects.
var accounts = []account{
	{"Repair", "SysAdmin", "System repair and maintenance", 100},
	{"Hollis", "SysAdmin", "Dana Hollis, site administrator", 101},
	{"Pellegrini", "CompSci", "Marco Pellegrini, PL/I course instructor", 210},
	{"Okafor", "CompSci", "Adaeze Okafor, student", 211},
	{"Lindqvist", "Multics", "Erik Lindqvist, simulator hobbyist", 220},
	{"Brandt", "Multics", "Jo Brandt, hobbyist", 221},
	{"Varga", "History", "Ilona Varga, computing historian", 230},
	{"Guest", "Guest", "Anonymous guest account", 300},
}

// projectGID gives each project a stable group number.
func projectGID(project string) int {
	switch project {
	case "SysAdmin":
		return 10
	case "SysDaemon":
		return 11
	case "CompSci":
		return 20
	case "Multics":
		return 22
	case "History":
		return 23
	default:
		return 30
	}
}

// homeOf returns the VFS path of a Person's home directory on a project.
func homeOf(person, project string) string {
	return "/user_dir_dir/" + encodeName(project) + "/" + encodeName(person)
}

func encodeName(n string) string { return strings.ReplaceAll(n, "/", nameSlash) }
func decodeName(n string) string { return strings.ReplaceAll(n, nameSlash, "/") }

// validEntryname reports whether n can name a Multics entry: 1 to 32
// characters, none of them ">" or "<", and no control characters.
func validEntryname(n string) bool {
	if n == "" || len(n) > 32 {
		return false
	}
	for _, r := range n {
		if r < ' ' || r == '>' || r == '<' || r == 0x7f {
			return false
		}
	}
	return true
}

// toMultics converts a VFS path to a Multics absolute pathname.
func toMultics(p string) string {
	p = path.Clean("/" + p)
	if p == "/" {
		return ">"
	}
	return ">" + decodeName(strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", ">"))
}

// toVFS converts a Multics absolute pathname to a VFS path.
func toVFS(mx string) string {
	if mx == ">" || mx == "" {
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(mx, ">"), ">")
	for i, p := range parts {
		parts[i] = encodeName(p)
	}
	return "/" + strings.Join(parts, "/")
}

// absolutePath expands a relative or absolute Multics pathname against the
// working directory, as expand_pathname_ does. The result is the absolute
// pathname as the user wrote it, without resolving additional names.
func absolutePath(wdir, p string) (mx, msg string) {
	if p == "" {
		return "", errBadPath
	}
	if p == ">" {
		return ">", ""
	}
	base := wdir
	rest := p
	if strings.HasPrefix(p, ">") {
		base, rest = ">", p[1:]
	} else {
		for strings.HasPrefix(rest, "<") {
			if base == ">" {
				return "", errBadPath
			}
			base = base[:strings.LastIndexByte(base, '>')]
			if base == "" {
				base = ">"
			}
			rest = rest[1:]
		}
	}
	if rest == "" {
		return base, ""
	}
	for c := range strings.SplitSeq(rest, ">") {
		if c == "" || strings.Contains(c, "<") {
			return "", errBadPath
		}
		if len(c) > 32 {
			return "", errEntLong
		}
	}
	if base == ">" {
		return ">" + rest, ""
	}
	return base + ">" + rest, ""
}

// splitPath returns the directory and entryname of an absolute pathname.
func splitPath(mx string) (dir, entry string) {
	i := strings.LastIndexByte(mx, '>')
	if i <= 0 {
		return ">", mx[i+1:]
	}
	return mx[:i], mx[i+1:]
}

// joinPath appends an entryname to a directory pathname.
func joinPath(dir, entry string) string {
	if dir == ">" {
		return ">" + entry
	}
	return dir + ">" + entry
}

// missingReason explains why the entry at an absolute pathname cannot be
// found: either it is not in its directory, or the directory is not there.
func missingReason(fsys *vfs.FS, mx string) string {
	dir, _ := splitPath(mx)
	n, err := fsys.Stat(toVFS(dir))
	switch {
	case errors.Is(err, vfs.ErrPerm):
		return errIncAccess
	case err != nil:
		return errNoDir
	case !n.Mode.IsDir():
		return errNoDir
	default:
		return errNoEntry
	}
}

// statusReason maps a VFS error to the error_table_ message a Multics
// command would print for it.
func statusReason(fsys *vfs.FS, mx string, err error) string {
	switch {
	case errors.Is(err, vfs.ErrPerm):
		return errIncAccess
	case errors.Is(err, vfs.ErrNotDir):
		return errNoDir
	case errors.Is(err, vfs.ErrNotEmpty):
		return errFullDir
	case errors.Is(err, vfs.ErrExist):
		return errNameDup
	case errors.Is(err, vfs.ErrNoSpace):
		return "Record quota overflow."
	default:
		return missingReason(fsys, mx)
	}
}

// isAddName reports whether a VFS symbolic link n is an additional name of
// a sibling entry rather than a Multics link.
func isAddName(n vfs.Node) bool {
	return n.Mode&fs.ModeSymlink != 0 && !strings.Contains(n.Target, "/")
}

// entryNames returns the names of a directory's entries grouped by entry:
// the primary name first, then its additional names.
func entryNames(fsys *vfs.FS, dir string) (primaries []string, extra map[string][]string) {
	names, _ := fsys.ReadDir(dir) //nolint:errcheck // an unreadable directory lists as empty
	extra = make(map[string][]string)
	for _, n := range names {
		node, err := fsys.Lstat(path.Join(dir, n))
		if err != nil {
			continue
		}
		if isAddName(node) {
			extra[node.Target] = append(extra[node.Target], decodeName(n))
			continue
		}
		primaries = append(primaries, n)
	}
	return primaries, extra
}

// starMatch reports whether name matches a Multics starname, in which "*"
// matches any characters within one component and "**" any characters
// across components, and "?" matches one character.
func starMatch(star, name string) bool {
	sc := strings.Split(star, ".")
	nc := strings.Split(name, ".")
	var match func(i, j int) bool
	match = func(i, j int) bool {
		if i == len(sc) {
			return j == len(nc)
		}
		if sc[i] == "**" {
			for k := j; k <= len(nc); k++ {
				if match(i+1, k) {
					return true
				}
			}
			return false
		}
		if j == len(nc) || !componentMatch(sc[i], nc[j]) {
			return false
		}
		return match(i+1, j+1)
	}
	return match(0, 0)
}

func componentMatch(pat, s string) bool {
	ok, err := path.Match(strings.ReplaceAll(pat, "[", "\\["), s)
	return err == nil && ok
}

func isStarName(n string) bool { return strings.ContainsAny(n, "*?") }

// aclEntry is one access control list term.
type aclEntry struct {
	mode, name string
}

// aclMetaKey names the overlay metadata holding an entry's explicit ACL.
func aclMetaKey(p string) string { return "acl:" + p }

// acl returns an entry's access control list: set_acl's record if there is
// one, otherwise the initial ACL Multics would have given it.
func acl(fsys *vfs.FS, p string, n vfs.Node) []aclEntry {
	if raw, ok := fsys.Meta(aclMetaKey(p)); ok {
		var out []aclEntry
		for line := range strings.Lines(raw) {
			if m, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
				out = append(out, aclEntry{m, name})
			}
		}
		return out
	}
	if isMailbox(p, n) {
		return mailboxACL(n.Owner)
	}
	dir := n.Mode.IsDir()
	owner := n.Owner
	var out []aclEntry
	if owner != "" && owner != "Initializer" {
		mode := "sma"
		if !dir {
			mode = segMode(n.Mode >> 6)
		}
		out = append(out, aclEntry{mode, owner + "." + n.Group + ".*"})
	}
	if dir {
		out = append(out, aclEntry{"sma", "*.SysDaemon.*"})
		if n.Mode&0o004 != 0 {
			out = append(out, aclEntry{"s", "*.*.*"})
		}
		return out
	}
	out = append(out, aclEntry{"rw", "*.SysDaemon.*"})
	if m := segMode(n.Mode); m != "null" {
		out = append(out, aclEntry{m, "*.*.*"})
	}
	return out
}

// segMode renders the low three permission bits as a segment access mode.
func segMode(m fs.FileMode) string {
	var b strings.Builder
	if m&4 != 0 {
		b.WriteByte('r')
	}
	if m&1 != 0 {
		b.WriteByte('e')
	}
	if m&2 != 0 {
		b.WriteByte('w')
	}
	if b.Len() == 0 {
		return "null"
	}
	return b.String()
}

// setACL records an entry's access control list.
func setACL(fsys *vfs.FS, p string, entries []aclEntry) {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.mode + " " + e.name + "\n")
	}
	fsys.SetMeta(aclMetaKey(p), b.String())
}

// canonicalAccessName completes an access name to Person.Project.tag form.
func canonicalAccessName(n string) (string, bool) {
	parts := strings.Split(n, ".")
	if len(parts) > 3 || slices.Contains(parts, "") && n != "" {
		return "", false
	}
	for len(parts) < 3 {
		parts = append(parts, "*")
	}
	return strings.Join(parts, "."), true
}

// validMode reports whether m is a valid access mode for a segment (rew)
// or a directory (sma); "null" and "n" grant nothing.
func validMode(m string, dir bool) bool {
	if m == "null" || m == "n" {
		return true
	}
	allowed := "rew"
	if dir {
		allowed = "sma"
	}
	for _, c := range m {
		if !strings.ContainsRune(allowed, c) {
			return false
		}
	}
	return m != ""
}
