package webapp

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Magic headers for synthesized binaries, which read as the header followed
// by zeros so they cost no memory.
var (
	MagicELF = []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}
	MagicPE  = []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
	MagicJar = []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x08, 0x08, 0x08, 0x00}
)

// Account is a service account.
type Account struct {
	Name  string
	Group string // defaults to Name
	GECOS string
	Home  string
	Shell string // login shell, such as /usr/sbin/nologin
	UID   int
	GID   int
}

// AddAccount merges acct into the persona's /etc/passwd and /etc/group,
// copying the password-field style of the existing entries, and into the
// shadow database the persona keeps (/etc/shadow, BSD /etc/master.passwd, or
// AIX /etc/security/passwd). Existing users and groups are left alone, as
// are personas without a regular /etc/passwd, and root.
func AddAccount(nodes map[string]*vfs.Node, acct Account, mtime time.Time) {
	passwd, ok := nodes["/etc/passwd"]
	if !ok || !passwd.Mode.IsRegular() || acct.Name == "root" {
		return
	}
	if acct.Group == "" {
		acct.Group = acct.Name
	}
	text := env.ReadNodeText(passwd)
	if !hasEntry(text, acct.Name) {
		entry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", acct.Name, secondField(text, "x"), acct.UID, acct.GID, acct.GECOS, acct.Home, acct.Shell)
		text = env.MergeColonEntries(text, "", []string{entry})
		Replace(nodes, "/etc/passwd", text, mtime)
		if sh, ok := nodes["/etc/shadow"]; ok {
			Replace(nodes, "/etc/shadow", env.EnsureShadowSync(env.ReadNodeText(sh), text, nil, "*"), mtime)
		}
		if mp, ok := nodes["/etc/master.passwd"]; ok {
			Replace(nodes, "/etc/master.passwd", env.EnsureMasterPasswdSync(env.ReadNodeText(mp), text, nil), mtime)
		}
		if sp, ok := nodes["/etc/security/passwd"]; ok {
			if spText := env.ReadNodeText(sp); !strings.Contains("\n"+spText, "\n"+acct.Name+":\n") {
				Replace(nodes, "/etc/security/passwd", strings.TrimRight(spText, "\n")+"\n\n"+acct.Name+":\n\tpassword = *\n", mtime)
			}
		}
	}
	if g, ok := nodes["/etc/group"]; ok {
		if gText := env.ReadNodeText(g); !hasEntry(gText, acct.Group) {
			Replace(nodes, "/etc/group", env.MergeColonEntries(gText, "", []string{
				fmt.Sprintf("%s:%s:%d:", acct.Group, secondField(gText, "x"), acct.GID),
			}), mtime)
		}
	}
}

// hasEntry reports whether a colon-separated database has an entry for name.
func hasEntry(db, name string) bool {
	return strings.HasPrefix(db, name+":") || strings.Contains(db, "\n"+name+":")
}

// secondField returns the password field of the first entry in a
// colon-separated database, or dflt if there is none.
func secondField(db, dflt string) string {
	line, _, _ := strings.Cut(db, "\n")
	if f := strings.Split(line, ":"); len(f) >= 3 {
		return f[1]
	}
	return dflt
}

// RootGroup returns the group owning /etc, the persona's name for root's
// group (root, wheel, sys, system).
func RootGroup(nodes map[string]*vfs.Node) string {
	if n, ok := nodes["/etc"]; ok && n.Group != "" {
		return n.Group
	}
	return "root"
}

// Replace sets the content of the existing node at p.
func Replace(nodes map[string]*vfs.Node, p, content string, mtime time.Time) {
	n := *nodes[p]
	n.Data, n.Size, n.Source, n.MTime = []byte(content), int64(len(content)), nil, mtime
	nodes[p] = &n
}

// Files adds nodes to a persona's base tree, creating missing parent
// directories owned by Owner and Group, and stamping everything with MTime.
type Files struct {
	Nodes map[string]*vfs.Node
	MTime time.Time
	Owner string
	Group string
}

// OwnTree returns a tree holding only what seed installs, for an
// application answering on a persona that was never seeded with it, such
// as a fallback answering probes on any host. The Linux procfs nodes allow
// applications that model their own process to add /proc/PID.
func OwnTree(seed func(nodes map[string]*vfs.Node)) *Files {
	dir := func(mode fs.FileMode) *vfs.Node {
		return &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", Size: 512}
	}
	f := &Files{Nodes: map[string]*vfs.Node{
		"/": dir(0o755), "/proc": dir(0o555), "/proc/1": dir(0o555), "/proc/self": dir(0o555),
		"/proc/self/environ": {Mode: 0o400, Owner: "root", Group: "root"},
	}}
	seed(f.Nodes)
	return f
}

// Within reports whether p is one of roots or lies beneath one.
func Within(p string, roots ...string) bool {
	for _, root := range roots {
		if root != "" && (p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")) {
			return true
		}
	}
	return false
}

// Text returns the content of the regular file at p, if the tree holds
// all of it: a synthetic file holds only its header.
func (f *Files) Text(p string) (string, bool) {
	n, ok := f.Nodes[p]
	if !ok || !n.Mode.IsRegular() || int64(len(n.Data)) < n.Size {
		return "", false
	}
	return string(n.Data), true
}

// Exists reports whether p is in the tree.
func (f *Files) Exists(p string) bool {
	_, ok := f.Nodes[p]
	return ok
}

// parents creates p's missing parent directories and bumps the immediate
// existing ancestor directory's MTime if f.MTime is newer. It reports false,
// adding nothing, if p would sit under a symlink or file, leaving the
// persona's layout alone.
func (f *Files) parents(p string) bool {
	var missing []string
	var ancestor string
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		n, ok := f.Nodes[d]
		if ok {
			if !n.Mode.IsDir() {
				return false
			}
			ancestor = d
			break
		}
		missing = append(missing, d)
	}
	for _, d := range missing {
		f.Nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: f.Owner, Group: f.Group, MTime: f.MTime, Size: 512}
	}
	if ancestor != "" && !f.MTime.IsZero() {
		if n := f.Nodes[ancestor]; n != nil && f.MTime.After(n.MTime) {
			cp := *n
			cp.MTime = f.MTime
			f.Nodes[ancestor] = &cp
		}
	}
	return true
}

// Resolve returns p with the symbolic links among its existing components
// followed, as the kernel would, so that writes land in the real directory:
// in a distribution's root filesystem /var/run links to ../run, and Files
// will not write beneath a link. Missing components are kept as given.
func (f *Files) Resolve(p string) string {
	p = path.Clean("/" + p)
restart:
	for range 40 { // the kernel's MAXSYMLINKS
		cur := "/"
		names := strings.Split(strings.TrimPrefix(p, "/"), "/")
		for i, name := range names {
			next := path.Join(cur, name)
			n, ok := f.Nodes[next]
			switch {
			case !ok:
				return path.Join(next, path.Join(names[i+1:]...))
			case n.Mode&fs.ModeSymlink != 0:
				p = path.Join(n.Target, path.Join(names[i+1:]...))
				if !path.IsAbs(n.Target) {
					p = path.Join(cur, p)
				}
				continue restart
			default:
				cur = next
			}
		}
		return cur
	}
	return p
}

// Dir adds a directory.
func (f *Files) Dir(p, owner, group string, mode fs.FileMode) {
	if p == "" || !f.parents(p) {
		return
	}
	f.Nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: f.MTime, Size: 512}
}

// File adds a regular file.
func (f *Files) File(p, owner, group string, mode fs.FileMode, content string) {
	if p == "" || !f.parents(p) {
		return
	}
	f.Nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: f.MTime, Data: []byte(content), Size: int64(len(content))}
}

// ProcEnviron installs a process's initial environment. Linux reports zero
// size for the procfs file independently of the bytes returned on read.
func (f *Files) ProcEnviron(dir, owner, group string, entries []string) {
	file := path.Join(dir, "environ")
	if !f.parents(file) {
		return
	}
	f.Nodes[file] = &vfs.Node{
		Mode: 0o400, Owner: owner, Group: group, MTime: f.MTime,
		Data: []byte(strings.Join(entries, "\x00") + "\x00"),
	}
}

// Append adds content to the end of the file at p, creating it if missing,
// unless it already holds content.
func (f *Files) Append(p, content string) {
	n, ok := f.Nodes[p]
	if !ok {
		f.File(p, f.Owner, f.Group, 0o644, content)
		return
	}
	text := env.ReadNodeText(n)
	if strings.Contains(text, content) {
		return
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	Replace(f.Nodes, p, text+content, f.MTime)
}

// InsertBefore adds line to the file at p ahead of the last occurrence of
// marker (such as a closing "$ EXIT"), unless the file already holds line.
func (f *Files) InsertBefore(p, marker, line string) {
	n, ok := f.Nodes[p]
	if !ok {
		return
	}
	text := env.ReadNodeText(n)
	if i := strings.LastIndex(text, marker); i >= 0 && !strings.Contains(text, line) {
		Replace(f.Nodes, p, text[:i]+line+text[i:], f.MTime)
	}
}

// Link adds a symbolic link.
func (f *Files) Link(p, target string) {
	if !f.parents(p) {
		return
	}
	f.Nodes[p] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: f.Owner, Group: f.Group, MTime: f.MTime, Target: target, Size: int64(len(target))}
}

// Synthetic adds a file of size bytes that reads as header followed by
// zeros, for large binaries such as executables and jars.
func (f *Files) Synthetic(p, owner, group string, mode fs.FileMode, header []byte, size int64) {
	if !f.parents(p) {
		return
	}
	f.Nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: f.MTime, Source: Padded(header), Size: size}
}

// Padded reads as its bytes followed by zeros: the Source of a file whose
// header is all that any command reads.
type Padded []byte

// ReadAt implements io.ReaderAt.
func (h Padded) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	n := 0
	if off < int64(len(h)) {
		n = copy(p, h[off:])
	}
	clear(p[n:])
	return len(p), nil
}
