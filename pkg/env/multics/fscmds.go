package multics

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// cmdFunc is a command: a procedure the command processor calls with the
// arguments of one invocation.
type cmdFunc func(*session, context.Context, []string)

// command returns the command procedure for a name or short name.
//
//nolint:gocyclo,cyclop // one case per command name keeps the table readable
func command(name string) cmdFunc {
	switch name {
	case "list", "ls":
		return (*session).cmdList
	case "print_wdir", "pwd":
		return (*session).cmdPrintWdir
	case "change_wdir", "cwd":
		return (*session).cmdChangeWdir
	case "create_dir", "cd":
		return (*session).cmdCreateDir
	case "create", "cr":
		return (*session).cmdCreate
	case "delete", "dl":
		return (*session).cmdDelete
	case "delete_dir", "dd":
		return (*session).cmdDeleteDir
	case "unlink", "ul":
		return (*session).cmdUnlink
	case "delete_name", "dn":
		return (*session).cmdDeleteName
	case "add_name", "an":
		return (*session).cmdAddName
	case "rename", "rn":
		return (*session).cmdRename
	case "copy", "cp":
		return (*session).cmdCopy
	case "move", "mv":
		return (*session).cmdMove
	case "link", "lk":
		return (*session).cmdLink
	case "print", "pr":
		return (*session).cmdPrint
	case "status", "st":
		return (*session).cmdStatus
	case "list_acl", "la":
		return (*session).cmdListACL
	case "set_acl", "sa":
		return (*session).cmdSetACL
	case "delete_acl", "da":
		return (*session).cmdDeleteACL
	case "get_quota", "gq":
		return (*session).cmdGetQuota
	case "who":
		return (*session).cmdWho
	case "how_many_users", "hmu":
		return (*session).cmdHowManyUsers
	case "help":
		return (*session).cmdHelp
	case "list_help", "lh":
		return (*session).cmdListHelp
	case "logout":
		return (*session).cmdLogout
	case "print_motd", "pmotd":
		return (*session).cmdPrintMotd
	case "list_ref_names", "lrn":
		return (*session).cmdListRefNames
	case "resource_usage", "ru":
		return (*session).cmdResourceUsage
	case "set_search_rules", "ssr", "add_search_rules", "asr":
		return (*session).cmdSetSearchRules
	case "print_search_rules", "psr":
		return (*session).cmdPrintSearchRules
	case "enter_abs_request", "ear":
		return (*session).cmdEnterAbsRequest
	case "list_abs_requests", "lar":
		return (*session).cmdListAbsRequests
	case "cancel_abs_request", "car":
		return (*session).cmdCancelAbsRequest
	case "exec_com", "ec":
		return (*session).cmdExecCom
	case "mail", "ml":
		return (*session).cmdMail
	case "read_mail", "rdm", "print_mail", "prm":
		return (*session).cmdReadMail
	case "send_mail", "sdm":
		return (*session).cmdSendMail
	case "send_message", "sm":
		return (*session).cmdSendMessage
	case "accept_messages", "am", "defer_messages", "dm":
		return (*session).cmdAcceptMessages
	case "print_messages", "pm":
		return (*session).cmdPrintMessages
	case "qedx", "qx":
		return (*session).cmdQedx
	case "emacs":
		return (*session).cmdEmacs
	case "pl1", "v2pl1":
		return (*session).cmdPL1
	case "io_call", "io":
		return (*session).cmdIOCall
	case "ioa_":
		return (*session).cmdIOA
	case "set_tty", "stty":
		return (*session).cmdSetTTY
	case "forum", "fm":
		return (*session).cmdForum
	}
	return nil
}

// resolve expands a pathname argument, printing the error if it is bad.
func (s *session) resolve(caller, arg string) (string, bool) {
	mx, msg := absolutePath(s.wdir, arg)
	if msg != "" {
		s.comErr(caller, msg, arg)
		return "", false
	}
	return mx, true
}

// badOpt reports an unrecognized control argument.
func (s *session) badOpt(caller, arg string) {
	s.comErr(caller, errBadOpt, arg)
	s.abort = true
}

// usage prints a usage message.
func (s *session) usage(caller, syntax string) {
	s.comErr(caller, "", "Usage:  "+syntax)
}

// listEntry is one entry of a directory, with all of its names.
type listEntry struct {
	vpath string
	names []string
	node  vfs.Node
}

// readEntries lists a directory's entries.
func (s *session) readEntries(dir string) []*listEntry {
	prims, extra := entryNames(s.fsys, dir)
	var out []*listEntry
	for _, p := range prims {
		vp := path.Join(dir, p)
		n, err := s.fsys.Lstat(vp)
		if err != nil {
			continue
		}
		names := append([]string{decodeName(p)}, extra[p]...)
		out = append(out, &listEntry{names: names, node: n, vpath: vp})
	}
	return out
}

func (le *listEntry) matches(star string) bool {
	return slices.ContainsFunc(le.names, func(n string) bool { return starMatch(star, n) })
}

func isLink(n vfs.Node) bool { return n.Mode&fs.ModeSymlink != 0 }

// records is the length of a segment in 1024-word pages.
func records(n vfs.Node) int {
	if n.Mode.IsDir() || isLink(n) {
		return 0
	}
	return int((n.Size + 4095) / 4096)
}

// listMode is the positional mode string list prints for the user.
func (s *session) listMode(n vfs.Node) string {
	bits := n.Mode
	if n.Owner == s.person || s.fsys.User == "root" {
		bits >>= 6
	}
	b := []byte("   ")
	if n.Mode.IsDir() {
		if bits&4 != 0 {
			b[0] = 's'
		}
		if bits&2 != 0 {
			b[1] = 'm'
			b[2] = 'a'
		}
		return string(b)
	}
	if bits&4 != 0 {
		b[0] = 'r'
	}
	if bits&1 != 0 {
		b[1] = 'e'
	}
	if bits&2 != 0 {
		b[2] = 'w'
	}
	return string(b)
}

// listOpts are the parsed arguments of list.
type listOpts struct {
	dir                         string
	stars                       []string
	segs, dirs, links, all      bool
	primary, total, noHead, bad bool
}

func (s *session) listArgs(args []string) listOpts {
	opt := listOpts{dir: s.wdir}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-all", "-a":
			opt.all = true
		case "-directory", "-dr":
			opt.dirs = true
		case "-segment", "-sm", "-file", "-f":
			opt.segs = true
		case "-link", "-lk":
			opt.links = true
		case "-branch", "-br":
			opt.segs, opt.dirs = true, true
		case "-primary", "-pri":
			opt.primary = true
		case "-total", "-tt":
			opt.total = true
		case "-no_header", "-nhe":
			opt.noHead = true
		case "-brief", "-bf", "-mode", "-md", "-name", "-nm", "-length", "-ln", "-record", "-rec", "-reverse", "-rv":
		case "-pathname", "-pn":
			if i+1 >= len(args) {
				s.comErr("list", errNoArg, "After -pathname.")
				opt.bad = true
				return opt
			}
			i++
			mx, ok := s.resolve("list", args[i])
			if !ok {
				opt.bad = true
				return opt
			}
			opt.dir = mx
		default:
			if strings.HasPrefix(a, "-") {
				s.badOpt("list", a)
				opt.bad = true
				return opt
			}
			mx, ok := s.resolve("list", a)
			if !ok {
				opt.bad = true
				return opt
			}
			if mx == ">" {
				s.comErr("list", "The directory is the ROOT.", ">")
				opt.bad = true
				return opt
			}
			d, e := splitPath(mx)
			opt.dir = d
			opt.stars = append(opt.stars, e)
		}
	}
	return opt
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
	var gotSegs, gotDirs, gotLinks []*listEntry
	matched := make([]bool, len(opt.stars))
	nd, nl := 0, 0
	for _, le := range entries {
		hit := len(opt.stars) == 0
		for k, st := range opt.stars {
			if le.matches(st) {
				matched[k], hit = true, true
			}
		}
		switch {
		case !hit:
		case isLink(le.node):
			nl++
			if opt.links {
				gotLinks = append(gotLinks, le)
			}
		case le.node.Mode.IsDir():
			nd++
			if opt.dirs {
				gotDirs = append(gotDirs, le)
			}
		case opt.segs:
			gotSegs = append(gotSegs, le)
		default:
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
	s.listGroup(opt, gotSegs, fmt.Sprintf("Segments = %d, Lengths = %d.", len(gotSegs), sum), 10, func(le *listEntry) string {
		return fmt.Sprintf("%s %4d  %s", s.listMode(le.node), records(le.node), le.names[0])
	})
	s.listGroup(opt, gotDirs, fmt.Sprintf("Directories = %d.", len(gotDirs)), 5, func(le *listEntry) string {
		return s.listMode(le.node) + "  " + le.names[0]
	})
	s.listGroup(opt, gotLinks, fmt.Sprintf("Links = %d.", len(gotLinks)), 18, func(le *listEntry) string {
		return fmt.Sprintf("%-32s  %s", le.names[0], toMultics(le.node.Target))
	})
	if !opt.total && !opt.noHead {
		wprint(s.out, "\n")
	}
}

// listGroup prints one heading of list output and its entries, with
// additional names indented beneath each primary name.
func (s *session) listGroup(opt listOpts, group []*listEntry, heading string, indent int, row func(*listEntry) string) {
	if len(group) == 0 {
		return
	}
	if !opt.noHead {
		wprintf(s.out, "\n%s\n\n", heading)
	}
	if opt.total {
		return
	}
	for _, le := range group {
		wprintf(s.out, "%s\n", row(le))
		if opt.primary {
			continue
		}
		for _, n := range le.names[1:] {
			wprintf(s.out, "%*s%s\n", indent, "", n)
		}
	}
}

func (s *session) cmdPrintWdir(_ context.Context, args []string) {
	if len(args) > 0 {
		s.usage("print_wdir", "print_wdir")
		return
	}
	s.charge(0.001, 0.006, 0, 1)
	wprintf(s.out, "%s\n", s.wdir)
}

func (s *session) cmdChangeWdir(_ context.Context, args []string) {
	target := s.home
	var given string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-"):
			s.comErr("change_wdir", errBadArg, a)
			s.abort = true
			return
		case given != "":
			s.comErr("change_wdir", "", "Only one PATH is allowed.   "+target+"  "+a)
			return
		default:
			mx, msg := absolutePath(s.wdir, a)
			if msg != "" {
				s.comErr("change_wdir", msg, a)
				return
			}
			target, given = mx, a
		}
	}
	s.charge(0.002, 0.01, 0, 3)
	n, err := s.fsys.Stat(toVFS(target))
	switch {
	case err != nil:
		s.comErr("change_wdir", statusReason(s.fsys, target, err), target)
	case !n.Mode.IsDir():
		s.comErr("change_wdir", errNotDir, target)
	default:
		s.wdir = target
	}
}

// pathArgs collects pathname arguments, rejecting control arguments other
// than those in allowed.
func (s *session) pathArgs(caller string, args []string, allowed ...string) (paths []string, opts map[string]bool, ok bool) {
	opts = make(map[string]bool)
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if !slices.Contains(allowed, a) {
				s.badOpt(caller, a)
				return nil, nil, false
			}
			opts[a] = true
			continue
		}
		paths = append(paths, a)
	}
	return paths, opts, true
}

func (s *session) cmdCreateDir(_ context.Context, args []string) {
	paths, _, ok := s.pathArgs("create_dir", args, "-quota", "-access_class", "-acc")
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("create_dir", "create_dir paths {-control_args}")
		return
	}
	for _, p := range paths {
		mx, ok := s.resolve("create_dir", p)
		if !ok {
			continue
		}
		s.charge(0.01, 0.04, 2, 8)
		if err := s.fsys.Mkdir(toVFS(mx), 0o755); err != nil {
			s.comErr("create_dir", statusReason(s.fsys, mx, err), mx)
			continue
		}
		_ = s.fsys.Chown(toVFS(mx), s.person, s.project) //nolint:errcheck // the creator owns the directory
	}
}

func (s *session) cmdCreate(_ context.Context, args []string) {
	paths, _, ok := s.pathArgs("create", args)
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("create", "create paths")
		return
	}
	for _, p := range paths {
		mx, ok := s.resolve("create", p)
		if !ok {
			continue
		}
		s.charge(0.005, 0.02, 1, 4)
		vp := toVFS(mx)
		if _, err := s.fsys.Lstat(vp); err == nil {
			s.comErr("create", errNameDup, mx)
			continue
		}
		if err := s.fsys.WriteFile(vp, nil, 0o600, false); err != nil {
			s.comErr("create", statusReason(s.fsys, mx, err), mx)
		}
	}
}

// expandStar resolves a possibly starred pathname to the matching entries.
func (s *session) expandStar(caller, arg string) ([]*listEntry, string, bool) {
	mx, ok := s.resolve(caller, arg)
	if !ok {
		return nil, "", false
	}
	dir, entry := splitPath(mx)
	if !isStarName(entry) {
		vp := toVFS(mx)
		n, err := s.fsys.Lstat(vp)
		if err != nil {
			s.comErr(caller, statusReason(s.fsys, mx, err), mx)
			return nil, mx, false
		}
		if isAddName(n) {
			vp = path.Join(path.Dir(vp), n.Target)
			if n, err = s.fsys.Lstat(vp); err != nil {
				s.comErr(caller, errNoEntry, mx)
				return nil, mx, false
			}
		}
		_, extra := entryNames(s.fsys, path.Dir(vp))
		names := append([]string{decodeName(path.Base(vp))}, extra[path.Base(vp)]...)
		return []*listEntry{{names: names, node: n, vpath: vp}}, mx, true
	}
	var out []*listEntry
	for _, le := range s.readEntries(toVFS(dir)) {
		if le.matches(entry) {
			out = append(out, le)
		}
	}
	if len(out) == 0 {
		s.comErr(caller, errNoMatch, mx)
		return nil, mx, false
	}
	return out, mx, true
}

// removeEntry deletes an entry and its additional names.
func (s *session) removeEntry(le *listEntry) error {
	dir := path.Dir(le.vpath)
	for _, n := range le.names[1:] {
		_ = s.fsys.Remove(path.Join(dir, encodeName(n))) //nolint:errcheck // names go with the entry
	}
	return s.fsys.Remove(le.vpath)
}

func (s *session) cmdDelete(_ context.Context, args []string) {
	paths, _, ok := s.pathArgs("delete", args, "-force", "-fc", "-brief", "-bf", "-long", "-lg", "-query", "-qy")
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("delete", "delete paths {-control_args}")
		return
	}
	for _, p := range paths {
		ents, _, ok := s.expandStar("delete", p)
		if !ok {
			continue
		}
		for _, le := range ents {
			mx := toMultics(le.vpath)
			s.charge(0.01, 0.03, 1, 5)
			switch {
			case le.node.Mode.IsDir():
				s.comErr("delete", errDirSeg, mx)
			case isLink(le.node):
				s.comErr("delete", errLink, mx)
			default:
				if err := s.removeEntry(le); err != nil {
					s.comErr("delete", statusReason(s.fsys, mx, err), mx)
				}
			}
		}
	}
}

// removeTree deletes a directory and everything beneath it.
func (s *session) removeTree(vp string) error {
	names, err := s.fsys.ReadDir(vp)
	if err != nil {
		return err
	}
	for _, n := range names {
		child := path.Join(vp, n)
		node, err := s.fsys.Lstat(child)
		if err != nil {
			continue
		}
		if node.Mode.IsDir() {
			if err := s.removeTree(child); err != nil {
				return err
			}
			continue
		}
		if err := s.fsys.Remove(child); err != nil {
			return err
		}
	}
	return s.fsys.Remove(vp)
}

func (s *session) cmdDeleteDir(_ context.Context, args []string) {
	paths, opts, ok := s.pathArgs("delete_dir", args, "-force", "-fc", "-long", "-lg", "-brief", "-bf")
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("delete_dir", "delete_dir paths {-control_args}")
		return
	}
	force := opts["-force"] || opts["-fc"]
	for _, p := range paths {
		ents, _, ok := s.expandStar("delete_dir", p)
		if !ok {
			continue
		}
		for _, le := range ents {
			mx := toMultics(le.vpath)
			if !le.node.Mode.IsDir() {
				s.comErr("delete_dir", errNonDirSeg, mx)
				continue
			}
			if !force && !s.yes("delete_dir: Do you want to delete the directory "+mx+" ?? ") {
				continue
			}
			s.charge(0.03, 0.2, 5, 40)
			for _, n := range le.names[1:] {
				_ = s.fsys.Remove(path.Join(path.Dir(le.vpath), encodeName(n))) //nolint:errcheck // names go with the entry
			}
			if err := s.removeTree(le.vpath); err != nil {
				s.comErr("delete_dir", statusReason(s.fsys, mx, err), mx)
			}
		}
	}
}

// yes asks a yes-or-no question as command_query_ does; with no terminal
// the answer is no.
func (s *session) yes(question string) bool {
	if s.tty == nil {
		return false
	}
	for {
		wprint(s.out, question)
		ans, err := s.tty.ReadLine()
		if err != nil {
			return false
		}
		switch strings.TrimSpace(ans) {
		case "yes", "y":
			return true
		case "no", "n":
			return false
		}
		wprint(s.out, "Please answer \"yes\" or \"no\".\n")
	}
}

func (s *session) cmdUnlink(_ context.Context, args []string) {
	paths, _, ok := s.pathArgs("unlink", args)
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("unlink", "unlink paths")
		return
	}
	for _, p := range paths {
		ents, _, ok := s.expandStar("unlink", p)
		if !ok {
			continue
		}
		for _, le := range ents {
			mx := toMultics(le.vpath)
			if !isLink(le.node) {
				s.comErr("unlink", "The entry is not a link.", mx)
				continue
			}
			if err := s.removeEntry(le); err != nil {
				s.comErr("unlink", statusReason(s.fsys, mx, err), mx)
			}
		}
	}
}

func (s *session) cmdAddName(_ context.Context, args []string) {
	if len(args) < 2 {
		s.usage("add_name", "add_name path names")
		return
	}
	ents, mx, ok := s.expandStar("add_name", args[0])
	if !ok || len(ents) != 1 {
		return
	}
	le := ents[0]
	for _, n := range args[1:] {
		if !validEntryname(n) {
			s.comErr("add_name", errBadPath, n)
			continue
		}
		np := path.Join(path.Dir(le.vpath), encodeName(n))
		if _, err := s.fsys.Lstat(np); err == nil {
			if slices.Contains(le.names, n) {
				s.comErr("add_name", errSegNameDup, n)
			} else {
				s.comErr("add_name", errNameDup, n+" on "+mx)
			}
			continue
		}
		s.charge(0.004, 0.015, 0, 2)
		if err := s.fsys.Symlink(path.Base(le.vpath), np); err != nil {
			s.comErr("add_name", statusReason(s.fsys, mx, err), mx)
		}
	}
}

func (s *session) cmdDeleteName(_ context.Context, args []string) {
	if len(args) == 0 {
		s.usage("delete_name", "delete_name paths")
		return
	}
	for _, a := range args {
		mx, ok := s.resolve("delete_name", a)
		if !ok {
			continue
		}
		vp := toVFS(mx)
		n, err := s.fsys.Lstat(vp)
		if err != nil {
			s.comErr("delete_name", statusReason(s.fsys, mx, err), mx)
			continue
		}
		if isAddName(n) {
			_ = s.fsys.Remove(vp) //nolint:errcheck // the name was just found
			continue
		}
		_, extra := entryNames(s.fsys, path.Dir(vp))
		others := extra[path.Base(vp)]
		if len(others) == 0 {
			s.comErr("delete_name", errNoName, mx)
			continue
		}
		// Promote the first additional name to primary.
		promoted := path.Join(path.Dir(vp), encodeName(others[0]))
		_ = s.fsys.Remove(promoted)     //nolint:errcheck // replaced by the entry itself
		_ = s.fsys.Rename(vp, promoted) //nolint:errcheck // same directory rename
		for _, o := range others[1:] {
			op := path.Join(path.Dir(vp), encodeName(o))
			_ = s.fsys.Remove(op)                         //nolint:errcheck // relinked below
			_ = s.fsys.Symlink(encodeName(others[0]), op) //nolint:errcheck // keep the remaining names
		}
	}
}

func (s *session) cmdRename(_ context.Context, args []string) {
	if len(args) < 2 || len(args)%2 != 0 {
		s.usage("rename", "rename path1 name1 {...pathN nameN}")
		return
	}
	for i := 0; i+1 < len(args); i += 2 {
		mx, ok := s.resolve("rename", args[i])
		if !ok {
			continue
		}
		newName := args[i+1]
		if strings.ContainsAny(newName, "<>") || !validEntryname(newName) {
			s.comErr("rename", errBadPath, newName)
			continue
		}
		if strings.HasPrefix(newName, "=") || strings.Contains(newName, ".=") {
			_, old := splitPath(mx)
			newName = equalName(old, newName)
		}
		vp := toVFS(mx)
		n, err := s.fsys.Lstat(vp)
		if err != nil {
			s.comErr("rename", statusReason(s.fsys, mx, err), mx)
			continue
		}
		dst := path.Join(path.Dir(vp), encodeName(newName))
		if _, err := s.fsys.Lstat(dst); err == nil {
			s.comErr("rename", errNameDup, newName)
			continue
		}
		s.charge(0.004, 0.02, 0, 3)
		if err := s.fsys.Rename(vp, dst); err != nil {
			s.comErr("rename", statusReason(s.fsys, mx, err), mx)
			continue
		}
		if !isAddName(n) {
			s.retarget(path.Dir(vp), path.Base(vp), path.Base(dst))
		}
	}
}

// retarget points additional names of a renamed entry at its new name.
func (s *session) retarget(dir, oldName, newName string) {
	_, extra := entryNames(s.fsys, dir)
	for _, n := range extra[oldName] {
		p := path.Join(dir, encodeName(n))
		_ = s.fsys.Remove(p)           //nolint:errcheck // relinked below
		_ = s.fsys.Symlink(newName, p) //nolint:errcheck // follow the rename
	}
}

// equalName applies the equal convention: each "=" component of pattern
// is replaced by the corresponding component of name.
func equalName(name, pattern string) string {
	nc := strings.Split(name, ".")
	pc := strings.Split(pattern, ".")
	for i, c := range pc {
		switch {
		case c == "==":
			pc[i] = name
		case c == "=" && i < len(nc):
			pc[i] = nc[i]
		default:
		}
	}
	return strings.Join(pc, ".")
}

// copyArgs resolves the source and target of copy and move, with the
// target defaulting to the source's name in the working directory.
func (s *session) copyArgs(caller string, args []string) (src, dst string, ok bool) {
	paths, _, ok := s.pathArgs(caller, args, "-brief", "-bf", "-force", "-fc", "-all", "-a", "-long", "-lg")
	if !ok {
		return "", "", false
	}
	if len(paths) == 0 || len(paths) > 2 {
		s.usage(caller, caller+" path1 {equal_name1 ... pathN {equal_nameN}} {-control_args}")
		return "", "", false
	}
	if src, ok = s.resolve(caller, paths[0]); !ok {
		return "", "", false
	}
	_, srcEntry := splitPath(src)
	target := "=="
	if len(paths) == 2 {
		target = paths[1]
	}
	if dst, ok = s.resolve(caller, target); !ok {
		return "", "", false
	}
	if d, e := splitPath(dst); strings.Contains(e, "=") {
		dst = joinPath(d, equalName(srcEntry, e))
	}
	return src, dst, true
}

func (s *session) cmdCopy(_ context.Context, args []string) {
	src, dst, ok := s.copyArgs("copy", args)
	if !ok {
		return
	}
	n, err := s.fsys.Stat(toVFS(src))
	switch {
	case err != nil:
		s.comErr("copy", statusReason(s.fsys, src, err), src)
		return
	case n.Mode.IsDir():
		s.comErr("copy", errDirSeg, src)
		return
	}
	if src == dst {
		s.comErr("copy", "", "Attempt to copy segment onto itself. "+src)
		return
	}
	data, err := s.fsys.ReadFile(toVFS(src))
	if err != nil {
		s.comErr("copy", errMode, src)
		return
	}
	s.charge(0.01, 0.06, 2, 10)
	if _, err := s.fsys.Lstat(toVFS(dst)); err == nil {
		if !s.yes("copy: " + dst + " already exists.\nDo you want to delete it? ") {
			return
		}
	}
	if err := s.fsys.WriteFile(toVFS(dst), data, n.Mode.Perm()|0o600, false); err != nil {
		s.comErr("copy", statusReason(s.fsys, dst, err), dst)
		return
	}
	if n.Origin != "" {
		_ = s.fsys.SetOrigin(toVFS(dst), n.Origin) //nolint:errcheck // copied programs stay runnable
	}
}

func (s *session) cmdMove(_ context.Context, args []string) {
	src, dst, ok := s.copyArgs("move", args)
	if !ok {
		return
	}
	n, err := s.fsys.Lstat(toVFS(src))
	switch {
	case err != nil:
		s.comErr("move", statusReason(s.fsys, src, err), src)
		return
	case n.Mode.IsDir():
		s.comErr("move", errDirSeg, src)
		return
	}
	s.charge(0.01, 0.05, 2, 8)
	if _, err := s.fsys.Lstat(toVFS(dst)); err == nil {
		if !s.yes("move: " + dst + " already exists.\nDo you want to delete it? ") {
			return
		}
	}
	if err := s.fsys.Rename(toVFS(src), toVFS(dst)); err != nil {
		s.comErr("move", statusReason(s.fsys, dst, err), dst)
	}
}

func (s *session) cmdLink(_ context.Context, args []string) {
	if len(args) == 0 || len(args) > 2 {
		s.usage("link", "link path1 {link_path1 ... pathN {link_pathN}}")
		return
	}
	target, ok := s.resolve("link", args[0])
	if !ok {
		return
	}
	_, entry := splitPath(target)
	at := joinPath(s.wdir, entry)
	if len(args) == 2 {
		if at, ok = s.resolve("link", args[1]); !ok {
			return
		}
	}
	s.charge(0.004, 0.02, 0, 3)
	if err := s.fsys.Symlink(toVFS(target), toVFS(at)); err != nil {
		s.comErr("link", statusReason(s.fsys, at, err), at)
	}
}

func (s *session) cmdPrint(_ context.Context, args []string) {
	paths, opts, ok := s.pathArgs("print", args, "-no_header", "-nhe", "-header", "-he")
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.comErr("print", errNoArg, "No pathname given.")
		return
	}
	for _, p := range paths {
		ents, _, ok := s.expandStar("print", p)
		if !ok {
			continue
		}
		for _, le := range ents {
			mx := toMultics(le.vpath)
			n, err := s.fsys.Stat(le.vpath)
			switch {
			case err != nil:
				s.comErr("print", errNoEntry, mx)
				continue
			case n.Mode.IsDir():
				s.comErr("print", errDirSeg, mx)
				continue
			case strings.HasSuffix(le.names[0], ".mbx") || strings.HasSuffix(le.names[0], ".ms"):
				s.comErr("print", errMode, mx)
				continue
			default:
			}
			data, err := s.fsys.ReadFile(le.vpath)
			if err != nil {
				s.comErr("print", errMode, mx)
				continue
			}
			if len(data) == 0 {
				s.comErr("print", errZeroLength, mx)
				continue
			}
			s.charge(0.01, 0.05, 1, 6)
			if !opts["-no_header"] && !opts["-nhe"] {
				wprintf(s.out, "\n%s\n\n\n", tabExpand("\t\t"+le.names[0]+"\t"+s.env.dateTime(time.Now())))
			}
			wprint(s.out, string(data))
			if !strings.HasSuffix(string(data), "\n") {
				wprint(s.out, "\n")
			}
			wprint(s.out, "\n")
		}
	}
}

// tabExpand converts horizontal tabs to spaces with Multics tab stops,
// every ten columns.
func tabExpand(line string) string {
	var b strings.Builder
	for _, r := range line {
		if r == '\t' {
			b.WriteByte(' ')
			for b.Len()%10 != 0 {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *session) cmdStatus(_ context.Context, args []string) {
	paths, _, ok := s.pathArgs("status", args, "-all", "-a", "-names", "-nm", "-type", "-tp", "-mode", "-md", "-length", "-ln", "-date", "-dt")
	if !ok {
		return
	}
	if len(paths) == 0 {
		s.usage("status", "status paths {-control_args}")
		return
	}
	for _, p := range paths {
		ents, _, ok := s.expandStar("status", p)
		if !ok {
			continue
		}
		for _, le := range ents {
			s.charge(0.01, 0.04, 1, 4)
			if len(ents) > 1 || len(paths) > 1 {
				wprintf(s.out, "\n%10s%s\n", "", toMultics(le.vpath))
			}
			n := le.node
			wprintf(s.out, "names:    %s\n", le.names[0])
			for _, o := range le.names[1:] {
				wprintf(s.out, "%10s%s\n", "", o)
			}
			typ := "segment"
			switch {
			case isLink(n):
				wprintf(s.out, "type:%15slink\n", "")
				wprintf(s.out, "links to:%11s%s\n", "", toMultics(n.Target))
				wprintf(s.out, "date link modified: %s\n", s.env.dateTime(n.MTime))
				continue
			case n.Mode.IsDir():
				typ = "directory"
			default:
			}
			wprintf(s.out, "type:%15s%s\n", "", typ)
			wprintf(s.out, "date used:%10s%s\n", "", s.env.dateTime(n.MTime))
			wprintf(s.out, "date modified:%6s%s\n", "", s.env.dateTime(n.MTime))
			wprintf(s.out, "branch modified:%4s%s\n", "", s.env.dateTime(n.MTime))
			bc := n.Size * 9
			if n.Mode.IsDir() {
				bc = 0
			}
			wprintf(s.out, "bit count:%10s%d\n", "", bc)
			wprintf(s.out, "records used:%7s%d\n", "", records(n))
			wprintf(s.out, "mode:%15s%s\n", "", strings.ReplaceAll(s.listMode(n), " ", ""))
		}
	}
}

func (s *session) cmdListACL(_ context.Context, args []string) {
	target := "."
	var names []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if a == "-brief" || a == "-bf" {
				continue
			}
			s.badOpt("list_acl", a)
			return
		}
		if target == "." {
			target = a
			continue
		}
		names = append(names, a)
	}
	mx := s.wdir
	if target != "." && target != "-wd" {
		var ok bool
		if mx, ok = s.resolve("list_acl", target); !ok {
			return
		}
	}
	vp := toVFS(mx)
	n, err := s.fsys.Stat(vp)
	if err != nil {
		s.comErr("list_acl", statusReason(s.fsys, mx, err), mx)
		return
	}
	s.charge(0.01, 0.03, 1, 4)
	entries := acl(s.fsys, vp, n)
	if len(names) > 0 {
		var sel []aclEntry
		for _, want := range names {
			cn, _ := canonicalAccessName(want)
			found := false
			for _, e := range entries {
				if e.name == cn {
					sel, found = append(sel, e), true
				}
			}
			if !found {
				s.comErr("list_acl", errUserNotACL, cn+" on "+mx)
			}
		}
		entries = sel
	}
	if len(entries) == 0 {
		return
	}
	for _, e := range entries {
		wprintf(s.out, "%-4s  %s\n", e.mode, e.name)
	}
	wprint(s.out, "\n")
}

func (s *session) cmdSetACL(_ context.Context, args []string) {
	if len(args) < 2 {
		s.usage("set_acl", "set_acl path mode1 {User_id1 ... modeN {User_idN}} {-control_args}")
		return
	}
	mx := s.wdir
	if args[0] != "-wd" && args[0] != "-working_directory" {
		var ok bool
		if mx, ok = s.resolve("set_acl", args[0]); !ok {
			return
		}
	}
	vp := toVFS(mx)
	n, err := s.fsys.Stat(vp)
	if err != nil {
		s.comErr("set_acl", statusReason(s.fsys, mx, err), mx)
		return
	}
	if n.Owner != s.person && s.fsys.User != "root" {
		s.comErr("set_acl", errIncAccess, mx)
		return
	}
	entries := acl(s.fsys, vp, n)
	rest := args[1:]
	for i := 0; i < len(rest); i += 2 {
		mode := rest[i]
		who := s.person + "." + s.project + ".*"
		if i+1 < len(rest) {
			cn, ok := canonicalAccessName(rest[i+1])
			if !ok {
				s.comErr("set_acl", errBadAccName, rest[i+1])
				return
			}
			who = cn
		}
		if !validMode(mode, n.Mode.IsDir()) {
			s.comErr("set_acl", errBadACLMode, mode)
			return
		}
		if mode == "n" {
			mode = "null"
		}
		idx := slices.IndexFunc(entries, func(e aclEntry) bool { return e.name == who })
		if idx >= 0 {
			entries[idx].mode = mode
		} else {
			entries = append(entries, aclEntry{mode, who})
		}
	}
	s.charge(0.01, 0.03, 1, 3)
	setACL(s.fsys, vp, entries)
}

func (s *session) cmdDeleteACL(_ context.Context, args []string) {
	mx := s.wdir
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		var ok bool
		if mx, ok = s.resolve("delete_acl", args[0]); !ok {
			return
		}
		args = args[1:]
	}
	vp := toVFS(mx)
	n, err := s.fsys.Stat(vp)
	if err != nil {
		s.comErr("delete_acl", statusReason(s.fsys, mx, err), mx)
		return
	}
	entries := acl(s.fsys, vp, n)
	if len(args) == 0 {
		args = []string{s.person + "." + s.project + ".*"}
	}
	for _, a := range args {
		cn, ok := canonicalAccessName(a)
		if !ok {
			s.comErr("delete_acl", errBadAccName, a)
			continue
		}
		before := len(entries)
		entries = slices.DeleteFunc(entries, func(e aclEntry) bool { return e.name == cn })
		if len(entries) == before {
			s.comErr("delete_acl", errUserNotACL, cn+" on "+mx)
		}
	}
	setACL(s.fsys, vp, entries)
}

func (s *session) cmdGetQuota(_ context.Context, args []string) {
	mx := s.wdir
	if len(args) > 0 {
		if strings.HasPrefix(args[0], "-") {
			s.badOpt("get_quota", args[0])
			return
		}
		var ok bool
		if mx, ok = s.resolve("get_quota", args[0]); !ok {
			return
		}
	}
	vp := toVFS(mx)
	n, err := s.fsys.Stat(vp)
	switch {
	case err != nil:
		s.comErr("get_quota", statusReason(s.fsys, mx, err), mx)
		return
	case !n.Mode.IsDir():
		s.comErr("get_quota", errNotDir, mx)
		return
	}
	s.charge(0.005, 0.02, 0, 2)
	used := s.treeRecords(vp, 0)
	quota := 0
	switch strings.Count(vp, "/") {
	case 3: // a home directory
		quota = 2000
		if strings.HasPrefix(vp, "/user_dir_dir/Guest/") {
			quota = 500
		}
	case 2: // a project directory
		quota = 20000
	default:
	}
	if quota == 0 {
		wprintf(s.out, "quota = 0; used = %d\n", used)
		return
	}
	wprintf(s.out, "quota = %d; used = %d\n", quota, used)
}

// treeRecords totals the records used beneath a directory.
func (s *session) treeRecords(vp string, depth int) int {
	if depth > 6 {
		return 0
	}
	names, err := s.fsys.ReadDir(vp)
	if err != nil {
		return 0
	}
	total := 1
	for _, n := range names {
		node, err := s.fsys.Lstat(path.Join(vp, n))
		if err != nil {
			continue
		}
		if node.Mode.IsDir() {
			total += s.treeRecords(path.Join(vp, n), depth+1)
			continue
		}
		total += records(node)
	}
	return total
}
