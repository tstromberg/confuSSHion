package inferno

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"  //nolint:gosec // md5sum(1) prints MD5 digests
	"crypto/sha1" //nolint:gosec // sha1sum(1) prints SHA-1 digests
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
)

// module runs a Dis module with its argv and returns its exit status.
type module func(ctx context.Context, s *session, args []string, sio stdio) string

// modules are the Dis modules the shell can run, named by their path in
// /dis without ".dis". A module present in /dis but not here loads and
// does nothing visible.
var modules map[string]module

//nolint:gochecknoinits // the table names modules that run commands, which consult it
func init() {
	modules = map[string]module{
		"basename": cmdBasename, "diff": cmdDiff, "du": cmdDu, "ip/ping": cmdPing, "limbo": cmdLimbo, "man": cmdMan,
		"ndb/query": cmdQuery, "p": cmdCat, "bind": cmdBind, "cat": cmdCat, "cd": cmdCd, "chmod": cmdChmod,
		"cleanname": cmdCleanname, "cp": cmdCp, "cpu": cmdDial, "date": cmdDate, "echo": cmdEcho,
		"env": cmdEnv, "ftpfs": cmdDial, "grep": cmdGrep, "import": cmdDial, "kill": cmdKill,
		"listen": cmdListen, "ls": cmdLs, "mc": cmdMc, "md5sum": cmdSum, "mkdir": cmdMkdir,
		"mount": cmdMount, "mv": cmdMv, "ndb/cs": cmdNop, "netstat": cmdNetstat, "ns": cmdNs,
		"os": cmdOS, "ps": cmdPs, "pwd": cmdPwd, "rcmd": cmdDial, "rm": cmdRm, "sh": cmdSh,
		"sha1sum": cmdSum, "sleep": cmdSleep, "sort": cmdSort, "styxlisten": cmdListen, "tail": cmdTail,
		"tee": cmdTee, "telnet": cmdDial, "touch": cmdTouch, "uniq": cmdUniq, "unmount": cmdUnmount,
		"wc": cmdWc, "webgrab": cmdWebgrab, "xd": cmdXd,
	}
}

// runModule loads the Dis file at p and runs it.
func (s *session) runModule(ctx context.Context, p string, args []string, sio stdio) string {
	data, err := s.readFile(p)
	if err != nil {
		wprintf(sio.err, "sh: %s: %s\n", args[0], s.ioErr(p, err))
		return s.ioErr(p, err)
	}
	if len(data) < 4 || !bytes.Equal(data[:4], disMagic) && !bytes.Equal(data[:4], []byte{0xc0, 0x0e, 0x17, 0x22}) {
		wprintf(sio.err, "sh: %s: bad magic\n", args[0])
		return "bad magic"
	}
	mod := strings.TrimSuffix(strings.TrimPrefix(p, "/dis/"), ".dis")
	if c := modules[mod]; c != nil {
		return c(ctx, s, args, sio)
	}
	return ""
}

func cmdNop(context.Context, *session, []string, stdio) string { return "" }

// dynamic gives the files whose contents emu makes up on each read.
func (s *session) dynamic(p string) ([]byte, bool) {
	switch p {
	case "/dev/time":
		return []byte(strconv.FormatInt(time.Now().UnixMicro(), 10)), true
	case "/dev/msec":
		return fmt.Appendf(nil, "%11d ", time.Since(s.env.BootTime).Milliseconds()), true
	case "/dev/user", "/dev/hostowner":
		return []byte(s.user), true
	case "/env/emuwdir":
		return []byte(emuRoot + "/usr/" + s.user), true
	default:
	}
	rest, ok := strings.CutPrefix(p, "/prog/")
	if !ok {
		return nil, false
	}
	pid, file, _ := strings.Cut(rest, "/")
	for _, pr := range procs(0) {
		if strconv.Itoa(pr.pid) != pid {
			continue
		}
		switch file {
		case "status":
			return []byte(pr.status(s.user, s.env.BootTime)), true
		case "ns":
			return []byte(nsText(s.binds, s.cwd)), true
		default:
		}
	}
	return nil, false
}

// procs lists the session's Dis processes, with the module running as
// pid self, if it is not zero.
func procs(self int) []proc {
	ps := slices.Clone(staticProcs)
	if self > 0 {
		ps = append(ps, proc{pid: self, group: self, module: "Ps[$Sys]", state: "ready", sizeK: 11})
	}
	return ps
}

func cmdPs(_ context.Context, s *session, _ []string, sio stdio) string {
	workers, _, _ := s.fsys.Workload().Snapshot()
	for _, w := range workers {
		state := "ready"
		if w.Stopped {
			state = "stopped"
		}
		p := proc{pid: w.PID, group: w.PPID, module: strings.TrimSuffix(w.Cmd, ".dis"), state: state, sizeK: w.RSSKB, ms: int(w.CPU.Milliseconds())}
		wprint(sio.out, p.status(w.User, s.env.BootTime)+"\n")
	}
	for _, p := range procs(s.nextPID - 1) {
		wprint(sio.out, p.status(s.user, s.env.BootTime)+"\n")
	}
	return ""
}

func cmdEcho(_ context.Context, _ *session, args []string, sio stdio) string {
	args = args[1:]
	nl := "\n"
	if len(args) > 0 && args[0] == "-n" {
		args, nl = args[1:], ""
	}
	wprint(sio.out, strings.Join(args, " ")+nl)
	return ""
}

func cmdPwd(_ context.Context, s *session, _ []string, sio stdio) string {
	wprint(sio.out, s.cwd+"\n")
	return ""
}

func cmdCd(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) > 2 {
		wprint(sio.err, "Usage: cd [directory]\n")
		return "usage"
	}
	dir := "/usr/" + s.user
	if len(args) == 2 {
		dir = args[1]
	}
	n, err := s.fsys.Stat(s.abs(dir))
	switch {
	case err != nil:
		wprintf(sio.err, "cd: %s: %s\n", dir, s.ioErr(dir, err))
		return "cd"
	case !n.Mode.IsDir():
		wprintf(sio.err, "cd: %s: not a directory\n", dir)
		return "cd"
	default:
	}
	s.cwd = s.abs(dir)
	return ""
}

// london gives t in /locale/timezone's zone: GMT, or BST from the last
// Sunday in March to the last Sunday in October, at 01:00 GMT.
func london(t time.Time) (local time.Time, zone string) {
	t = t.UTC()
	lastSunday := func(month time.Month) time.Time {
		d := time.Date(t.Year(), month+1, 1, 1, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
		return d.AddDate(0, 0, -int(d.Weekday()))
	}
	if !t.Before(lastSunday(time.March)) && t.Before(lastSunday(time.October)) {
		return t.Add(time.Hour), "BST"
	}
	return t, "GMT"
}

func cmdDate(_ context.Context, _ *session, args []string, sio stdio) string {
	now := time.Now().UTC()
	zone := "GMT"
	gmt := false
	for _, a := range args[1:] {
		switch a {
		case "-u":
			gmt = true
		case "-n":
			wprintf(sio.out, "%d\n", now.Unix())
			return ""
		default:
			if _, err := strconv.ParseInt(a, 10, 64); err != nil {
				wprint(sio.err, "usage: date [-un] [seconds]\n")
				return "usage"
			}
			sec, _ := strconv.ParseInt(a, 10, 64) //nolint:errcheck // checked above
			now = time.Unix(sec, 0).UTC()
		}
	}
	if !gmt {
		now, zone = london(now)
	}
	wprintf(sio.out, "%s %s %02d %02d:%02d:%02d %s %d\n", now.Format("Mon"), now.Format("Jan"),
		now.Day(), now.Hour(), now.Minute(), now.Second(), zone, now.Year())
	return ""
}

// inode is what ls shows of a file.
type inode struct {
	mtime time.Time
	name  string
	owner string
	group string
	size  int64
	mode  fs.FileMode
	dtype byte
}

// devType is the device a path is served by, as ls -l shows it.
func devType(p string) byte {
	top, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if rest == "" && slices.Contains(rootDirs, "/"+top) {
		return '/'
	}
	switch top {
	case "dev":
		switch rest {
		case "pointer", "cursor":
			return 'm'
		case "snarf":
			return '^'
		default:
			return 'c'
		}
	case "prog":
		return 'p'
	case "env":
		return 'e'
	case "net":
		if rest == "cs" {
			return 's'
		}
		return 'I'
	case "chan":
		return '^'
	case "fd":
		return 'd'
	case "cmd":
		return 'C'
	default:
		return 'U'
	}
}

// infMode formats a mode as ls -l does: d, a, A, or -; l or -; rwx three times.
func infMode(m fs.FileMode) string {
	b := []byte("-----------")
	if m.IsDir() {
		b[0] = 'd'
	}
	for i := range 9 {
		if m&(1<<(8-i)) != 0 {
			b[i+2] = "rwx"[i%3]
		}
	}
	return string(b)
}

func (s *session) inode(p, name string) (inode, error) {
	n, err := s.fsys.Stat(p)
	if err != nil {
		return inode{}, err
	}
	size := n.Size
	switch {
	case p == "/dev/msec":
		size = 12 // NUMSIZE in devcons's contab; its other files report none
	case n.Mode.IsDir() || n.Mode&fs.ModeDevice != 0:
		size = 0
	default:
	}
	return inode{name: name, mode: n.Mode, owner: n.Owner, group: n.Group, size: size, mtime: n.MTime, dtype: devType(p)}, nil
}

// lsOpts are ls(1)'s options.
type lsOpts struct {
	long, bare, dirOnly, byTime, reverse, kSize, classify bool
}

// parseLs reads ls's flags, returning the files named, or ok false for a
// bad flag.
func parseLs(args []string) (o lsOpts, files []string, ok bool) {
	for i, a := range args {
		if a == "--" {
			return o, append(files, args[i+1:]...), true
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			files = append(files, a)
			continue
		}
		for _, c := range a[1:] {
			switch c {
			case 'l':
				o.long = true
			case 'p':
				o.bare = true
			case 'd':
				o.dirOnly = true
			case 't':
				o.byTime = true
			case 'r':
				o.reverse = true
			case 's', 'k':
				o.kSize = true
			case 'F':
				o.classify = true
			case 'e', 'm', 'n', 'q', 'u', 'c', 'T':
			default:
				return o, nil, false
			}
		}
	}
	return o, files, true
}

func (o lsOpts) sort(l []inode) {
	slices.SortFunc(l, func(a, b inode) int {
		if o.byTime {
			if c := b.mtime.Compare(a.mtime); c != 0 {
				return c
			}
		}
		return strings.Compare(a.name, b.name)
	})
	if o.reverse {
		slices.Reverse(l)
	}
}

// print lists g, its columns as wide as its widest entry's.
func (o lsOpts) print(w io.Writer, g []inode, now time.Time) {
	o.sort(g)
	wUID, wGID, wLen, wSize := 0, 0, 0, 0
	for _, in := range g {
		wUID, wGID = max(wUID, len(in.owner)), max(wGID, len(in.group))
		wLen, wSize = max(wLen, len(strconv.FormatInt(in.size, 10))), max(wSize, len(strconv.FormatInt((in.size+1023)/1024, 10)))
	}
	for _, in := range g {
		name := in.name
		switch {
		case !o.classify:
		case in.mode.IsDir():
			name += "/"
		case in.mode&0o111 != 0:
			name += "*"
		default:
		}
		prefix := ""
		if o.kSize {
			prefix = fmt.Sprintf("%*d ", wSize, (in.size+1023)/1024)
		}
		if !o.long {
			wprint(w, prefix+name+"\n")
			continue
		}
		wprintf(w, "%s%s %c 0 %-*s %-*s %*d %s %s\n", prefix, infMode(in.mode), in.dtype,
			wUID, in.owner, wGID, in.group, wLen, in.size, filet(now, in.mtime), name)
	}
}

// listDir lists directory p, named f on the command line.
func (s *session) listDir(o lsOpts, p, f string) ([]inode, error) {
	names, err := s.fsys.ReadDir(p)
	if err != nil {
		return nil, err
	}
	g := make([]inode, 0, len(names))
	for _, n := range names {
		display := n
		switch {
		case o.bare:
		case f == "/":
			display = "/" + n
		default:
			display = strings.TrimSuffix(f, "/") + "/" + n
		}
		if in, err := s.inode(path.Join(p, n), display); err == nil {
			g = append(g, in)
		}
	}
	return g, nil
}

func cmdLs(_ context.Context, s *session, args []string, sio stdio) string {
	o, files, ok := parseLs(args[1:])
	if !ok {
		wprint(sio.err, "usage: ls [-delmnpqrstucFT] [files]\n")
		return "usage"
	}
	if len(files) == 0 {
		files, o.bare = []string{"."}, true
	}
	status := ""
	var loose []inode
	var groups [][]inode
	for _, f := range files {
		p := s.abs(f)
		st, err := s.inode(p, f)
		if err == nil && (o.dirOnly || !st.mode.IsDir()) {
			if o.bare {
				st.name = path.Base(f)
			}
			loose = append(loose, st)
			continue
		}
		var g []inode
		if err == nil {
			g, err = s.listDir(o, p, f)
		}
		if err != nil {
			wprintf(sio.err, "ls: %s: %s\n", f, s.ioErr(f, err))
			status = "errors"
			continue
		}
		groups = append(groups, g)
	}
	now := time.Now()
	o.print(sio.out, loose, now)
	for _, g := range groups {
		o.print(sio.out, g, now)
	}
	return status
}

// filet is daytime->filet: the month, day, and time, or the year for a
// file older than six months.
func filet(now, t time.Time) string {
	lt, _ := london(t)
	if now.Sub(t) < 6*30*24*time.Hour {
		return lt.Format("Jan 02 15:04")
	}
	return fmt.Sprintf("%s %02d  %d", lt.Format("Jan"), lt.Day(), lt.Year())
}

// cmdMc is mc(1) without a display: 65 columns, padded with spaces.
func cmdMc(_ context.Context, s *session, args []string, sio stdio) string {
	data, status := s.inputs("mc", args[1:], sio)
	words := strings.Fields(string(data))
	if len(words) == 0 {
		return status
	}
	width := 0
	for _, w := range words {
		width = max(width, len(w))
	}
	width++
	cols := max(65/width, 1)
	lines := (len(words) + cols - 1) / cols
	var b strings.Builder
	for i := range lines {
		for j := i; j < len(words); j += lines {
			b.WriteString(words[j])
			if j+lines < len(words) {
				b.WriteString(strings.Repeat(" ", width-len(words[j])))
			}
		}
		b.WriteByte('\n')
	}
	wprint(sio.out, b.String())
	return status
}

// inputs reads the named files, or standard input if there are none,
// reporting each file it cannot read as name(1) does.
func (s *session) inputs(name string, files []string, sio stdio) (data []byte, status string) {
	if len(files) == 0 {
		data, _ = io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
		return data, ""
	}
	for _, f := range files {
		b, err := s.readFile(s.abs(f))
		if err != nil {
			wprintf(sio.err, "%s: cannot open %s: %s\n", name, f, s.ioErr(f, err))
			status = "errors"
			continue
		}
		data = append(data, b...)
	}
	return data, status
}

func cmdCat(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) == 1 {
		_, _ = io.Copy(sio.out, io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // best-effort copy
		return ""
	}
	for _, f := range args[1:] {
		if f == "-" {
			_, _ = io.Copy(sio.out, io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // best-effort copy
			continue
		}
		data, err := s.readFile(s.abs(f))
		if err != nil {
			wprintf(sio.err, "cat: cannot open %s: %s\n", f, s.ioErr(f, err))
			return "bad open"
		}
		_, _ = sio.out.Write(data) //nolint:errcheck // best-effort terminal output
	}
	return ""
}

func cmdMkdir(_ context.Context, s *session, args []string, sio stdio) string {
	parents := false
	status := ""
	for _, d := range args[1:] {
		if d == "-p" {
			parents = true
			continue
		}
		p := s.abs(d)
		if parents {
			for _, q := range ancestors(p) {
				if !s.exists(q) {
					_ = s.fsys.Mkdir(q, 0o775) //nolint:errcheck // reported below if the last fails
				}
			}
			if s.exists(p) {
				continue
			}
		} else if s.exists(p) {
			wprintf(sio.err, "mkdir: %s already exists\n", d)
			status = "errors"
			continue
		}
		if err := s.fsys.Mkdir(p, 0o775); err != nil {
			wprintf(sio.err, "mkdir: can't create %s: %s\n", d, s.ioErr(d, err))
			status = "errors"
		}
	}
	return status
}

// ancestors lists p's parent directories, outermost first.
func ancestors(p string) []string {
	var out []string
	for d := path.Dir(p); d != "/"; d = path.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

func cmdRm(_ context.Context, s *session, args []string, sio stdio) string {
	force, recurse := false, false
	status := ""
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			force = force || strings.Contains(a, "f")
			recurse = recurse || strings.Contains(a, "r")
			continue
		}
		p := s.abs(a)
		var err error
		if recurse {
			err = s.removeAll(p)
		} else {
			err = s.fsys.Remove(p)
		}
		if err != nil && !force {
			wprintf(sio.err, "rm: %s: %s\n", a, s.ioErr(a, err))
			status = "errors"
		}
	}
	return status
}

func (s *session) removeAll(p string) error {
	if names, err := s.fsys.ReadDir(p); err == nil {
		for _, n := range names {
			_ = s.removeAll(path.Join(p, n)) //nolint:errcheck // the directory's removal reports what remains
		}
	}
	return s.fsys.Remove(p)
}

func cmdMv(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) != 3 {
		wprint(sio.err, "usage: mv fromfile tofile\n       mv fromfile ... todir\n")
		return "usage"
	}
	from, to := s.abs(args[1]), s.abs(args[2])
	if _, err := s.fsys.Stat(from); err != nil {
		wprintf(sio.err, "mv: can't stat %s: %s\n", args[1], s.ioErr(args[1], err))
		return "errors"
	}
	if n, err := s.fsys.Stat(to); err == nil && n.Mode.IsDir() {
		to = path.Join(to, path.Base(from))
	}
	if err := s.fsys.Rename(from, to); err != nil {
		wprintf(sio.err, "mv: can't rename %s to %s: %s\n", args[1], args[2], s.ioErr(args[2], err))
		return "errors"
	}
	return ""
}

func cmdCp(_ context.Context, s *session, args []string, sio stdio) string {
	var srcs []string
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			srcs = append(srcs, a)
		}
	}
	if len(srcs) < 2 {
		wprint(sio.err, "usage: \tcp [-gux] src target\n\tcp [-r] [-gux] src ... directory\n")
		return "usage"
	}
	dst := s.abs(srcs[len(srcs)-1])
	srcs = srcs[:len(srcs)-1]
	dn, err := s.fsys.Stat(dst)
	toDir := err == nil && dn.Mode.IsDir()
	if len(srcs) > 1 && !toDir {
		wprintf(sio.err, "cp: %s  not a directory\n", args[len(args)-1])
		return "errors"
	}
	status := ""
	for _, src := range srcs {
		data, err := s.readFile(s.abs(src))
		if err != nil {
			wprintf(sio.err, "cp: cannot open %s: %s\n", src, s.ioErr(src, err))
			status = "errors"
			continue
		}
		target := dst
		if toDir {
			target = path.Join(dst, path.Base(src))
		}
		mode := fs.FileMode(0o664)
		if n, err := s.fsys.Stat(s.abs(src)); err == nil {
			mode = n.Mode.Perm()
		}
		if err := s.fsys.WriteFile(target, data, mode, false); err != nil {
			wprintf(sio.err, "cp: cannot create %s: %s\n", target, s.ioErr(target, err))
			status = "errors"
		}
	}
	return status
}

func cmdWc(_ context.Context, s *session, args []string, sio stdio) string {
	var flags strings.Builder
	var files []string
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Trim(a[1:], "lwcbe") != "" {
				wprint(sio.err, "usage: wc [-lwcbe] [file ...]\n")
				return "usage"
			}
			flags.WriteString(a[1:])
			continue
		}
		files = append(files, a)
	}
	selected := cmp.Or(flags.String(), "lwc")
	line := func(data []byte, name string) string {
		var out strings.Builder
		chars, bad := countRunesAndBad(data)
		for _, f := range "lwceb" {
			if !strings.ContainsRune(selected, f) {
				continue
			}
			n := 0
			switch f {
			case 'l':
				n = bytes.Count(data, []byte("\n"))
			case 'w':
				n = len(bytes.Fields(data))
			case 'c':
				n = chars
			case 'e':
				n = bad
			case 'b':
				n = len(data)
			default:
			}
			fmt.Fprintf(&out, " %7d", n)
		}
		if name != "" {
			out.WriteString(" " + name)
		}
		return strings.TrimPrefix(out.String(), " ") + "\n"
	}
	if len(files) == 0 {
		data, _ := io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
		wprint(sio.out, line(data, ""))
		return ""
	}
	status := ""
	var all []byte
	for _, f := range files {
		data, err := s.readFile(s.abs(f))
		if err != nil {
			wprintf(sio.err, "wc: can't open %s: %s\n", f, s.ioErr(f, err))
			status = "errors"
			continue
		}
		all = append(all, data...)
		wprint(sio.out, line(data, f))
	}
	if len(files) > 1 {
		wprint(sio.out, line(all, "total"))
	}
	return status
}

func countRunesAndBad(data []byte) (chars, bad int) {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size == 1 {
			bad++
		}
		chars++
		data = data[size:]
	}
	return chars, bad
}

func cmdGrep(_ context.Context, sess *session, args []string, sio stdio) string {
	var lflag, nflag, vflag, iflag, lnot, sflag bool
	rest := args[1:]
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") && len(rest[0]) > 1 {
		for _, c := range rest[0][1:] {
			switch c {
			case 'l':
				lflag = true
			case 'n':
				nflag = true
			case 'v':
				vflag = true
			case 'i':
				iflag = true
			case 'L':
				lnot = true
			case 's':
				sflag = true
			default:
				wprint(sio.err, "usage: grep [-lnviLs] pattern [file...]\n")
				return "usage"
			}
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		wprint(sio.err, "usage: grep [-lnviLs] pattern [file...]\n")
		return "usage"
	}
	pat := rest[0]
	if iflag {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		wprintf(sio.err, "grep: %s\n", err)
		return "bad regexp"
	}
	files := rest[1:]
	multi := len(files) > 1
	matched := false
	search := func(data []byte, file string) {
		found := false
		for i, t := range strings.SplitAfter(string(data), "\n") {
			if t == "" || re.MatchString(strings.TrimSuffix(t, "\n")) == vflag {
				continue
			}
			found, matched = true, true
			if lflag || sflag {
				break
			}
			if lnot {
				continue
			}
			switch {
			case nflag && multi:
				wprintf(sio.out, "%s:%d: %s", file, i+1, t)
			case nflag:
				wprintf(sio.out, "%d:%s", i+1, t)
			case multi:
				wprintf(sio.out, "%s: %s", file, t)
			default:
				wprint(sio.out, t)
			}
		}
		if lflag && found || lnot && !found {
			wprint(sio.out, file+"\n")
		}
	}
	if len(files) == 0 {
		data, _ := io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
		search(data, "stdin")
	}
	for _, f := range files {
		data, err := sess.readFile(sess.abs(f))
		if err != nil {
			wprintf(sio.err, "grep: cannot open %s: %s\n", f, sess.ioErr(f, err))
			continue
		}
		search(data, f)
	}
	if !matched {
		return "no matches"
	}
	return ""
}

func cmdTail(_ context.Context, s *session, args []string, sio stdio) string {
	n := 10
	var files []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" && i+1 < len(args):
			i++
			n, _ = strconv.Atoi(strings.TrimPrefix(args[i], "-")) //nolint:errcheck // a bad count shows nothing
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if v, err := strconv.Atoi(a[1:]); err == nil {
				n = v
			}
		default:
			files = append(files, a)
		}
	}
	var data []byte
	if len(files) == 0 {
		data, _ = io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
	} else {
		var err error
		if data, err = s.readFile(s.abs(files[0])); err != nil {
			wprintf(sio.err, "tail: %s: %s\n", files[0], s.ioErr(files[0], err))
			return "errors"
		}
	}
	lines := strings.SplitAfter(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	wprint(sio.out, strings.Join(lines[max(0, len(lines)-n):], ""))
	return ""
}

func cmdKill(_ context.Context, s *session, args []string, sio stdio) string {
	targets := slices.DeleteFunc(slices.Clone(args[1:]), func(a string) bool { return a == "-g" })
	if len(targets) == 0 {
		wprint(sio.err, "usage: kill [-g] pid|module [...]\n")
		return "usage"
	}
	status := ""
	for _, t := range targets {
		pid, err := strconv.Atoi(t)
		if err != nil { // a module name: kill every process running it
			continue
		}
		if found, failure := s.fsys.Workload().Signal(pid, "KILL", s.user, s.fsys.Superuser()); found {
			if failure != "" {
				wprintf(sio.err, "kill: %s\n", failure)
				status = "errors"
			}
			continue
		}
		known := slices.ContainsFunc(procs(0), func(p proc) bool { return p.pid == pid })
		if !known {
			ctl := "/prog/" + t + "/ctl"
			wprintf(sio.err, "kill: cannot open %s: %s\n", ctl, s.ioErr(ctl, fs.ErrNotExist))
			status = "errors"
			continue
		}
		if pid == shellPID {
			s.exited = true
		}
	}
	return status
}

// deviceNames are the device letters emu has (see /dev/drivers).
const deviceNames = "/ceMp|PsdD¤UC*im^ItA%"

func (s *session) bindSource(src string) bool {
	if dev, ok := strings.CutPrefix(src, "#"); ok {
		r := []rune(dev)
		return len(r) > 0 && strings.ContainsRune(deviceNames, r[0])
	}
	return s.exists(src)
}

func cmdBind(_ context.Context, s *session, args []string, sio stdio) string {
	const usage = "usage: bind [-a|-b|-c|-ac|-bc] [-q] source target\n"
	var flag strings.Builder
	rest := args[1:]
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		if strings.Trim(rest[0][1:], "abcq") != "" {
			wprint(sio.err, usage)
			return "usage"
		}
		flag.WriteString(strings.ReplaceAll(rest[0][1:], "q", ""))
		rest = rest[1:]
	}
	if len(rest) != 2 {
		wprint(sio.err, usage)
		return "usage"
	}
	if !s.bindSource(rest[0]) {
		wprintf(sio.err, "bind: %s: %s\n", rest[0], s.ioErr(rest[0], fs.ErrNotExist))
		return "error"
	}
	if !s.exists(rest[1]) {
		wprintf(sio.err, "bind: %s: %s\n", rest[1], s.ioErr(rest[1], fs.ErrNotExist))
		return "error"
	}
	s.addBind("bind", flag.String(), rest[0], rest[1])
	return ""
}

func (s *session) addBind(cmd, flag, src, dst string) {
	if !strings.HasPrefix(src, "#") && !strings.Contains(src, "!") {
		src = s.abs(src)
	}
	line := cmd
	if flag != "" {
		line += " -" + flag
	}
	if len(s.binds) < 64 {
		s.binds = append(s.binds, line+" "+src+" "+s.abs(dst))
	}
}

func cmdMount(ctx context.Context, s *session, args []string, sio stdio) string {
	const usage = "usage: mount [-a|-b] [-coA9] [-C cryptoalg] [-k keyfile] [-q] net!addr|file|{command} mountpoint [spec]\n"
	rest := args[1:]
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		if rest[0] == "-C" || rest[0] == "-k" {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			rest = rest[1:]
		}
	}
	if len(rest) < 2 {
		wprint(sio.err, usage)
		return "usage"
	}
	addr := rest[0]
	if isBlock(addr) || s.exists(addr) && !strings.Contains(addr, "!") {
		s.addBind("mount", "", addr, rest[1])
		return ""
	}
	parts := strings.Split(addr, "!")
	switch len(parts) {
	case 1:
		parts = []string{"net", parts[0], "styx"}
	case 2:
		parts = append(parts, "styx")
	default:
	}
	dest := strings.Join(parts, "!")
	s.env.notifyOutbound("mount", args[1:])
	env.SleepJitter(ctx, 400, 900)
	wprintf(sio.err, "mount: can't dial %s: Connection refused\n", dest)
	return "dial failed"
}

func cmdUnmount(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) < 2 || len(args) > 3 {
		wprint(sio.err, "Usage: unmount [source] target\n")
		return "usage"
	}
	target := s.abs(args[len(args)-1])
	for i, b := range s.binds {
		if strings.HasSuffix(b, " "+target) {
			s.binds = slices.Delete(s.binds, i, i+1)
			return ""
		}
	}
	wprint(sio.err, "unmount: not mounted\n")
	return "error"
}

// cmdNs is ns(1): /prog/n/ns, with #/ and #U dropped from sources and
// names holding # quoted.
func cmdNs(_ context.Context, s *session, args []string, sio stdio) string {
	for _, a := range args[1:] {
		if a != "-r" {
			if _, err := strconv.Atoi(a); err != nil {
				wprint(sio.err, "usage: ns [-r] [pid]\n")
				return "usage"
			}
		}
	}
	nsq := func(w string) string {
		if strings.ContainsAny(w, "#' \t") {
			return qquote(w)
		}
		return w
	}
	for l := range strings.Lines(nsText(s.binds, s.cwd)) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if f[0] == "cd" {
			wprintf(sio.out, "cd %s\n", nsq(f[1]))
			continue
		}
		flag := ""
		if strings.HasPrefix(f[1], "-") {
			flag = f[1] + " "
			f = slices.Delete(f, 1, 2)
		}
		if len(f) < 3 {
			continue
		}
		src := f[1]
		if len(src) >= 3 && (strings.HasPrefix(src, "#/") || strings.HasPrefix(src, "#U")) {
			src = src[2:]
		}
		wprintf(sio.out, "%s %s%s %s\n", f[0], flag, nsq(src), nsq(f[2]))
	}
	return ""
}

// cmdListen is styxlisten(1) and listen(1): announcing the styx port fails,
// as the export holds it; others are accepted, and noted.
func cmdListen(_ context.Context, s *session, args []string, sio stdio) string {
	name := args[0]
	var addr string
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-a" || a == "-k" || a == "-i":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			addr = a
			i = len(args)
		}
	}
	if addr == "" {
		if name == "styxlisten" {
			wprint(sio.err, "usage: styxlisten [-a alg]... [-Atsv] [-k keyfile] address cmd [arg...]\n")
		} else {
			wprint(sio.err, "usage: listen [-i {initscript}] [-Ast] [-k keyfile] [-a alg]... addr command [arg...]\n")
		}
		return "usage"
	}
	parts := strings.Split(addr, "!")
	switch len(parts) {
	case 1:
		parts = []string{"tcp", parts[0], "styx"}
	case 2:
		parts = append(parts, "styx")
	default:
	}
	full := strings.Join(parts, "!")
	s.env.notifyOutbound(name, args[1:])
	if parts[2] == "styx" || parts[2] == "6666" || parts[2] == "22" || parts[2] == "ssh" {
		if name == "styxlisten" {
			wprintf(sio.err, "styxlisten: cannot announce on %s: Address already in use\n", full)
		} else {
			wprintf(sio.err, "listen: failed to announce on '%s': Address already in use\n", full)
		}
		return "error"
	}
	return ""
}

// cmdDial is a command that dials a remote host (cpu, import, telnet...),
// which the node's firewall refuses.
func cmdDial(ctx context.Context, s *session, args []string, sio stdio) string {
	if len(args) < 2 {
		wprintf(sio.err, "usage: %s host ...\n", args[0])
		return "usage"
	}
	s.env.notifyOutbound(args[0], args[1:])
	host := args[1]
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			host = a
			break
		}
	}
	svc := map[string]string{"cpu": "rstyx", "telnet": "telnet", "ftpfs": "ftp", "rcmd": "rstyx"}[args[0]]
	if svc == "" {
		svc = "styx"
	}
	env.SleepJitter(ctx, 400, 900)
	wprintf(sio.err, "%s: can't dial net!%s!%s: Connection refused\n", args[0], host, svc)
	return "dial failed"
}

func cmdNetstat(_ context.Context, s *session, _ []string, sio stdio) string {
	names, err := s.fsys.ReadDir("/net/tcp")
	if err != nil {
		return ""
	}
	for _, n := range names {
		if _, err := strconv.Atoi(n); err != nil {
			continue
		}
		d := "/net/tcp/" + n
		read := func(f string) string {
			data, _ := s.readFile(d + "/" + f) //nolint:errcheck // a missing file shows empty
			return strings.TrimSpace(string(data))
		}
		state, _, _ := strings.Cut(read("status"), " ")
		wprintf(sio.out, "%-10s %-10s %-12s %-20s %s\n", "tcp/"+n, emuOwner, state, read("local"), read("remote"))
	}
	return ""
}

// cmdSh is sh(1) run as a command: sh -c cmd, or sh file args.
func cmdSh(ctx context.Context, s *session, args []string, sio stdio) string {
	rest := args[1:]
	var command string
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		flags, arg, ok := strings.Cut(rest[0], "c")
		rest = rest[1:]
		if !ok || strings.Trim(flags, "-ilexn") != "" {
			continue
		}
		if arg == "" && len(rest) > 0 {
			arg, rest = rest[0], rest[1:]
		}
		if arg == "" {
			wprint(sio.err, "usage: sh [-ilexn] [-c command] [file [arg...]]\n")
			return "usage"
		}
		command = arg
	}
	saved := s.cwd
	defer func() { s.cwd = saved }()
	switch {
	case command != "":
		body, msg := parseArg(command)
		if msg != "" {
			wprint(sio.err, "sh: internal: parse error: "+msg+"\n")
			return "parse error"
		}
		if err := s.push(map[string][]string{"0": {"sh"}, "*": rest}); err != nil {
			return "stack overflow"
		}
		defer s.pop()
		status, _ := s.runBody(ctx, body, sio) //nolint:errcheck // the child shell's failure is its status
		return status
	case len(rest) >= 1:
		status, _ := s.runFile(ctx, rest[0], rest[1:], sio) //nolint:errcheck // as above
		return status
	default:
		if s.depth >= maxDepth {
			return "stack overflow"
		}
		child := s.subSession()
		if s.term != nil && sio.in == s.termIn {
			if s.flushCmd != nil {
				s.flushCmd()
			}
			status := child.interactiveLoop(ctx)
			if child.eof {
				s.exited = true
			}
			return status
		}
		status, _ := child.runSource(ctx, sio.in, "stdin", stdio{in: strings.NewReader(""), out: sio.out, err: sio.err}) //nolint:errcheck // as above
		return status
	}
}

func cmdSleep(ctx context.Context, _ *session, args []string, sio stdio) string {
	if len(args) < 2 {
		wprint(sio.err, "usage: sleep time\n")
		return "usage"
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 0 {
		wprint(sio.err, "usage: sleep time\n")
		return "usage"
	}
	clock.Sleep(ctx, time.Duration(min(n, math.MaxInt32))*time.Second)
	return ""
}

func cmdTouch(_ context.Context, s *session, args []string, sio stdio) string {
	status := ""
	for _, f := range args[1:] {
		if strings.HasPrefix(f, "-") {
			continue
		}
		p := s.abs(f)
		if s.exists(p) {
			_ = s.fsys.Chtimes(p, time.Now().UTC()) //nolint:errcheck // best-effort timestamp
			continue
		}
		if err := s.fsys.WriteFile(p, nil, 0o664, false); err != nil {
			wprintf(sio.err, "touch: %s: cannot create: %s\n", f, s.ioErr(f, err))
			status = "errors"
		}
	}
	return status
}

func cmdChmod(_ context.Context, s *session, args []string, sio stdio) string {
	if len(args) < 3 {
		wprint(sio.err, "usage: chmod [8r]777 file ... or chmod [augo][+-=][rwxal] file ...\n")
		return "usage"
	}
	status := ""
	for _, f := range args[2:] {
		p := s.abs(f)
		n, err := s.fsys.Stat(p)
		if err != nil {
			wprintf(sio.err, "chmod: cannot stat %s: %s\n", f, s.ioErr(f, err))
			status = "errors"
			continue
		}
		mode := n.Mode.Perm()
		if v, err := strconv.ParseUint(strings.TrimPrefix(args[1], "8r"), 8, 32); err == nil {
			mode = fs.FileMode(v) & fs.ModePerm
		} else if strings.Contains(args[1], "+x") {
			mode |= 0o111
		}
		_ = s.fsys.Chmod(p, mode) //nolint:errcheck // reported by stat above
	}
	return status
}

func cmdBasename(_ context.Context, _ *session, args []string, sio stdio) string {
	if len(args) < 2 {
		wprint(sio.err, "usage: basename [-d] string [suffix]\n")
		return "usage"
	}
	b := path.Base(args[1])
	if len(args) > 2 {
		b = strings.TrimSuffix(b, args[2])
	}
	wprint(sio.out, b+"\n")
	return ""
}

func cmdCleanname(_ context.Context, _ *session, args []string, sio stdio) string {
	for _, a := range args[1:] {
		if a == "-d" {
			continue
		}
		wprint(sio.out, path.Clean(a)+"\n")
	}
	return ""
}

func cmdEnv(_ context.Context, s *session, _ []string, sio stdio) string {
	names, _ := s.fsys.ReadDir("/env") //nolint:errcheck // an empty environment prints nothing
	for _, n := range names {
		data, _ := s.readFile("/env/" + n) //nolint:errcheck // as above
		wprintf(sio.out, "%s=%s\n", n, data)
	}
	return ""
}

func cmdSum(_ context.Context, s *session, args []string, sio stdio) string {
	name := args[0]
	sum := func(data []byte) string {
		if name == "md5sum" {
			d := md5.Sum(data) //nolint:gosec // md5sum(1)
			return hex.EncodeToString(d[:])
		}
		d := sha1.Sum(data) //nolint:gosec // sha1sum(1)
		return hex.EncodeToString(d[:])
	}
	if len(args) == 1 {
		data, _ := io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
		wprint(sio.out, sum(data)+"\n")
		return ""
	}
	status := ""
	for _, f := range args[1:] {
		data, err := s.readFile(s.abs(f))
		if err != nil {
			wprintf(sio.err, "%s: cannot open %s: %s\n", name, f, s.ioErr(f, err))
			status = "errors"
			continue
		}
		wprintf(sio.out, "%s\t%s\n", sum(data), f)
	}
	return status
}

func cmdSort(_ context.Context, s *session, args []string, sio stdio) string {
	var files []string
	reverse := false
	for _, a := range args[1:] {
		if a == "-r" {
			reverse = true
		} else if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	data, status := s.inputs("sort", files, sio)
	lines := strings.SplitAfter(strings.TrimSuffix(string(data), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\n")
	}
	slices.Sort(lines)
	if reverse {
		slices.Reverse(lines)
	}
	if len(data) > 0 {
		wprint(sio.out, strings.Join(lines, "\n")+"\n")
	}
	return status
}

func cmdUniq(_ context.Context, s *session, args []string, sio stdio) string {
	data, status := s.inputs("uniq", args[1:], sio)
	sc := bufio.NewScanner(bytes.NewReader(data))
	prev, first := "", true
	for sc.Scan() {
		if t := sc.Text(); first || t != prev {
			wprint(sio.out, t+"\n")
			prev, first = t, false
		}
	}
	return status
}

func cmdTee(_ context.Context, s *session, args []string, sio stdio) string {
	data, _ := io.ReadAll(io.LimitReader(sio.in, maxCapture)) //nolint:errcheck // a short read is still input
	_, _ = sio.out.Write(data)                                //nolint:errcheck // best-effort terminal output
	status := ""
	for _, f := range args[1:] {
		if f == "-a" {
			continue
		}
		if err := s.fsys.WriteFile(s.abs(f), data, 0o664, slices.Contains(args, "-a")); err != nil {
			wprintf(sio.err, "tee: cannot create %s: %s\n", f, s.ioErr(f, err))
			status = "errors"
		}
	}
	return status
}

// cmdXd is xd(1)'s default format: hex addresses and four-byte words.
func cmdXd(_ context.Context, s *session, args []string, sio stdio) string {
	data, status := s.inputs("xd", slices.DeleteFunc(slices.Clone(args[1:]), func(a string) bool {
		return strings.HasPrefix(a, "-")
	}), sio)
	var b strings.Builder
	for off := 0; off < len(data) && off < 1<<16; off += 16 {
		fmt.Fprintf(&b, "%07x", off)
		row := data[off:min(off+16, len(data))]
		for i := 0; i < len(row); i += 4 {
			b.WriteString(" " + hex.EncodeToString(row[i:min(i+4, len(row))]))
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%07x\n", len(data))
	wprint(sio.out, b.String())
	return status
}
