package linuxcmd

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// maxTarEntries bounds the members of an archive read or written.
const maxTarEntries = 16384

// errTarSize is returned for an archive larger than the disk would take.
var errTarSize = errors.New("archive too large")

const tarHint = "\nTry 'tar --help' or 'tar --usage' for more information."

const busyBoxTarUsage = `Usage: tar c|x|t [-ZzJjahmvokO] [-f TARFILE] [-C DIR] [-T FILE] [-X FILE] [LONGOPT]... [FILE]...

Create, extract, or list files from a tar file

	c	Create
	x	Extract
	t	List
	-f FILE	Name of TARFILE ('-' for stdin/out)
	-C DIR	Change to DIR before operation
	-v	Verbose
	-O	Extract to stdout
	-m	Don't restore mtime
	-o	Don't restore user:group
	-k	Don't replace existing files
	-Z	(De)compress using compress
	-z	(De)compress using gzip
	-J	(De)compress using xz
	-j	(De)compress using bzip2
	--lzma	(De)compress using lzma
	-a	(De)compress based on extension
	-h	Follow symlinks
	-T FILE	File with names to include
	-X FILE	File with glob patterns to exclude
	--exclude PATTERN	Glob pattern to exclude
	--overwrite		Replace existing files
	--strip-components NUM	NUM of leading components to strip
	--no-recursion		Don't descend in directories
	--numeric-owner		Use numeric user:group
	--no-same-permissions	Don't restore access permissions`

// tarName is a member to work on, and the directory it is relative to.
type tarName struct{ dir, name string }

// tarRun is one run of tar.
type tarRun struct {
	p        *shell.Proc
	banner   string // BusyBox's, which begins its usage; "" for GNU tar
	archive  string
	dir      string // as the last -C has it
	names    []tarName
	exclude  []string
	strip    int
	mode     byte   // c, x or t
	compress string // the program that does it
	verbose  bool
	toStdout bool
	noTime   bool
	noOwner  bool
	suffix   bool // the archive's name tells how to compress it
}

// CmdGNUTar handles GNU tar(1).
func CmdGNUTar(_ context.Context, p *shell.Proc) int {
	t := tarRun{p: p, dir: p.Sh.Dir, noOwner: p.Sh.FS.User != "root"}
	return t.run()
}

// BusyBoxTar returns the tar applet of a BusyBox of the given version.
func BusyBoxTar(version, built string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		t := tarRun{
			p: p, dir: p.Sh.Dir, noOwner: p.Sh.FS.User != "root",
			banner: "BusyBox v" + version + " (" + built + ") multi-call binary.\n\n",
		}
		return t.run()
	}
}

// fail reports a fatal error in the words of the tar that this is.
func (t *tarRun) fail(gnu, busyBox string) int {
	if t.banner != "" {
		t.p.Errorf("tar: %s", busyBox)
		return 1
	}
	t.p.Errorf("tar: %s\ntar: Error is not recoverable: exiting now", gnu)
	return 2
}

// misused reports a wrong command line.
func (t *tarRun) misused(code int, gnu, busyBox string) int {
	if t.banner == "" {
		t.p.Errorf("tar: %s%s", gnu, tarHint)
		return code
	}
	if busyBox != "" {
		t.p.Errorf("tar: %s", busyBox)
	}
	t.p.Errorf("%s%s", t.banner, busyBoxTarUsage)
	return 1
}

func (t *tarRun) run() int {
	if code := t.parse(); code != 0 {
		return code
	}
	if t.mode == 0 {
		return t.misused(2, "You must specify one of the '-Acdtrux', '--delete' or '--test-label' options", "")
	}
	if t.mode == 'V' {
		name, v := "GNU tar", "1.35"
		if t.banner != "" {
			_, v, _ = strings.Cut(t.banner, " v")
			v, _, _ = strings.Cut(v, " ")
			name = "busybox"
		}
		t.p.Printf("tar (%s) %s\n", name, v)
		if t.banner == "" {
			t.p.Printf("Copyright (C) 2023 Free Software Foundation, Inc.\n" +
				"License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n" +
				"This is free software: you are free to change and redistribute it.\n" +
				"There is NO WARRANTY, to the extent permitted by law.\n\n" +
				"Written by John Gilmore and Jay Fenlason.\n")
		}
		return 0
	}
	if t.mode != 'c' {
		return t.read()
	}
	if len(t.names) == 0 {
		if t.banner != "" {
			t.p.Errorf("tar: empty archive")
			return 1
		}
		return t.misused(2, "Cowardly refusing to create an empty archive", "")
	}
	return t.create()
}

// parse reads the command line; it returns an exit status if it is wrong.
func (t *tarRun) parse() int {
	args := t.p.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case arg == "--":
			for _, name := range args[i+1:] {
				t.names = append(t.names, tarName{t.dir, name})
			}
			return 0
		case strings.HasPrefix(arg, "--"):
			name, val, given := strings.Cut(arg[2:], "=")
			if slices.Contains([]string{"file", "directory", "exclude", "strip-components", "files-from", "exclude-from"}, name) && !given {
				var ok bool
				if val, ok = next(); !ok {
					return t.misused(64, "option '--"+name+"' requires an argument", "option requires an argument: "+name)
				}
			}
			if code := t.long(name, val); code != 0 {
				return code
			}
		case strings.HasPrefix(arg, "-") && arg != "-", i == 0:
			flags := strings.TrimPrefix(arg, "-")
			for j := 0; j < len(flags); j++ {
				c, val := flags[j], ""
				if strings.IndexByte("fCTXbHV", c) >= 0 {
					val = flags[j+1:]
					if flags == arg || val == "" { // without a dash, the values follow in turn
						var ok bool
						if val, ok = next(); !ok {
							gnu, code := fmt.Sprintf("Old option '%c' requires an argument.", c), 2
							if flags != arg {
								gnu, code = fmt.Sprintf("option requires an argument -- '%c'", c), 64
							}
							return t.misused(code, gnu, fmt.Sprintf("option requires an argument: %c", c))
						}
					} else {
						j = len(flags)
					}
				}
				if code := t.short(c, val); code != 0 {
					return code
				}
			}
		default:
			t.names = append(t.names, tarName{t.dir, arg})
		}
	}
	return 0
}

// short takes a one-letter option.
func (t *tarRun) short(c byte, val string) int {
	switch c {
	case 'c', 'x', 't':
		t.mode = c
	case 'f':
		t.archive = val
	case 'C':
		dir := path.Join(t.dir, val)
		if path.IsAbs(val) {
			dir = path.Clean(val)
		}
		if n, err := t.p.Sh.FS.Stat(dir); err != nil || !n.Mode.IsDir() {
			why := "Not a directory"
			if err != nil {
				why = vfsErrText(err)
			}
			return t.fail(val+": Cannot open: "+why, "can't change directory to '"+val+"': "+why)
		}
		t.dir = dir
	case 'T':
		raw, err := t.p.Sh.FS.ReadFile(t.p.Abs(val))
		if err != nil {
			return t.fail(val+": Cannot open: "+vfsErrText(err), "can't open '"+val+"': "+vfsErrText(err))
		}
		for name := range strings.Lines(string(raw)) {
			if name = strings.TrimRight(name, "\r\n"); name != "" {
				t.names = append(t.names, tarName{t.dir, name})
			}
		}
	case 'v':
		t.verbose = true
	case 'O':
		t.toStdout = true
	case 'm':
		t.noTime = true
	case 'o':
		t.noOwner = true
	case 'a':
		t.suffix = true
	case 'z':
		t.compress = "gzip"
	case 'j':
		t.compress = "bzip2"
	case 'J':
		t.compress = "xz"
	case 'Z':
		t.compress = "compress"
	case 'p', 'k', 'h', 'X', 'P', 'S', 'w', 'U', 'l', 'W', 'B', 'i', 's', 'b', 'H', 'V', 'n', 'u', 'r', 'A', 'd':
	default:
		return t.misused(64, fmt.Sprintf("invalid option -- '%c'", c), fmt.Sprintf("unrecognized option: %c", c))
	}
	return 0
}

// long takes an option by name.
func (t *tarRun) long(name, val string) int {
	letters := map[string]byte{
		"create": 'c', "extract": 'x', "get": 'x', "list": 't', "file": 'f', "directory": 'C', "files-from": 'T', "verbose": 'v',
		"to-stdout": 'O', "touch": 'm', "no-same-owner": 'o', "auto-compress": 'a', "gzip": 'z', "gunzip": 'z', "ungzip": 'z',
		"bzip2": 'j', "xz": 'J', "compress": 'Z',
	}
	if c := letters[name]; c != 0 {
		return t.short(c, val)
	}
	switch name {
	case "exclude":
		t.exclude = append(t.exclude, val)
	case "strip-components":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return t.fail(val+": Invalid number of elements", "invalid number '"+val+"'")
		}
		t.strip = n
	case "zstd", "lzma", "lzip", "lzop":
		t.compress = name
	case "version":
		t.mode = 'V'
	case "overwrite", "no-recursion", "numeric-owner", "no-same-permissions", "same-permissions", "preserve-permissions", "exclude-from",
		"dereference", "keep-old-files", "same-owner": // these change nothing that shows
	case "absolute-names", "sparse", "wildcards", "no-wildcards", "anchored", "warning", "checkpoint", "totals", "one-file-system",
		"ignore-failed-read",
		"ignore-zeros", "owner", "group", "mode", "mtime", "sort", "format", "posix", "xattrs", "no-xattrs", "acls", "no-acls", "selinux",
		"no-selinux",
		"transform", "skip-old-files", "unlink-first", "null", "verbatim-files-from", "exclude-vcs", "remove-files", "hard-dereference",
		"delay-directory-restore", "no-overwrite-dir", "overwrite-dir", "keep-newer-files", "occurrence", "blocking-factor", "record-size",
		"no-auto-compress", "force-local", "show-transformed-names", "verify", "interactive", "confirmation", "utc", "full-time":
		if t.banner != "" {
			return t.misused(1, "", "unrecognized option: "+name)
		}
	default:
		return t.misused(64, "unrecognized option '--"+name+"'", "unrecognized option: "+name)
	}
	return 0
}

// modeBits are the bits of a mode that Go keeps elsewhere.
var modeBits = map[fs.FileMode]int64{fs.ModeSetuid: 0o4000, fs.ModeSetgid: 0o2000, fs.ModeSticky: 0o1000}

// excluded reports whether --exclude names a member. A pattern matches at the
// start of any component, and its * matches a slash too.
func (t *tarRun) excluded(name string) bool {
	name = strings.Trim(name, "/")
	for _, pattern := range t.exclude {
		pattern = strings.ReplaceAll(strings.TrimSuffix(pattern, "/"), "/", "\x01")
		for rest := name; ; {
			if ok, err := path.Match(pattern, strings.ReplaceAll(rest, "/", "\x01")); err == nil && ok {
				return true
			}
			_, after, more := strings.Cut(rest, "/")
			if !more {
				break
			}
			rest = after
		}
	}
	return false
}

// ids are a filesystem's accounts, by name.
type ids struct {
	fsys *vfs.FS
	seen map[string]int
}

// number returns the id of an account or group, which may be a number.
func (d *ids) number(name string, group bool) int {
	if n, err := strconv.Atoi(name); err == nil {
		return n
	}
	if name == "root" {
		return 0
	}
	file := "/etc/passwd"
	if group {
		file = "/etc/group"
	}
	id, ok := d.seen[file+name]
	if !ok {
		id = -1
		raw, _ := d.fsys.ReadFile(file) //nolint:errcheck // no file, no accounts
		for line := range strings.Lines(string(raw)) {
			if f := strings.Split(line, ":"); len(f) > 2 && f[0] == name {
				if n, err := strconv.Atoi(strings.TrimSpace(f[2])); err == nil {
					id = n
				}
				break
			}
		}
		d.seen[file+name] = id
	}
	return id
}

// tarWriter is an archive being made.
type tarWriter struct {
	*tarRun

	tw       *tar.Writer
	ids      *ids
	links    map[string]string // the member each file was first stored as
	out      io.Writer         // where member names are listed
	archive  string            // absolute, or ""
	size     int64
	entries  int
	stripped bool // the message about leading slashes has been given
	status   int
}

func (t *tarRun) create() int {
	if t.suffix {
		for suffix, prog := range map[string]string{"gz": "gzip", "tgz": "gzip", "bz2": "bzip2", "tbz": "bzip2", "xz": "xz", "txz": "xz",
			"zst": "zstd"} {
			if strings.HasSuffix(t.archive, "."+suffix) {
				t.compress = prog
			}
		}
	}
	toFile := t.archive != "" && t.archive != "-"
	w := tarWriter{tarRun: t, ids: &ids{t.p.Sh.FS, map[string]int{}}, links: map[string]string{}, out: t.p.Stdout}
	if toFile {
		w.archive = t.p.Abs(t.archive)
		if err := t.p.Sh.FS.WriteFile(w.archive, nil, 0o644, false); err != nil {
			why := vfsErrText(err)
			return t.fail(t.archive+": Cannot open: "+why, "can't open '"+t.archive+"': "+why)
		}
	} else {
		w.out = t.p.Stderr
	}
	var buf bytes.Buffer
	var out io.Writer = &buf
	var gz *gzip.Writer
	switch t.compress {
	case "":
	case "gzip":
		gz = gzip.NewWriter(&buf)
		out = gz
	default: // as on a host without the program
		if t.banner != "" {
			t.p.Errorf("tar: can't execute '%s': No such file or directory", t.compress)
			return 1
		}
		t.p.Errorf("/bin/sh: 1: %s: not found\ntar: Child returned status 127\ntar: Error is not recoverable: exiting now", t.compress)
		return 2
	}
	plain := &countWriter{w: out}
	w.tw = tar.NewWriter(plain)
	for _, n := range t.names {
		abs := n.name
		if !path.IsAbs(abs) {
			abs = path.Join(n.dir, abs)
		}
		if err := w.add(path.Clean(abs), n.name); err != nil {
			if t.banner != "" {
				t.p.Errorf("tar: write error: No space left on device")
				return 1
			}
			return t.fail(cmp.Or(t.archive, "-")+": Wrote only 4096 of 10240 bytes", "")
		}
	}
	err := w.tw.Close()
	if t.banner == "" && err == nil { // GNU tar writes whole records
		_, err = plain.Write(make([]byte, (10240-plain.n%10240)%10240))
	}
	if gz != nil && err == nil {
		err = gz.Close()
	}
	if err != nil {
		return t.fail(err.Error(), err.Error())
	}
	if toFile {
		if err := t.p.Sh.FS.WriteFile(w.archive, buf.Bytes(), 0o644, false); err != nil {
			return t.fail(t.archive+": Cannot write: "+vfsErrText(err), "write error: "+vfsErrText(err))
		}
	} else if _, err := t.p.Stdout.Write(buf.Bytes()); err != nil {
		return 2
	}
	if w.status != 0 {
		if t.banner != "" {
			t.p.Errorf("tar: error exit delayed from previous errors")
		} else {
			t.p.Errorf("tar: Exiting with failure status due to previous errors")
		}
	}
	return w.status
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

// add stores the file abs, and what is in it, as name.
func (w *tarWriter) add(abs, name string) error {
	if w.excluded(name) {
		return nil
	}
	fsys, gnu := w.p.Sh.FS, w.banner == ""
	node, err := fsys.Lstat(abs)
	if err != nil {
		if gnu {
			w.p.Errorf("tar: %s: Cannot stat: %s", name, vfsErrText(err))
			w.status = 2
		} else {
			w.p.Errorf("tar: %s: %s", name, vfsErrText(err))
			w.status = 1
		}
		return nil
	}
	member := strings.TrimLeft(name, "/")
	if member != name && !w.stripped {
		w.stripped = true
		if gnu {
			w.p.Errorf("tar: Removing leading `/' from member names")
		} else {
			w.p.Errorf("tar: removing leading '/' from member names")
		}
	}
	if abs == w.archive {
		if gnu {
			w.p.Errorf("tar: %s: archive cannot contain itself; not dumped", name)
		} else {
			w.p.Errorf("tar: %s: file is the archive; skipping", name)
		}
		return nil
	}
	if node.Mode.IsDir() {
		name, member = strings.TrimRight(name, "/")+"/", strings.TrimRight(member, "/")+"/"
		if member == "/" {
			member = "./"
		}
	}
	hdr := &tar.Header{
		Name: member, Mode: int64(node.Mode.Perm()), ModTime: node.MTime.Truncate(time.Second), Uname: node.Owner, Gname: node.Group,
		Uid: max(w.ids.number(node.Owner, false), 0), Gid: max(w.ids.number(node.Group, true), 0), Format: tar.FormatGNU,
	}
	for bit, to := range modeBits {
		if node.Mode&bit != 0 {
			hdr.Mode |= to
		}
	}
	var data []byte
	switch {
	case node.Mode.IsDir():
		hdr.Typeflag = tar.TypeDir
	case node.Mode&fs.ModeSymlink != 0:
		hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, node.Target
	case node.Mode&fs.ModeCharDevice != 0:
		hdr.Typeflag, hdr.Devmajor, hdr.Devminor = tar.TypeChar, int64(node.Major), int64(node.Minor)
	case node.Mode&fs.ModeDevice != 0:
		hdr.Typeflag, hdr.Devmajor, hdr.Devminor = tar.TypeBlock, int64(node.Major), int64(node.Minor)
	case node.Mode&fs.ModeNamedPipe != 0:
		hdr.Typeflag = tar.TypeFifo
	case node.Mode&fs.ModeSocket != 0:
		if gnu {
			w.p.Errorf("tar: %s: socket ignored", name)
		}
		return nil
	case gnu && w.links[abs] != "":
		hdr.Typeflag, hdr.Linkname = tar.TypeLink, w.links[abs]
	default:
		if node.Size > vfs.MaxBytes-w.size {
			return errTarSize
		}
		if data, err = fsys.ReadFile(abs); err != nil {
			if gnu {
				w.p.Errorf("tar: %s: Cannot open: %s", name, vfsErrText(err))
				w.status = 2
			} else {
				w.p.Errorf("tar: can't open '%s': %s", name, vfsErrText(err))
				w.status = 1
			}
			return nil
		}
		hdr.Typeflag, hdr.Size = tar.TypeReg, int64(len(data))
		if gnu && len(w.names) > 1 {
			if len(w.links) == 0 && member != name {
				w.p.Errorf("tar: Removing leading `/' from hard link targets")
			}
			w.links[abs] = member
		}
	}
	w.size += int64(len(data)) + 512
	if w.entries++; w.entries > maxTarEntries || w.size > vfs.MaxBytes {
		return errTarSize
	}
	if w.verbose {
		if gnu {
			fmt.Fprintln(w.out, name)
		} else {
			fmt.Fprintln(w.out, member)
		}
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := w.tw.Write(data); err != nil {
		return err
	}
	if !node.Mode.IsDir() {
		return nil
	}
	kids, err := fsys.ReadDir(abs)
	if err != nil {
		w.p.Errorf("tar: %s: Cannot open: %s", strings.TrimSuffix(name, "/"), vfsErrText(err))
		w.status = 2
		return nil
	}
	for _, kid := range kids {
		if err := w.add(path.Join(abs, kid), name+kid); err != nil {
			return err
		}
	}
	return nil
}

// read lists or extracts the archive.
func (t *tarRun) read() int {
	p := t.p
	var raw []byte
	var err error
	if t.archive == "" || t.archive == "-" {
		if p.Stdin != nil {
			raw, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		}
	} else {
		raw, err = p.Sh.FS.ReadFile(p.Abs(t.archive))
	}
	if err != nil {
		why := vfsErrText(err)
		return t.fail(t.archive+": Cannot open: "+why, "can't open '"+t.archive+"': "+why)
	}
	var in io.Reader = bytes.NewReader(raw)
	switch {
	case bytes.HasPrefix(raw, []byte("\x1f\x8b")):
		gz, err := gzip.NewReader(in)
		if err != nil {
			return t.fail("Child returned status 1", "short read")
		}
		in = io.LimitReader(gz, vfs.MaxBytes)
	case bytes.HasPrefix(raw, []byte("BZh")):
		in = io.LimitReader(bzip2.NewReader(in), vfs.MaxBytes)
	case t.compress == "gzip" && t.banner != "":
		p.Errorf("tar: invalid magic\ntar: short read")
		return 1
	case t.compress == "gzip":
		p.Errorf("\ngzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now")
		return 2
	default:
	}
	return t.members(tar.NewReader(in), len(raw) == 0)
}

// members goes through an archive's members.
func (t *tarRun) members(tr *tar.Reader, blank bool) int {
	p := t.p
	zone := env.LocalZone(p)
	accounts := &ids{p.Sh.FS, map[string]int{}}
	found := make([]bool, len(t.names))
	var size int64
	for entries := 0; ; entries++ {
		hdr, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF) && !blank:
			code := 0
			for i, ok := range found {
				if ok {
					continue
				}
				if code = 2; t.banner != "" {
					p.Errorf("tar: %s: not found in archive", t.names[i].name)
					return 1
				}
				p.Errorf("tar: %s: Not found in archive", t.names[i].name)
			}
			if code != 0 {
				p.Errorf("tar: Exiting with failure status due to previous errors")
			}
			return code
		case err != nil && t.banner != "":
			if blank {
				p.Errorf("tar: short read")
			} else {
				p.Errorf("tar: invalid tar magic")
			}
			return 1
		case err != nil && entries == 0:
			p.Errorf("tar: This does not look like a tar archive")
			if errors.Is(err, tar.ErrHeader) {
				p.Errorf("tar: Skipping to next header")
			}
			p.Errorf("tar: Exiting with failure status due to previous errors")
			return 2
		case err != nil:
			return t.fail("Unexpected EOF in archive", "")
		case entries >= maxTarEntries:
			return t.fail(hdr.Name+": Cannot open: No space left on device", "can't open '"+hdr.Name+"': No space left on device")
		default:
		}
		name := strings.Trim(hdr.Name, "/")
		wanted := len(t.names) == 0
		for i, n := range t.names {
			if want := strings.Trim(n.name, "/"); name == want || strings.HasPrefix(name, want+"/") {
				wanted, found[i] = true, true
			}
		}
		if !wanted || t.excluded(name) {
			continue
		}
		if t.mode == 't' {
			if t.verbose {
				p.Printf("%s\n", t.line(hdr, zone))
			} else {
				p.Printf("%s\n", hdr.Name)
			}
			continue
		}
		rel := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if t.strip > 0 {
			parts := strings.Split(rel, "/")
			if len(parts) <= t.strip {
				if t.banner != "" && t.verbose {
					p.Printf("%s\n", hdr.Name)
				}
				continue
			}
			rel = path.Join(parts[t.strip:]...)
		}
		if t.verbose {
			out := p.Stdout
			if t.toStdout {
				out = p.Stderr
			}
			fmt.Fprintln(out, hdr.Name)
		}
		if rel == "" {
			continue
		}
		n, err := t.extract(tr, hdr, path.Join(t.dir, rel), vfs.MaxBytes-size, accounts)
		if size += n; err != nil {
			why := "No space left on device"
			if !errors.Is(err, errTarSize) {
				why = vfsErrText(err)
			}
			return t.fail(hdr.Name+": Cannot open: "+why, "can't open '"+hdr.Name+"': "+why)
		}
	}
}

// line is a member as tar -tv has it.
func (t *tarRun) line(hdr *tar.Header, zone *time.Location) string {
	mode := []byte(hdr.FileInfo().Mode().Perm().String())
	link := ""
	switch hdr.Typeflag {
	case tar.TypeDir:
		mode[0] = 'd'
	case tar.TypeSymlink:
		mode[0], link = 'l', " -> "+hdr.Linkname
	case tar.TypeLink:
		if link = " link to " + hdr.Linkname; t.banner != "" {
			link = " -> " + hdr.Linkname
		} else {
			mode[0] = 'h'
		}
	case tar.TypeChar:
		mode[0] = 'c'
	case tar.TypeBlock:
		mode[0] = 'b'
	case tar.TypeFifo:
		mode[0] = 'p'
	default:
	}
	for _, s := range []struct {
		bit int64
		at  int
		set byte
	}{{0o4000, 3, 's'}, {0o2000, 6, 's'}, {0o1000, 9, 't'}} {
		if hdr.Mode&s.bit != 0 {
			if mode[s.at] == '-' {
				s.set -= 'a' - 'A'
			}
			mode[s.at] = s.set
		}
	}
	owner := cmp.Or(hdr.Uname, strconv.Itoa(hdr.Uid)) + "/" + cmp.Or(hdr.Gname, strconv.Itoa(hdr.Gid))
	if t.banner != "" {
		return fmt.Sprintf("%s %s %9d %s %s%s", mode, owner, hdr.Size, hdr.ModTime.In(zone).Format(time.DateTime), hdr.Name, link)
	}
	return fmt.Sprintf("%s %s %*d %s %s%s", mode, owner, max(18-len(owner), 1), hdr.Size, hdr.ModTime.In(zone).Format("2006-01-02 15:04"), hdr.Name,
		link)
}

// extract stores the member hdr at dst, taking up to room bytes, and returns
// how many it took.
func (t *tarRun) extract(tr io.Reader, hdr *tar.Header, dst string, room int64, accounts *ids) (int64, error) {
	fsys := t.p.Sh.FS
	mode := fs.FileMode(hdr.Mode & 0o777) //nolint:gosec // masked
	if t.toStdout {
		if hdr.Typeflag != tar.TypeReg {
			return 0, nil
		}
		return io.Copy(t.p.Stdout, io.LimitReader(tr, room))
	}
	if hdr.Typeflag == tar.TypeDir {
		if err := mkdirParents(fsys, dst, mode); err != nil {
			return 0, err
		}
	} else if err := mkdirParents(fsys, path.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	var size int64
	switch hdr.Typeflag {
	case tar.TypeDir:
	case tar.TypeSymlink:
		_ = fsys.Symlink(hdr.Linkname, dst) //nolint:errcheck // best-effort symlink
		return 0, nil
	case tar.TypeLink:
		src := path.Join(t.dir, path.Clean("/"+hdr.Linkname))
		if src == dst {
			return 0, nil
		}
		data, err := fsys.ReadFile(src)
		if err != nil {
			return 0, err
		}
		if err := fsys.WriteFile(dst, data, mode, false); err != nil {
			return 0, err
		}
	case tar.TypeReg:
		data, err := io.ReadAll(io.LimitReader(tr, room+1))
		if err != nil || int64(len(data)) > room {
			return 0, errTarSize
		}
		if err := fsys.WriteFile(dst, data, mode, false); err != nil {
			return 0, err
		}
		size = int64(len(data))
	default:
		return 0, nil
	}
	if !t.noOwner {
		owner, group := hdr.Uname, hdr.Gname
		if owner == "" || accounts.number(owner, false) < 0 {
			owner = strconv.Itoa(hdr.Uid)
		}
		if group == "" || accounts.number(group, true) < 0 {
			group = strconv.Itoa(hdr.Gid)
		}
		if owner == "0" {
			owner = "root"
		}
		if group == "0" && accounts.number("root", true) == 0 {
			group = "root"
		}
		for bit, from := range modeBits {
			if hdr.Mode&from != 0 {
				mode |= bit
			}
		}
		_ = fsys.Chown(dst, owner, group) //nolint:errcheck // it was just made
		_ = fsys.Chmod(dst, mode)         //nolint:errcheck // it was just made
	}
	if !t.noTime {
		_ = fsys.Chtimes(dst, hdr.ModTime.UTC()) //nolint:errcheck // it was just made
	}
	return size, nil
}
