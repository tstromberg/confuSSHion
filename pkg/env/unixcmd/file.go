package unixcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// FileConfig is the file(1) a Linux persona ships: Christos Zoulas's file
// and libmagic, which every distribution packages.
type FileConfig struct {
	// Magic is the magic file path -v reports; empty means
	// "/etc/magic:/usr/share/misc/magic", as Debian, Fedora, and SUSE build it.
	Magic string
	// Loader and GNULinux, when set, are the dynamic loader and minimum
	// kernel that the persona's synthesized binaries report, for a
	// distribution whose glibc differs from its architecture's usual one.
	Loader   string
	GNULinux string
	// Release is the file release as major*100+minor: 546 for 5.46. The
	// releases personas ship are 503, 532, 535, 539, 545, and 546; others
	// behave as the nearest older one.
	Release int
}

// File returns the file(1) command described by c.
func File(c FileConfig) shell.Command {
	if c.Magic == "" {
		c.Magic = "/etc/magic:/usr/share/misc/magic"
		if c.Release < 532 {
			c.Magic = "/usr/share/misc/magic"
		}
	}
	return c.run
}

// fileBytesMax is how much of a file libmagic reads for its buffer tests:
// FILE_BYTES_MAX, which grew from 1 MiB to 7 MiB in 5.38.
func fileBytesMax(rel int) int64 {
	if rel >= 538 {
		return 7 << 20
	}
	return 1 << 20
}

type fileOpts struct {
	sep    string
	names  []string
	brief  bool
	follow bool
	nopad  bool
}

// fileUnmodeledOpts are the options of file 5.46 (OPTSTRING
// "bcCde:Ef:F:hiklLm:nNpP:rsSvzZ0" and its long forms) whose output this
// port does not produce; a command line using one is left to the model.
var fileUnmodeledOpts = map[string]bool{
	"c": true, "C": true, "d": true, "e": true, "E": true, "i": true, "k": true, "l": true, "m": true,
	"P": true, "s": true, "z": true, "Z": true, "0": true,
	"apple": true, "checking-printout": true, "compile": true, "debug": true, "exclude": true,
	"exclude-quiet": true, "extension": true, "help": true, "keep-going": true, "list": true,
	"magic-file": true, "mime": true, "mime-encoding": true, "mime-type": true, "parameter": true,
	"print0": true, "special-files": true, "uncompress": true, "uncompress-noreport": true,
}

// parse reads file's command line. Unless ok, the command is over and
// exits with code: it printed its version or usage, or was left to the
// model.
func (c FileConfig) parse(ctx context.Context, proc *shell.Proc) (opts fileOpts, code int, ok bool) {
	opts.sep = ":"
	args := proc.Args[1:]
	// getopt_long permutes: options may follow the names, up to "--".
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			opts.names = append(opts.names, args[i+1:]...)
			i = len(args)
			continue
		case len(arg) < 2 || arg[0] != '-':
			opts.names = append(opts.names, arg)
			continue
		case strings.HasPrefix(arg, "--"):
			name, val, hasVal := strings.Cut(arg[2:], "=")
			switch name {
			case "brief":
				opts.brief = true
			case "dereference":
				opts.follow = true
			case "no-dereference":
				opts.follow = false
			case "no-pad":
				opts.nopad = true
			case "no-buffer", "raw", "preserve-date", "no-sandbox":
			case "version":
				c.version(proc)
				return opts, 0, false
			case "separator", "files-from":
				if !hasVal {
					if i+1 == len(args) {
						proc.Errorf("file: option '--%s' requires an argument", name)
						return opts, c.usage(proc), false
					}
					i++
					val = args[i]
				}
				if name == "separator" {
					opts.sep = val
				} else if !c.readNames(proc, val, &opts) {
					return opts, 1, false
				}
			default:
				if fileUnmodeledOpts[name] {
					return opts, proc.Delegate(ctx), false
				}
				proc.Errorf("file: unrecognized option '%s'", arg)
				return opts, c.usage(proc), false
			}
			continue
		default:
		}
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'b':
				opts.brief = true
			case 'L':
				opts.follow = true
			case 'h':
				opts.follow = false
			case 'N':
				opts.nopad = true
			case 'n', 'r', 'p', 'S':
			case 'v':
				c.version(proc)
				return opts, 0, false
			case 'F', 'f':
				val := arg[j+1:]
				if val == "" {
					if i+1 == len(args) {
						proc.Errorf("file: option requires an argument -- '%c'", arg[j])
						return opts, c.usage(proc), false
					}
					i++
					val = args[i]
				}
				if arg[j] == 'F' {
					opts.sep = val
				} else if !c.readNames(proc, val, &opts) {
					return opts, 1, false
				}
				j = len(arg)
			default:
				if fileUnmodeledOpts[arg[j:j+1]] {
					return opts, proc.Delegate(ctx), false
				}
				proc.Errorf("file: invalid option -- '%c'", arg[j])
				return opts, c.usage(proc), false
			}
		}
	}
	return opts, 0, true
}

func (c FileConfig) run(ctx context.Context, p *shell.Proc) int {
	opts, code, ok := c.parse(ctx, p)
	if !ok {
		return code
	}
	if len(opts.names) == 0 {
		return c.usage(p)
	}
	wid := 0
	descs := make([]string, len(opts.names))
	for i, n := range opts.names {
		wid = max(wid, fileNameWidth(n))
		d, err := c.describe(p, n, opts.follow)
		if err != nil {
			return p.Delegate(ctx)
		}
		descs[i] = d
	}
	for i, n := range opts.names {
		if !opts.brief {
			shown := n
			if n == "-" {
				shown = "/dev/stdin"
			}
			pad := wid - fileNameWidth(n)
			if opts.nopad {
				pad = 0
			}
			p.Printf("%s%s%s ", fileEscapeName(shown), opts.sep, strings.Repeat(" ", max(pad, 0)))
		}
		p.Printf("%s\n", descs[i])
	}
	return 0
}

// readNames adds the names listed one per line in namefile, as -f does.
func (c FileConfig) readNames(p *shell.Proc, namefile string, o *fileOpts) bool {
	var data []byte
	var err error
	if namefile == "-" {
		data, err = io.ReadAll(io.LimitReader(p.Stdin, fileBytesMax(c.Release)))
	} else {
		data, err = p.Sh.FS.ReadFile(p.Abs(namefile))
	}
	if err != nil {
		p.Errorf("file: Cannot open `%s' (%s).", namefile, dumpErrText(err))
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if line != "" {
			o.names = append(o.names, line)
		}
	}
	return true
}

func (c FileConfig) usage(p *shell.Proc) int {
	switch {
	case c.Release < 532:
		p.Errorf("Usage: file [-bcikLhnNrsvz0] [-e test] [-f namefile] [-F separator] [-m magicfiles] file...\n" +
			"       file -C -m magicfiles\nTry `file --help' for more information.")
	case c.Release < 539:
		p.Errorf("Usage: file [-bcEhikLlNnprsvzZ0] [--apple] [--extension] [--mime-encoding] [--mime-type]\n" +
			"            [-e testname] [-F separator] [-f namefile] [-m magicfiles] file ...\n" +
			"       file -C [-m magicfiles]\n       file [--help]")
	default:
		p.Errorf("Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n" +
			"            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n" +
			"            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n" +
			"            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]")
	}
	return 1
}

func (c FileConfig) version(p *shell.Proc) {
	v := fmt.Sprintf("file-%d.%02d\nmagic file from %s\n", c.Release/100, c.Release%100, c.Magic)
	if c.Release < 532 {
		// 5.03 wrote its version to standard error.
		fmt.Fprint(p.Stderr, v) //nolint:errcheck // a failed write to a terminal is not reported
		return
	}
	p.Printf("%s", v)
}

// fileNameWidth is the column width file_mbswidth gives a name, where a
// byte that is not printable takes the four columns of its \ooo escape.
func fileNameWidth(name string) int {
	w := 0
	for _, r := range name {
		if r == utf8.RuneError || r < ' ' || r == 0x7f {
			w += 4
			continue
		}
		w++
	}
	return w
}

// fileEscapeName prints a name as fname_print does, with each unprintable
// byte as an octal escape.
func fileEscapeName(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); {
		r, n := utf8.DecodeRuneInString(name[i:])
		if r == utf8.RuneError || r < ' ' || r == 0x7f {
			fmt.Fprintf(&b, "\\%03o", name[i])
			i++
			continue
		}
		b.WriteString(name[i : i+n])
		i += n
	}
	return b.String()
}

// describe is what file prints for name: file_fsmagic's verdict on what
// stat reports, then file_buffer's on the content of a regular file. It
// fails only for content in a format left to the model.
func (c FileConfig) describe(p *shell.Proc, name string, follow bool) (string, error) {
	if name == "-" {
		// As file does after a short read, describe what was read.
		data, _ := io.ReadAll(io.LimitReader(p.Stdin, fileBytesMax(c.Release))) //nolint:errcheck // see above
		return c.content(fileInput{data: data, size: int64(len(data))})
	}
	fsys := p.Sh.FS
	abs := p.Abs(name)
	var node vfs.Node
	var err error
	if follow {
		node, err = fsys.Stat(abs)
	} else {
		node, err = fsys.Lstat(abs)
	}
	if err != nil {
		return fmt.Sprintf("cannot open `%s' (%s)", name, dumpErrText(err)), nil
	}

	// file_fsmagic joins what stat tells with commas, and sets a regular
	// file's content verdict off from them with a space.
	var parts []string
	for _, bit := range []struct {
		name string
		mode fs.FileMode
	}{{"setuid", fs.ModeSetuid}, {"setgid", fs.ModeSetgid}, {"sticky", fs.ModeSticky}} {
		if node.Mode&bit.mode != 0 {
			parts = append(parts, bit.name)
		}
	}
	kind := ""
	switch {
	case node.Mode.IsDir():
		kind = "directory"
	case node.Mode&fs.ModeCharDevice != 0:
		kind = fmt.Sprintf("character special (%d/%d)", node.Major, node.Minor)
	case node.Mode&fs.ModeDevice != 0:
		kind = fmt.Sprintf("block special (%d/%d)", node.Major, node.Minor)
	case node.Mode&fs.ModeNamedPipe != 0:
		kind = "fifo (named pipe)"
	case node.Mode&fs.ModeSocket != 0:
		kind = "socket"
	case node.Mode&fs.ModeSymlink != 0:
		kind = c.symlink(fsys, abs, node.Target)
	case node.Size == 0:
		kind = "empty"
	default:
	}
	if kind != "" {
		return strings.Join(append(parts, kind), ", "), nil
	}
	var b fileDesc
	b.add(strings.Join(parts, ", "))
	if err := fsys.Access(abs, 4); err != nil {
		if fsys.Access(abs, 2) == nil {
			b.add("writable,")
		}
		if fsys.Access(abs, 1) == nil {
			b.add("executable,")
		}
		b.add("regular file, no read permission")
		return b.String(), nil
	}

	// A file held in memory is read whole; one served from its Source, such
	// as a 291 MB synthesized jar, only as far as libmagic would read, with
	// the ELF reader seeking into the Source itself as pread would.
	in := fileInput{size: node.Size, mode: node.Mode, origin: node.Origin, base: node.Origin != "" || fsys.InBase(abs)}
	in.path, _ = fsys.Real(abs) //nolint:errcheck // stat just resolved it
	limit := int64(0)
	if node.Data == nil && node.Source != nil && node.Gen == nil && node.GenMeta == nil {
		limit = fileBytesMax(c.Release)
		in.at = node.Source
	}
	in.data, err = fsys.ReadFileLimit(abs, limit)
	if err != nil {
		return fmt.Sprintf("cannot open `%s' (%s)", name, dumpErrText(err)), nil
	}
	s, err := c.content(in)
	b.add(s)
	return b.String(), err
}

// symlink describes a link that -L did not follow.
func (c FileConfig) symlink(fsys *vfs.FS, abs, target string) string {
	q := func(s string) string {
		if c.Release < 532 {
			return "`" + s + "'"
		}
		return s
	}
	resolved := target
	if !path.IsAbs(target) {
		resolved = path.Join(path.Dir(abs), target)
	}
	if _, err := fsys.Stat(abs); err != nil {
		return "broken symbolic link to " + q(target)
	}
	if _, err := fsys.Stat(resolved); err != nil {
		return "broken symbolic link to " + q(target)
	}
	return "symbolic link to " + q(target)
}

// fileInput is what file_buffer examines.
type fileInput struct {
	at     io.ReaderAt // the whole file when data holds only its start
	path   string      // resolved path, for synthesized ELF build IDs
	origin string      // base-image path the file was copied from
	data   []byte
	size   int64
	mode   fs.FileMode
	base   bool // from the base image, or a copy of a file there
}

// readAt reads the file as pread does, short at its end.
func (in fileInput) readAt(off int64, n int) []byte {
	if off < 0 || n <= 0 || off >= in.size {
		return nil
	}
	n = int(min(int64(n), in.size-off))
	if in.at == nil || off+int64(n) <= int64(len(in.data)) {
		if off >= int64(len(in.data)) {
			return nil
		}
		return in.data[off:min(off+int64(n), int64(len(in.data)))]
	}
	buf := make([]byte, n)
	m, err := in.at.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	return buf[:m]
}

// content is file_buffer: the verdict on a regular file's bytes.
func (c FileConfig) content(in fileInput) (string, error) {
	data := in.data
	switch len(data) {
	case 0:
		return "empty", nil
	case 1:
		return "very short file (no magic)", nil
	default:
	}
	if s := fileTar(data); s != "" {
		return s, nil
	}
	if c.Release >= 535 {
		if s := fileJSON(c.Release, data); s != "" {
			return s, nil
		}
	}
	if bytes.HasPrefix(data, []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) {
		// Office documents and MSI packages: cdf.c reads their property
		// sections, which this port does not.
		return "", unmodeledError{}
	}
	if s, err := c.binaryMagic(in); s != "" || err != nil {
		return s, err
	}
	return c.textMagic(data), nil
}

// fileDesc builds a description as file_printf does: each part after the
// first is set off by a space unless it begins with a backspace.
type fileDesc struct{ b []byte }

func (d *fileDesc) add(s string) {
	if s == "" {
		return
	}
	if rest, ok := strings.CutPrefix(s, "\b"); ok {
		d.b = append(d.b, rest...)
		return
	}
	if len(d.b) > 0 {
		d.b = append(d.b, ' ')
	}
	d.b = append(d.b, s...)
}

func (d *fileDesc) String() string { return string(d.b) }
