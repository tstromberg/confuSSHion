package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// limitedBuffer is a bytes.Buffer that refuses to grow past max bytes.
type limitedBuffer struct {
	bytes.Buffer

	max   int
	lines int // how many head reads from it before it closes the pipe, or 0
	taken int // lines so far, if that matters
}

// closed reports whether nobody reads any more.
func (b *limitedBuffer) closed() bool { return b.lines > 0 && b.taken >= b.lines }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.closed() {
		return len(p), nil
	}
	if b.lines > 0 {
		b.taken += bytes.Count(p, []byte("\n"))
	}
	if b.Len()+len(p) > b.max {
		return 0, vfs.ErrNoSpace
	}
	return b.Buffer.Write(p)
}

// fileWriter collects a command's output to a file and stores it when the
// command ends.
type fileWriter struct {
	fs   *vfs.FS
	name string // as the user wrote it
	path string
	buf  limitedBuffer

	full    bool   // the file takes no data at all
	seen    int    // the length of buf when the last program to write ended
	by      string // that program
	builtin bool   // whether the shell itself ran it
}

func (w *fileWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}

func (w *fileWriter) close() error {
	if w.buf.Len() == 0 {
		return nil
	}
	data := bytes.Clone(w.buf.Bytes())
	w.buf.Reset() // exec may keep the file open
	w.seen = 0
	return w.fs.WriteFile(w.path, data, 0o644, true)
}

// wrote notes that the program by, or the shell's builtin of that name, has
// ended with status. If its output went to a full device, wrote reports that
// as by does and returns the status by then ends with.
func (s *Shell) wrote(f fds, by string, builtin bool, status int) int {
	w, ok := f.out.(*fileWriter)
	if !ok || w.buf.Len() == w.seen {
		return status
	}
	w.seen, w.by, w.builtin = w.buf.Len(), path.Base(by), builtin
	if !w.full {
		return status
	}
	w.buf.Reset()
	w.seen = 0
	return s.writeError(f.err, w, vfs.ErrNoSpace)
}

// writeError reports that the output w holds could not be stored, in the
// words of the program that wrote it, and returns its exit status.
func (s *Shell) writeError(errs io.Writer, w *fileWriter, err error) int {
	why := Strerror(err)
	if w.builtin {
		switch s.Dialect {
		case DialectDash:
			s.errorf(errs, "%s: %[1]s: I/O error", w.by)
		case DialectAsh: // FreeBSD's
			printf(errs, "%s: write error on stdout\n", w.by)
			return 2
		case DialectBusyBox:
			printf(errs, "%s: write error: %s\n", s.Params[0], why)
		default:
			s.errorf(errs, "%s: write error: %s", w.by, why)
		}
		return 1
	}
	switch _, busyBox := s.FS.Stat("/bin/busybox"); {
	case busyBox == nil:
		printf(errs, "%s: write error: %s\n", w.by, why)
		return 1
	case freeBSDFamily(s.FS) && w.by == "ls": // does not look
		return 0
	case freeBSDFamily(s.FS):
		printf(errs, "%s: stdout: %s\n", w.by, why)
		return 1
	case w.by == "curl": // says so only without -s
		return 23
	case w.by == "sed":
		printf(errs, "sed: couldn't flush stdout: %s\n", why)
		return 4
	case w.by == "awk" || w.by == "gawk":
		printf(errs, "%s: warning: error writing standard output: %s\n", w.by, why)
		return 1
	case w.by == "sort":
		printf(errs, "sort: fflush failed: 'standard output': %s\nsort: write error\n", why)
		return 2
	case w.by == "gzip" || w.by == "zcat" || w.by == "gunzip":
		printf(errs, "\ngzip: stdout: %s\n", why)
		return 1
	case w.by == "ls" || w.by == "grep":
		printf(errs, "%s: write error: %s\n", w.by, why)
		return 2
	default:
		printf(errs, "%s: write error: %s\n", w.by, why)
		return 1
	}
}

// socket is a TCP connection a bash /dev/tcp/HOST/PORT redirection opened.
type socket struct{ io.ReadWriteCloser }

// isSocket reports whether r is a socket a redirection opened.
func isSocket(r io.Reader) bool {
	_, ok := r.(*socket)
	return ok
}

// opened holds what one command's redirections opened.
type opened struct {
	fds   map[int]*socket // descriptors above 2, such as 5<>/dev/tcp/HOST/PORT
	files []*fileWriter
	socks []*socket
}

// closeSockets closes the sockets the command opened, except those kept,
// which exec without a command keeps open for the rest of the shell.
func (op *opened) closeSockets(kept map[int]*socket) {
	keep := slices.Collect(maps.Values(kept))
	for _, sk := range op.socks {
		if !slices.Contains(keep, sk) {
			_ = sk.Close() //nolint:errcheck // nothing to report on a simulated socket
		}
	}
}

// tcpTarget splits a /dev/tcp/HOST/PORT redirection target, which bash and
// ksh93 connect to.
func (s *Shell) tcpTarget(name string) (host, port string, ok bool) {
	if s.OpenTCP == nil || (s.Dialect != DialectBash && s.Dialect != DialectKsh) {
		return "", "", false
	}
	rest, ok := strings.CutPrefix(name, "/dev/tcp/")
	if !ok {
		return "", "", false
	}
	host, port, ok = strings.Cut(rest, "/")
	return host, port, ok && host != "" && port != "" && !strings.Contains(port, "/")
}

// connect opens the socket a /dev/tcp redirection names.
func (s *Shell) connect(ctx context.Context, op *opened, f fds, name, host, port string) (*socket, error) {
	conn, err := s.OpenTCP(ctx, s.FS, host, port)
	if err != nil {
		// bash reports connect(2) failing, without a line, and then the
		// redirection.
		if s.Dialect == DialectBash {
			printf(f.err, "%s: connect: %v\n", s.Params[0], err)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sk := &socket{conn}
	op.socks = append(op.socks, sk)
	return sk, nil
}

// fdSocket returns the socket open on descriptor name, if any.
func (s *Shell) fdSocket(op *opened, f fds, name string) *socket {
	n, err := strconv.Atoi(name)
	var v any
	switch {
	case err != nil:
		return nil
	case n == 0:
		v = f.in
	case n == 1:
		v = f.out
	case n == 2:
		v = f.err
	case op.fds[n] != nil:
		return op.fds[n]
	default:
		return s.sockets[n]
	}
	if sk, ok := v.(*socket); ok {
		return sk
	}
	return nil
}

// redirect applies redirs, in order, to f. What it opens is returned, to be
// closed when the command ends.
func (s *Shell) redirect(ctx context.Context, redirs []*syntax.Redirect, f fds) (fds, *opened, error) {
	op := &opened{}
	for _, redir := range redirs {
		fd := -1 // the operator's default
		if redir.N != nil {
			if n, err := strconv.Atoi(redir.N.Value); err == nil {
				fd = n
			}
		}

		switch redir.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			body, err := s.heredoc(ctx, redir.Word, redir.Hdoc)
			if err != nil {
				return f, op, err
			}
			f.in = strings.NewReader(body)
			continue
		case syntax.WordHdoc:
			body, err := s.literal(ctx, redir.Word)
			if err != nil {
				return f, op, err
			}
			f.in = strings.NewReader(body + "\n")
			continue
		case syntax.DplIn:
			// Only a socket changes what duplicated input reads.
			name, err := s.literal(ctx, redir.Word)
			if err != nil {
				return f, op, err
			}
			if sk := s.fdSocket(op, f, name); sk != nil && fd <= 0 {
				f.in = sk
			}
			continue
		case syntax.RdrIn, syntax.RdrInOut:
			name, err := s.literal(ctx, redir.Word)
			if err != nil {
				return f, op, err
			}
			if host, port, ok := s.tcpTarget(name); ok {
				sk, err := s.connect(ctx, op, f, name, host, port)
				if err != nil {
					return f, op, err
				}
				op.bindSocket(&f, fd, sk)
				continue
			}
			data, err := s.FS.ReadFile(s.abs(name))
			if err != nil {
				return f, op, s.redirOpenError(name, err)
			}
			f.in = bytes.NewReader(data)
			continue
		default: // output redirection handled below
		}

		name, err := s.literal(ctx, redir.Word)
		if err != nil {
			return f, op, err
		}
		out, both, err := s.output(ctx, op, f, redir.Op, fd, name)
		if err != nil {
			return f, op, err
		}

		if both {
			f.out = out
			f.err = out
			continue
		}
		if sk, ok := out.(*socket); ok && (fd == 0 || fd >= 3) {
			op.bindSocket(&f, fd, sk) // such as 0>&1 once 1 is a socket
			continue
		}
		switch fd {
		case 2:
			f.err = out
		case -1, 1:
			f.out = out
		default: // programs here have no other descriptors
		}
	}
	return f, op, nil
}

// output opens the target of an output redirection rop, of descriptor fd,
// to name, reporting whether it takes both stdout and stderr.
func (s *Shell) output(ctx context.Context, op *opened, f fds, rop syntax.RedirOperator, fd int, name string) (io.Writer, bool, error) {
	var out io.Writer
	both := false
	switch rop {
	case syntax.DplOut:
		host, port, tcp := s.tcpTarget(name)
		switch {
		case name == "1":
			out = f.out
		case name == "2":
			out = f.err
		case name == "-":
			out = io.Discard
		case s.fdSocket(op, f, name) != nil:
			out = s.fdSocket(op, f, name)
		case tcp && fd == -1: // >& /dev/tcp/HOST/PORT: stdout and stderr
			sk, err := s.connect(ctx, op, f, name, host, port)
			if err != nil {
				return nil, false, err
			}
			out, both = sk, true
		case s.Dialect == DialectBash || s.Dialect == DialectDash || s.Dialect == DialectAsh:
			return nil, false, fmt.Errorf("%s: Bad file descriptor", name)
		default:
			return nil, false, fmt.Errorf("%s: bad file unit number", name)
		}
	case syntax.RdrOut, syntax.RdrClob, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
		both = rop == syntax.RdrAll || rop == syntax.AppAll
		if host, port, ok := s.tcpTarget(name); ok {
			sk, err := s.connect(ctx, op, f, name, host, port)
			if err != nil {
				return nil, false, err
			}
			out = sk
			break
		}
		appendMode := rop == syntax.AppOut || rop == syntax.AppAll
		absPath := s.abs(name)
		// The shell creates, or for ">" truncates, the file before the
		// command runs.
		if err := s.FS.WriteFile(absPath, nil, 0o644, appendMode); err != nil {
			return nil, false, s.redirCreateError(name, err)
		}
		fw := &fileWriter{fs: s.FS, name: name, path: absPath, buf: limitedBuffer{max: vfs.MaxBytes}}
		if _, err := s.FS.Stat(absPath); err == nil && absPath == "/dev/full" {
			fw.full = true
		}
		op.files = append(op.files, fw)
		out = fw
	default:
		s.unsupported("redirect", rop.String())
		return nil, false, errors.New("syntax error")
	}
	return out, both, nil
}

// bindSocket opens sk on descriptor fd, where -1 is the operator's default
// of stdin. A socket reads and writes, so 0 through 2 all hold it.
func (op *opened) bindSocket(f *fds, fd int, sk *socket) {
	switch fd {
	case -1, 0:
		f.in = sk
	case 1:
		f.out = sk
	case 2:
		f.err = sk
	default:
		if op.fds == nil {
			op.fds = make(map[int]*socket)
		}
		op.fds[fd] = sk
	}
}

func (s *Shell) redirOpenError(name string, err error) error {
	switch {
	case s.zos:
		return fmt.Errorf("%s: %s", name, zosErrText(err))
	case s.Dialect == DialectKsh:
		return fmt.Errorf("%s: cannot open", name)
	case s.Dialect == DialectDash && errors.Is(err, vfs.ErrNotExist):
		return fmt.Errorf("cannot open %s: No such file", name)
	case s.Dialect == DialectDash || s.Dialect == DialectAsh:
		return fmt.Errorf("cannot open %s: %s", name, Strerror(err))
	case s.Dialect == DialectBusyBox:
		return fmt.Errorf("can't open %s: %s", name, ashErrmsg(err, "no such file"))
	case s.pdksh:
		return fmt.Errorf("cannot open %s: %s", name, Strerror(err))
	default:
		return fmt.Errorf("%s: %s", name, Strerror(err))
	}
}

func (s *Shell) redirCreateError(name string, err error) error {
	switch {
	case s.zos:
		return fmt.Errorf("%s: %s", name, zosErrText(err))
	case s.Dialect == DialectKsh:
		return fmt.Errorf("%s: cannot create", name)
	case s.Dialect == DialectDash && errors.Is(err, vfs.ErrNotExist):
		return fmt.Errorf("cannot create %s: Directory nonexistent", name)
	case s.Dialect == DialectDash || s.Dialect == DialectAsh:
		return fmt.Errorf("cannot create %s: %s", name, Strerror(err))
	case s.Dialect == DialectBusyBox:
		return fmt.Errorf("can't create %s: %s", name, ashErrmsg(err, "nonexistent directory"))
	case s.pdksh:
		return fmt.Errorf("cannot create %s: %s", name, Strerror(err))
	default:
		return fmt.Errorf("%s: %s", name, Strerror(err))
	}
}

// zosErrText words err as the z/OS C runtime does, with its EDC message ID.
func zosErrText(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "EDC5129I No such file or directory."
	case errors.Is(err, vfs.ErrPerm):
		return "EDC5111I Permission denied."
	case errors.Is(err, vfs.ErrIsDir):
		return "EDC5123I Is a directory."
	case errors.Is(err, vfs.ErrNotDir):
		return "EDC5135I Not a directory."
	case errors.Is(err, vfs.ErrNoSpace):
		return "EDC5133I No space left on device."
	case errors.Is(err, vfs.ErrReadOnly):
		return "EDC5141I Read-only file system."
	default:
		return err.Error()
	}
}

// ashErrmsg words err as BusyBox ash's errmsg does: a missing file or
// directory as missing, which differs between a file opened and one created,
// and anything else as strerror(3) does.
func ashErrmsg(err error, missing string) string {
	if errors.Is(err, vfs.ErrNotExist) || errors.Is(err, vfs.ErrNotDir) {
		return missing
	}
	return Strerror(err)
}

// Strerror words err as strerror(3) does, for a program to print.
func Strerror(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	case errors.Is(err, vfs.ErrNoSpace):
		return "No space left on device"
	case errors.Is(err, vfs.ErrReadOnly):
		return "Read-only file system"
	default:
		return err.Error()
	}
}
