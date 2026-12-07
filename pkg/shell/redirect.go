package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// limitedBuffer is a bytes.Buffer that refuses to grow past max bytes.
type limitedBuffer struct {
	bytes.Buffer

	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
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
}

func (w *fileWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}

func (w *fileWriter) close() error {
	if w.buf.Len() == 0 {
		return nil
	}
	return w.fs.WriteFile(w.path, w.buf.Bytes(), 0o644, true)
}

// redirect applies redirs, in order, to f. Files opened for writing are
// returned, to be closed when the command ends.
func (s *Shell) redirect(ctx context.Context, redirs []*syntax.Redirect, f fds) (fds, []*fileWriter, error) {
	var files []*fileWriter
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
				return f, files, err
			}
			f.in = strings.NewReader(body)
			continue
		case syntax.WordHdoc:
			body, err := s.literal(ctx, redir.Word)
			if err != nil {
				return f, files, err
			}
			f.in = strings.NewReader(body + "\n")
			continue
		case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn:
			if redir.Op == syntax.DplIn {
				continue // duplicated input changes nothing a user can see
			}
			name, err := s.literal(ctx, redir.Word)
			if err != nil {
				return f, files, err
			}
			data, err := s.FS.ReadFile(s.abs(name))
			if err != nil {
				return f, files, s.redirOpenError(name, err)
			}
			f.in = bytes.NewReader(data)
			continue
		default: // output redirection handled below
		}

		name, err := s.literal(ctx, redir.Word)
		if err != nil {
			return f, files, err
		}
		var out io.Writer
		both := false
		switch redir.Op {
		case syntax.DplOut:
			switch name {
			case "1":
				out = f.out
			case "2":
				out = f.err
			case "-":
				out = io.Discard
			default:
				if s.Dialect == DialectBash || s.Dialect == DialectDash || s.Dialect == DialectAsh {
					return f, files, fmt.Errorf("%s: Bad file descriptor", name)
				}
				return f, files, fmt.Errorf("%s: bad file unit number", name)
			}
		case syntax.RdrOut, syntax.RdrClob, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
			both = redir.Op == syntax.RdrAll || redir.Op == syntax.AppAll
			appendMode := redir.Op == syntax.AppOut || redir.Op == syntax.AppAll
			absPath := s.abs(name)
			// The shell creates, or for ">" truncates, the file before the
			// command runs.
			if err := s.FS.WriteFile(absPath, nil, 0o644, appendMode); err != nil {
				return f, files, s.redirCreateError(name, err)
			}
			fw := &fileWriter{fs: s.FS, name: name, path: absPath, buf: limitedBuffer{max: vfs.MaxBytes}}
			files = append(files, fw)
			out = fw
		default:
			s.unsupported("redirect", redir.Op.String())
			return f, files, errors.New("syntax error")
		}

		if both {
			f.out = out
			f.err = out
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
	return f, files, nil
}

func (s *Shell) redirOpenError(name string, err error) error {
	switch {
	case s.Dialect == DialectKsh:
		return fmt.Errorf("%s: cannot open", name)
	case s.Dialect == DialectDash && errors.Is(err, vfs.ErrNotExist):
		return fmt.Errorf("cannot open %s: No such file", name)
	case s.Dialect == DialectDash || s.Dialect == DialectAsh:
		return fmt.Errorf("cannot open %s: %s", name, fsErrText(err))
	default:
		return fmt.Errorf("%s: %s", name, fsErrText(err))
	}
}

func (s *Shell) redirCreateError(name string, err error) error {
	switch {
	case s.Dialect == DialectKsh:
		return fmt.Errorf("%s: cannot create", name)
	case s.Dialect == DialectDash && errors.Is(err, vfs.ErrNotExist):
		return fmt.Errorf("cannot create %s: Directory nonexistent", name)
	case s.Dialect == DialectDash || s.Dialect == DialectAsh:
		return fmt.Errorf("cannot create %s: %s", name, fsErrText(err))
	default:
		return fmt.Errorf("%s: %s", name, fsErrText(err))
	}
}

func fsErrText(err error) string {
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
	default:
		return err.Error()
	}
}
