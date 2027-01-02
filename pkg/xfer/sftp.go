package xfer

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// ServeSFTP serves the SFTP subsystem over rw backed strictly by fsys, starting
// in homeDir. Nothing touches the host filesystem.
func ServeSFTP(fsys *vfs.FS, homeDir string, rw io.ReadWriteCloser) error {
	start := time.Now()
	if homeDir == "" {
		homeDir = "/"
	}
	adapter := &sftpVFS{fsys: fsys, home: homeDir}
	handlers := sftp.Handlers{
		FileGet:  adapter,
		FilePut:  adapter,
		FileCmd:  adapter,
		FileList: adapter,
	}
	srv := sftp.NewRequestServer(rw, handlers, sftp.WithStartDirectory(homeDir))
	defer srv.Close() //nolint:errcheck // closing completed SFTP session
	err := srv.Serve()
	if errors.Is(err, io.EOF) {
		err = nil
	}
	status := ""
	if err != nil {
		status = err.Error()
	}
	fsys.RecordTransfer(vfs.Transfer{
		Tool:     "sftp",
		Received: adapter.rxBytes.Load(),
		Sent:     adapter.txBytes.Load(),
		Duration: time.Since(start),
		Status:   status,
	})
	return err
}

type sftpVFS struct {
	fsys    *vfs.FS
	home    string
	rxBytes atomic.Int64
	txBytes atomic.Int64
}

func (s *sftpVFS) resolve(p string) string {
	if p == "" || p == "." {
		return s.home
	}
	if path.IsAbs(p) {
		return path.Clean(p)
	}
	return path.Join(s.home, p)
}

func (s *sftpVFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	data, err := s.fsys.ReadFile(s.resolve(r.Filepath))
	if err != nil {
		return nil, mapSFTPErr(err)
	}
	return &countingReaderAt{r: bytes.NewReader(data), count: &s.txBytes}, nil
}

func (s *sftpVFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	abs := s.resolve(r.Filepath)
	var initData []byte
	mode := fs.FileMode(0o644)
	if r.AttrFlags().Permissions {
		if perm := r.Attributes().FileMode().Perm(); perm != 0 {
			mode = perm
		}
	}
	pflags := r.Pflags()
	node, statErr := s.fsys.Stat(abs)
	if statErr == nil {
		if pflags.Excl {
			return nil, os.ErrExist
		}
		if node.Mode.IsDir() {
			return nil, os.ErrInvalid
		}
		mode = node.Mode.Perm()
		if !pflags.Trunc {
			if existing, readErr := s.fsys.ReadFile(abs); readErr == nil {
				initData = append([]byte(nil), existing...)
			}
		}
	}
	// Materialize the file immediately on open so Fstat/Setstat on the open
	// handle (e.g. libssh clients) succeed before Close.
	if statErr != nil || pflags.Trunc {
		if err := s.fsys.WriteFile(abs, initData, mode, false); err != nil {
			return nil, mapSFTPErr(err)
		}
	}
	return &vfsWriterAt{
		fsys:    s.fsys,
		path:    abs,
		mode:    mode,
		buf:     initData,
		rxBytes: &s.rxBytes,
	}, nil
}

func (s *sftpVFS) Filecmd(r *sftp.Request) error {
	abs := s.resolve(r.Filepath)
	switch r.Method {
	case "Setstat":
		flags := r.AttrFlags()
		attrs := r.Attributes()
		if flags.Permissions {
			if err := s.fsys.Chmod(abs, attrs.FileMode()); err != nil {
				return mapSFTPErr(err)
			}
		}
		if flags.Acmodtime {
			if err := s.fsys.Chtimes(abs, attrs.ModTime().UTC()); err != nil {
				return mapSFTPErr(err)
			}
		}
		return nil
	case "Rename":
		return mapSFTPErr(s.fsys.Rename(abs, s.resolve(r.Target)))
	case "Rmdir", "Remove":
		return mapSFTPErr(s.fsys.Remove(abs))
	case "Mkdir":
		return mapSFTPErr(s.fsys.Mkdir(abs, 0o755))
	case "Symlink":
		return mapSFTPErr(s.fsys.Symlink(r.Filepath, s.resolve(r.Target)))
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func (s *sftpVFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	abs := s.resolve(r.Filepath)
	switch r.Method {
	case "List":
		names, err := s.fsys.ReadDir(abs)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		infos := make([]os.FileInfo, 0, len(names))
		for _, name := range names {
			node, statErr := s.fsys.Lstat(path.Join(abs, name))
			if statErr != nil {
				continue
			}
			infos = append(infos, vfsFileInfo{name: name, node: node})
		}
		return listerAt(infos), nil
	case "Stat":
		node, err := s.fsys.Stat(abs)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		return listerAt{vfsFileInfo{name: path.Base(abs), node: node}}, nil
	case "Readlink":
		node, err := s.fsys.Lstat(abs)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		if node.Mode&fs.ModeSymlink == 0 {
			return nil, os.ErrInvalid
		}
		return listerAt{vfsFileInfo{name: node.Target, node: node}}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func (s *sftpVFS) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	abs := s.resolve(r.Filepath)
	node, err := s.fsys.Lstat(abs)
	if err != nil {
		return nil, mapSFTPErr(err)
	}
	return listerAt{vfsFileInfo{name: path.Base(abs), node: node}}, nil
}

type countingReaderAt struct {
	r     io.ReaderAt
	count *atomic.Int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	if n > 0 && c.count != nil {
		c.count.Add(int64(n))
	}
	return n, err
}

type vfsWriterAt struct {
	fsys    *vfs.FS
	rxBytes *atomic.Int64
	path    string
	buf     []byte
	mode    fs.FileMode
	mu      sync.Mutex
}

func (w *vfsWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off > vfs.MaxBytes || int64(len(p)) > vfs.MaxBytes-off {
		if off < 0 {
			return 0, os.ErrInvalid
		}
		return 0, vfs.ErrNoSpace
	}
	end := off + int64(len(p))
	w.mu.Lock()
	defer w.mu.Unlock()
	if grow := int(end) - len(w.buf); grow > 0 {
		// append reserves room to spare, so that a large upload arriving in
		// small blocks is not copied again for each of them.
		w.buf = append(w.buf, make([]byte, grow)...)
	}
	copy(w.buf[off:], p)
	if w.rxBytes != nil {
		w.rxBytes.Add(int64(len(p)))
	}
	return len(p), nil
}

// TransferError is called before Close when the connection is lost with the
// file still open.
func (w *vfsWriterAt) TransferError(error) {
	w.fsys.Interrupted = true
}

func (w *vfsWriterAt) Close() error {
	w.mu.Lock()
	data := w.buf
	w.mu.Unlock()
	return mapSFTPErr(w.fsys.WriteFile(w.path, data, w.mode, false))
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[offset:])
	if int(offset)+n >= len(l) {
		return n, io.EOF
	}
	return n, nil
}

type vfsFileInfo struct {
	name string
	node vfs.Node
}

func (fi vfsFileInfo) Name() string       { return fi.name }
func (fi vfsFileInfo) Size() int64        { return fi.node.Size }
func (fi vfsFileInfo) Mode() fs.FileMode  { return fi.node.Mode }
func (fi vfsFileInfo) ModTime() time.Time { return fi.node.MTime }
func (fi vfsFileInfo) IsDir() bool        { return fi.node.Mode.IsDir() }
func (vfsFileInfo) Sys() any              { return nil }

func mapSFTPErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, vfs.ErrNotExist):
		return os.ErrNotExist
	case errors.Is(err, vfs.ErrExist):
		return os.ErrExist
	case errors.Is(err, vfs.ErrPerm):
		return os.ErrPermission
	default:
		if strings.Contains(err.Error(), "not exist") {
			return os.ErrNotExist
		}
		return err
	}
}
