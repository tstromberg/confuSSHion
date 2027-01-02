package vfs

import (
	"io/fs"
	"strconv"
	"time"
)

// Pipe makes data readable under /dev/fd, as the far end of a process
// substitution is, and returns its name. ClosePipe takes it away.
func (f *FS) Pipe(data []byte) string {
	f.Over.mu.Lock()
	defer f.Over.mu.Unlock()
	if f.pipes == nil {
		f.pipes = make(map[string]*Node)
	}
	var name string
	for fd := 63; ; fd-- { // bash takes the highest descriptor there is
		name = "/dev/fd/" + strconv.Itoa(fd)
		if f.pipes[name] == nil {
			break
		}
	}
	f.pipes[name] = &Node{
		Mode: fs.ModeNamedPipe | 0o600, Owner: f.User, Group: f.Group,
		Data: data, Size: int64(len(data)), MTime: time.Now().UTC(),
	}
	return name
}

// ClosePipe removes the pipe name and returns what it holds.
func (f *FS) ClosePipe(name string) []byte {
	f.Over.mu.Lock()
	defer f.Over.mu.Unlock()
	n := f.pipes[name]
	delete(f.pipes, name)
	if n == nil {
		return nil
	}
	return n.Data
}
