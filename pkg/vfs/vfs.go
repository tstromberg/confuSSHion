// Package vfs is an in-memory filesystem: a read-only base tree under a
// writable overlay.
//
// Every path is absolute and slash-separated. Nothing here touches the host
// filesystem.
package vfs

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits on what one overlay may hold beyond the base tree. Files with the
// same content share it and count once towards MaxBytes, so a bot that drops
// its payload under a new random name on every visit does not fill the disk.
const (
	MaxBytes = 64 << 20
	MaxNodes = 1000
)

// maxLinks bounds symbolic link resolution; maxPathBytes bounds symlink target
// length (matching POSIX PATH_MAX) so symlinks cannot bypass overlay quotas.
const (
	maxLinks     = 20
	maxPathBytes = 4096
)

// Errors returned by filesystem operations.
var (
	ErrNotExist = fs.ErrNotExist
	ErrExist    = fs.ErrExist
	ErrPerm     = fs.ErrPermission
	ErrInvalid  = fs.ErrInvalid
	ErrNotDir   = errors.New("not a directory")
	ErrIsDir    = errors.New("is a directory")
	ErrNotEmpty = errors.New("directory not empty")
	ErrNoSpace  = errors.New("no space left on device")
	ErrReadOnly = errors.New("read-only file system")
	ErrLoop     = errors.New("too many levels of symbolic links")
)

// Node is one file, directory, symbolic link, or device.
type Node struct {
	Gen      func() []byte                            // content computed at each read, as for /proc files; overrides Data and Source
	GenMeta  func(func(string) (string, bool)) []byte // like Gen, with read-only access to per-session overlay metadata
	MTime    time.Time
	Source   io.ReaderAt // the Size bytes of a file not held in Data
	Owner    string
	Group    string
	Target   string // where a symbolic link points
	LinkPath string // internal resolution path for a procfs magic link, when different from Target
	Origin   string // original base-image path if moved or copied from a native binary
	Data     []byte // content, once written
	Size     int64
	Major    int // device numbers
	Minor    int
	Mode     fs.FileMode
	Internal bool // written with SkipSampleHooks (e.g. account provisioning); do not trigger onRead
}

// Base is a read-only tree shared by every overlay.
type Base struct {
	nodes    map[string]*Node
	kids     map[string][]string // directory to sorted child names
	aliases  map[string]string   // virtual directory prefixes, such as /@unixroot
	writable []string            // mount points of read-write filesystems beneath a read-only root
	mounts   map[string]bool     // mount points and whether they are read-only
	fold     bool                // whether names match regardless of case
	readOnly bool                // the root filesystem is mounted read-only
	dirSize  int64               // size of a new directory; 0 means 512
}

// NewBase returns a base tree of nodes keyed by absolute path.
func NewBase(nodes map[string]*Node) (*Base, error) {
	if n := nodes["/"]; n == nil || !n.Mode.IsDir() {
		return nil, errors.New("base tree has no root directory")
	}
	kids := make(map[string][]string)
	for p := range nodes {
		if p == "/" {
			continue
		}
		dir := path.Dir(p)
		if p != path.Clean(p) || !path.IsAbs(p) {
			return nil, fmt.Errorf("%q is not a clean absolute path", p)
		}
		if n := nodes[dir]; n == nil || !n.Mode.IsDir() {
			return nil, fmt.Errorf("%q has no parent directory", p)
		}
		kids[dir] = append(kids[dir], path.Base(p))
	}
	for _, names := range kids {
		slices.Sort(names)
	}
	return &Base{nodes: nodes, kids: kids}, nil
}

// CaseInsensitive returns b matching names regardless of case, as OS/2's
// JFS does, and resolving each alias prefix to the directory it names without
// listing it. Names keep the spelling they were created with.
func (b *Base) CaseInsensitive(aliases map[string]string) *Base {
	return &Base{nodes: b.nodes, kids: b.kids, aliases: aliases, fold: true}
}

// ReadOnly returns b with its root filesystem mounted read-only, as a
// squashfs root is, but for the read-write filesystems mounted at writable,
// such as a tmpfs /tmp.
func (b *Base) ReadOnly(writable ...string) *Base {
	c := *b
	c.readOnly, c.writable = true, slices.Clone(writable)
	return &c
}

// WithMountPermissions applies read-only flags to a view's mount points.
func (b *Base) WithMountPermissions(readOnly map[string]bool) *Base {
	c := *b
	c.mounts = maps.Clone(readOnly)
	return &c
}

// WithDirSize returns b giving new directories the size a small one has on
// its filesystem, such as 4096 on ext4.
func (b *Base) WithDirSize(size int64) *Base {
	c := *b
	c.dirSize = size
	return &c
}

// DirSize returns the size of a new directory.
func (b *Base) DirSize() int64 { return cmp.Or(b.dirSize, 512) }

// WithNodes returns a new Base containing all nodes from b plus extra,
// creating any missing intermediate parent directories automatically without
// mutating b. Any existing parent directory receiving a newer direct entry (or
// newly synthesized child directory) has its MTime bumped to match, cloning
// the parent node so b is never mutated.
func (b *Base) WithNodes(extra map[string]*Node) (*Base, error) {
	if b == nil || len(extra) == 0 {
		return b, nil
	}
	merged := make(map[string]*Node, len(b.nodes)+len(extra))
	maps.Copy(merged, b.nodes)
	cloned := make(map[string]bool)
	bumpDir := func(dir string, t time.Time) {
		if t.IsZero() {
			return
		}
		parent := merged[dir]
		if parent == nil || !parent.Mode.IsDir() || !t.After(parent.MTime) {
			return
		}
		if !cloned[dir] {
			cp := *parent
			parent = &cp
			merged[dir] = parent
			cloned[dir] = true
		}
		parent.MTime = t
	}
	paths := make([]string, 0, len(extra))
	for rawPath := range extra {
		paths = append(paths, rawPath)
	}
	slices.Sort(paths)
	for _, rawPath := range paths {
		node := extra[rawPath]
		p := path.Clean(rawPath)
		if !path.IsAbs(p) || p == "/" {
			return nil, fmt.Errorf("%q is not a valid non-root absolute path", rawPath)
		}
		var missing []string
		for cur := path.Dir(p); cur != "/" && merged[cur] == nil; cur = path.Dir(cur) {
			missing = append(missing, cur)
		}
		for _, dir := range slices.Backward(missing) {
			dirMode := fs.ModeDir | 0o755
			if base := path.Base(dir); base == ".ssh" || base == ".kube" || base == "wireguard" || base == ".davfs2" || base == "rclone" {
				dirMode = fs.ModeDir | 0o700
			}
			merged[dir] = &Node{
				Mode:  dirMode,
				Owner: node.Owner,
				Group: node.Group,
				MTime: node.MTime,
				Size:  b.DirSize(),
			}
			cloned[dir] = true
			bumpDir(path.Dir(dir), node.MTime)
		}
		merged[p] = node
		cloned[p] = true
		bumpDir(path.Dir(p), node.MTime)
	}
	nb, err := NewBase(merged)
	if err != nil {
		return nil, err
	}
	nb.fold, nb.aliases = b.fold, b.aliases
	nb.readOnly, nb.writable = b.readOnly, b.writable
	nb.mounts = b.mounts
	nb.dirSize = b.dirSize
	return nb, nil
}

// Overlay holds one tenant's changes to a base tree.
type Overlay struct {
	Workload         *Workload        // set before the overlay is shared
	nodes            map[string]*Node // a nil node marks a deleted base path
	sourceURLs       map[string]string
	meta             map[string]string
	stockExecutables []stockExecutable
	onWrite          func(p string, data []byte, appended bool)
	onRead           func(p string, data []byte)
	onChange         func(p string, n *Node, removed bool)
	onPasswordChange func(user, password string)
	checkPassword    func(user, password string) (match, known bool)
	superuser        atomic.Pointer[func(user string) bool]
	mu               sync.RWMutex
}

// NewOverlay returns an overlay with no changes. If onWrite is not nil, it
// is called with the full content of each regular file after it is written.
// appended is true when the write added bytes to existing content.
func NewOverlay(onWrite func(p string, data []byte, appended bool)) *Overlay {
	return &Overlay{
		nodes:      make(map[string]*Node),
		sourceURLs: make(map[string]string),
		meta:       make(map[string]string),
		onWrite:    onWrite,
	}
}

// SetMeta records an arbitrary bounded per-IP key/value pair (e.g. writable
// BSD sysctl overrides) isolated to this overlay without creating VFS files.
func (o *Overlay) SetMeta(key, val string) {
	if o == nil || key == "" {
		return
	}
	o.mu.Lock()
	if len(o.meta) >= MaxNodes {
		clear(o.meta)
	}
	o.meta[key] = val
	o.mu.Unlock()
}

// Meta returns the per-IP metadata value for key, if set.
func (o *Overlay) Meta(key string) (string, bool) {
	if o == nil || key == "" {
		return "", false
	}
	o.mu.RLock()
	val, ok := o.meta[key]
	o.mu.RUnlock()
	return val, ok
}

// SetSourceURL records the provenance URL (e.g. http/https/ftp/scp/sftp) from
// which a regular file at p was fetched, so sample capture can attach it to
// downstream analysis uploads.
func (o *Overlay) SetSourceURL(p, rawURL string) {
	if o == nil || rawURL == "" {
		return
	}
	cleaned := path.Clean(p)
	o.mu.Lock()
	if len(o.sourceURLs) >= MaxNodes {
		clear(o.sourceURLs)
	}
	o.sourceURLs[cleaned] = rawURL
	o.mu.Unlock()
}

// SourceURL returns the recorded provenance URL for p, or "".
func (o *Overlay) SourceURL(p string) string {
	if o == nil {
		return ""
	}
	cleaned := path.Clean(p)
	o.mu.RLock()
	u := o.sourceURLs[cleaned]
	o.mu.RUnlock()
	return u
}

// SetOnRead registers fn to be called when a regular file stored in the
// overlay (not an unmodified base image file) is read.
func (o *Overlay) SetOnRead(fn func(p string, data []byte)) {
	o.mu.Lock()
	o.onRead = fn
	o.mu.Unlock()
}

// SetOnChange registers fn to be called after any overlay entry is persisted,
// whiteouted (n == nil, removed == false), or deleted from the overlay
// (n == nil, removed == true).
func (o *Overlay) SetOnChange(fn func(p string, n *Node, removed bool)) {
	o.mu.Lock()
	o.onChange = fn
	o.mu.Unlock()
}

// SetOnPasswordChange registers fn to be called whenever an interactive or
// scripted command inside a session updates a local account's password (e.g.
// chpasswd, passwd, net user).
func (o *Overlay) SetOnPasswordChange(fn func(user, password string)) {
	o.mu.Lock()
	o.onPasswordChange = fn
	o.mu.Unlock()
}

// NotifyPasswordChange invokes the registered password-change hook, if any.
func (o *Overlay) NotifyPasswordChange(user, password string) {
	if o == nil || user == "" || password == "" {
		return
	}
	o.mu.RLock()
	fn := o.onPasswordChange
	o.mu.RUnlock()
	if fn != nil {
		fn(user, password)
	}
}

// SetPasswordCheck registers fn, which reports whether password is user's
// current one; known is false when no password is on record for user, as
// after a key login.
func (o *Overlay) SetPasswordCheck(fn func(user, password string) (match, known bool)) {
	o.mu.Lock()
	o.checkPassword = fn
	o.mu.Unlock()
}

// SetSuperuser registers how to tell a superuser, the account a permission
// check never stops, from other users: on most systems one with UID 0, such
// as root, QSECOFR on IBM i, or BPXROOT on z/OS. Without it, only "root" is.
func (o *Overlay) SetSuperuser(fn func(user string) bool) {
	if o == nil {
		return
	}
	o.superuser.Store(&fn)
}

// CheckPassword asks the registered check whether password is user's
// current one. Without a check, nothing is known.
func (o *Overlay) CheckPassword(user, password string) (match, known bool) {
	if o == nil {
		return false, false
	}
	o.mu.RLock()
	fn := o.checkPassword
	o.mu.RUnlock()
	if fn == nil {
		return false, false
	}
	return fn(user, password)
}

// Restore loads previously persisted overlay entries without triggering hooks.
// A nil node value marks a whiteout of a base path.
func (o *Overlay) Restore(entries map[string]*Node) {
	o.mu.Lock()
	maps.Copy(o.nodes, entries)
	o.mu.Unlock()
}

type changeEvent struct {
	node    *Node
	path    string
	removed bool
}

func (o *Overlay) notify(events []changeEvent) {
	if len(events) == 0 {
		return
	}
	o.mu.RLock()
	fn := o.onChange
	o.mu.RUnlock()
	if fn == nil {
		return
	}
	for _, ev := range events {
		fn(ev.path, ev.node, ev.removed)
	}
}

// FS is one user's view of a base tree through an overlay.
// The user root bypasses permission checks.
type FS struct {
	Base *Base
	Over *Overlay
	// Per-view hooks override the shared overlay hooks when the caller has
	// an exact session identity.
	OnSampleRead func(string, []byte)
	// OnSampleWrite, when set, is called with the full contents after a regular
	// file write. appended is true when the write added to existing content.
	OnSampleWrite func(path string, data []byte, appended bool)
	// OnPartialSample, when set, is called with a download that was cut short.
	OnPartialSample func(path string, data []byte)
	// OnTransfer, when set, is notified whenever a simulated tool completes a
	// network or file transfer (nc, scp, sftp, wget, curl, bash /dev/tcp).
	OnTransfer func(Transfer)
	// OnPackage, when set, receives the package URL of each artifact, such as
	// a container image, that a simulated tool pulls.
	OnPackage func(purl string)
	User      string
	Group     string
	// ProcSelf, when set (typically by a shell running an external command),
	// overrides Linux /proc/self and /proc/<PID> with the active process's own
	// identity.
	ProcSelf *ProcSelf
	// ShellPID, when > 0, lets Linux /proc/self (outside an external command)
	// and /proc/<ShellPID> resolve to the shell's own procfs identity.
	ShellPID int
	// ShellParentPID overrides the base image's procfs parent for a login shell.
	ShellParentPID int
	// ShellEnviron stores the shell's initial NUL-delimited environment.
	ShellEnviron string
	// SkipSampleHooks suppresses overlay onRead/onWrite sample capture hooks
	// (e.g. internal account provisioning).
	SkipSampleHooks bool
	// System marks writes the system image itself makes, such as account
	// provisioning, which a read-only root does not stop.
	System bool
	// Interrupted is set once the connection carrying this view's transfers
	// has failed, so the files it then saves hold only what had arrived.
	Interrupted bool

	pipes map[string]*Node // by name, the pipes of process substitutions
}

// readOnly reports whether the resolved path rp is on a read-only
// filesystem, which refuses changes with EROFS.
func (f *FS) readOnly(rp string) bool {
	if f.System || f.Base == nil {
		return false
	}
	var length int
	var readOnly bool
	for mount, ro := range f.Base.mounts {
		if len(mount) > length && (mount == "/" || rp == mount || strings.HasPrefix(rp, mount+"/")) {
			length, readOnly = len(mount), ro
		}
	}
	if length > 0 {
		return readOnly
	}
	if !f.Base.readOnly {
		return false
	}
	for _, m := range f.Base.writable {
		if rp == m || strings.HasPrefix(rp, m+"/") {
			return false
		}
	}
	return true
}

// SetSourceURL records the provenance URL for a file written at p.
func (f *FS) SetSourceURL(p, rawURL string) {
	if f == nil || f.Over == nil {
		return
	}
	f.Over.SetSourceURL(p, rawURL)
}

// Transfer summarizes one simulated network or file transfer made by a tool
// such as nc, bash /dev/tcp, scp, sftp, wget, or curl.
type Transfer struct {
	Tool     string
	Target   string
	Status   string
	Received int64
	Sent     int64
	Duration time.Duration
}

// OutboundDisabled is the Status of a Transfer that was never attempted.
const OutboundDisabled = "outbound disabled"

// TransferAbandoned is the Status of a Transfer that ended because whoever
// asked for it interrupted it or hung up, or its command ran out of time.
const TransferAbandoned = "abandoned"

// RecordTransfer notifies the transfer hook, if one is attached to f.
func (f *FS) RecordTransfer(t Transfer) {
	if f == nil || f.OnTransfer == nil {
		return
	}
	f.OnTransfer(t)
}

// CaptureSample hands data, received from sourceURL but never written to a
// file, to the sample hooks as if it had been written at p, so a script
// piped straight into a shell is kept like a download.
func (f *FS) CaptureSample(p, sourceURL string, data []byte) {
	if f == nil || f.Over == nil || f.SkipSampleHooks || len(data) == 0 {
		return
	}
	f.SetSourceURL(p, sourceURL)
	hook := f.Over.onWrite
	if f.OnSampleWrite != nil {
		hook = f.OnSampleWrite
	}
	if hook != nil {
		hook(path.Clean(p), data, false)
	}
}

// CapturePartial is CaptureSample for a transfer that was cut short.
func (f *FS) CapturePartial(p, sourceURL string, data []byte) {
	if f == nil || f.OnPartialSample == nil {
		f.CaptureSample(p, sourceURL, data)
		return
	}
	if f.Over == nil || f.SkipSampleHooks || len(data) == 0 {
		return
	}
	f.SetSourceURL(p, sourceURL)
	f.OnPartialSample(path.Clean(p), data)
}

// WriteDownload writes data, received from sourceURL, to p. partial marks the
// sample of one that was cut short.
func (f *FS) WriteDownload(p, sourceURL string, data []byte, partial bool) error {
	f.SetSourceURL(p, sourceURL)
	view := *f
	if partial && f.OnPartialSample != nil {
		view.OnSampleWrite = func(p string, data []byte, _ bool) { f.OnPartialSample(p, data) }
	}
	return view.WriteFile(p, data, 0o644, false)
}

// SourceURL returns the recorded provenance URL for p, or "".
func (f *FS) SourceURL(p string) string {
	if f == nil || f.Over == nil {
		return ""
	}
	return f.Over.SourceURL(p)
}

// SetMeta records a per-overlay key/value pair (e.g. writable sysctl overrides).
func (f *FS) SetMeta(key, val string) {
	if f == nil || f.Over == nil {
		return
	}
	f.Over.SetMeta(key, val)
}

// Meta returns a per-overlay key/value pair, if present.
func (f *FS) Meta(key string) (string, bool) {
	if f == nil || f.Over == nil {
		return "", false
	}
	return f.Over.Meta(key)
}

// NotifyPasswordChange notifies the overlay that user's password was updated
// inside this session (e.g. via chpasswd, passwd, or net user).
func (f *FS) NotifyPasswordChange(user, password string) {
	if f == nil || f.Over == nil {
		return
	}
	f.Over.NotifyPasswordChange(user, password)
}

// CheckPassword reports whether password is user's current password, as
// passwd(1) checks the old one; known is false when nobody can tell.
func (f *FS) CheckPassword(user, password string) (match, known bool) {
	if f == nil || f.Over == nil {
		return false, false
	}
	return f.Over.CheckPassword(user, password)
}

// Lstat returns the node at p. A final symbolic link is not followed.
func (f *FS) Lstat(p string) (Node, error) {
	return f.stat(p, false)
}

// Stat returns the node at p, following symbolic links.
func (f *FS) Stat(p string) (Node, error) {
	return f.stat(p, true)
}

func (f *FS) stat(p string, follow bool) (Node, error) {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	_, n, err := f.walk(p, follow)
	if err != nil {
		return Node{}, err
	}
	return *n, nil
}

// Real returns p with every symbolic link resolved.
func (f *FS) Real(p string) (string, error) {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	rp, _, err := f.walk(p, true)
	return rp, err
}

// InBase reports whether p, with symbolic links resolved, names a file of
// the base image rather than one that only the session's overlay holds.
func (f *FS) InBase(p string) bool {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	rp, _, err := f.walk(p, true)
	return err == nil && f.Base.nodes[rp] != nil
}

// ReadOnly reports whether p lies on a read-only filesystem mount (such as a
// squashfs root), following symlinks when p exists or resolving its parent
// directory otherwise.
func (f *FS) ReadOnly(p string) bool {
	if f == nil || f.Over == nil {
		return false
	}
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	if rp, _, err := f.walk(p, true); err == nil {
		return f.readOnly(rp)
	}
	parent, _, err := f.walk(path.Dir(p), true)
	if err != nil {
		return false
	}
	return f.readOnly(path.Join(parent, path.Base(p)))
}

// Access reports an error unless the user holds the permission want (4 read,
// 2 write, 1 execute or search) on p.
func (f *FS) Access(p string, want fs.FileMode) error {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	rp, n, err := f.walk(p, true)
	if err != nil {
		return err
	}
	if !f.can(n, want) {
		return ErrPerm
	}
	if want&2 != 0 && n.Mode&fs.ModeDevice == 0 && f.readOnly(rp) {
		return ErrReadOnly
	}
	return nil
}

type readResult struct {
	onRead      func(string, []byte)
	path        string
	data        []byte
	fromOverlay bool
	internal    bool
	stock       bool
	executable  bool
}

// ReadFile returns the content of the file at p. The caller must not modify it.
func (f *FS) ReadFile(p string) ([]byte, error) {
	return f.ReadFileLimit(p, 0)
}

// ReadFileLimit returns at most maxBytes of the file at p (or the entire file
// when maxBytes <= 0). Synthetic large files read only up to maxBytes so
// callers such as web handlers cannot trigger oversized allocations.
func (f *FS) ReadFileLimit(p string, maxBytes int64) ([]byte, error) {
	res, err := f.readFile(p, maxBytes)
	if err == nil && res.stock && !f.SkipSampleHooks {
		f.Over.rememberStockExecutable(res.data, res.executable)
	}
	hook := res.onRead
	if f.OnSampleRead != nil {
		hook = f.OnSampleRead
	}
	if err == nil && !f.SkipSampleHooks && res.fromOverlay && !res.internal && hook != nil && len(res.data) > 0 {
		hook(res.path, res.data)
	}
	return res.data, err
}

func (f *FS) readFile(p string, maxBytes int64) (readResult, error) {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	rp, n, err := f.walk(p, true)
	switch {
	case err != nil:
		return readResult{}, err
	case n.Mode.IsDir():
		return readResult{}, ErrIsDir
	case !f.can(n, 4):
		return readResult{}, ErrPerm
	}
	_, inOver := f.Over.nodes[rp]
	if rp == "/proc/loadavg" && !inOver && f.Over.Workload != nil {
		data, err := f.contentLimit(n, 0)
		if err == nil {
			data = f.Over.Workload.procLoadavg(data)
			if maxBytes > 0 && maxBytes < int64(len(data)) {
				data = data[:maxBytes]
			}
		}
		return readResult{path: rp, data: data}, err
	}
	data, err := f.contentLimit(n, maxBytes)
	stock := !inOver && n.Mode.IsRegular() && n.Gen == nil && n.GenMeta == nil && int64(len(data)) == n.Size
	return readResult{
		path: rp, data: data, fromOverlay: inOver, internal: n.Internal, onRead: f.Over.onRead,
		stock: stock, executable: n.Mode.Perm()&0o111 != 0,
	}, err
}

// ReadDir returns the sorted names in the directory at p.
func (f *FS) ReadDir(p string) ([]string, error) {
	f.Over.mu.RLock()
	defer f.Over.mu.RUnlock()
	rp, n, err := f.walk(p, true)
	switch {
	case err != nil:
		return nil, err
	case !n.Mode.IsDir():
		return nil, ErrNotDir
	case !f.can(n, 4):
		return nil, ErrPerm
	}
	return f.list(rp), nil
}

// WriteFile stores data at p, creating the file with mode if it does not
// exist. If app is set, data is added to the end of any existing content.
// Writes to devices are discarded, except that /dev/full has no room. The filesystem keeps data, so the caller
// must not modify it afterwards. Data of up to MaxBytes refused with
// ErrNoSpace still goes to the sample hooks, so a full disk does not lose a
// payload.
func (f *FS) WriteFile(p string, data []byte, mode fs.FileMode, app bool) error {
	ev, err := f.write(p, data, mode, app)
	if errors.Is(err, ErrNoSpace) && len(data) <= MaxBytes && p != fullDevice {
		f.CaptureSample(p, f.SourceURL(p), data)
	}
	if err == nil && ev.node != nil {
		f.Over.notify([]changeEvent{ev})
		hook := f.Over.onWrite
		if f.OnSampleWrite != nil {
			hook = f.OnSampleWrite
		}
		if !f.SkipSampleHooks && hook != nil && len(ev.node.Data) > 0 {
			hook(ev.path, ev.node.Data, app)
		}
	}
	return err
}

// fullDevice is the device that is always full.
const fullDevice = "/dev/full"

// write stores a file for WriteFile, returning the change event if a regular
// file was updated.
func (f *FS) write(p string, data []byte, mode fs.FileMode, app bool) (changeEvent, error) {
	if int64(len(data)) > MaxBytes {
		return changeEvent{}, ErrNoSpace
	}
	f.Over.mu.Lock()
	defer f.Over.mu.Unlock()
	rp, n, err := f.walk(p, true)
	switch {
	case errors.Is(err, ErrNotExist) && rp != "":
		if f.readOnly(rp) {
			return changeEvent{}, ErrReadOnly
		}
		if !f.can(f.node(path.Dir(rp)), 2) {
			return changeEvent{}, ErrPerm
		}
		n = &Node{Mode: mode.Perm(), Owner: f.User, Group: f.Group}
	case err != nil:
		return changeEvent{}, err
	case n.Mode.IsDir():
		return changeEvent{}, ErrIsDir
	case n.Mode.IsRegular() && f.readOnly(rp):
		return changeEvent{}, ErrReadOnly // a device on it may still be written
	case !f.can(n, 2):
		return changeEvent{}, ErrPerm
	case rp == fullDevice && len(data) > 0:
		return changeEvent{}, ErrNoSpace
	case f.pipes[rp] == n:
		if len(data) > MaxBytes-len(n.Data) {
			return changeEvent{}, ErrNoSpace
		}
		n.Data = slices.Concat(n.Data, data)
		n.Size = int64(len(n.Data))
		return changeEvent{}, nil
	case !n.Mode.IsRegular():
		return changeEvent{}, nil
	default:
		if app {
			if n.Size > MaxBytes || int64(len(data)) > MaxBytes-n.Size {
				return changeEvent{}, ErrNoSpace
			}
			old, err := f.content(n)
			if err != nil {
				return changeEvent{}, err
			}
			data = slices.Concat(old, data)
		}
		c := *n
		n = &c
	}
	n.Data, n.Source, n.Gen, n.GenMeta, n.Origin, n.Size, n.MTime, n.Internal = data, nil, nil, nil, "", int64(len(data)), time.Now().UTC(), f.SkipSampleHooks
	if err := f.put(rp, n); err != nil {
		return changeEvent{}, err
	}
	cp := *n
	return changeEvent{path: rp, node: &cp}, nil
}

// Mkdir creates the directory p.
func (f *FS) Mkdir(p string, mode fs.FileMode) error {
	return f.create(p, &Node{Mode: fs.ModeDir | mode.Perm(), Size: f.Base.DirSize()})
}

// Mkfifo creates the named pipe p. Reading it finds nothing and what is
// written to it is discarded; the shell sees that a program writes into one.
func (f *FS) Mkfifo(p string, mode fs.FileMode) error {
	return f.create(p, &Node{Mode: fs.ModeNamedPipe | mode.Perm()})
}

// Symlink creates p as a symbolic link to target.
func (f *FS) Symlink(target, p string) error {
	if len(target) > maxPathBytes {
		return ErrInvalid
	}
	return f.create(p, &Node{Mode: fs.ModeSymlink | fs.ModePerm, Target: target, Size: int64(len(target))})
}

// create stores n, owned by the user, at the unused path p.
func (f *FS) create(p string, n *Node) error {
	var ev *changeEvent
	err := func() error {
		f.Over.mu.Lock()
		defer f.Over.mu.Unlock()
		rp, _, err := f.walk(p, false)
		switch {
		case err == nil:
			return ErrExist
		case rp == "" || !errors.Is(err, ErrNotExist):
			return err
		case f.readOnly(rp):
			return ErrReadOnly
		case !f.can(f.node(path.Dir(rp)), 2):
			return ErrPerm
		}
		n.Owner, n.Group, n.MTime = f.User, f.Group, time.Now().UTC()
		if err := f.put(rp, n); err != nil {
			return err
		}
		cp := *n
		ev = &changeEvent{path: rp, node: &cp}
		return nil
	}()
	if err == nil && ev != nil {
		f.Over.notify([]changeEvent{*ev})
	}
	return err
}

// Remove deletes the file, symbolic link, or empty directory at p.
func (f *FS) Remove(p string) error {
	var ev changeEvent
	err := func() error {
		f.Over.mu.Lock()
		defer f.Over.mu.Unlock()
		rp, n, err := f.walk(p, false)
		switch {
		case rp != "" && rp != "/" && (err == nil || errors.Is(err, ErrNotExist)) && f.readOnly(rp):
			return ErrReadOnly // unlinkat(2) asks for a writable mount first
		case err != nil:
			return err
		case rp == "/":
			return ErrInvalid
		case n.Mode.IsDir() && len(f.list(rp)) > 0:
			return ErrNotEmpty
		case !f.mayUnlink(rp, n):
			return ErrPerm
		}
		removed := f.Base.nodes[rp] == nil
		f.drop(rp)
		ev = changeEvent{path: rp, removed: removed}
		return nil
	}()
	if err == nil {
		f.Over.notify([]changeEvent{ev})
	}
	return err
}

// Rename moves the entry at from, and everything beneath it, to the path to.
// An existing file at to is replaced.
func (f *FS) Rename(from, to string) error {
	var events []changeEvent
	err := func() error {
		f.Over.mu.Lock()
		defer f.Over.mu.Unlock()
		src, n, err := f.walk(from, false)
		if err != nil {
			return err
		}
		dst, old, err := f.walk(to, false)
		if err != nil && (dst == "" || !errors.Is(err, ErrNotExist)) {
			return err
		}
		switch {
		case src == dst:
			return nil
		case src == "/" || strings.HasPrefix(dst, src+"/"):
			return ErrInvalid
		case f.readOnly(src) || f.readOnly(dst):
			return ErrReadOnly
		case old != nil && old.Mode.IsDir():
			return ErrIsDir
		case !f.mayUnlink(src, n) || !f.can(f.node(path.Dir(dst)), 2):
			return ErrPerm
		}

		saved := maps.Clone(f.Over.nodes)
		for _, p := range f.tree(src) {
			m := f.node(p)
			removed := f.Base.nodes[p] == nil
			moved := *m
			if !moved.Mode.IsDir() && moved.Mode&fs.ModeSymlink == 0 && moved.Origin == "" && moved.Data == nil && moved.Size > 0 {
				moved.Origin = p
			}
			f.drop(p)
			targetPath := dst + strings.TrimPrefix(p, src)
			if err := f.put(targetPath, &moved); err != nil {
				f.Over.nodes = saved
				events = nil
				return err
			}
			cp := moved
			events = append(events,
				changeEvent{path: p, removed: removed},
				changeEvent{path: targetPath, node: &cp},
			)
		}
		return nil
	}()
	if err == nil {
		f.Over.notify(events)
	}
	return err
}

// Chmod sets the permission, setuid, setgid, and sticky bits of p.
func (f *FS) Chmod(p string, mode fs.FileMode) error {
	const bits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	return f.edit(p, func(n *Node) { n.Mode = n.Mode&^bits | mode&bits })
}

// SetOrigin records the original base-image path of a copied binary at p so
// shells can continue dispatching native command handlers (e.g. `cp wget good`).
func (f *FS) SetOrigin(p, origin string) error {
	return f.edit(p, func(n *Node) { n.Origin = origin })
}

// Chown sets the owner and group of p. An empty name leaves that half alone.
// Non-root users may only retain their own ownership (and group) on files they own.
func (f *FS) Chown(p, owner, group string) error {
	if f.Superuser() {
		return f.edit(p, func(n *Node) {
			if owner != "" {
				n.Owner = owner
			}
			if group != "" {
				n.Group = group
			}
		})
	}
	return f.editChecked(p, func(n *Node) error {
		if owner != "" && owner != n.Owner {
			return ErrPerm
		}
		if group != "" && group != n.Group && group != f.Group {
			return ErrPerm
		}
		if group != "" {
			n.Group = group
		}
		return nil
	})
}

// Chtimes sets the modification time of p.
func (f *FS) Chtimes(p string, t time.Time) error {
	return f.edit(p, func(n *Node) { n.MTime = t })
}

// Superuser reports whether the view's user holds superuser privilege, which
// no file permission stops.
func (f *FS) Superuser() bool {
	switch {
	case f == nil:
		return false
	case f.User == "root":
		return true
	case f.Over == nil:
		return false
	}
	fn := f.Over.superuser.Load()
	return fn != nil && *fn != nil && (*fn)(f.User)
}

// edit applies fn to a private copy of the node at p, which the user must own.
func (f *FS) edit(p string, fn func(*Node)) error {
	return f.editChecked(p, func(n *Node) error {
		fn(n)
		return nil
	})
}

func (f *FS) editChecked(p string, fn func(*Node) error) error {
	var ev *changeEvent
	err := func() error {
		f.Over.mu.Lock()
		defer f.Over.mu.Unlock()
		rp, n, err := f.walk(p, true)
		if err != nil {
			return err
		}
		if f.readOnly(rp) {
			return ErrReadOnly
		}
		if !f.Superuser() && f.User != n.Owner {
			return ErrPerm
		}
		c := *n
		if err := fn(&c); err != nil {
			return err
		}
		if err := f.put(rp, &c); err != nil {
			return err
		}
		cp := c
		ev = &changeEvent{path: rp, node: &cp}
		return nil
	}()
	if err == nil && ev != nil {
		f.Over.notify([]changeEvent{*ev})
	}
	return err
}

// The methods below expect the caller to hold the overlay's lock.

// node returns the node stored at the resolved path p, or nil.
func (f *FS) node(p string) *Node {
	if n, ok := f.Over.nodes[p]; ok {
		return n
	}
	return f.Base.nodes[p]
}

// walk resolves p, following the symbolic links in every component but,
// unless follow is set, the last. It returns the resolved path and its node.
// When only the last component is missing the resolved path is still
// returned, with ErrNotExist, so that the caller can create it.
func (f *FS) walk(p string, follow bool) (resolved string, node *Node, err error) {
	p = path.Clean("/" + p)
	for from, to := range f.Base.aliases {
		if rest, ok := strings.CutPrefix(p, from); ok && (rest == "" || rest[0] == '/') {
			p = path.Join(to, rest)
		}
	}
	if n := f.pipes[p]; n != nil {
		return p, n, nil
	}
restart:
	for range maxLinks {
		cur, n := "/", f.node("/")
		names := strings.Split(strings.TrimPrefix(p, "/"), "/")
		for i, name := range names {
			if name == "" {
				continue
			}
			if !n.Mode.IsDir() {
				return "", nil, ErrNotDir
			}
			if !f.can(n, 1) {
				return "", nil, ErrPerm
			}
			next := path.Join(cur, name)
			child := f.procNode(next)
			if child == nil {
				child = f.node(next)
			}
			if child == nil && f.Base.fold {
				if j := slices.IndexFunc(f.list(cur), func(s string) bool { return strings.EqualFold(s, name) }); j >= 0 {
					next = path.Join(cur, f.list(cur)[j])
					child = f.node(next)
				}
			}
			last := i == len(names)-1
			switch {
			case child == nil && last:
				return next, nil, ErrNotExist
			case child == nil:
				return "", nil, ErrNotExist
			case child.Mode&fs.ModeSymlink != 0 && (follow || !last):
				target := cmp.Or(child.LinkPath, child.Target)
				if target == "" {
					return "", nil, ErrNotExist
				}
				p = path.Join(target, path.Join(names[i+1:]...))
				if !path.IsAbs(target) {
					p = path.Join(cur, p)
				}
				continue restart
			default:
				cur, n = next, child
			}
		}
		return cur, n, nil
	}
	return "", nil, ErrLoop
}

// can reports whether the user holds the permission want (4 read, 2 write,
// 1 execute or search) on n.
func (f *FS) can(n *Node, want fs.FileMode) bool {
	switch {
	case f.Superuser():
		return true
	case f.User == n.Owner:
		want <<= 6
	case f.Group == n.Group:
		want <<= 3
	default: // everyone else
	}
	return n.Mode&want != 0
}

// mayUnlink reports whether the user may remove or rename the entry n at p.
// In a sticky directory that takes owning the entry or the directory.
func (f *FS) mayUnlink(p string, n *Node) bool {
	dir := f.node(path.Dir(p))
	if !f.can(dir, 2) {
		return false
	}
	return dir.Mode&fs.ModeSticky == 0 || f.Superuser() || f.User == n.Owner || f.User == dir.Owner
}

// content returns the bytes of the file n (caller holds f.Over.mu).
func (f *FS) content(n *Node) ([]byte, error) {
	return f.contentLimit(n, 0)
}

// contentLimit returns up to maxBytes of n (or all bytes when maxBytes <= 0).
// Caller must hold f.Over.mu (RLock or Lock) when f.Over != nil.
func (f *FS) contentLimit(n *Node, maxBytes int64) ([]byte, error) {
	if n.GenMeta != nil {
		data := n.GenMeta(func(key string) (string, bool) {
			if f == nil || f.Over == nil || key == "" {
				return "", false
			}
			val, ok := f.Over.meta[key]
			return val, ok
		})
		if maxBytes > 0 && int64(len(data)) > maxBytes {
			return data[:maxBytes], nil
		}
		return data, nil
	}
	if n.Gen != nil {
		data := n.Gen()
		if maxBytes > 0 && int64(len(data)) > maxBytes {
			return data[:maxBytes], nil
		}
		return data, nil
	}
	if n.Source == nil || !n.Mode.IsRegular() {
		if maxBytes > 0 && int64(len(n.Data)) > maxBytes {
			return n.Data[:maxBytes], nil
		}
		return n.Data, nil
	}
	size := n.Size
	if maxBytes > 0 && size > maxBytes {
		size = maxBytes
	}
	data := make([]byte, size)
	if _, err := n.Source.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read base file: %w", err)
	}
	return data, nil
}

// list returns the sorted names in the directory at the resolved path p.
func (f *FS) list(p string) []string {
	var names []string
	for _, name := range f.Base.kids[p] {
		if f.node(path.Join(p, name)) != nil {
			names = append(names, name)
		}
	}
	for k, n := range f.Over.nodes {
		if n != nil && k != "/" && path.Dir(k) == p && f.Base.nodes[k] == nil {
			names = append(names, path.Base(k))
		}
	}
	if extra := f.procExtraKids(p); len(extra) > 0 {
		names = appendUnique(names, extra)
	}
	slices.Sort(names)
	return names
}

// tree returns p and every path beneath it.
func (f *FS) tree(p string) []string {
	n := f.node(p)
	if n == nil {
		return nil // synthetic process entries have no stored subtree
	}
	paths := []string{p}
	if n.Mode.IsDir() {
		for _, name := range f.list(p) {
			paths = append(paths, f.tree(path.Join(p, name))...)
		}
	}
	return paths
}

// put stores n at p in the overlay, or reports ErrNoSpace and changes
// nothing if that would exceed the overlay's limits. Changes to base paths
// do not count as new nodes, since the base bounds how many there can be.
// Content another file already holds is shared with it and counted once.
func (f *FS) put(p string, n *Node) error {
	if len(n.Data) > 0 {
		for _, v := range f.Over.nodes {
			if v != nil && bytes.Equal(v.Data, n.Data) {
				n.Data = v.Data
				break
			}
		}
	}
	old, had := f.Over.nodes[p]
	f.Over.nodes[p] = n

	// content identifies shared file content by where it is in memory.
	type content struct {
		start *byte
		size  int
	}
	counted := make(map[content]bool)
	var size int64
	var count int
	for k, v := range f.Over.nodes {
		if v == nil {
			continue
		}
		size += int64(len(v.Target))
		if len(v.Data) > 0 {
			if c := (content{&v.Data[0], len(v.Data)}); !counted[c] {
				counted[c] = true
				size += int64(len(v.Data))
			}
		}
		if f.Base.nodes[k] == nil {
			count++
		}
	}
	if size <= MaxBytes && count <= MaxNodes {
		return nil
	}

	if had {
		f.Over.nodes[p] = old
	} else {
		delete(f.Over.nodes, p)
	}
	return ErrNoSpace
}

// drop removes p from view: base paths are masked, overlay paths forgotten.
func (f *FS) drop(p string) {
	if f.Base.nodes[p] != nil {
		f.Over.nodes[p] = nil
		return
	}
	delete(f.Over.nodes, p)
}
