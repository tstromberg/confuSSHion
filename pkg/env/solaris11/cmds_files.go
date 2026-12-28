package solaris11

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	mathrand "math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func vfsErrMsg(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrExist):
		return "File exists"
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	case errors.Is(err, vfs.ErrNotEmpty):
		return "Directory not empty"
	case errors.Is(err, vfs.ErrNoSpace):
		return "No space left on device"
	case errors.Is(err, vfs.ErrReadOnly):
		return "Read-only file system"
	case errors.Is(err, vfs.ErrLoop):
		return "Number of symbolic links encountered during path name traversal exceeds MAXSYMLINKS"
	default:
		return err.Error()
	}
}

type lsOpts struct {
	long      bool
	all       bool
	almostAll bool
	dirOnly   bool
	human     bool
	classify  bool
	onePer    bool
	byTime    bool
	bySize    bool
	reverse   bool
	recursive bool
	numeric   bool
}

type lsItem struct {
	name string
	full string
	node vfs.Node
}

func (e *Env) cmdLs(_ context.Context, proc *shell.Proc) int {
	var opts lsOpts
	var targets []string
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'l':
					opts.long = true
				case 'a':
					opts.all = true
				case 'A':
					opts.almostAll = true
				case 'd':
					opts.dirOnly = true
				case 'h':
					opts.human = true
				case 'F':
					opts.classify = true
				case '1':
					opts.onePer = true
				case 't':
					opts.byTime = true
				case 'S':
					opts.bySize = true
				case 'r':
					opts.reverse = true
				case 'R':
					opts.recursive = true
				case 'n':
					opts.long = true
					opts.numeric = true
				default:
					// Ignore cosmetic flags such as -C, -G, -k, -L.
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}

	var files []lsItem
	var dirs []string
	status := 0
	for _, target := range targets {
		abs := proc.Abs(target)
		node, err := proc.Sh.FS.Lstat(abs)
		if err != nil {
			proc.Errorf("ls: cannot access %s: %s", target, vfsErrMsg(err))
			status = 2
			continue
		}
		// Follow symlink to directory when not -d and not -l.
		if node.Mode&fs.ModeSymlink != 0 && !opts.dirOnly && !opts.long {
			if targetNode, statErr := proc.Sh.FS.Stat(abs); statErr == nil && targetNode.Mode.IsDir() {
				node = targetNode
			}
		}
		if node.Mode.IsDir() && !opts.dirOnly {
			dirs = append(dirs, target)
		} else {
			files = append(files, lsItem{name: target, full: abs, node: node})
		}
	}

	if len(files) > 0 {
		sortLsItems(files, opts)
		e.printLsItems(proc, files, opts)
		if len(dirs) > 0 {
			proc.Printf("\n")
		}
	}

	showHeader := len(targets) > 1 || opts.recursive
	for i, dir := range dirs {
		if i > 0 {
			proc.Printf("\n")
		}
		if e.listLsDir(proc, dir, opts, showHeader) != 0 {
			status = 2
		}
	}
	return status
}

func (e *Env) listLsDir(p *shell.Proc, dir string, opts lsOpts, showHeader bool) int {
	abs := p.Abs(dir)
	names, err := p.Sh.FS.ReadDir(abs)
	if err != nil {
		p.Errorf("ls: can't open %s: %s", dir, vfsErrMsg(err))
		return 2
	}
	if showHeader {
		p.Printf("%s:\n", dir)
	}
	var items []lsItem
	if opts.all {
		if dot, err := p.Sh.FS.Stat(abs); err == nil {
			items = append(items, lsItem{name: ".", full: abs, node: dot})
		}
		parent := path.Dir(abs)
		if dotdot, err := p.Sh.FS.Stat(parent); err == nil {
			items = append(items, lsItem{name: "..", full: parent, node: dotdot})
		}
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".") && !opts.all && !opts.almostAll {
			continue
		}
		child := path.Join(abs, name)
		node, err := p.Sh.FS.Lstat(child)
		if err != nil {
			continue
		}
		items = append(items, lsItem{name: name, full: child, node: node})
	}
	sortLsItems(items, opts)
	if opts.long {
		var blocks int64
		for i := range items {
			blocks += (items[i].node.Size + 511) / 512
		}
		p.Printf("total %d\n", blocks)
	}
	e.printLsItems(p, items, opts)

	if opts.recursive {
		for i := range items {
			it := &items[i]
			if it.name == "." || it.name == ".." || !it.node.Mode.IsDir() {
				continue
			}
			p.Printf("\n")
			sub := path.Join(dir, it.name)
			if dir == "." {
				sub = "./" + it.name
			}
			e.listLsDir(p, sub, opts, true)
		}
	}
	return 0
}

func sortLsItems(items []lsItem, opts lsOpts) {
	slices.SortFunc(items, func(a, b lsItem) int {
		var cmp int
		switch {
		case opts.byTime:
			if a.node.MTime.After(b.node.MTime) {
				cmp = -1
			} else if a.node.MTime.Before(b.node.MTime) {
				cmp = 1
			}
		case opts.bySize:
			if a.node.Size > b.node.Size {
				cmp = -1
			} else if a.node.Size < b.node.Size {
				cmp = 1
			}
		default:
		}
		if cmp == 0 {
			cmp = strings.Compare(a.name, b.name)
		}
		if opts.reverse {
			return -cmp
		}
		return cmp
	})
}

func (e *Env) printLsItems(p *shell.Proc, items []lsItem, opts lsOpts) {
	if !opts.long {
		for i := range items {
			name := items[i].name + classifySuffix(items[i].node.Mode, opts.classify)
			p.Printf("%s\n", name)
		}
		return
	}
	zone := env.LocalZone(p)
	now := time.Now().In(zone)
	for i := range items {
		it := &items[i]
		owner, group := it.node.Owner, it.node.Group
		if owner == "" {
			owner = "root"
		}
		if group == "" {
			group = "root"
		}
		if opts.numeric {
			fsInfo, hasFSInfo := shell.ResolveIDFromFS(p.Sh.FS, owner)
			if hasFSInfo {
				owner = strconv.Itoa(fsInfo.UID)
			} else if u, ok := e.LookupUser(owner); ok {
				owner = strconv.Itoa(u.UID)
			}
			if g, ok := resolveGroupIDFromFS(p.Sh.FS, group); ok {
				group = strconv.Itoa(g)
			} else if hasFSInfo && group == fsInfo.Group {
				group = strconv.Itoa(fsInfo.GID)
			} else {
				group = e.groupIDString(group)
			}
		}
		links := 1
		if it.node.Mode.IsDir() {
			links = 2
		}
		sizeStr := formatLsSize(it.node, opts.human)
		dateStr := formatLsTime(it.node.MTime.In(zone), now)
		name := it.name + classifySuffix(it.node.Mode, opts.classify)
		if it.node.Mode&fs.ModeSymlink != 0 && it.node.Target != "" {
			name += " -> " + it.node.Target
		}
		p.Printf("%s %3d %-8s %-8s %8s %s %s\n",
			formatMode(it.node.Mode), links, owner, group, sizeStr, dateStr, name)
	}
}

func (e *Env) groupIDString(group string) string {
	for _, u := range e.Users {
		if u.Group == group {
			return strconv.Itoa(u.GID)
		}
	}
	return group
}

func formatMode(mode fs.FileMode) string {
	var buf [10]byte
	switch {
	case mode.IsDir():
		buf[0] = 'd'
	case mode&fs.ModeSymlink != 0:
		buf[0] = 'l'
	case mode&fs.ModeCharDevice != 0:
		buf[0] = 'c'
	case mode&fs.ModeDevice != 0:
		buf[0] = 'b'
	case mode&fs.ModeNamedPipe != 0:
		buf[0] = 'p'
	case mode&fs.ModeSocket != 0:
		buf[0] = 's'
	default:
		buf[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	perm := mode.Perm()
	for i := range 9 {
		if perm&(1<<uint(8-i)) != 0 {
			buf[i+1] = rwx[i]
		} else {
			buf[i+1] = '-'
		}
	}
	if mode&fs.ModeSetuid != 0 {
		if buf[3] == 'x' {
			buf[3] = 's'
		} else {
			buf[3] = 'S'
		}
	}
	if mode&fs.ModeSetgid != 0 {
		if buf[6] == 'x' {
			buf[6] = 's'
		} else {
			buf[6] = 'S'
		}
	}
	if mode&fs.ModeSticky != 0 {
		if buf[9] == 'x' {
			buf[9] = 't'
		} else {
			buf[9] = 'T'
		}
	}
	return string(buf[:])
}

func formatLsSize(n vfs.Node, human bool) string {
	if n.Mode&fs.ModeDevice != 0 {
		return fmt.Sprintf("%3d, %3d", n.Major, n.Minor)
	}
	if !human {
		return strconv.FormatInt(n.Size, 10)
	}
	return formatHumanBytes(uint64(max(n.Size, 0)))
}

func formatHumanBytes(n uint64) string {
	switch {
	case n >= gib:
		return fmt.Sprintf("%.1fG", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1fM", float64(n)/float64(mib))
	case n >= 1024:
		return fmt.Sprintf("%.1fK", float64(n)/1024.0)
	default:
		return strconv.FormatUint(n, 10)
	}
}

func formatLsTime(t, now time.Time) string {
	if t.IsZero() {
		return "Jun 24  2014"
	}
	sixMonths := 180 * 24 * time.Hour
	if now.Sub(t) > sixMonths || t.Sub(now) > sixMonths {
		return t.Format("Jan _2  2006")
	}
	return t.Format("Jan _2 15:04")
}

func classifySuffix(mode fs.FileMode, enabled bool) string {
	if !enabled {
		return ""
	}
	switch {
	case mode.IsDir():
		return "/"
	case mode&fs.ModeSymlink != 0:
		return "@"
	case mode&fs.ModeNamedPipe != 0:
		return "|"
	case mode&fs.ModeSocket != 0:
		return "="
	case mode&0o111 != 0:
		return "*"
	default:
		return ""
	}
}

func cmdPager(_ context.Context, p *shell.Proc) int {
	var files []string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+") {
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		var data []byte
		var err error
		if name == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			p.Errorf("%s: %s: %s", path.Base(p.Args[0]), name, vfsErrMsg(err))
			status = 1
			continue
		}
		if len(files) > 1 {
			p.Printf("::::::::::::::\n%s\n::::::::::::::\n", name)
		}
		writeBytes(p.Stdout, data)
	}
	return status
}

func cmdCat(_ context.Context, p *shell.Proc) int { return runCat(p, false) }

// CmdBusyBoxCat implements BusyBox cat(1), which formats missing-file errors
// with BusyBox's bb_simple_perror_msg phrasing ("cat: can't open '...': ...").
func CmdBusyBoxCat(_ context.Context, p *shell.Proc) int { return runCat(p, true) }

func runCat(p *shell.Proc, busyboxErr bool) int {
	numberAll := false
	numberNonBlank := false
	showEnds := false
	var files []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'n':
					numberAll = true
				case 'b':
					numberNonBlank = true
				case 'E', 'e':
					showEnds = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	lineNum := 1
	status := 0
	for _, name := range files {
		var data []byte
		var err error
		if name == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			switch {
			case busyboxErr:
				p.Errorf("cat: can't open '%s': %s", name, vfsErrMsg(err))
				status = 1
			case func() bool { _, devErr := p.Sh.FS.Stat("/devices/pseudo"); return devErr == nil }():
				p.Errorf("cat: cannot open %s: %s", name, vfsErrMsg(err))
				status = 2
			default:
				p.Errorf("cat: %s: %s", name, vfsErrMsg(err))
				status = 1
			}
			continue
		}
		if !numberAll && !numberNonBlank && !showEnds {
			writeBytes(p.Stdout, data)
			continue
		}
		for line := range strings.Lines(string(data)) {
			hasNL := strings.HasSuffix(line, "\n")
			body := strings.TrimSuffix(line, "\n")
			if numberNonBlank {
				if body != "" {
					p.Printf("%6d\t", lineNum)
					lineNum++
				}
			} else if numberAll {
				p.Printf("%6d\t", lineNum)
				lineNum++
			}
			p.Printf("%s", body)
			if showEnds && hasNL {
				p.Printf("$")
			}
			if hasNL {
				p.Printf("\n")
			}
		}
	}
	return status
}

const maxRmNodes = 256

var (
	errDeviceBusy = errors.New("device busy")

	rmBusyMountpoints = map[string]bool{
		"/dev":      true,
		"/devices":  true,
		"/platform": true,
		"/proc":     true,
		"/system":   true,
	}
	rmProtectedRoots = map[string]bool{
		"/bin":  true,
		"/etc":  true,
		"/lib":  true,
		"/opt":  true,
		"/sbin": true,
		"/usr":  true,
		"/var":  true,
	}
)

func cmdRm(_ context.Context, proc *shell.Proc) int {
	return runRm(proc, cmdFlavorSolaris)
}

// CmdGNURm implements rm with GNU coreutils diagnostics.
func CmdGNURm(_ context.Context, proc *shell.Proc) int {
	return runRm(proc, cmdFlavorGNU)
}

// CmdBSDRm implements rm with BSD diagnostics.
func CmdBSDRm(_ context.Context, proc *shell.Proc) int {
	return runRm(proc, cmdFlavorBSD)
}

// CmdBusyBoxRm implements rm with BusyBox diagnostics.
func CmdBusyBoxRm(_ context.Context, proc *shell.Proc) int {
	return runRm(proc, cmdFlavorBusyBox)
}

func runRm(proc *shell.Proc, flavor cmdFlavor) int {
	recursive := false
	force := false
	var files []string
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			// Accept GNU-style --force/--recursive/--no-preserve-root; Solaris still refuses /.
			switch arg {
			case "--recursive":
				recursive = true
			case "--force":
				force = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'r', 'R':
					recursive = true
				case 'f':
					force = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		if force {
			return 0
		}
		if flavor == cmdFlavorGNU {
			proc.Errorf("rm: missing operand\nTry 'rm --help' for more information.")
			return 1
		}
		proc.Errorf("usage: rm [-fiRr] file ...")
		return 2
	}
	status := 0
	removed := 0
	cwd := path.Clean(proc.Sh.Dir)
	for _, name := range files {
		if name == "" {
			if !force {
				reportRmError(proc, flavor, name, vfs.ErrNotExist)
				status = 1
			}
			continue
		}
		trimmed := strings.TrimRight(name, "/")
		base := path.Base(trimmed)
		if name == "/" || trimmed == "" {
			proc.Errorf("rm: / cannot be removed")
			status = 2
			continue
		}
		if base == "." || base == ".." {
			proc.Errorf("rm: cannot remove '.' or '..'")
			status = 2
			continue
		}
		abs := proc.Abs(name)
		if abs == "/" {
			proc.Errorf("rm: / cannot be removed")
			status = 2
			continue
		}
		if recursive && (cwd == abs || strings.HasPrefix(cwd, abs+"/")) {
			proc.Errorf("rm: Cannot remove any directory in the path of the current working directory %s", name)
			status = 2
			continue
		}
		if recursive && rmProtectedRoots[abs] {
			err := errDeviceBusy
			if !proc.Sh.FS.Superuser() {
				err = vfs.ErrPerm
			}
			reportRmError(proc, flavor, name, err)
			status = 1
			continue
		}
		if err := removePath(proc.Sh.FS, abs, recursive, &removed); err != nil {
			if force && errors.Is(err, vfs.ErrNotExist) {
				continue
			}
			reportRmError(proc, flavor, name, err)
			status = 1
		}
	}
	return status
}

func reportRmError(proc *shell.Proc, flavor cmdFlavor, name string, err error) {
	msg := vfsErrMsg(err)
	if errors.Is(err, errDeviceBusy) {
		msg = "Device busy"
	}
	switch flavor {
	case cmdFlavorGNU:
		quoted := shellQuote(name)
		if strings.ContainsRune(name, '\'') && !strings.ContainsAny(name, "\"$\x60\\") {
			quoted = "\"" + name + "\""
		}
		proc.Errorf("rm: cannot remove %s: %s", quoted, msg)
	case cmdFlavorBSD:
		if errors.Is(err, vfs.ErrIsDir) {
			msg = "is a directory"
		}
		proc.Errorf("rm: %s: %s", name, msg)
	case cmdFlavorBusyBox:
		if errors.Is(err, vfs.ErrIsDir) {
			proc.Errorf("rm: '%s' is a directory", name)
			return
		}
		proc.Errorf("rm: can't remove '%s': %s", name, msg)
	default:
		proc.Errorf("rm: cannot remove %s: %s", name, msg)
	}
}

func removePath(fsys *vfs.FS, abs string, recursive bool, removed *int) error {
	if *removed >= maxRmNodes || rmBusyMountpoints[abs] {
		return errDeviceBusy
	}
	node, err := fsys.Lstat(abs)
	if err != nil {
		return err
	}
	if node.Mode.IsDir() {
		if !recursive {
			return vfs.ErrIsDir
		}
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := removePath(fsys, path.Join(abs, name), true, removed); err != nil {
				return err
			}
		}
	}
	if err := fsys.Remove(abs); err != nil {
		return err
	}
	*removed++
	return nil
}

func cmdMkdir(_ context.Context, p *shell.Proc) int {
	parents := false
	mode := fs.FileMode(0o755)
	var dirs []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-p":
			parents = true
		case arg == "-m" && i+1 < len(p.Args):
			i++
			if m, err := strconv.ParseUint(p.Args[i], 8, 12); err == nil {
				mode = fs.FileMode(m)
			}
		case strings.HasPrefix(arg, "-"):
		default:
			dirs = append(dirs, arg)
		}
	}
	if len(dirs) == 0 {
		p.Errorf("mkdir: usage: mkdir [-m mode] [-p] dirname ...")
		return 2
	}
	status := 0
	for _, dir := range dirs {
		abs := p.Abs(dir)
		var err error
		if parents {
			err = mkdirAll(p.Sh.FS, abs, mode)
		} else {
			err = p.Sh.FS.Mkdir(abs, mode)
		}
		if err != nil {
			p.Errorf("mkdir: Failed to make directory %q; %s", dir, vfsErrMsg(err))
			status = 2
		}
	}
	return status
}

// cmdMkfifo is GNU mkfifo(1), which reverse shells use to loop a socket
// back into sh.
func cmdMkfifo(_ context.Context, p *shell.Proc) int {
	mode := fs.FileMode(0o644)
	var names []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-m" && i+1 < len(p.Args):
			i++
			m, err := strconv.ParseUint(p.Args[i], 8, 12)
			if err != nil {
				p.Errorf("mkfifo: invalid mode '%s'", p.Args[i])
				return 1
			}
			mode = fs.FileMode(m)
		case strings.HasPrefix(arg, "-") && arg != "-":
		default:
			names = append(names, arg)
		}
	}
	if len(names) == 0 {
		p.Errorf("mkfifo: missing operand\nTry 'mkfifo --help' for more information.")
		return 1
	}
	status := 0
	for _, name := range names {
		if err := p.Sh.FS.Mkfifo(p.Abs(name), mode); err != nil {
			p.Errorf("mkfifo: cannot create fifo '%s': %s", name, vfsErrMsg(err))
			status = 1
		}
	}
	return status
}

func mkdirAll(fsys *vfs.FS, abs string, mode fs.FileMode) error {
	abs = path.Clean("/" + abs)
	if abs == "/" {
		return nil
	}
	if node, err := fsys.Stat(abs); err == nil {
		if node.Mode.IsDir() {
			return nil
		}
		return vfs.ErrNotDir
	}
	if err := mkdirAll(fsys, path.Dir(abs), mode); err != nil {
		return err
	}
	err := fsys.Mkdir(abs, mode)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}

func cmdRmdir(ctx context.Context, p *shell.Proc) int { return runRmdir(ctx, p, cmdFlavorSolaris) }

// CmdGNURmdir implements GNU coreutils rmdir(1) with Linux error wording and exit code 1.
func CmdGNURmdir(ctx context.Context, p *shell.Proc) int { return runRmdir(ctx, p, cmdFlavorGNU) }

// CmdBusyBoxRmdir implements BusyBox rmdir with concise error wording and exit code 1.
func CmdBusyBoxRmdir(ctx context.Context, p *shell.Proc) int {
	return runRmdir(ctx, p, cmdFlavorBusyBox)
}

// CmdBSDRmdir implements BSD rmdir(1) with BSD error wording and exit code 1.
func CmdBSDRmdir(ctx context.Context, p *shell.Proc) int { return runRmdir(ctx, p, cmdFlavorBSD) }

func runRmdir(_ context.Context, p *shell.Proc, flavor cmdFlavor) int {
	parents := false
	var dirs []string
	for _, arg := range p.Args[1:] {
		if arg == "-p" || (flavor == cmdFlavorGNU && arg == "--parents") {
			parents = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		dirs = append(dirs, arg)
	}
	if len(dirs) == 0 {
		switch flavor {
		case cmdFlavorGNU:
			p.Errorf("rmdir: missing operand\nTry 'rmdir --help' for more information.")
			return 1
		case cmdFlavorBusyBox:
			p.Errorf("rmdir: missing operand")
			return 1
		case cmdFlavorBSD:
			p.Errorf("usage: rmdir [-p] directory ...")
			return 1
		default:
			p.Errorf("rmdir: usage: rmdir [-p] dirname ...")
			return 2
		}
	}
	status := 0
	for _, dir := range dirs {
		abs := p.Abs(dir)
		err := removeDirOnly(p.Sh.FS, abs)
		if err != nil {
			reportRmdirError(p, flavor, dir, err)
			if flavor == cmdFlavorSolaris {
				status = 2
			} else {
				status = 1
			}
			continue
		}
		if parents {
			for cur := path.Dir(abs); cur != "/" && cur != "."; cur = path.Dir(cur) {
				if err := removeDirOnly(p.Sh.FS, cur); err != nil {
					break
				}
			}
		}
	}
	return status
}

func removeDirOnly(fsys *vfs.FS, abs string) error {
	node, err := fsys.Lstat(abs)
	if err != nil {
		return err
	}
	if !node.Mode.IsDir() {
		return vfs.ErrNotDir
	}
	return fsys.Remove(abs)
}

func reportRmdirError(p *shell.Proc, flavor cmdFlavor, dir string, err error) {
	switch flavor {
	case cmdFlavorGNU:
		p.Errorf("rmdir: failed to remove '%s': %s", dir, vfsErrMsg(err))
	case cmdFlavorBusyBox:
		p.Errorf("rmdir: '%s': %s", dir, vfsErrMsg(err))
	case cmdFlavorBSD:
		p.Errorf("rmdir: %s: %s", dir, vfsErrMsg(err))
	default:
		p.Errorf("rmdir: directory %q: %s", dir, vfsErrMsg(err))
	}
}

func cmdCp(ctx context.Context, p *shell.Proc) int { return runCp(ctx, p, cmdFlavorSolaris) }

// CmdGNUCp implements GNU coreutils cp(1) with Linux error wording and exit code 1.
func CmdGNUCp(ctx context.Context, p *shell.Proc) int { return runCp(ctx, p, cmdFlavorGNU) }

// CmdBusyBoxCp implements BusyBox cp with concise error wording and exit code 1.
func CmdBusyBoxCp(ctx context.Context, p *shell.Proc) int { return runCp(ctx, p, cmdFlavorBusyBox) }

// CmdBSDCp implements BSD cp(1) with BSD error wording and exit code 1.
func CmdBSDCp(ctx context.Context, p *shell.Proc) int { return runCp(ctx, p, cmdFlavorBSD) }

func runCp(_ context.Context, p *shell.Proc, flavor cmdFlavor) int {
	recursive := false
	var args []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			if strings.ContainsAny(arg[1:], "rRa") {
				recursive = true
			}
			continue
		}
		args = append(args, arg)
	}
	if len(args) < 2 {
		return reportMissingOperand(p, flavor, "cp", "Usage: cp [-f] [-i] [-p] [-r|-R] source ... target", args)
	}
	dst := args[len(args)-1]
	dstAbs := p.Abs(dst)
	dstNode, dstErr := p.Sh.FS.Stat(dstAbs)
	dstIsDir := dstErr == nil && dstNode.Mode.IsDir()
	if len(args) > 2 && !dstIsDir {
		return reportNotDirTarget(p, flavor, "cp", dst)
	}
	status := 0
	for _, src := range args[:len(args)-1] {
		srcAbs := p.Abs(src)
		target := dstAbs
		if dstIsDir {
			target = path.Join(dstAbs, path.Base(srcAbs))
		}
		if err := copyPath(p.Sh.FS, srcAbs, target, recursive); err != nil {
			reportCpError(p, flavor, src, dst, err)
			if flavor == cmdFlavorSolaris {
				status = 2
			} else {
				status = 1
			}
		}
	}
	return status
}

func reportCpError(p *shell.Proc, flavor cmdFlavor, src, dst string, err error) {
	switch flavor {
	case cmdFlavorGNU:
		switch {
		case errors.Is(err, vfs.ErrNotExist):
			p.Errorf("cp: cannot stat '%s': %s", src, vfsErrMsg(err))
		case errors.Is(err, vfs.ErrIsDir):
			p.Errorf("cp: -r not specified; omitting directory '%s'", src)
		default:
			p.Errorf("cp: cannot copy '%s' to '%s': %s", src, dst, vfsErrMsg(err))
		}
	case cmdFlavorBusyBox:
		switch {
		case errors.Is(err, vfs.ErrNotExist):
			p.Errorf("cp: can't stat '%s': %s", src, vfsErrMsg(err))
		case errors.Is(err, vfs.ErrIsDir):
			p.Errorf("cp: omitting directory '%s'", src)
		default:
			p.Errorf("cp: can't create '%s': %s", dst, vfsErrMsg(err))
		}
	case cmdFlavorBSD:
		if errors.Is(err, vfs.ErrIsDir) {
			p.Errorf("cp: %s is a directory (not copied).", src)
			return
		}
		p.Errorf("cp: %s: %s", src, vfsErrMsg(err))
	default:
		p.Errorf("cp: cannot copy %s to %s: %s", src, dst, vfsErrMsg(err))
	}
}

const (
	maxCopyDepth = 64
	maxCopyNodes = 2048
)

func copyPath(fsys *vfs.FS, src, dst string, recursive bool) error {
	copied := 0
	return copyPathBounded(fsys, src, dst, recursive, 0, &copied)
}

func copyPathBounded(fsys *vfs.FS, src, dst string, recursive bool, depth int, copied *int) error {
	if depth > maxCopyDepth || *copied >= maxCopyNodes {
		return vfs.ErrNoSpace
	}
	cleanSrc, cleanDst := path.Clean(src), path.Clean(dst)
	if cleanDst == cleanSrc || strings.HasPrefix(cleanDst, cleanSrc+"/") {
		return errors.New("cannot copy directory into itself")
	}
	node, err := fsys.Stat(src)
	if err != nil {
		return err
	}
	*copied++
	if node.Mode.IsDir() {
		if !recursive {
			return vfs.ErrIsDir
		}
		if err := fsys.Mkdir(dst, node.Mode.Perm()); err != nil && !errors.Is(err, vfs.ErrExist) {
			return err
		}
		names, err := fsys.ReadDir(src)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := copyPathBounded(fsys, path.Join(src, name), path.Join(dst, name), true, depth+1, copied); err != nil {
				return err
			}
		}
		return nil
	}
	data, err := fsys.ReadFile(src)
	if err != nil {
		return err
	}
	if err := fsys.WriteFile(dst, slices.Clone(data), node.Mode.Perm(), false); err != nil {
		return err
	}
	origin := node.Origin
	if origin == "" && node.Data == nil && node.Size > 0 {
		if realSrc, rErr := fsys.Real(src); rErr == nil {
			origin = realSrc
		}
	}
	if origin != "" {
		_ = fsys.SetOrigin(dst, origin) //nolint:errcheck // best-effort origin propagation for copied native binaries
	}
	return nil
}

func cmdMv(ctx context.Context, p *shell.Proc) int { return runMv(ctx, p, cmdFlavorSolaris) }

// CmdGNUMv implements GNU coreutils mv(1) with Linux error wording and exit code 1.
func CmdGNUMv(ctx context.Context, p *shell.Proc) int { return runMv(ctx, p, cmdFlavorGNU) }

// CmdBusyBoxMv implements BusyBox mv with concise error wording and exit code 1.
func CmdBusyBoxMv(ctx context.Context, p *shell.Proc) int { return runMv(ctx, p, cmdFlavorBusyBox) }

// CmdBSDMv implements BSD mv(1) with BSD error wording and exit code 1.
func CmdBSDMv(ctx context.Context, p *shell.Proc) int { return runMv(ctx, p, cmdFlavorBSD) }

func runMv(_ context.Context, p *shell.Proc, flavor cmdFlavor) int {
	var args []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			continue
		}
		args = append(args, arg)
	}
	if len(args) < 2 {
		return reportMissingOperand(p, flavor, "mv", "Usage: mv [-f] [-i] source ... target", args)
	}
	dst := args[len(args)-1]
	dstAbs := p.Abs(dst)
	dstNode, dstErr := p.Sh.FS.Stat(dstAbs)
	dstIsDir := dstErr == nil && dstNode.Mode.IsDir()
	if len(args) > 2 && !dstIsDir {
		return reportNotDirTarget(p, flavor, "mv", dst)
	}
	status := 0
	for _, src := range args[:len(args)-1] {
		srcAbs := p.Abs(src)
		target := dstAbs
		if dstIsDir {
			target = path.Join(dstAbs, path.Base(srcAbs))
		}
		if err := p.Sh.FS.Rename(srcAbs, target); err != nil {
			reportMvError(p, flavor, src, dst, err)
			if flavor == cmdFlavorSolaris {
				status = 2
			} else {
				status = 1
			}
		}
	}
	return status
}

func reportMvError(p *shell.Proc, flavor cmdFlavor, src, dst string, err error) {
	switch flavor {
	case cmdFlavorGNU:
		if errors.Is(err, vfs.ErrNotExist) {
			p.Errorf("mv: cannot stat '%s': %s", src, vfsErrMsg(err))
			return
		}
		p.Errorf("mv: cannot move '%s' to '%s': %s", src, dst, vfsErrMsg(err))
	case cmdFlavorBusyBox:
		p.Errorf("mv: can't rename '%s': %s", src, vfsErrMsg(err))
	case cmdFlavorBSD:
		p.Errorf("mv: rename %s to %s: %s", src, dst, vfsErrMsg(err))
	default:
		p.Errorf("mv: cannot rename %s to %s: %s", src, dst, vfsErrMsg(err))
	}
}

func reportMissingOperand(p *shell.Proc, flavor cmdFlavor, name, solarisUsage string, args []string) int {
	switch flavor {
	case cmdFlavorGNU:
		if len(args) == 1 {
			p.Errorf("%s: missing destination file operand after '%s'", name, args[0])
		} else {
			p.Errorf("%s: missing file operand", name)
		}
		return 1
	case cmdFlavorBusyBox:
		p.Errorf("%s: missing operand", name)
		return 1
	case cmdFlavorBSD:
		p.Errorf("usage: %s source target", name)
		return 1
	default:
		p.Errorf("%s", solarisUsage)
		return 2
	}
}

func reportNotDirTarget(p *shell.Proc, flavor cmdFlavor, name, dst string) int {
	switch flavor {
	case cmdFlavorGNU:
		p.Errorf("%s: target '%s' is not a directory", name, dst)
		return 1
	case cmdFlavorBusyBox:
		p.Errorf("%s: target '%s' is not a directory", name, dst)
		return 1
	case cmdFlavorBSD:
		p.Errorf("%s: %s is not a directory", name, dst)
		return 1
	default:
		p.Errorf("%s: %s: not a directory", name, dst)
		return 2
	}
}

func cmdTouch(_ context.Context, p *shell.Proc) int {
	noCreate := false
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-c":
			noCreate = true
		case (arg == "-t" || arg == "-r" || arg == "-d") && i+1 < len(p.Args):
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		p.Errorf("usage: touch [-acm] [-r ref_file | -t time] file ...")
		return 1
	}
	now := time.Now().UTC()
	status := 0
	for _, name := range files {
		abs := p.Abs(name)
		if _, err := p.Sh.FS.Stat(abs); err == nil {
			if err := p.Sh.FS.Chtimes(abs, now); err != nil {
				p.Errorf("touch: cannot change times on %s: %s", name, vfsErrMsg(err))
				status = 1
			}
			continue
		}
		if noCreate {
			continue
		}
		if err := p.Sh.FS.WriteFile(abs, nil, 0o644, false); err != nil {
			p.Errorf("touch: %s cannot create: %s", name, vfsErrMsg(err))
			status = 1
		}
	}
	return status
}

func cmdChmod(ctx context.Context, p *shell.Proc) int {
	return runChmod(ctx, p, cmdFlavorSolaris)
}

// CmdGNUChmod implements GNU coreutils chmod(1) with Linux error wording.
func CmdGNUChmod(ctx context.Context, p *shell.Proc) int {
	return runChmod(ctx, p, cmdFlavorGNU)
}

// CmdBusyBoxChmod implements BusyBox chmod with concise "chmod: <path>: <err>" diagnostics.
func CmdBusyBoxChmod(ctx context.Context, p *shell.Proc) int {
	return runChmod(ctx, p, cmdFlavorBusyBox)
}

// CmdBSDChmod implements BSD chmod(1) with BSD error wording.
func CmdBSDChmod(ctx context.Context, p *shell.Proc) int {
	return runChmod(ctx, p, cmdFlavorBSD)
}

type cmdFlavor int

const (
	cmdFlavorSolaris cmdFlavor = iota
	cmdFlavorGNU
	cmdFlavorBusyBox
	cmdFlavorBSD
)

func runChmod(_ context.Context, p *shell.Proc, flavor cmdFlavor) int {
	recursive := false
	endOpts := false
	var args []string
	for _, arg := range p.Args[1:] {
		if !endOpts && len(args) == 0 && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(args) == 0 && isChmodFlag(arg) {
			if arg == "--recursive" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg, 'R')) {
				recursive = true
			}
			continue
		}
		args = append(args, arg)
	}
	if len(args) < 2 {
		switch flavor {
		case cmdFlavorGNU, cmdFlavorBusyBox:
			p.Errorf("chmod: missing operand")
			return 1
		case cmdFlavorBSD:
			p.Errorf("usage: chmod [-fhv] [-R [-H | -L | -P]] mode file ...")
			return 1
		default:
			p.Errorf("Usage: chmod [-fR] <absolute-mode> file ...")
			return 2
		}
	}
	spec := args[0]
	status := 0
	for _, target := range args[1:] {
		if err := chmodPath(p.Sh.FS, p.Abs(target), spec, recursive); err != nil {
			switch flavor {
			case cmdFlavorGNU:
				p.Errorf("chmod: cannot access '%s': %s", target, vfsErrMsg(err))
			case cmdFlavorBusyBox, cmdFlavorBSD:
				p.Errorf("chmod: %s: %s", target, vfsErrMsg(err))
			default:
				p.Errorf("chmod: WARNING: can't change %s: %s", target, vfsErrMsg(err))
			}
			status = 1
		}
	}
	return status
}

func isChmodFlag(arg string) bool {
	switch arg {
	case "--recursive", "--silent", "--quiet", "--verbose", "--changes":
		return true
	default:
	}
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	for i := 1; i < len(arg); i++ {
		switch arg[i] {
		case 'R', 'f', 'v', 'c':
		default:
			return false
		}
	}
	return true
}

func chmodPath(fsys *vfs.FS, abs, spec string, recursive bool) error {
	node, err := fsys.Stat(abs)
	if err != nil {
		return err
	}
	nextMode, err := applyModeSpec(node.Mode, spec)
	if err != nil {
		return err
	}
	if err := fsys.Chmod(abs, nextMode); err != nil {
		return err
	}
	if recursive && node.Mode.IsDir() {
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := chmodPath(fsys, path.Join(abs, name), spec, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyModeSpec(cur fs.FileMode, spec string) (fs.FileMode, error) {
	if val, err := strconv.ParseUint(spec, 8, 16); err == nil {
		mode := fs.FileMode(val & 0o777)
		if val&0o4000 != 0 {
			mode |= fs.ModeSetuid
		}
		if val&0o2000 != 0 {
			mode |= fs.ModeSetgid
		}
		if val&0o1000 != 0 {
			mode |= fs.ModeSticky
		}
		return mode, nil
	}
	mode := cur & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	for clause := range strings.SplitSeq(spec, ",") {
		next, err := applyModeClause(cur, mode, clause, spec)
		if err != nil {
			return 0, err
		}
		mode = next
	}
	return mode, nil
}

func applyModeClause(cur, mode fs.FileMode, clause, fullSpec string) (fs.FileMode, error) {
	who, idx := parseModeWho(clause)
	if idx >= len(clause) {
		return 0, fmt.Errorf("invalid mode: %s", fullSpec)
	}
	op := clause[idx]
	if op != '+' && op != '-' && op != '=' {
		return 0, fmt.Errorf("invalid mode: %s", fullSpec)
	}
	bits, err := parseModePermBits(cur, who, clause[idx+1:], fullSpec)
	if err != nil {
		return 0, err
	}
	switch op {
	case '+':
		return mode | bits, nil
	case '-':
		return mode &^ bits, nil
	default:
		var mask fs.FileMode
		if who&4 != 0 {
			mask |= 0o700
		}
		if who&2 != 0 {
			mask |= 0o070
		}
		if who&1 != 0 {
			mask |= 0o007
		}
		return (mode &^ mask) | bits, nil
	}
}

func parseModeWho(clause string) (who, idx int) {
	for idx < len(clause) {
		switch clause[idx] {
		case 'u':
			who |= 4
		case 'g':
			who |= 2
		case 'o':
			who |= 1
		case 'a':
			who |= 7
		default:
			if who == 0 {
				who = 7
			}
			return who, idx
		}
		idx++
	}
	if who == 0 {
		who = 7
	}
	return who, idx
}

func parseModePermBits(cur fs.FileMode, who int, chars, fullSpec string) (fs.FileMode, error) {
	var bits fs.FileMode
	for _, ch := range chars {
		var pbit fs.FileMode
		switch ch {
		case 'r':
			pbit = 4
		case 'w':
			pbit = 2
		case 'x':
			pbit = 1
		case 'X':
			if cur.IsDir() || cur&0o111 != 0 {
				pbit = 1
			}
		case 's':
			if who&4 != 0 {
				bits |= fs.ModeSetuid
			}
			if who&2 != 0 {
				bits |= fs.ModeSetgid
			}
			continue
		case 't':
			bits |= fs.ModeSticky
			continue
		default:
			return 0, fmt.Errorf("invalid mode: %s", fullSpec)
		}
		if who&4 != 0 {
			bits |= pbit << 6
		}
		if who&2 != 0 {
			bits |= pbit << 3
		}
		if who&1 != 0 {
			bits |= pbit
		}
	}
	return bits, nil
}

func cmdChown(_ context.Context, p *shell.Proc) int {
	recursive := false
	var args []string
	for _, arg := range p.Args[1:] {
		if len(args) == 0 && strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "R") {
				recursive = true
			}
			continue
		}
		args = append(args, arg)
	}
	if len(args) < 2 {
		p.Errorf("Usage: chown [-fhR] owner[:group] file ...")
		return 2
	}
	owner, group, _ := strings.Cut(args[0], ":")
	status := 0
	for _, target := range args[1:] {
		if err := chownPath(p.Sh.FS, p.Abs(target), owner, group, recursive); err != nil {
			p.Errorf("chown: %s: %s", target, vfsErrMsg(err))
			status = 1
		}
	}
	return status
}

func chownPath(fsys *vfs.FS, abs, owner, group string, recursive bool) error {
	node, err := fsys.Stat(abs)
	if err != nil {
		return err
	}
	if err := fsys.Chown(abs, owner, group); err != nil {
		return err
	}
	if recursive && node.Mode.IsDir() {
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := chownPath(fsys, path.Join(abs, name), owner, group, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func cmdLn(_ context.Context, p *shell.Proc) int {
	symbolic := false
	force := false
	var args []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			if strings.Contains(arg, "s") {
				symbolic = true
			}
			if strings.Contains(arg, "f") {
				force = true
			}
			continue
		}
		args = append(args, arg)
	}
	if len(args) < 2 {
		p.Errorf("Usage: ln [-f] [-s] target [link_name]")
		return 2
	}
	target, linkName := args[0], args[1]
	linkAbs := p.Abs(linkName)
	if node, err := p.Sh.FS.Stat(linkAbs); err == nil && node.Mode.IsDir() {
		linkAbs = path.Join(linkAbs, path.Base(target))
	}
	if force {
		_ = p.Sh.FS.Remove(linkAbs) //nolint:errcheck // best-effort remove before force link
	}
	if symbolic {
		if err := p.Sh.FS.Symlink(target, linkAbs); err != nil {
			p.Errorf("ln: cannot create %s: %s", linkName, vfsErrMsg(err))
			return 2
		}
		return 0
	}
	if err := copyPath(p.Sh.FS, p.Abs(target), linkAbs, false); err != nil {
		p.Errorf("ln: cannot create %s: %s", linkName, vfsErrMsg(err))
		return 2
	}
	return 0
}

type findOpts struct {
	nameRe      *regexp.Regexp
	mountPoints map[string]bool
	fileType    byte
	maxDepth    int
	minDepth    int
	permMode    fs.FileMode
	permAny     bool
	permSet     bool
	empty       bool
	print0      bool
	xdev        bool
}

func cmdFind(_ context.Context, p *shell.Proc) int {
	opts := findOpts{maxDepth: -1}
	var roots []string
	i := 1
	for i < len(p.Args) && !strings.HasPrefix(p.Args[i], "-") && p.Args[i] != "!" && p.Args[i] != "(" {
		roots = append(roots, p.Args[i])
		i++
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	for ; i < len(p.Args); i++ {
		switch p.Args[i] {
		case "-name", "-iname":
			if i+1 >= len(p.Args) {
				p.Errorf("find: missing argument to %s", p.Args[i])
				return 1
			}
			ci := p.Args[i] == "-iname"
			i++
			opts.nameRe = globToRegex(p.Args[i], ci)
		case "-type":
			if i+1 >= len(p.Args) {
				p.Errorf("find: missing argument to -type")
				return 1
			}
			i++
			if p.Args[i] != "" {
				opts.fileType = p.Args[i][0]
			}
		case "-maxdepth":
			if i+1 < len(p.Args) {
				i++
				if n, err := strconv.Atoi(p.Args[i]); err == nil {
					opts.maxDepth = n
				}
			}
		case "-mindepth":
			if i+1 < len(p.Args) {
				i++
				if n, err := strconv.Atoi(p.Args[i]); err == nil {
					opts.minDepth = n
				}
			}
		case "-perm":
			if i+1 < len(p.Args) {
				i++
				raw := p.Args[i]
				if strings.HasPrefix(raw, "-") {
					opts.permAny = true
					raw = raw[1:]
				}
				if m, err := applyModeSpec(0, raw); err == nil {
					opts.permMode = m
					opts.permSet = true
				}
			}
		case "-empty":
			opts.empty = true
		case "-print0":
			opts.print0 = true
		case "-xdev", "-mount":
			opts.xdev = true
		default: // -print and unsupported predicates
		}
	}
	if opts.xdev {
		opts.mountPoints = readFindMountPoints(p.Sh.FS)
	}

	status := 0
	for _, root := range roots {
		abs := p.Abs(root)
		if _, err := p.Sh.FS.Lstat(abs); err != nil {
			p.Errorf("find: stat() error %s: %s", root, vfsErrMsg(err))
			status = 1
			continue
		}
		walkFind(p, root, abs, 0, &opts)
	}
	return status
}

func readFindMountPoints(fsys *vfs.FS) map[string]bool {
	mounts := make(map[string]bool)
	if raw, err := fsys.ReadFile("/proc/mounts"); err == nil {
		for line := range strings.Lines(string(raw)) {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "/") {
				mounts[path.Clean(fields[1])] = true
			}
		}
	}
	if len(mounts) == 0 {
		for _, m := range []string{"/proc", "/sys", "/dev", "/run"} {
			mounts[m] = true
		}
	}
	return mounts
}

func walkFind(p *shell.Proc, display, abs string, depth int, opts *findOpts) {
	node, err := p.Sh.FS.Lstat(abs)
	if err != nil {
		return
	}
	if depth >= opts.minDepth && matchFindNode(p.Sh.FS, abs, path.Base(display), node, opts) {
		if opts.print0 {
			p.Printf("%s\x00", display)
		} else {
			p.Printf("%s\n", display)
		}
	}
	if !node.Mode.IsDir() || (opts.maxDepth >= 0 && depth >= opts.maxDepth) {
		return
	}
	// GNU find -xdev outputs the mountpoint directory itself (if matching),
	// then does not descend into a different filesystem.
	if opts.xdev && depth > 0 && opts.mountPoints[abs] {
		return
	}
	names, err := p.Sh.FS.ReadDir(abs)
	if err != nil {
		return
	}
	for _, name := range names {
		childDisp := display + "/" + name
		if display == "/" {
			childDisp = "/" + name
		}
		walkFind(p, childDisp, path.Join(abs, name), depth+1, opts)
	}
}

func matchFindNode(fsys *vfs.FS, abs, base string, node vfs.Node, opts *findOpts) bool {
	if opts.nameRe != nil && !opts.nameRe.MatchString(base) {
		return false
	}
	if opts.fileType != 0 {
		switch opts.fileType {
		case 'f':
			if !node.Mode.IsRegular() {
				return false
			}
		case 'd':
			if !node.Mode.IsDir() {
				return false
			}
		case 'l':
			if node.Mode&fs.ModeSymlink == 0 {
				return false
			}
		case 'c':
			if node.Mode&fs.ModeCharDevice == 0 {
				return false
			}
		case 'b':
			if node.Mode&fs.ModeDevice == 0 || node.Mode&fs.ModeCharDevice != 0 {
				return false
			}
		default:
			return false
		}
	}
	if opts.permSet {
		const permBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
		have := node.Mode & permBits
		if opts.permAny {
			if have&opts.permMode != opts.permMode {
				return false
			}
		} else if have != opts.permMode {
			return false
		}
	}
	if opts.empty {
		if node.Mode.IsDir() {
			names, err := fsys.ReadDir(abs)
			return err == nil && len(names) == 0
		}
		return node.Mode.IsRegular() && node.Size == 0
	}
	return true
}

func globToRegex(pat string, caseInsensitive bool) *regexp.Regexp {
	var b strings.Builder
	if caseInsensitive {
		b.WriteString("(?i)")
	}
	b.WriteString("^")
	for i := range len(pat) {
		switch pat[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

func cmdFile(_ context.Context, p *shell.Proc) int {
	deref := false
	brief := false
	var files []string
	for _, arg := range p.Args[1:] {
		if arg == "--dereference" {
			deref = true
			continue
		}
		if arg == "--brief" {
			brief = true
			continue
		}
		if len(arg) > 1 && arg[0] == '-' && !strings.HasPrefix(arg, "--") {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'L':
					deref = true
				case 'b':
					brief = true
				default:
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		p.Errorf("usage: file [-bdhL] file ...")
		return 1
	}
	for _, name := range files {
		abs := p.Abs(name)
		var node vfs.Node
		var err error
		if deref {
			node, err = p.Sh.FS.Stat(abs)
		} else {
			node, err = p.Sh.FS.Lstat(abs)
		}
		if err != nil {
			if brief {
				p.Printf("cannot open: %s\n", vfsErrMsg(err))
			} else {
				p.Printf("%s:\tcannot open: %s\n", name, vfsErrMsg(err))
			}
			continue
		}
		desc := describeNode(p.Sh.FS, abs, node)
		if brief {
			p.Printf("%s\n", desc)
		} else {
			p.Printf("%s:\t%s\n", name, desc)
		}
	}
	return 0
}

func describeNode(fsys *vfs.FS, abs string, node vfs.Node) string {
	switch {
	case node.Mode.IsDir():
		return "directory"
	case node.Mode&fs.ModeSymlink != 0:
		return "symbolic link to " + node.Target
	case node.Mode&fs.ModeCharDevice != 0:
		return fmt.Sprintf("character special (%d/%d)", node.Major, node.Minor)
	case node.Mode&fs.ModeDevice != 0:
		return fmt.Sprintf("block special (%d/%d)", node.Major, node.Minor)
	case node.Size == 0:
		return "empty file"
	default:
	}
	// A file held in memory is read in place; one read from its Source, such
	// as a 291 MB synthesized jar, only as far as an ELF's headers need.
	limit := int64(0)
	if node.Data == nil && node.Source != nil {
		limit = maxDescribeBytes
	}
	data, err := fsys.ReadFileLimit(abs, limit)
	if err != nil {
		return "data"
	}
	return describeBytes(data)
}

// maxDescribeBytes bounds what file reads of a file not held in memory.
const maxDescribeBytes = 8 << 20

func describeBytes(data []byte) string {
	switch {
	case len(data) >= 20 && bytes.HasPrefix(data, []byte("\x7fELF")):
		return describeELF(data)
	case bytes.HasPrefix(data, []byte("\x00\x01\x00\x00")) || bytes.HasPrefix(data, []byte("true\x00")):
		return "TrueType font data"
	case bytes.HasPrefix(data, []byte("OTTO")):
		return "OpenType font data"
	case bytes.HasPrefix(data, []byte("wOFF")):
		return "Web Open Font Format (Version 1)"
	case bytes.HasPrefix(data, []byte("wOF2")):
		return "Web Open Font Format (Version 2)"
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return "PNG image data"
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return "JPEG image data"
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return "GIF image data"
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "PDF document"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return "ZIP archive"
	case bytes.HasPrefix(data, []byte("\x1f\x8b")):
		return "gzip compressed data"
	case bytes.HasPrefix(data, []byte("BZh")):
		return "bzip2 compressed data"
	case bytes.HasPrefix(data, []byte("\xfd7zXZ\x00")):
		return "XZ compressed data"
	case bytes.HasPrefix(data, []byte("SQLite format 3\x00")):
		return "SQLite 3.x database"
	case len(data) > 265 && string(data[257:262]) == "ustar":
		return "USTAR tar archive"
	case bytes.HasPrefix(data, []byte("#!")):
		line, _, _ := strings.Cut(string(data[:min(len(data), 128)]), "\n")
		interp := strings.TrimSpace(strings.TrimPrefix(line, "#!"))
		return "executable " + interp + " script"
	default:
		return classifyTextOrData(data)
	}
}

func classifyTextOrData(data []byte) string {
	sample := data[:min(len(data), 8192)]
	hasHigh := false
	for _, b := range sample {
		if b == 0 {
			return "data"
		}
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\b' && b != 0x1b {
			return "data"
		}
		if b == 0x7f {
			return "data"
		}
		if b >= 0x80 {
			hasHigh = true
		}
	}
	if hasHigh {
		if utf8.Valid(sample) {
			return "UTF-8 Unicode text"
		}
		return "data"
	}
	trimmed := strings.TrimSpace(strings.ToLower(string(sample[:min(len(sample), 256)])))
	switch {
	case strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html"):
		return "HTML document text"
	case strings.HasPrefix(trimmed, "<?xml"):
		return "XML document text"
	default:
		return "ascii text"
	}
}

func describeELF(data []byte) string {
	var bits string
	switch data[4] {
	case byte(elf.ELFCLASS32):
		bits = "32-bit"
	case byte(elf.ELFCLASS64):
		bits = "64-bit"
	default:
		return "ELF (invalid class)"
	}

	var endian string
	var order binary.ByteOrder
	switch data[5] {
	case byte(elf.ELFDATA2LSB):
		endian = "LSB"
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		endian = "MSB"
		order = binary.BigEndian
	default:
		return fmt.Sprintf("ELF %s (invalid byte order)", bits)
	}

	eType := elf.Type(order.Uint16(data[16:18]))
	kind := "executable"
	switch eType {
	case elf.ET_REL:
		kind = "relocatable"
	case elf.ET_DYN:
		kind = "dynamic lib"
	case elf.ET_CORE:
		kind = "core file"
	default:
	}

	machine := elf.Machine(order.Uint16(data[18:20]))
	arch := describeELFMachine(machine, data[4])

	linkage := "dynamically linked"
	if ef, err := elf.NewFile(bytes.NewReader(data)); err == nil {
		if len(ef.Progs) > 0 {
			hasDyn := false
			for _, prog := range ef.Progs {
				if prog.Type == elf.PT_INTERP && eType == elf.ET_DYN {
					kind = "pie executable"
				}
				if prog.Type == elf.PT_INTERP || prog.Type == elf.PT_DYNAMIC {
					hasDyn = true
				}
			}
			if !hasDyn {
				linkage = "statically linked"
			}
		}
		_ = ef.Close() //nolint:errcheck // read-only in-memory reader
	}

	return fmt.Sprintf("ELF %s %s %s %s Version 1, %s", bits, endian, kind, arch, linkage)
}

func describeELFMachine(machine elf.Machine, class byte) string {
	switch machine {
	case elf.EM_SPARC:
		return "SPARC"
	case elf.EM_SPARC32PLUS:
		return "SPARC32PLUS"
	case elf.EM_SPARCV9:
		return "SPARCV9"
	case elf.EM_386:
		return "80386"
	case elf.EM_68K:
		return "Motorola m68k"
	case elf.EM_MIPS:
		if class == byte(elf.ELFCLASS64) {
			return "MIPS64"
		}
		return "MIPS"
	case elf.EM_PARISC:
		return "PA-RISC"
	case elf.EM_PPC:
		return "PowerPC"
	case elf.EM_PPC64:
		return "64-bit PowerPC"
	case elf.EM_S390:
		return "IBM S/390"
	case elf.EM_ARM:
		return "ARM"
	case elf.EM_SH:
		return "Renesas SH"
	case elf.EM_IA_64:
		return "IA-64"
	case elf.EM_X86_64:
		return "AMD64"
	case elf.EM_VAX:
		return "Digital VAX"
	case elf.EM_ARC_COMPACT, elf.EM_ARC_COMPACT2:
		return "ARC Cores"
	case elf.EM_XTENSA:
		return "Tensilica Xtensa"
	case elf.EM_AARCH64:
		return "AArch64"
	case elf.EM_RISCV:
		return "UCB RISC-V"
	case elf.EM_LOONGARCH:
		return "LoongArch"
	case elf.EM_ALPHA:
		return "Alpha"
	default:
		return fmt.Sprintf("unknown arch 0x%x", uint16(machine))
	}
}

func cmdStrings(_ context.Context, p *shell.Proc) int {
	minLen := 4
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "-n" && i+1 < len(p.Args):
			i++
			if n, err := strconv.Atoi(p.Args[i]); err == nil && n > 0 {
				minLen = n
			}
		case len(arg) > 1 && arg[0] == '-' && arg[1] >= '1' && arg[1] <= '9':
			if n, err := strconv.Atoi(arg[1:]); err == nil && n > 0 {
				minLen = n
			}
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		var data []byte
		var err error
		if name == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, vfs.MaxBytes))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(name))
		}
		if err != nil {
			p.Errorf("strings: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		var run []byte
		for _, ch := range data {
			if (ch >= 0x20 && ch <= 0x7e) || ch == '\t' {
				run = append(run, ch)
				continue
			}
			if len(run) >= minLen {
				p.Printf("%s\n", string(run))
			}
			run = run[:0]
		}
		if len(run) >= minLen {
			p.Printf("%s\n", string(run))
		}
	}
	return status
}

func cmdDD(ctx context.Context, p *shell.Proc) int {
	return runDD(ctx, p, false)
}

// CmdGNUDD handles GNU coreutils dd(1), including the bytes/duration/throughput
// summary line, GNU size suffixes (kB/KiB/MB/MiB/GB/GiB), conv/oflag/iflag
// operands, and realistic NVMe write timing for multi-megabyte transfers.
func CmdGNUDD(ctx context.Context, p *shell.Proc) int {
	return runDD(ctx, p, true)
}

type ddOpts struct {
	inFile      string
	outFile     string
	statusMode  string
	ibs         int
	obs         int
	count       int
	skip        int
	seek        int
	convNotrunc bool
	convUcase   bool
	convLcase   bool
	syncWrite   bool
	countBytes  bool
	appendOut   bool
}

func parseDDArgs(p *shell.Proc) (ddOpts, bool) {
	opts := ddOpts{ibs: 512, obs: 512, count: -1}
	for _, arg := range p.Args[1:] {
		key, val, ok := strings.Cut(arg, "=")
		if !ok {
			if strings.HasPrefix(arg, "--") {
				continue
			}
			p.Errorf("dd: unrecognized operand '%s'", arg)
			return opts, false
		}
		switch key {
		case "if":
			opts.inFile = val
		case "of":
			opts.outFile = val
		case "bs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.ibs, opts.obs = n, n
		case "ibs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.ibs = n
		case "obs":
			n := parseDDSize(val)
			if n <= 0 {
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
			opts.obs = n
		case "count":
			switch {
			case val == "0":
				opts.count = 0
			case parseDDSize(val) > 0:
				opts.count = parseDDSize(val)
			default:
				p.Errorf("dd: invalid number: '%s'", val)
				return opts, false
			}
		case "skip":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				opts.skip = n
			}
		case "seek":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				opts.seek = n
			}
		case "status":
			opts.statusMode = val
		case "conv":
			applyDDConv(&opts, val)
		case "oflag":
			applyDDOflag(&opts, val)
		case "iflag":
			for flag := range strings.SplitSeq(val, ",") {
				if flag == "count_bytes" {
					opts.countBytes = true
				}
			}
		default:
		}
	}
	return opts, true
}

func applyDDConv(opts *ddOpts, val string) {
	for flag := range strings.SplitSeq(val, ",") {
		switch flag {
		case "notrunc":
			opts.convNotrunc = true
		case "ucase":
			opts.convUcase = true
		case "lcase":
			opts.convLcase = true
		case "fsync", "fdatasync":
			opts.syncWrite = true
		default:
		}
	}
}

func applyDDOflag(opts *ddOpts, val string) {
	for flag := range strings.SplitSeq(val, ",") {
		switch flag {
		case "direct", "dsync", "sync":
			opts.syncWrite = true
		case "append":
			opts.appendOut = true
		default:
		}
	}
}

func readDDInput(p *shell.Proc, opts *ddOpts) (data []byte, sliced bool, err error) {
	switch opts.inFile {
	case "":
		// Stream from stdin without over-reading past skip+count so grouped
		// pipelines like `{ dd count=N; dd count=M; }` (e.g. Makeself) preserve
		// unread bytes for subsequent dd invocations.
		if opts.skip > 0 {
			skipBytes := clampMul(opts.skip, opts.ibs, vfs.MaxBytes)
			if _, skipErr := io.CopyN(io.Discard, p.Stdin, int64(skipBytes)); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				return nil, true, skipErr
			}
		}
		if opts.count == 0 {
			return nil, true, nil
		}
		limit := int64(vfs.MaxBytes)
		if opts.count > 0 {
			if opts.countBytes {
				limit = int64(min(opts.count, vfs.MaxBytes))
			} else {
				limit = int64(clampMul(opts.count, opts.ibs, vfs.MaxBytes))
			}
		}
		raw, readErr := io.ReadAll(io.LimitReader(p.Stdin, limit))
		return raw, true, readErr
	case "/dev/zero", "/dev/urandom", "/dev/random":
		var n int
		switch {
		case opts.count == 0:
			n = 0
		case opts.countBytes && opts.count > 0:
			n = min(opts.count, vfs.MaxBytes)
		default:
			n = clampMul(opts.ibs, max(opts.count, 1), vfs.MaxBytes)
		}
		buf := make([]byte, n)
		if opts.inFile != "/dev/zero" && n > 0 {
			_, _ = crand.Read(buf)
		}
		return buf, true, nil
	case "/dev/null":
		return nil, true, nil
	default:
		raw, readErr := p.Sh.FS.ReadFile(p.Abs(opts.inFile))
		return raw, false, readErr
	}
}

func writeDDOutput(p *shell.Proc, opts *ddOpts, data []byte) error {
	switch opts.outFile {
	case "":
		writeBytes(p.Stdout, data)
		return nil
	case "/dev/null":
		return nil
	default:
		outAbs := p.Abs(opts.outFile)
		outBytes := slices.Clone(data)
		if !opts.appendOut && (opts.seek > 0 || opts.convNotrunc) {
			existing, _ := p.Sh.FS.ReadFile(outAbs) //nolint:errcheck // non-existent target starts empty
			seekOff := clampMul(opts.seek, opts.obs, vfs.MaxBytes)
			needLen := min(seekOff+len(outBytes), vfs.MaxBytes)
			if opts.convNotrunc && len(existing) > needLen {
				needLen = len(existing)
			}
			merged := make([]byte, needLen)
			copy(merged, existing)
			if seekOff < len(merged) {
				copy(merged[seekOff:], outBytes)
			}
			outBytes = merged
		}
		return p.Sh.FS.WriteFile(outAbs, outBytes, 0o644, opts.appendOut)
	}
}

func runDD(ctx context.Context, p *shell.Proc, gnu bool) int {
	start := time.Now()
	opts, ok := parseDDArgs(p)
	if !ok {
		return 1
	}

	data, alreadySliced, err := readDDInput(p, &opts)
	if err != nil {
		if gnu {
			p.Errorf("dd: failed to open '%s': %s", opts.inFile, vfsErrMsg(err))
		} else {
			p.Errorf("dd: %s: %s", opts.inFile, vfsErrMsg(err))
		}
		return 1
	}

	if !alreadySliced {
		startOff := clampMul(opts.skip, opts.ibs, len(data))
		data = data[startOff:]
		if opts.count >= 0 {
			limit := clampMul(opts.count, opts.ibs, len(data))
			if opts.countBytes {
				limit = min(opts.count, len(data))
			}
			data = data[:limit]
		}
	}
	if opts.convUcase {
		data = bytes.ToUpper(data)
	} else if opts.convLcase {
		data = bytes.ToLower(data)
	}

	if err := writeDDOutput(p, &opts, data); err != nil {
		if gnu {
			p.Errorf("dd: failed to open '%s': %s", opts.outFile, vfsErrMsg(err))
		} else {
			p.Errorf("dd: %s: %s", opts.outFile, vfsErrMsg(err))
		}
		return 1
	}

	// Simulate plausible NVMe write latency for multi-megabyte transfers so
	// `dd` throughput and wrapping `time` measurements stay realistic and consistent.
	if gnu && len(data) >= mib && opts.outFile != "" && opts.outFile != "/dev/null" {
		mibs := float64(len(data)) / float64(mib)
		perMiB := 0.7 // ~1.4 GB/s buffered page-cache write
		if opts.syncWrite {
			perMiB = 1.8 // ~550 MB/s synced/direct NVMe write
		}
		targetMs := min(mibs*perMiB+float64(mathrand.IntN(3)), 150.0) //nolint:gosec // non-crypto latency jitter
		if rem := time.Duration(targetMs*float64(time.Millisecond)) - time.Since(start); rem > 0 {
			timer := time.NewTimer(rem)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}

	if opts.statusMode != "none" {
		fullIn, partIn := len(data)/opts.ibs, 0
		if len(data)%opts.ibs != 0 {
			partIn = 1
		}
		fullOut, partOut := len(data)/opts.obs, 0
		if len(data)%opts.obs != 0 {
			partOut = 1
		}
		p.Errorf("%d+%d records in\n%d+%d records out", fullIn, partIn, fullOut, partOut)
		if gnu && opts.statusMode != "noxfer" {
			elapsed := max(time.Since(start), 120*time.Microsecond)
			p.Errorf("%s", formatGNUDDSummary(int64(len(data)), elapsed))
		}
	}
	return 0
}

func formatGNUDDSummary(n int64, elapsed time.Duration) string {
	secs := elapsed.Seconds()
	rate := formatGNURate(float64(n) / secs)
	switch {
	case n == 1:
		return fmt.Sprintf("1 byte copied, %.6f s, %s", secs, rate)
	case n < 1000:
		return fmt.Sprintf("%d bytes copied, %.6f s, %s", n, secs, rate)
	case n < 1024:
		return fmt.Sprintf("%d bytes (%s) copied, %.6f s, %s", n, formatGNUSI(float64(n)), secs, rate)
	default:
		return fmt.Sprintf("%d bytes (%s, %s) copied, %.6f s, %s",
			n, formatGNUSI(float64(n)), formatGNUIEC(float64(n)), secs, rate)
	}
}

func formatGNUSI(n float64) string {
	switch {
	case n >= 1e9:
		return formatGNUScaled(n/1e9, "GB")
	case n >= 1e6:
		return formatGNUScaled(n/1e6, "MB")
	default:
		return formatGNUScaled(n/1e3, "kB")
	}
}

func formatGNUIEC(n float64) string {
	switch {
	case n >= 1<<30:
		return formatGNUScaled(n/(1<<30), "GiB")
	case n >= 1<<20:
		return formatGNUScaled(n/(1<<20), "MiB")
	default:
		return formatGNUScaled(n/1024, "KiB")
	}
}

func formatGNURate(bytesPerSec float64) string {
	switch {
	case bytesPerSec >= 1e9:
		return formatGNUScaled(bytesPerSec/1e9, "GB/s")
	case bytesPerSec >= 1e6:
		return formatGNUScaled(bytesPerSec/1e6, "MB/s")
	case bytesPerSec >= 1e3:
		return formatGNUScaled(bytesPerSec/1e3, "kB/s")
	default:
		return fmt.Sprintf("%.1f B/s", bytesPerSec)
	}
}

func formatGNUScaled(val float64, unit string) string {
	if val >= 9.95 {
		return fmt.Sprintf("%.0f %s", math.Round(val), unit)
	}
	return fmt.Sprintf("%.1f %s", val, unit)
}

// clampMul computes a*b clamped to [0, maxVal] without signed integer overflow.
func clampMul(a, b, maxVal int) int {
	if a <= 0 || b <= 0 || maxVal <= 0 {
		return 0
	}
	if a > maxVal/b {
		return maxVal
	}
	return a * b
}

func parseDDSize(s string) int {
	mult := 1
	switch {
	case strings.HasSuffix(s, "KiB"):
		mult, s = 1024, strings.TrimSuffix(s, "KiB")
	case strings.HasSuffix(s, "MiB"):
		mult, s = mib, strings.TrimSuffix(s, "MiB")
	case strings.HasSuffix(s, "GiB"):
		mult, s = gib, strings.TrimSuffix(s, "GiB")
	case strings.HasSuffix(s, "kB"):
		mult, s = 1000, strings.TrimSuffix(s, "kB")
	case strings.HasSuffix(s, "MB"):
		mult, s = 1_000_000, strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "GB"):
		mult, s = 1_000_000_000, strings.TrimSuffix(s, "GB")
	case len(s) > 1:
		switch s[len(s)-1] {
		case 'c':
			mult, s = 1, s[:len(s)-1]
		case 'w':
			mult, s = 2, s[:len(s)-1]
		case 'b':
			mult, s = 512, s[:len(s)-1]
		case 'k', 'K':
			mult, s = 1024, s[:len(s)-1]
		case 'm', 'M':
			mult, s = mib, s[:len(s)-1]
		case 'g', 'G':
			mult, s = gib, s[:len(s)-1]
		default:
		}
	default:
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0
	}
	return clampMul(n, mult, vfs.MaxBytes)
}

func cmdTar(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: tar {c|t|x}[vfz] [archive] [file ...]")
		return 1
	}
	var mode byte
	var archive string
	var chdir string
	verbose := false
	useGzip := false
	var files []string

	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-C" && i+1 < len(p.Args) {
			i++
			chdir = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "--") {
			p.Errorf("tar: %s: unknown function modifier", arg)
			return 1
		}
		if (i == 1 && !strings.HasPrefix(arg, "-")) || (strings.HasPrefix(arg, "-") && len(arg) > 1) {
			flags := strings.TrimPrefix(arg, "-")
			for j := range len(flags) {
				switch flags[j] {
				case 'c', 'x', 't':
					mode = flags[j]
				case 'v':
					verbose = true
				case 'z':
					useGzip = true
				case 'f':
					if i+1 < len(p.Args) {
						i++
						archive = p.Args[i]
					}
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}

	baseDir := p.Sh.Dir
	if chdir != "" {
		baseDir = p.Abs(chdir)
	}

	switch mode {
	case 'c':
		return tarCreate(p, archive, baseDir, files, useGzip, verbose)
	case 'x', 't':
		return tarRead(p, archive, baseDir, mode == 'x', useGzip, verbose)
	default:
		p.Errorf("tar: usage: tar {c|t|x}[vfz] [archive] [file ...]")
		return 1
	}
}

func tarCreate(p *shell.Proc, archive, baseDir string, files []string, useGzip, verbose bool) int {
	var buf bytes.Buffer
	var out io.Writer = &buf
	var gz *gzip.Writer
	if useGzip {
		gz = gzip.NewWriter(&buf)
		out = gz
	}
	tw := tar.NewWriter(out)
	for _, f := range files {
		abs := f
		if !path.IsAbs(abs) {
			abs = path.Join(baseDir, f)
		}
		if err := tarAddPath(p.Sh.FS, tw, abs, strings.TrimPrefix(f, "/"), p, verbose); err != nil {
			p.Errorf("tar: %s: %s", f, vfsErrMsg(err))
			return 1
		}
	}
	if err := tw.Close(); err != nil {
		p.Errorf("tar: %v", err)
		return 1
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			p.Errorf("tar: %v", err)
			return 1
		}
	}
	if archive == "" || archive == "-" {
		writeBytes(p.Stdout, buf.Bytes())
		return 0
	}
	if err := p.Sh.FS.WriteFile(p.Abs(archive), buf.Bytes(), 0o644, false); err != nil {
		p.Errorf("tar: %s: %s", archive, vfsErrMsg(err))
		return 1
	}
	return 0
}

func tarAddPath(fsys *vfs.FS, tw *tar.Writer, abs, name string, p *shell.Proc, verbose bool) error {
	node, err := fsys.Lstat(abs)
	if err != nil {
		return err
	}
	if verbose {
		p.Errorf("a %s", name)
	}
	hdr := &tar.Header{
		Name:    name,
		Mode:    int64(node.Mode.Perm()),
		Size:    node.Size,
		ModTime: node.MTime,
	}
	switch {
	case node.Mode.IsDir():
		hdr.Typeflag = tar.TypeDir
		hdr.Size = 0
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		names, err := fsys.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, child := range names {
			if err := tarAddPath(fsys, tw, path.Join(abs, child), path.Join(name, child), p, verbose); err != nil {
				return err
			}
		}
		return nil
	case node.Mode&fs.ModeSymlink != 0:
		hdr.Typeflag = tar.TypeSymlink
		hdr.Linkname = node.Target
		hdr.Size = 0
		return tw.WriteHeader(hdr)
	default:
		hdr.Typeflag = tar.TypeReg
		data, err := fsys.ReadFile(abs)
		if err != nil {
			return err
		}
		hdr.Size = int64(len(data))
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	}
}

func tarRead(proc *shell.Proc, archive, baseDir string, extract, useGzip, verbose bool) int {
	var raw []byte
	var err error
	if archive == "" || archive == "-" {
		raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
	} else {
		raw, err = proc.Sh.FS.ReadFile(proc.Abs(archive))
	}
	if err != nil {
		proc.Errorf("tar: %s: %s", archive, vfsErrMsg(err))
		return 1
	}
	var reader io.Reader = bytes.NewReader(raw)
	if useGzip || bytes.HasPrefix(raw, []byte("\x1f\x8b")) {
		gz, gzErr := gzip.NewReader(reader)
		if gzErr != nil {
			proc.Errorf("tar: %v", gzErr)
			return 1
		}
		defer gz.Close() //nolint:errcheck // read-only gzip stream
		reader = io.LimitReader(gz, vfs.MaxBytes)
	}
	const maxTarEntries = 2048
	tr := tar.NewReader(reader)
	entries := 0
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			proc.Errorf("tar: directory checksum error")
			return 1
		}
		entries++
		if entries > maxTarEntries {
			proc.Errorf("tar: archive exceeds entry limit")
			return 1
		}
		clean := path.Clean("/" + hdr.Name)
		rel := strings.TrimPrefix(clean, "/")
		if !extract {
			proc.Printf("%s\n", hdr.Name)
			continue
		}
		if verbose {
			proc.Errorf("x %s", hdr.Name)
		}
		if rel == "" {
			continue
		}
		dst := path.Join(baseDir, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = mkdirAll(proc.Sh.FS, dst, fs.FileMode(hdr.Mode&0o777)) //nolint:errcheck // best-effort dir create
		case tar.TypeSymlink:
			_ = mkdirAll(proc.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			_ = proc.Sh.FS.Symlink(hdr.Linkname, dst)      //nolint:errcheck // best-effort symlink
		case tar.TypeReg:
			rem := int64(vfs.MaxBytes) - totalBytes
			if rem <= 0 {
				proc.Errorf("tar: %s: No space left on device", hdr.Name)
				return 1
			}
			_ = mkdirAll(proc.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			data, err := io.ReadAll(io.LimitReader(tr, rem+1))
			if err != nil {
				proc.Errorf("tar: %v", err)
				return 1
			}
			if int64(len(data)) > rem {
				proc.Errorf("tar: %s: No space left on device", hdr.Name)
				return 1
			}
			totalBytes += int64(len(data))
			mode := fs.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			if err := proc.Sh.FS.WriteFile(dst, data, mode, false); err != nil {
				proc.Errorf("tar: %s: %s", hdr.Name, vfsErrMsg(err))
				return 1
			}
		default:
		}
	}
	return 0
}

func cmdGzip(ctx context.Context, p *shell.Proc) int {
	return runGzip(ctx, p, false)
}

func cmdGunzip(ctx context.Context, p *shell.Proc) int {
	return runGzip(ctx, p, true)
}

func runGzip(_ context.Context, proc *shell.Proc, decompress bool) int {
	toStdout := false
	keep := false
	var files []string
	for _, arg := range proc.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'd':
					decompress = true
				case 'c':
					toStdout = true
				case 'k':
					keep = true
				default:
				}
			}
			continue
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		files = []string{"-"}
		toStdout = true
	}
	status := 0
	for _, name := range files {
		var raw []byte
		var err error
		if name == "-" {
			raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
		} else {
			raw, err = proc.Sh.FS.ReadFile(proc.Abs(name))
		}
		if err != nil {
			proc.Errorf("gzip: %s: %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		var out []byte
		if decompress {
			gz, gzErr := gzip.NewReader(bytes.NewReader(raw))
			if gzErr != nil {
				proc.Errorf("gzip: %s: not in gzip format", name)
				status = 1
				continue
			}
			out, err = io.ReadAll(io.LimitReader(gz, vfs.MaxBytes))
			_ = gz.Close() //nolint:errcheck // read-only stream
			if err != nil {
				proc.Errorf("gzip: %s: %v", name, err)
				status = 1
				continue
			}
		} else {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write(raw) //nolint:errcheck // bytes.Buffer write never fails
			_ = gz.Close()       //nolint:errcheck // bytes.Buffer close never fails
			out = buf.Bytes()
		}
		if toStdout || name == "-" {
			writeBytes(proc.Stdout, out)
			continue
		}
		abs := proc.Abs(name)
		dst := abs + ".gz"
		if decompress {
			if !strings.HasSuffix(abs, ".gz") {
				proc.Errorf("gzip: %s: unknown suffix -- ignored", name)
				status = 1
				continue
			}
			dst = strings.TrimSuffix(abs, ".gz")
		}
		if err := proc.Sh.FS.WriteFile(dst, out, 0o644, false); err != nil {
			proc.Errorf("gzip: %s: %s", dst, vfsErrMsg(err))
			status = 1
			continue
		}
		if !keep {
			_ = proc.Sh.FS.Remove(abs) //nolint:errcheck // best-effort remove source
		}
	}
	return status
}
