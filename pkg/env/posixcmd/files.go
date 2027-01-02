package posixcmd

import (
	"context"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	kib = 1024
	mib = 1024 * kib
	gib = 1024 * mib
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
			case busyboxErr && errors.Is(err, vfs.ErrIsDir):
				p.Errorf("cat: read error: Is a directory")
				status = 1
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

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
