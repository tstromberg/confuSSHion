package linuxcmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// CmdSystemdDetectVirt handles systemd-detect-virt(1).
func CmdSystemdDetectVirt(_ context.Context, p *shell.Proc) int {
	quiet := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-q", "--quiet":
			quiet = true
		case "--list":
			p.Printf("qemu\nkvm\namazon\nzvm\nvmware\nmicrosoft\noracle\npowervm\nxen\nbochs\numl\nparallels\nbhyve\nqnx\nacrn\n" +
				"apple\nsre\ngoogle\nfirecracker\n" +
				"systemd-nspawn\nlxc-libvirt\nlxc\nopenvz\ndocker\npodman\nrkt\nwsl\nproot\npouch\n")
			return 0
		default:
		}
	}
	if !quiet {
		p.Printf("none\n")
	}
	return 1
}

// cmdChroot implements GNU chroot(8). The persona has one filesystem, so
// the command runs in it as is: chrooting into the host's root through a
// container's bind mount, the common escape, lands where it would.
// CmdChroot handles GNU chroot(8).
func CmdChroot(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		stop := args[0] == "--"
		args = args[1:]
		if stop {
			break
		}
	}
	if len(args) == 0 {
		p.Errorf("chroot: missing operand\nTry 'chroot --help' for more information.")
		return 125
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("chroot: cannot change root directory to '%s': Operation not permitted", args[0])
		return 125
	}
	n, err := p.Sh.FS.Stat(p.Abs(args[0]))
	switch {
	case err != nil:
		p.Errorf("chroot: cannot change root directory to '%s': No such file or directory", args[0])
		return 125
	case !n.Mode.IsDir():
		p.Errorf("chroot: cannot change root directory to '%s': Not a directory", args[0])
		return 125
	case len(args) == 1:
		return 0 // an interactive shell, with no input to read
	default:
	}
	quoted := make([]string, len(args)-1)
	for i, a := range args[1:] {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	sub := shell.New(p.Sh.FS, p.PID, "/", p.Env)
	sub.Cmds, sub.Unknown, sub.OnUnsupported = p.Sh.Cmds, p.Sh.Unknown, p.Sh.OnUnsupported
	sub.Bash = p.Sh.Bash
	sub.Stdin, sub.Stdout, sub.Stderr = p.Stdin, p.Stdout, p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

// CmdChattr handles chattr(1).
func CmdChattr(_ context.Context, p *shell.Proc) int {
	force := false
	settingRestricted := false
	var targets []string
	endOpts := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && (arg[0] == '-' || arg[0] == '+' || arg[0] == '=') {
			if (arg == "-v" || arg == "-p") && i+1 < len(p.Args) {
				i++
				continue
			}
			if arg == "-f" {
				force = true
				continue
			}
			if (arg[0] == '+' || arg[0] == '=') && strings.ContainsAny(arg[1:], "ia") {
				settingRestricted = true
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		p.Errorf("Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuF] [-v version] files...")
		return 1
	}
	status := 0
	for _, target := range targets {
		if _, err := p.Sh.FS.Stat(p.Abs(target)); err != nil {
			if !force {
				p.Errorf("chattr: No such file or directory while trying to stat %s", target)
				status = 1
			}
			continue
		}
		if settingRestricted && p.Sh.FS.User != "root" {
			if !force {
				p.Errorf("chattr: Operation not permitted while setting flags on %s", target)
				status = 1
			}
		}
	}
	return status
}

// CmdLsattr handles lsattr(1).
func CmdLsattr(_ context.Context, p *shell.Proc) int {
	var targets []string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		names, err := p.Sh.FS.ReadDir(p.Sh.Dir)
		if err != nil {
			return 1
		}
		for _, n := range names {
			if !strings.HasPrefix(n, ".") {
				targets = append(targets, n)
			}
		}
	}
	status := 0
	for _, target := range targets {
		if _, err := p.Sh.FS.Stat(p.Abs(target)); err != nil {
			p.Errorf("lsattr: No such file or directory while trying to stat %s", target)
			status = 1
			continue
		}
		p.Printf("--------------e------- %s\n", target)
	}
	return status
}

// CmdChpasswd handles chpasswd(8).
func CmdChpasswd(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("chpasswd: Permission denied.")
		return 1
	}
	encrypted := false
	for _, arg := range proc.Args[1:] {
		if arg == "-e" || arg == "--encrypted" {
			encrypted = true
		}
	}
	if proc.Stdin != nil {
		raw, _ := io.ReadAll(io.LimitReader(proc.Stdin, 64<<10)) //nolint:errcheck // best-effort stdin read
		if !encrypted {
			for line := range strings.SplitSeq(string(raw), "\n") {
				line = strings.TrimSuffix(line, "\r")
				if line == "" {
					continue
				}
				user, pass, ok := strings.Cut(line, ":")
				if ok && user != "" && pass != "" {
					proc.Sh.FS.NotifyPasswordChange(user, pass)
				}
			}
		}
	}
	return 0
}

// CmdGNUTar handles GNU tar(1).
func CmdGNUTar(_ context.Context, proc *shell.Proc) int {
	extract, list, useGzip, verbose := false, false, false, false
	archive, chdir := "", ""
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-C" && i+1 < len(proc.Args):
			i++
			chdir = proc.Args[i]
		case arg == "-f" && i+1 < len(proc.Args):
			i++
			archive = proc.Args[i]
		case strings.HasPrefix(arg, "--file="):
			archive = strings.TrimPrefix(arg, "--file=")
		case arg == "--extract" || arg == "--get":
			extract = true
		case arg == "--list":
			list = true
		case arg == "--verbose":
			verbose = true
		case arg == "--gzip" || arg == "--gunzip":
			useGzip = true
		case strings.HasPrefix(arg, "--"):
		case strings.HasPrefix(arg, "-") || i == 1:
			flags := strings.TrimPrefix(arg, "-")
		flagLoop:
			for j := range len(flags) {
				switch flags[j] {
				case 'x':
					extract = true
				case 't':
					list = true
				case 'v':
					verbose = true
				case 'z':
					useGzip = true
				case 'f':
					if j+1 < len(flags) {
						archive = flags[j+1:]
						break flagLoop
					} else if i+1 < len(proc.Args) {
						i++
						archive = proc.Args[i]
					}
				default:
				}
			}
		default:
		}
	}
	if !extract && !list {
		proc.Errorf("tar: You must specify one of the '-Acdtrux' options")
		return 2
	}
	var raw []byte
	var err error
	if archive == "" || archive == "-" {
		raw, err = io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
	} else {
		raw, err = proc.Sh.FS.ReadFile(proc.Abs(archive))
	}
	if err != nil {
		proc.Errorf("tar: %s: Cannot open: No such file or directory", archive)
		return 2
	}
	var reader io.Reader = bytes.NewReader(raw)
	if useGzip || bytes.HasPrefix(raw, []byte("\x1f\x8b")) {
		gz, gzErr := gzip.NewReader(reader)
		if gzErr != nil {
			proc.Errorf("tar: %v", gzErr)
			return 2
		}
		defer gz.Close() //nolint:errcheck // read-only gzip stream
		reader = io.LimitReader(gz, vfs.MaxBytes)
	}
	baseDir := proc.Sh.Dir
	if chdir != "" {
		baseDir = proc.Abs(chdir)
	}
	return extractTarStream(proc, tar.NewReader(reader), baseDir, extract, verbose)
}

func extractTarStream(p *shell.Proc, tr *tar.Reader, baseDir string, extract, verbose bool) int {
	const maxEntries = 2048
	entries := 0
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			p.Errorf("tar: Error is not recoverable: exiting now")
			return 2
		}
		entries++
		if entries > maxEntries {
			p.Errorf("tar: archive exceeds entry limit")
			return 2
		}
		if !extract {
			p.Printf("%s\n", hdr.Name)
			continue
		}
		if verbose {
			p.Printf("%s\n", hdr.Name)
		}
		rel := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if rel == "" {
			continue
		}
		dst := path.Join(baseDir, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = mkdirParents(p.Sh.FS, dst, fs.FileMode(hdr.Mode&0o777)) //nolint:errcheck // best-effort dir create
		case tar.TypeSymlink:
			_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			_ = p.Sh.FS.Symlink(hdr.Linkname, dst)          //nolint:errcheck // best-effort symlink
		case tar.TypeLink:
			linkRel := strings.TrimPrefix(path.Clean("/"+hdr.Linkname), "/")
			linkSrc := path.Join(baseDir, linkRel)
			if linkRel != "" && linkSrc != dst {
				if data, rErr := p.Sh.FS.ReadFile(linkSrc); rErr == nil {
					_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
					_ = p.Sh.FS.WriteFile(dst, data, 0o755, false)  //nolint:errcheck // best-effort hardlink copy
				}
			}
		case tar.TypeReg:
			rem := int64(vfs.MaxBytes) - totalBytes
			if rem <= 0 {
				p.Errorf("tar: %s: No space left on device", hdr.Name)
				return 2
			}
			_ = mkdirParents(p.Sh.FS, path.Dir(dst), 0o755) //nolint:errcheck // ensure parent dir
			data, readErr := io.ReadAll(io.LimitReader(tr, rem+1))
			if readErr != nil || int64(len(data)) > rem {
				p.Errorf("tar: %s: No space left on device", hdr.Name)
				return 2
			}
			totalBytes += int64(len(data))
			mode := fs.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			if err := p.Sh.FS.WriteFile(dst, data, mode, false); err != nil {
				p.Errorf("tar: %s: %v", hdr.Name, err)
				return 2
			}
		default:
		}
	}
}

func mkdirParents(fsys *vfs.FS, abs string, mode fs.FileMode) error {
	abs = path.Clean("/" + abs)
	if abs == "/" {
		return nil
	}
	if n, err := fsys.Stat(abs); err == nil && n.Mode.IsDir() {
		return nil
	}
	if err := mkdirParents(fsys, path.Dir(abs), 0o755); err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o755
	}
	err := fsys.Mkdir(abs, mode)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}
