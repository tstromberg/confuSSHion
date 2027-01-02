package linuxcmd

import (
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

// CmdChroot implements GNU chroot(8). The persona has one filesystem, so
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
	c := p.Child(p.Env)
	c.Dir = "/"
	switch err := c.CanRun(args[1]); {
	case errors.Is(err, vfs.ErrPerm):
		p.Errorf("chroot: failed to run command '%s': Permission denied", args[1])
		return 126
	case err != nil:
		p.Errorf("chroot: failed to run command '%s': No such file or directory", args[1])
		return 127
	default:
		return c.Exec(ctx, args[1], args[1:])
	}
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
