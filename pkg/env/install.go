package env

import (
	"hash/fnv"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// An Installation tells when the files of a machine came to be.
type Installation struct {
	// Packaged lists what packages own, a file per line: its octal mode,
	// size, modification time in Unix seconds, path, and target if it is a
	// symbolic link.
	Packaged string
	// Built dates the system's other files, and those that Packaged says are
	// newer than the machine's boot. Installed dates what the installer and
	// the administrator wrote.
	Built, Installed time.Time
	// Commands makes the images of commands, to resize them.
	Commands CommandImage
}

// What the kernel and daemons keep in memory, or make anew at each boot.
var volatileDirs = map[string]bool{
	"proc": true, "sys": true, "dev": true, "run": true, "tmp": true, "kern": true, "devices": true, "system": true, "servers": true,
}

// Directories of files that only packages write.
var systemDirs = map[string]bool{
	"usr": true, "bin": true, "sbin": true, "lib": true, "lib64": true, "libexec": true, "boot": true, "opt": true, "nix": true, "rescue": true,
	"amd64": true, "rc": true, // of Plan 9
	"hurd": true, "stand": true,
}

// Files of /etc that differ on each machine, whatever package they are of.
var localConfigs = map[string]bool{
	"passwd": true, "group": true, "shadow": true, "gshadow": true, "master.passwd": true, "hosts": true, "hostname": true,
	"fstab": true, "machine-id": true, "localtime": true, "timezone": true, "motd": true, "issue.net": true,
}

// Files of a home directory that come with the account.
var dotFiles = map[string]bool{
	".profile": true, ".bashrc": true, ".bash_profile": true, ".bash_logout": true, ".shrc": true, ".cshrc": true, ".login": true,
}

type packagedFile struct {
	mtime  time.Time
	target string
	size   int64
	mode   fs.FileMode
}

func (in *Installation) packaged() map[string]packagedFile {
	files := make(map[string]packagedFile)
	for line := range strings.Lines(in.Packaged) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		bits, modeErr := strconv.ParseUint(f[0], 8, 32)
		size, sizeErr := strconv.ParseInt(f[1], 10, 64)
		sec, timeErr := strconv.ParseInt(f[2], 10, 64)
		if modeErr != nil || sizeErr != nil || timeErr != nil {
			continue // as the blank fields of a comment
		}
		pf := packagedFile{mode: fs.FileMode(bits & 0o777), size: size, mtime: time.Unix(sec, 0).UTC()}
		if bits&0o4000 != 0 {
			pf.mode |= fs.ModeSetuid
		}
		if bits&0o2000 != 0 {
			pf.mode |= fs.ModeSetgid
		}
		if len(f) > 4 {
			pf.target = f[4]
		}
		files[f[3]] = pf
	}
	return files
}

// Date gives the nodes that bear one of the time stamps, for want of a better
// one, the dates, sizes, and permissions they have on a real machine.
func (in *Installation) Date(nodes map[string]*vfs.Node, stamps ...time.Time) {
	files := in.packaged()
	for p, n := range nodes {
		top, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		if !slices.ContainsFunc(stamps, n.MTime.Equal) || volatileDirs[top] || top == "var" && strings.HasPrefix(rest, "run") {
			continue
		}
		pf, found := files[p]
		if found && pf.mtime.After(n.MTime) {
			pf.mtime = in.Built
		}
		switch {
		case n.Mode.IsDir():
			// Only the system's are left alone once it is installed.
			if systemDirs[top] && !in.Installed.IsZero() {
				n.MTime = in.Installed
			}
		case found && (top != "etc" || !localConfigs[rest]):
			n.MTime = pf.mtime
			in.apply(nodes, p, pf)
		case systemDirs[top] && !localDir(rest), rest == "": // and kernels
			if !in.Built.IsZero() {
				n.MTime = in.Built
			}
		case (top == "etc" && rest != "resolv.conf" || systemDirs[top] || dotFiles[path.Base(p)]) && !in.Installed.IsZero():
			h := fnv.New32a()
			h.Write([]byte(p)) //nolint:gosec // a hash takes everything
			n.MTime = in.Installed.Add(time.Duration(h.Sum32()%2400) * time.Second)
		default: // what daemons and users write, last when the machine booted
		}
	}
}

// localDir reports whether the administrator or users write at rest, which is
// relative to a directory of the system.
func localDir(rest string) bool {
	top, _, _ := strings.Cut(rest, "/")
	switch top {
	case "local", "home", "users", "people":
		return true
	default:
		return false
	}
}

// apply gives the command at p the size and permissions that pf has. What a
// package links to a command by the same name becomes such a link; other
// links stay commands, for the shell runs what a link leads to.
func (in *Installation) apply(nodes map[string]*vfs.Node, p string, pf packagedFile) {
	n := nodes[p]
	if n.Data != nil || n.Gen != nil || n.Mode&fs.ModeSymlink != 0 {
		return
	}
	if pf.target == "" {
		n.Mode = pf.mode
		if img := in.Commands.Sized(p, pf.size, pf.mtime); img != nil {
			n.Source, n.Size = img.Source, img.Size
		}
		return
	}
	target := pf.target
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(p), target)
	}
	if t := nodes[target]; t != nil && target != p && t.Mode.IsRegular() && path.Base(target) == path.Base(p) {
		*n = vfs.Node{
			Mode: fs.ModeSymlink | fs.ModePerm, Owner: n.Owner, Group: n.Group,
			MTime: pf.mtime, Target: pf.target, Size: int64(len(pf.target)),
		}
	}
}
