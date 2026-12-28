package solaris11

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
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
			name := items[i].name + posixcmd.ClassifySuffix(items[i].node.Mode, opts.classify)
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
			if g, ok := posixcmd.ResolveGroupIDFromFS(p.Sh.FS, group); ok {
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
		sizeStr := posixcmd.FormatLsSize(it.node, opts.human)
		dateStr := posixcmd.FormatLsTime(it.node.MTime.In(zone), now)
		name := it.name + posixcmd.ClassifySuffix(it.node.Mode, opts.classify)
		if it.node.Mode&fs.ModeSymlink != 0 && it.node.Target != "" {
			name += " -> " + it.node.Target
		}
		p.Printf("%s %3d %-8s %-8s %8s %s %s\n",
			posixcmd.FormatMode(it.node.Mode), links, owner, group, sizeStr, dateStr, name)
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
