package linuxcmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type lsItem struct {
	name  string
	node  vfs.Node
	links int
}

type lsOpts struct {
	showAll    bool
	almostAll  bool
	longFmt    bool
	human      bool
	dirOnly    bool
	reverse    bool
	byTime     bool
	bySize     bool
	classify   bool
	onePerLine bool
	columns    bool
	flavor     lsFlavor
}

// lsFlavor is whose ls(1) is answering: its error wording and column widths.
type lsFlavor int

const (
	lsGNU     lsFlavor = iota
	lsBusyBox          // fixed minimum widths, short error messages
	lsSysV             // SVR4: fixed columns, errors name only the file
	lsUltrix           // names the file in diagnostics and continues successfully
)

func parseLsArgs(args []string) (opts lsOpts, targets []string) {
	endOpts := false
	for _, arg := range args {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch arg {
			case "--all":
				opts.showAll = true
			case "--almost-all":
				opts.almostAll = true
			case "--human-readable":
				opts.human = true
			case "--directory":
				opts.dirOnly = true
			case "--reverse":
				opts.reverse = true
			case "--classify":
				opts.classify = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'a':
					opts.showAll = true
				case 'A':
					opts.almostAll = true
				case 'l':
					opts.longFmt = true
					opts.onePerLine = false
					opts.columns = false
				case '1':
					opts.onePerLine = true
					opts.longFmt = false
					opts.columns = false
				case 'C':
					opts.columns = true
					opts.longFmt = false
					opts.onePerLine = false
				case 'h':
					opts.human = true
				case 'd':
					opts.dirOnly = true
				case 'r':
					opts.reverse = true
				case 't':
					opts.byTime = true
				case 'S':
					opts.bySize = true
				case 'F':
					opts.classify = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	return opts, targets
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

// CmdLs handles GNU ls(1).
func CmdLs(_ context.Context, p *shell.Proc) int {
	return runLs(p, lsGNU)
}

func runLs(p *shell.Proc, flavor lsFlavor) int {
	opts, targets := parseLsArgs(p.Args[1:])
	opts.flavor = flavor
	status := 0
	var fileItems []lsItem
	var dirTargets []string
	for _, tgt := range targets {
		abs := p.Abs(tgt)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			switch opts.flavor {
			case lsBusyBox:
				p.Errorf("ls: %s: %s", tgt, vfsErrText(err))
				status = 1
			case lsSysV:
				p.Errorf("%s: %s", tgt, vfsErrText(err))
				status = 2
			case lsUltrix:
				p.Errorf("%s: %s", tgt, vfsErrText(err))
			default:
				p.Errorf("ls: cannot access '%s': %s", tgt, vfsErrText(err))
				status = 2
			}
			continue
		}
		if node.Mode&fs.ModeSymlink != 0 && !opts.dirOnly && !opts.longFmt {
			if targetNode, sErr := p.Sh.FS.Stat(abs); sErr == nil && targetNode.Mode.IsDir() {
				node = targetNode
			}
		}
		if node.Mode.IsDir() && !opts.dirOnly {
			dirTargets = append(dirTargets, tgt)
		} else {
			fileItems = append(fileItems, lsItem{name: tgt, node: node, links: lsLinkCount(p.Sh.FS, abs, node)})
		}
	}

	if len(fileItems) > 0 {
		sortLsItems(fileItems, opts)
		printLsBatch(p, fileItems, opts)
		if len(dirTargets) > 0 {
			p.Printf("\n")
		}
	}

	for i, tgt := range dirTargets {
		if len(targets) > 1 {
			if i > 0 {
				p.Printf("\n")
			}
			p.Printf("%s:\n", tgt)
		}
		if rc := listLsDir(p, tgt, opts); rc != 0 {
			status = rc
		}
	}
	return status
}

func listLsDir(p *shell.Proc, tgt string, opts lsOpts) int {
	abs := p.Abs(tgt)
	names, err := p.Sh.FS.ReadDir(abs)
	if err != nil {
		switch opts.flavor {
		case lsBusyBox:
			p.Errorf("ls: can't open '%s': %s", tgt, vfsErrText(err))
			return 1
		case lsSysV:
			p.Errorf("%s: %s", tgt, vfsErrText(err))
			return 2
		case lsUltrix:
			p.Errorf("%s: %s", tgt, vfsErrText(err))
			return 0
		default:
		}
		p.Errorf("ls: cannot open directory '%s': %s", tgt, vfsErrText(err))
		return 2
	}
	var items []lsItem
	if opts.showAll {
		if dot, dErr := p.Sh.FS.Stat(abs); dErr == nil {
			items = append(items, lsItem{name: ".", node: dot, links: lsLinkCount(p.Sh.FS, abs, dot)})
		}
		parent := path.Dir(abs)
		if dotdot, dErr := p.Sh.FS.Stat(parent); dErr == nil {
			items = append(items, lsItem{name: "..", node: dotdot, links: lsLinkCount(p.Sh.FS, parent, dotdot)})
		}
	}
	for _, name := range names {
		if !opts.showAll && !opts.almostAll && strings.HasPrefix(name, ".") {
			continue
		}
		childPath := path.Join(abs, name)
		child, cErr := p.Sh.FS.Lstat(childPath)
		if cErr != nil {
			continue
		}
		items = append(items, lsItem{name: name, node: child, links: lsLinkCount(p.Sh.FS, childPath, child)})
	}
	sortLsItems(items, opts)
	if opts.longFmt {
		var totalKB int64
		for j := range items {
			n := items[j].node
			if n.Mode&fs.ModeSymlink != 0 || n.Mode&fs.ModeDevice != 0 || n.Size <= 0 {
				continue
			}
			totalKB += ((n.Size + 4095) / 4096) * 4
		}
		p.Printf("total %d\n", totalKB)
	}
	printLsBatch(p, items, opts)
	return 0
}

func lsLinkCount(fsys *vfs.FS, abs string, node vfs.Node) int {
	if !node.Mode.IsDir() {
		return 1
	}
	links := 2
	names, err := fsys.ReadDir(abs)
	if err != nil {
		return links
	}
	for _, name := range names {
		if child, cErr := fsys.Lstat(path.Join(abs, name)); cErr == nil && child.Mode.IsDir() {
			links++
		}
	}
	return links
}

func lsTermWidth(p *shell.Proc) int {
	if raw := p.Env["COLUMNS"]; raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	if p.Sh != nil && p.Sh.Cols > 0 {
		return p.Sh.Cols
	}
	return 80
}

func printLsColumns(p *shell.Proc, names []string, width int) {
	n := len(names)
	if n == 0 {
		return
	}
	const gutter = 2
	bestRows := n
	var bestWidths []int
	for rows := 1; rows <= n; rows++ {
		cols := (n + rows - 1) / rows
		widths := make([]int, cols)
		total := 0
		for c := range cols {
			maxW := 0
			for r := range rows {
				idx := c*rows + r
				if idx >= n {
					break
				}
				if l := len(names[idx]); l > maxW {
					maxW = l
				}
			}
			widths[c] = maxW
			total += maxW
		}
		if cols > 1 {
			total += (cols - 1) * gutter
		}
		if total <= width {
			bestRows = rows
			bestWidths = widths
			break
		}
	}
	if bestWidths == nil {
		for _, name := range names {
			p.Printf("%s\n", name)
		}
		return
	}
	cols := len(bestWidths)
	for r := range bestRows {
		var line strings.Builder
		lastCol := -1
		for c := range cols {
			if c*bestRows+r < n {
				lastCol = c
			}
		}
		for c := 0; c <= lastCol; c++ {
			name := names[c*bestRows+r]
			line.WriteString(name)
			if c < lastCol {
				pad := bestWidths[c] - len(name) + gutter
				line.WriteString(strings.Repeat(" ", pad))
			}
		}
		p.Printf("%s\n", line.String())
	}
}

func printLsBatch(p *shell.Proc, items []lsItem, opts lsOpts) {
	if !opts.longFmt {
		if opts.columns || (!opts.onePerLine && p.Terminal()) {
			names := make([]string, len(items))
			for i := range items {
				names[i] = items[i].name + lsClassifySuffix(items[i].node.Mode, opts.classify)
			}
			printLsColumns(p, names, lsTermWidth(p))
			return
		}
		for i := range items {
			p.Printf("%s%s\n", items[i].name, lsClassifySuffix(items[i].node.Mode, opts.classify))
		}
		return
	}
	human, classify := opts.human, opts.classify
	type formattedRow struct {
		mode, links, owner, group, size, mtime, disp string
	}
	zone := env.LocalZone(p)
	now := time.Now().In(zone)
	rows := make([]formattedRow, len(items))
	var wLinks, wOwner, wGroup, wSize int
	for i := range items {
		it := &items[i]
		owner := it.node.Owner
		if owner == "" {
			owner = "root"
		}
		group := it.node.Group
		if group == "" {
			group = "root"
		}
		var sizeStr string
		switch {
		case it.node.Mode&fs.ModeDevice != 0:
			sizeStr = fmt.Sprintf("%d, %3d", it.node.Major, it.node.Minor)
		case human && it.node.Size >= 1024:
			sizeStr = GNUHumanKB(uint64(it.node.Size) / 1024)
		default:
			sizeStr = strconv.FormatInt(it.node.Size, 10)
		}
		disp := it.name + lsClassifySuffix(it.node.Mode, classify)
		if it.node.Mode&fs.ModeSymlink != 0 && it.node.Target != "" {
			disp += " -> " + it.node.Target
		}
		linksStr := strconv.Itoa(it.links)
		rows[i] = formattedRow{
			mode:  formatPOSIXMode(it.node.Mode),
			links: linksStr,
			owner: owner,
			group: group,
			size:  sizeStr,
			mtime: formatLsTime(it.node.MTime.In(zone), now),
			disp:  disp,
		}
		wLinks = max(wLinks, len(linksStr))
		wOwner = max(wOwner, len(owner))
		wGroup = max(wGroup, len(group))
		wSize = max(wSize, len(sizeStr))
	}
	switch opts.flavor {
	case lsBusyBox:
		wLinks = max(wLinks, 4)
		wOwner = max(wOwner, 8)
		wGroup = max(wGroup, 8)
		wSize = max(wSize, 9)
	case lsSysV:
		wLinks = max(wLinks, 3)
		wOwner = max(wOwner, 8)
		wGroup = max(wGroup, 8)
		wSize = max(wSize, 8)
	default:
	}
	for i := range rows {
		r := &rows[i]
		p.Printf("%s %*s %-*s %-*s %*s %s %s\n",
			r.mode, wLinks, r.links, wOwner, r.owner, wGroup, r.group, wSize, r.size, r.mtime, r.disp)
	}
}

func lsClassifySuffix(mode fs.FileMode, enabled bool) string {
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

func formatPOSIXMode(mode fs.FileMode) string {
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

func formatLsTime(t, now time.Time) string {
	if t.IsZero() {
		return "Jan  1  1970"
	}
	const sixMonths = 180 * 24 * time.Hour
	if now.Sub(t) > sixMonths || t.Sub(now) > sixMonths {
		return t.Format("Jan _2  2006")
	}
	return t.Format("Jan _2 15:04")
}

func vfsErrText(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	case errors.Is(err, vfs.ErrReadOnly):
		return "Read-only file system"
	default:
		return err.Error()
	}
}

// CmdStat handles GNU stat(1).
func CmdStat(_ context.Context, p *shell.Proc) int {
	format := ""
	deref := false
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-L" || arg == "--dereference" {
			deref = true
			continue
		}
		if (arg == "-c" || arg == "--format") && i+1 < len(p.Args) {
			i++
			format = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
			format = arg[2:]
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--format="); ok {
			format = val
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	status := 0
	for _, name := range files {
		var node vfs.Node
		var err error
		if deref {
			node, err = p.Sh.FS.Stat(p.Abs(name))
		} else {
			node, err = p.Sh.FS.Lstat(p.Abs(name))
		}
		if err != nil {
			p.Errorf("stat: cannot statx '%s': %s", name, vfsErrText(err))
			status = 1
			continue
		}
		modeStr := formatPOSIXMode(node.Mode)
		if format != "" {
			r := strings.NewReplacer(
				"%s", strconv.FormatInt(node.Size, 10),
				"%a", fmt.Sprintf("%o", unixcmd.Permissions(node.Mode)),
				"%A", modeStr,
				"%U", node.Owner,
				"%G", node.Group,
				"%n", name,
				"%Y", strconv.FormatInt(node.MTime.Unix(), 10),
			)
			p.Printf("%s\n", r.Replace(format))
			continue
		}
		p.Printf("  File: %s\n  Size: %-15d Blocks: %-10d IO Block: 4096\n", name, node.Size, (node.Size+511)/512)
		p.Printf("Access: (%04o/%s)  Uid: (%s)  Gid: (%s)\n", unixcmd.Permissions(node.Mode), modeStr, node.Owner, node.Group)
		p.Printf("Modify: %s\n", node.MTime.Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return status
}

// CmdWhich handles Debian/Ubuntu debianutils which(1) (silent exit 1 when missing).
func CmdWhich(_ context.Context, p *shell.Proc) int {
	return runWhich(p, false)
}

// CmdGNUWhich handles GNU which(1) (prints "no <cmd> in (...)" to stderr when missing).
func CmdGNUWhich(_ context.Context, p *shell.Proc) int {
	return runWhich(p, true)
}

func runWhich(p *shell.Proc, gnuStderr bool) int {
	showAll := false
	silent := false
	var names []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'a':
					showAll = true
				case 's':
					silent = true
				default:
				}
			}
			continue
		}
		names = append(names, arg)
	}
	if len(names) == 0 {
		return 1
	}
	pathEnv := p.Env["PATH"]
	if pathEnv == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	dirs := strings.Split(pathEnv, ":")
	status := 0
	for _, name := range names {
		var matches []string
		if strings.Contains(name, "/") {
			if n, err := p.Sh.FS.Stat(p.Abs(name)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
				matches = append(matches, name)
			}
		} else {
			for _, dir := range dirs {
				if dir == "" {
					dir = "."
				}
				cand := path.Join(dir, name)
				if n, err := p.Sh.FS.Stat(p.Abs(cand)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
					matches = append(matches, cand)
					if !showAll {
						break
					}
				}
			}
		}
		if len(matches) > 0 {
			if !silent {
				for _, m := range matches {
					p.Printf("%s\n", m)
				}
			}
			continue
		}
		status = 1
		if gnuStderr && !silent {
			p.Errorf("/usr/bin/which: no %s in (%s)", name, pathEnv)
		}
	}
	return status
}

// CmdBusyBoxLs handles BusyBox ls(1) with fixed-width long-listing columns
// and BusyBox error wording.
func CmdBusyBoxLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsBusyBox)
}

// CmdSysVLs handles SVR4-derived ls(1), as commercial Unix of the 1990s
// shipped it: fixed-width long-listing columns, and errors that name only the
// file ("/x: No such file or directory").
func CmdSysVLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsSysV)
}

// CmdUltrixLs handles the pathname diagnostics of ULTRIX ls(1).
func CmdUltrixLs(_ context.Context, proc *shell.Proc) int {
	return runLs(proc, lsUltrix)
}

// FormatPOSIXMode formats an fs.FileMode as a standard 10-char POSIX ls mode
// string (using lowercase 'l' for symlinks rather than Go's 'L').
func FormatPOSIXMode(mode fs.FileMode) string {
	return formatPOSIXMode(mode)
}

// PrintLsColumns formats ls entries into terminal-width columns matching the
// active PTY width (or COLUMNS env var).
func PrintLsColumns(proc *shell.Proc, names []string) {
	printLsColumns(proc, names, lsTermWidth(proc))
}
