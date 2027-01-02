package container

import (
	"bufio"
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// aptIndex is what a distribution's repositories have: the packages
// attackers ask for, and those each needs.
type aptIndex struct {
	Add map[string]struct {
		Order    []string
		Suggests []string // and "|" between alternatives
		Upgrades []string // of Order, those the image has already
	}
	Info   map[string]aptPackage
	Update []string // what apt-get update downloads
}

type aptPackage struct {
	Version     string   `json:"v"`
	Arch        string   `json:"a"`
	Description string   `json:"d"`
	From        []string `json:"from"` // host and path, suite, component
	Bin         []string `json:"bin"`
	Size        int64    `json:"s"`
	Installed   int64    `json:"i"`    // in KiB
	Also        string   `json:"also"` // another suite that has the version
	Same        bool     `json:"same"`
}

var aptIndexes = once[*aptIndex]{load: func(name string) (*aptIndex, error) {
	arch, image := path.Split(name)
	var ix aptIndex
	if err := unpack("apt/"+variant(image, path.Clean(arch))+".json", &ix); err != nil || arch != "arm64/" {
		return &ix, err
	}
	// The other architecture has the same packages.
	swap := strings.NewReplacer("amd64", "arm64", "x86-64-linux-gnu", "aarch64-linux-gnu",
		"archive.ubuntu.com/ubuntu", "ports.ubuntu.com/ubuntu-ports", "security.ubuntu.com/ubuntu", "ports.ubuntu.com/ubuntu-ports").Replace
	info := make(map[string]aptPackage, len(ix.Info))
	for n, pk := range ix.Info {
		pk.Arch, pk.From[0] = swap(pk.Arch), swap(pk.From[0])
		info[swap(n)] = pk
	}
	ix.Info = info
	for _, set := range ix.Add {
		for i, n := range set.Order {
			set.Order[i] = swap(n)
		}
	}
	for i, line := range ix.Update {
		ix.Update[i] = swap(line)
	}
	return &ix, nil
}}

const (
	dpkgStatus = "/var/lib/dpkg/status"
	aptLists   = "/var/lib/apt/lists"
)

// dpkgPackage is one dpkg's database has as installed.
type dpkgPackage struct {
	name, version, arch, description, record string
	installed                                int64 // in KiB
	same                                     bool
}

// full is the name dpkg writes, which has the architecture if packages of
// several may be there.
func (pk *dpkgPackage) full() string {
	if pk.same {
		return pk.name + ":" + pk.arch
	}
	return pk.name
}

func dpkgPackages(status string) []dpkgPackage {
	var out []dpkgPackage
	for rec := range strings.SplitSeq(strings.TrimSpace(status), "\n\n") {
		pk := dpkgPackage{record: rec}
		for line := range strings.Lines(rec) {
			key, val, _ := strings.Cut(strings.TrimSuffix(line, "\n"), ": ")
			switch key {
			case "Package":
				pk.name = val
			case "Version":
				pk.version = val
			case "Architecture":
				pk.arch = val
			case "Description":
				pk.description = val
			case "Installed-Size":
				pk.installed, _ = strconv.ParseInt(val, 10, 64) //nolint:errcheck // zero will do
			case "Multi-Arch":
				pk.same = val == "same"
			default:
			}
		}
		if pk.name != "" {
			out = append(out, pk)
		}
	}
	slices.SortFunc(out, func(a, b dpkgPackage) int { return strings.Compare(a.name, b.name) })
	return out
}

// siSize writes n bytes as apt does.
func siSize(n int64) string {
	val := float64(n)
	for i, unit := range []string{"", "k", "M", "G"} {
		switch {
		case val < 100 && i > 0:
			return fmt.Sprintf("%.1f %sB", val, unit)
		case val < 10_000:
			return fmt.Sprintf("%.0f %sB", val, unit)
		default:
			val /= 1000
		}
	}
	return fmt.Sprintf("%.0f TB", val)
}

// aptRun is one command of apt or apt-get.
type aptRun struct {
	v     *view
	p     *shell.Proc
	ix    *aptIndex
	have  []dpkgPackage
	quiet int
	yes   bool
	lists bool // whether apt knows of any package besides those it has
	table bool // whether it says what it will do as apt does since 3.0, and apt-get doesn't
}

// failed reports an error.
func (t *aptRun) failed(format string, args ...any) {
	label := "E: "
	if t.table {
		label = "Error: "
	}
	t.p.Errorf(label+format, args...)
}

// columns prints names under a title in as many columns as fit.
func (t *aptRun) columns(title string, names []string) {
	if len(names) == 0 {
		return
	}
	t.say("%s\n", title)
	rows, widths := 0, []int(nil)
	for cols := len(names); cols > 0; cols-- {
		rows = (len(names) + cols - 1) / cols
		widths = make([]int, (len(names)+rows-1)/rows)
		sum := 0
		for i, n := range names {
			widths[i/rows] = max(widths[i/rows], len(n)+2)
		}
		for _, w := range widths {
			sum += w
		}
		if sum <= 80 { // with the gutter of the last
			break
		}
	}
	for r := range rows {
		line := ""
		for c, w := range widths {
			if i := c*rows + r; i < len(names) {
				line += fmt.Sprintf("%-*s", w, names[i])
			}
		}
		t.say("  %s\n", strings.TrimRight(line, " "))
	}
}

// summary is what follows the tables. Size is in bytes.
func (t *aptRun) summary(upgraded, added, removed, left int, need, size int64) {
	t.say("Summary:\n  Upgrading: %d, Installing: %d, Removing: %d, Not Upgrading: %d\n", upgraded, added, removed, left)
	switch {
	case upgraded+added+removed == 0:
		return
	case need > 0:
		t.say("  Download size: %s\n", siSize(need))
	default:
	}
	if size >= 0 {
		t.say("  Space needed: %s / %s available\n\n", siSize(size), siSize(int64(t.v.Disk.AvailKB)*1024)) //nolint:gosec // disks are smaller
	} else {
		t.say("  Freed space: %s\n\n", siSize(-size))
	}
}

func (t *aptRun) find(name string) *dpkgPackage {
	if i := slices.IndexFunc(t.have, func(pk dpkgPackage) bool { return pk.name == name }); i >= 0 {
		return &t.have[i]
	}
	return nil
}

// say prints what -qq leaves out.
func (t *aptRun) say(format string, args ...any) {
	if t.quiet < 2 {
		t.p.Printf(format, args...)
	}
}

func (t *aptRun) reading(steps ...string) {
	done := "\n"
	if t.p.StdoutIsTerminal() && t.quiet == 0 {
		done = " Done\n"
	}
	for _, s := range steps {
		t.say("%s...%s", s, done)
	}
}

// upgradable returns the packages the repositories have newer versions of.
func (t *aptRun) upgradable() []string {
	var out []string
	if !t.lists {
		return nil
	}
	for i := range t.have {
		if pk, ok := t.ix.Info[t.have[i].name]; ok && pk.Version != t.have[i].version {
			out = append(out, t.have[i].name)
		}
	}
	return out
}

// list prints names under a title, in lines apt fits to a terminal.
func (t *aptRun) list(title string, names []string) {
	if len(names) == 0 {
		return
	}
	t.say("%s", title)
	used := 0
	for _, n := range names {
		if used == 0 || used+len(n) >= 76 {
			t.say("\n  ")
			used = 0
		} else {
			t.say(" ")
			used++
		}
		t.say("%s", n)
		used += len(n)
	}
	t.say("\n")
}

// policy is apt-cache policy.
func (t *aptRun) policy(names []string) {
	for _, n := range names {
		info, known := t.ix.Info[n]
		known = known && t.lists
		was := t.find(n)
		if was == nil && !known {
			continue
		}
		installed, candidate := "(none)", info.Version
		if was != nil {
			installed = was.version
		}
		if !known {
			candidate = installed
		}
		t.p.Printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n", n, installed, candidate)
		if known {
			mark := "    "
			if installed == candidate {
				mark = " ***"
			}
			t.p.Printf("%s %s 500\n        500 http://%s %s/%s %s Packages\n", mark, candidate, info.From[0], info.From[1], info.From[2], t.v.Arch)
			if info.Also != "" {
				t.p.Printf("        500 http://%s-security %s/%s %s Packages\n", info.From[0], info.Also, info.From[2], t.v.Arch)
			}
			if installed == candidate {
				t.p.Printf("        100 /var/lib/dpkg/status\n")
				continue
			}
		}
		if was != nil {
			t.p.Printf(" *** %s 100\n        100 /var/lib/dpkg/status\n", installed)
		}
	}
}

func (v *view) apt(ctx context.Context, p *shell.Proc) int {
	rel := map[string]string{bookworm: "2.6.2", trixie: "3.0.4", ubuntu: "2.8.4"}[v.image]
	t := aptRun{v: v, p: p}
	tool := path.Base(p.Args[0])
	var args []string
	simulate, upgradable := false, false
	for i := 1; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "--version" || a == "-v" || a == "--help" || a == "-h":
			p.Printf("apt %s (%s)\n", rel, v.Arch)
			if a == "--help" || a == "-h" {
				p.Printf("%s", aptUsage[tool == "apt"])
			}
			return 0
		case a == "-o" || a == "-c" || a == "-t":
			i++
		case a == "-s" || a == "--simulate" || a == "--dry-run" || a == "--just-print":
			simulate = true
		case a == "--upgradable" || a == "--upgradeable":
			upgradable = true
		case a == "--yes" || a == "--assume-yes":
			t.yes = true
		case a == "--quiet":
			t.quiet++
		case strings.HasPrefix(a, "-q="):
			t.quiet, _ = strconv.Atoi(a[3:]) //nolint:errcheck // zero will do
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			t.yes = t.yes || strings.Contains(a, "y")
			t.quiet += strings.Count(a, "q")
		default:
			args = append(args, a)
		}
	}
	t.yes = t.yes || t.quiet > 1
	if len(args) == 0 {
		p.Printf("apt %s (%s)\n%s", rel, v.Arch, aptUsage[tool == "apt"])
		return 1
	}
	var err error
	if t.ix, err = aptIndexes.get(v.Arch + "/" + v.image); err != nil {
		return p.Delegate(ctx)
	}
	status, err := p.Sh.FS.ReadFile(dpkgStatus)
	if err != nil {
		p.Errorf("E: Could not open file %s - open (2: No such file or directory)", dpkgStatus)
		return 100
	}
	t.have = dpkgPackages(string(status))
	known, err := p.Sh.FS.ReadDir(aptLists)
	t.lists = err == nil && slices.ContainsFunc(known, func(name string) bool { return strings.HasSuffix(name, "_Packages.lz4") })
	t.table = tool == "apt" && v.image == trixie
	sub := args[0]
	args = args[1:]
	if tool == "apt" && !p.StdoutIsTerminal() {
		p.Errorf("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n")
	}
	if tool == "apt-cache" {
		if sub != "policy" || len(args) == 0 {
			return p.Delegate(ctx)
		}
		t.policy(args)
		return 0
	}
	changes := []string{
		"update", "install", "reinstall", "remove", "purge", "autoremove", "autopurge", "upgrade", "dist-upgrade", "full-upgrade",
		"clean",
	}
	switch {
	case slices.Contains(changes, sub):
		if p.Sh.FS.User != "root" && !simulate {
			if sub == "update" {
				t.reading("Reading package lists")
				p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n" +
					"E: Unable to lock directory /var/lib/apt/lists/")
				return 100
			}
			p.Errorf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n" +
				"E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?")
			return 100
		}
		if v.OnOutbound != nil {
			v.OnOutbound(tool, p.Args[1:])
		}
	case tool == "apt" && sub == "list":
		p.Printf("Listing...\n")
		if !upgradable {
			for i := range t.have {
				pk := &t.have[i]
				if len(args) > 0 && args[0] != pk.name {
					continue
				}
				from, state := "now", "installed,local"
				if info, ok := t.ix.Info[pk.name]; ok && t.lists && info.Version == pk.version {
					from, state = info.From[1]+",now", "installed"
				}
				p.Printf("%s/%s %s %s [%s]\n", pk.name, from, pk.version, pk.arch, state)
			}
			return 0
		}
		for _, n := range t.upgradable() {
			pk := t.ix.Info[n]
			suite, _, _ := strings.Cut(pk.From[1], "-")
			p.Printf("%s/%s-updates,%s-security %s %s [upgradable from: %s]\n", n, suite, suite, pk.Version, pk.Arch, t.find(n).version)
		}
		return 0
	case slices.Contains([]string{"source", "download", "show", "search", "check", "changelog", "build-dep", "edit-sources", "satisfy", "autoclean"},
		sub):
		return p.Delegate(ctx)
	default:
		p.Errorf("E: Invalid operation %s", sub)
		return 100
	}
	if simulate {
		return p.Delegate(ctx)
	}
	switch sub {
	case "update":
		t.update(ctx, tool == "apt")
		return 0
	case "clean":
		return 0
	case "install", "reinstall":
		return t.install(ctx, args)
	case "remove", "purge", "autoremove", "autopurge":
		return t.remove(ctx, args, sub)
	default:
		t.reading("Reading package lists", "Building dependency tree", "Reading state information", "Calculating upgrade")
		return t.apply(ctx, t.upgradable(), nil, nil)
	}
}

// update downloads the package lists, or finds them current.
func (t *aptRun) update(ctx context.Context, apt bool) {
	var total int64
	nodes, now := map[string]*vfs.Node{}, time.Now().UTC()
	hits := 0
	for i, line := range t.ix.Update {
		f := strings.Fields(line) // Get:1 http://host/path suite InRelease [126 kB], or suite/component arch Packages
		if len(f) < 6 {
			continue
		}
		open := strings.IndexByte(line, '[')
		n := parseSize(line[open+1 : len(line)-1])
		base := strings.ReplaceAll(strings.TrimPrefix(f[1], "http://"), "/", "_") + "_dists_"
		if f[3] == "InRelease" {
			base += f[2] + "_InRelease"
			if t.lists {
				hits++
				t.say("Hit:%d %s %s InRelease\n", hits, f[1], f[2])
			} else if _, err := t.p.Sh.FS.Lstat(aptLists + "/" + strings.Replace(base, "/", "_", 1)); err == nil && !strings.Contains(f[2], "-") {
				t.say("Hit:%d %s %s InRelease\n", i+1, f[1], f[2]) // the image has it, and it doesn't change
				continue
			}
		} else {
			base += strings.ReplaceAll(f[2], "/", "_") + "_binary-" + f[3] + "_Packages.lz4"
		}
		base = strings.Replace(base, "/", "_", 1)
		nodes[aptLists+"/"+base] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: now, Size: n, Source: &env.PaddedReader{Size: n}}
		if !t.lists {
			t.say("Get:%d %s\n", i+1, strings.Join(f[1:], " "))
			env.SleepJitter(ctx, 20, 180)
			total += n
		}
	}
	if t.lists {
		env.SleepJitter(ctx, 200, 600)
	} else {
		t.say("Fetched %s in 2s (%s/s)\n", siSize(total), siSize(total/2-total/37))
		t.p.Sh.FS.Over.Restore(nodes)
		t.lists = true
	}
	if apt && !t.p.StdoutIsTerminal() { // it reads them for its count, too
		t.quiet = max(t.quiet, 1)
	}
	t.reading("Reading package lists")
	if !apt {
		return
	}
	t.reading("Building dependency tree", "Reading state information")
	switch n := len(t.upgradable()); n {
	case 0:
		t.say("All packages are up to date.\n")
	case 1:
		t.say("1 package can be upgraded. Run 'apt list --upgradable' to see it.\n")
	default:
		t.say("%d packages can be upgraded. Run 'apt list --upgradable' to see them.\n", n)
	}
}

// parseSize reads what siSize writes.
func parseSize(s string) int64 {
	num, unit, _ := strings.Cut(s, " ")
	val, _ := strconv.ParseFloat(num, 64) //nolint:errcheck // zero will do
	switch unit {
	case "kB":
		val *= 1000
	case "MB":
		val *= 1e6
	default:
	}
	return int64(val)
}

// virtual are names only other packages provide, and what those are.
var virtual = map[string][]string{"netcat": {"netcat-openbsd", "netcat-traditional"}, "awk": {"original-awk", "mawk", "gawk"}}

func (t *aptRun) install(ctx context.Context, names []string) int {
	t.reading("Reading package lists", "Building dependency tree", "Reading state information")
	var todo, asked, suggests, current []string
	status := 0
	for _, a := range names {
		a, _, _ = strings.Cut(a, "=")
		a, _, _ = strings.Cut(a, ":")
		a, _, _ = strings.Cut(a, "/")
		set, ok := t.ix.Add[a]
		switch pk := t.find(a); {
		case pk != nil && !slices.Contains(t.upgradable(), a):
			current = append(current, a+" is already the newest version ("+pk.version+").")
		case pk != nil:
			asked, todo = append(asked, a), append(todo, a)
		case ok && t.lists:
			asked = append(asked, a)
			for _, n := range set.Order {
				if !slices.Contains(todo, n) && (t.find(n) == nil || slices.Contains(set.Upgrades, n) && slices.Contains(t.upgradable(), n)) {
					todo = append(todo, n)
				}
			}
			suggests = append(suggests, set.Suggests...)
		case t.lists && a == "nc" && t.v.image != trixie:
			t.p.Printf("Package nc is not available, but is referred to by another package.\n" +
				"This may mean that the package is missing, has been obsoleted, or\nis only available from another source\n\n")
			t.failed("Package 'nc' has no installation candidate")
			status = 100
		case t.lists && virtual[a] != nil:
			t.p.Printf("Package %s is a virtual package provided by:\n", a)
			for _, n := range virtual[a] {
				if info, ok := t.ix.Info[n]; ok {
					t.p.Printf("  %s %s\n", n, info.Version)
				}
			}
			t.p.Printf("\n")
			t.failed("Package '%s' has no installation candidate", a)
			status = 100
		default:
			t.failed("Unable to locate package %s", a)
			status = 100
		}
	}
	if status != 0 {
		return status
	}
	for _, c := range current {
		t.say("%s\n", c)
	}
	return t.apply(ctx, todo, asked, suggests)
}

// suggested tidies the suggestions of several packages: those not installed,
// with alternatives kept together.
func (t *aptRun) suggested(words, todo []string) []string {
	var out []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "|" && i+1 < len(words) {
			i++
			w = "| " + words[i]
		}
		if t.find(w) == nil && !slices.Contains(todo, w) && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

var (
	debconfUsers = []string{"ca-certificates", "libpam-cap", "iproute2"}
	epoch        = strings.NewReplacer(":", "%3a")
)

// apply installs or upgrades the packages todo, of which asked were named.
func (t *aptRun) apply(ctx context.Context, todo, asked, suggests []string) int {
	p := t.p
	var added, extra, upgraded []string
	var need, after int64
	for _, n := range todo {
		pk := t.ix.Info[n]
		need += pk.Size
		after += pk.Installed
		if was := t.find(n); was != nil {
			upgraded = append(upgraded, n)
			after -= was.installed
			continue
		}
		added = append(added, n)
		if !slices.Contains(asked, n) {
			extra = append(extra, n)
		}
	}
	slices.Sort(added)
	slices.Sort(extra)
	slices.Sort(upgraded)
	unused := t.unused(nil, asked)
	t.listUnused(unused)
	if t.table && len(unused) > 0 {
		t.say("\n")
	}
	left := len(t.upgradable()) - len(upgraded)
	if t.table {
		named := slices.DeleteFunc(slices.Clone(added), func(n string) bool { return slices.Contains(extra, n) })
		for _, part := range []struct {
			title string
			names []string
		}{
			{"Upgrading:", upgraded}, {"Installing:", named}, {"Installing dependencies:", extra}, {"Suggested packages:", t.suggested(suggests, todo)},
		} {
			if len(part.names) > 0 && len(todo) > 0 {
				t.columns(part.title, part.names)
				t.say("\n")
			}
		}
		t.summary(len(upgraded), len(added), 0, left, need, after*1024)
	} else {
		t.list("The following additional packages will be installed:", extra)
		if len(added) > 0 {
			t.list("Suggested packages:", t.suggested(suggests, todo))
		}
		t.list("The following NEW packages will be installed:", added)
		t.list("The following packages will be upgraded:", upgraded)
		t.say("%d upgraded, %d newly installed, 0 to remove and %d not upgraded.\n", len(upgraded), len(added), left)
	}
	if len(todo) == 0 {
		return 0
	}
	switch {
	case t.table:
	case after >= 0:
		t.say("Need to get %s of archives.\n", siSize(need))
		t.say("After this operation, %s of additional disk space will be used.\n", siSize(after*1024))
	default:
		t.say("Need to get %s of archives.\n", siSize(need))
		t.say("After this operation, %s disk space will be freed.\n", siSize(-after*1024))
	}
	if (len(extra) > 0 || len(upgraded) > 0) && !t.confirm() {
		return 1
	}
	for i, n := range todo {
		pk := t.ix.Info[n]
		t.say("Get:%d http://%s %s/%s %s %s %s %s [%s]\n", i+1, pk.From[0], pk.From[1], pk.From[2], t.v.Arch, n, pk.Arch, pk.Version, siSize(pk.Size))
		env.SleepJitter(ctx, 5, 60)
	}
	if t.v.image != trixie { // whose apt has what that takes
		p.Errorf("debconf: delaying package configuration, since apt-utils is not installed")
	} else if t.teletype(); slices.Contains(todo, "ca-certificates") || slices.Contains(todo, "iproute2") {
		p.Printf("Preconfiguring packages ...\n")
	}
	seconds := 1 + need/12_000_000
	t.say("Fetched %s in %ds (%s/s)\n", siSize(need), seconds, siSize(need/seconds*17/19))

	// What has been unpacked stays even if the intruder leaves now.
	files, number := 0, len(strconv.Itoa(len(todo)))
	nodes := map[string]*vfs.Node{}
	var records strings.Builder
	now := time.Now().UTC()
	for i, n := range todo {
		pk := t.ix.Info[n]
		is := dpkgPackage{name: n, version: pk.Version, arch: pk.Arch, same: pk.Same, description: pk.Description, installed: pk.Installed}
		was := t.find(n)
		if was == nil {
			t.dpkg("Selecting previously unselected package %s.\n", is.full())
		}
		if i == 0 {
			t.readDatabase()
		}
		prefix := ""
		if len(todo) >= 5 { // dpkg takes a directory, which has them in order
			prefix = fmt.Sprintf("%0*d-", number, i)
		}
		t.dpkg("Preparing to unpack .../%s%s_%s_%s.deb ...\n", prefix, n, epoch.Replace(pk.Version), pk.Arch)
		if was != nil {
			t.dpkg("Unpacking %s (%s) over (%s) ...\n", is.full(), pk.Version, was.version)
			continue
		}
		t.dpkg("Unpacking %s (%s) ...\n", is.full(), pk.Version)
		env.SleepJitter(ctx, 5, 50)
		files += len(pk.Bin)
		for _, b := range pk.Bin {
			nodes[b] = program(b, max(pk.Installed*900/int64(len(pk.Bin)), 14_488), now.AddDate(0, 0, -20-len(pk.Version)*3), t.v.Arch)
		}
		for alt, to := range alternatives[n] {
			nodes["/usr/bin/"+alt] = link(now, "/etc/alternatives/"+alt, "")
			nodes["/etc/alternatives/"+alt] = link(now, to, "")
		}
		same := ""
		if pk.Same {
			same = "Multi-Arch: same\n"
		}
		fmt.Fprintf(&records, "\nPackage: %s\nStatus: install ok installed\nPriority: optional\nInstalled-Size: %d\nArchitecture: %s\n%sVersion: %s\nDescription: %s\n",
			n, pk.Installed, pk.Arch, same, pk.Version, pk.Description)
	}
	for _, n := range todo {
		pk := t.ix.Info[n]
		is := dpkgPackage{name: n, arch: pk.Arch, same: pk.Same}
		t.dpkg("Setting up %s (%s) ...\n", is.full(), pk.Version)
		env.SleepJitter(ctx, 5, 40)
		t.configure(n)
	}
	if slices.ContainsFunc(todo, func(n string) bool { return strings.HasPrefix(n, "lib") }) {
		if libc := t.find("libc-bin"); libc != nil {
			t.dpkg("Processing triggers for libc-bin (%s) ...\n", libc.version)
		}
	}
	if slices.Contains(todo, "ca-certificates") {
		t.dpkg("Processing triggers for ca-certificates (%s) ...\nUpdating certificates in /etc/ssl/certs...\n0 added, 0 removed; done.\n"+
			"Running hooks in /etc/ca-certificates/update.d...\ndone.\n", t.ix.Info["ca-certificates"].Version)
		nodes["/etc/ssl/certs/ca-certificates.crt"] = &vfs.Node{
			Mode: 0o644, Owner: "root", Group: "root", MTime: now, Size: 224_453,
			Source: &env.PaddedReader{Header: []byte("-----BEGIN CERTIFICATE-----\n"), Size: 224_453},
		}
	}
	p.Sh.FS.Over.Restore(nodes)
	var status strings.Builder
	for i := range t.have {
		pk := &t.have[i]
		rec := pk.record
		if slices.Contains(upgraded, pk.name) {
			rec = strings.Replace(rec, "\nVersion: "+pk.version, "\nVersion: "+t.ix.Info[pk.name].Version, 1)
		}
		status.WriteString(rec + "\n\n")
	}
	t.save(strings.TrimSuffix(status.String(), "\n") + records.String())
	return 0
}

// save replaces dpkg's database.
func (t *aptRun) save(status string) {
	c := *t.p.Sh.FS
	c.SkipSampleHooks = true
	c.WriteFile(dpkgStatus, []byte(status), 0o644, false) //nolint:errcheck // a full disk loses it
}

// dpkg prints what dpkg does, which apt runs in a terminal of its own and,
// since 3.0, copies from there as it is.
func (t *aptRun) dpkg(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if t.v.image == trixie && !t.p.StdoutIsTerminal() {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	t.p.Printf("%s", text)
}

// readDatabase prints dpkg's progress through the files it knows of.
func (t *aptRun) readDatabase() {
	const count = "(Reading database ... "
	t.dpkg("%s", count)
	for pct := 5; pct <= 100; pct += 5 {
		t.dpkg("\r%s%d%%", count, pct)
	}
	stock, more := map[string]int{bookworm: 6090, trixie: 4947, ubuntu: 4376}[t.v.image], 0
	if t.v.image == trixie && t.v.Arch == "loong64" {
		stock = 5064
	}
	for i := range t.have {
		if !strings.Contains(t.have[i].record, "\nMaintainer: ") { // an added one
			more += 7 + int(t.have[i].installed/90)
		}
	}
	t.dpkg("\r%s%d files and directories currently installed.)\n", count, stock+more)
}

// confirm asks whether to go on.
func (t *aptRun) confirm() bool {
	if t.yes {
		return true
	}
	if t.table {
		t.p.Printf("Continue? [Y/n] ")
	} else {
		t.p.Printf("Do you want to continue? [Y/n] ")
	}
	line := ""
	if t.p.Stdin != nil {
		line, _ = bufio.NewReaderSize(t.p.Stdin, 16).ReadString('\n') //nolint:errcheck // what has been read decides
	}
	if line == "\n" || strings.HasPrefix(strings.ToLower(line), "y") {
		return true
	}
	t.p.Printf("Abort.\n")
	return false
}

// alternatives are the links some packages add, by package.
var alternatives = map[string]map[string]string{
	"netcat-openbsd":     {"nc": "/bin/nc.openbsd", "netcat": "/bin/nc.openbsd"},
	"netcat-traditional": {"nc": "/bin/nc.traditional", "netcat": "/bin/nc.traditional"},
	"vim": {
		"editor": "/usr/bin/vim.basic", "ex": "/usr/bin/vim.basic", "rview": "/usr/bin/vim.basic", "rvim": "/usr/bin/vim.basic",
		"vi":   "/usr/bin/vim.basic",
		"view": "/usr/bin/vim.basic", "vim": "/usr/bin/vim.basic", "vimdiff": "/usr/bin/vim.basic",
	},
}

// teletype has debconf say why it can't ask in a nicer way.
func (t *aptRun) teletype() {
	p, rel := t.p, releases[t.v.image]
	if p.Env["DEBIAN_FRONTEND"] != "" {
		return
	}
	short := rel.perl[:strings.LastIndexByte(rel.perl, '.')]
	contains, line := "@INC entries checked:", 8
	if t.v.image == bookworm {
		contains, line = "@INC contains:", 7
	}
	why := "TERM is not set, so the dialog frontend is not usable."
	if p.Env["TERM"] != "" {
		why = "No usable dialog-like program is installed, so the dialog based frontend cannot be used. " +
			"at /usr/share/perl5/Debconf/FrontEnd/Dialog.pm line 79."
	}
	p.Errorf("debconf: unable to initialize frontend: Dialog\ndebconf: (%s)\ndebconf: falling back to frontend: Readline\n"+
		"debconf: unable to initialize frontend: Readline\ndebconf: (Can't locate Term/ReadLine.pm in @INC (you may need to install the "+
		"Term::ReadLine module) (%s /etc/perl /usr/local/lib/%[3]s-linux-gnu/perl/%[4]s /usr/local/share/perl/%[4]s "+
		"/usr/lib/%[3]s-linux-gnu/perl5/%[5]s /usr/share/perl5 /usr/lib/%[3]s-linux-gnu/perl-base /usr/lib/%[3]s-linux-gnu/perl/%[5]s "+
		"/usr/share/perl/%[5]s /usr/local/lib/site_perl) at /usr/share/perl5/Debconf/FrontEnd/Readline.pm line %[6]d.)\n"+
		"debconf: falling back to frontend: Teletype", why, contains, t.v.machine(), rel.perl, short, line)
	if t.v.image == trixie && !p.StdoutIsTerminal() {
		p.Errorf("debconf: unable to initialize frontend: Teletype\ndebconf: (This frontend requires a controlling tty.)\n" +
			"debconf: falling back to frontend: Noninteractive")
	}
}

// configure prints what setting up a package does besides its name.
func (t *aptRun) configure(name string) {
	if slices.Contains(debconfUsers, name) && (name == "ca-certificates" || t.v.image == ubuntu) {
		t.teletype()
	}
	if name == "ca-certificates" {
		count := 148
		if t.v.image == ubuntu {
			count = 112
		}
		t.dpkg("Updating certificates in /etc/ssl/certs...\n%d added, 0 removed; done.\n", count)
	}
	for _, alt := range slices.Sorted(maps.Keys(alternatives[name])) {
		if alt != "netcat" { // it follows nc
			t.dpkg("update-alternatives: using %s to provide %s (%s) in auto mode\n",
				alternatives[name][alt], map[bool]string{true: "/bin/", false: "/usr/bin/"}[alt == "nc"]+alt, alt)
		}
	}
}

// unused returns the packages that came with others which are no longer
// there, once those gone are not and those coming are.
func (t *aptRun) unused(gone, coming []string) []string {
	// A package is needed if it was asked for, or is part of one that was.
	needed := map[string]bool{}
	if t.v.image == trixie { // and what the image's own packages recommend or suggest
		needed["bash-completion"], needed["libidn2-0"], needed["libunistring5"] = true, true, true
	}
	for name, set := range t.ix.Add {
		if t.find(name) != nil && !slices.Contains(gone, name) || slices.Contains(coming, name) {
			for _, n := range set.Order {
				needed[n] = true
			}
		}
	}
	var unused []string
	for i := range t.have {
		pk := &t.have[i]
		if !strings.Contains(pk.record, "\nMaintainer: ") && !needed[pk.name] && !slices.Contains(gone, pk.name) {
			unused = append(unused, pk.name)
		}
	}
	return unused
}

func (t *aptRun) listUnused(unused []string) {
	list := t.list
	if t.table {
		list = t.columns
	}
	switch len(unused) {
	case 0:
	case 1:
		list("The following package was automatically installed and is no longer required:", unused)
		t.say("Use 'apt autoremove' to remove it.\n")
	default:
		list("The following packages were automatically installed and are no longer required:", unused)
		t.say("Use 'apt autoremove' to remove them.\n")
	}
}

// remove takes away packages, and with autoremove those nothing needs.
func (t *aptRun) remove(ctx context.Context, names []string, how string) int {
	p := t.p
	t.reading("Reading package lists", "Building dependency tree", "Reading state information")
	var gone []string
	for _, a := range names {
		switch {
		case t.find(a) != nil:
			gone = append(gone, a)
		case t.lists && t.ix.Info[a].Version != "":
			t.say("Package '%s' is not installed, so not removed\n", a)
		default:
			t.failed("Unable to locate package %s", a)
			return 100
		}
	}
	unused := t.unused(gone, nil)
	if strings.HasPrefix(how, "auto") {
		gone, unused = append(gone, unused...), nil
	}
	slices.Sort(gone)
	t.listUnused(unused)
	shown := slices.Clone(gone)
	if how == "purge" || how == "autopurge" {
		for i := range shown {
			shown[i] += "*"
		}
	}
	var size int64
	for _, n := range gone {
		size += t.find(n).installed
	}
	if t.table {
		if len(unused) > 0 {
			t.say("\n")
		}
		if len(gone) > 0 {
			t.columns("REMOVING:", shown)
			t.say("\n")
		}
		t.summary(0, 0, len(gone), len(t.upgradable()), 0, -size*1024)
	} else {
		t.list("The following packages will be REMOVED:", shown)
		t.say("0 upgraded, 0 newly installed, %d to remove and %d not upgraded.\n", len(gone), len(t.upgradable()))
	}
	if len(gone) == 0 {
		return 0
	}
	if !t.table {
		t.say("After this operation, %s disk space will be freed.\n", siSize(size*1024))
	}
	if !t.confirm() {
		return 1
	}
	t.readDatabase()
	nodes := map[string]*vfs.Node{}
	var status strings.Builder
	for i := range t.have {
		pk := &t.have[i]
		if !slices.Contains(gone, pk.name) {
			status.WriteString(pk.record + "\n\n")
			continue
		}
		t.dpkg("Removing %s (%s) ...\n", pk.full(), pk.version)
		env.SleepJitter(ctx, 10, 60)
		for _, b := range t.ix.Info[pk.name].Bin {
			nodes[b] = nil
		}
		for alt := range alternatives[pk.name] {
			nodes["/usr/bin/"+alt], nodes["/etc/alternatives/"+alt] = nil, nil
		}
	}
	p.Sh.FS.Over.Restore(nodes)
	t.save(strings.TrimSuffix(status.String(), "\n"))
	if libc := t.find("libc-bin"); libc != nil && slices.ContainsFunc(gone, func(n string) bool { return strings.HasPrefix(n, "lib") }) {
		t.dpkg("Processing triggers for libc-bin (%s) ...\n", libc.version)
	}
	return 0
}

var globChars = regexp.MustCompile(`[*?\[]`)

// dpkg answers questions about what is installed.
func (v *view) dpkg(ctx context.Context, p *shell.Proc) int {
	status, err := p.Sh.FS.ReadFile(dpkgStatus)
	if err != nil {
		p.Errorf("dpkg: error: failed to open package info file '%s' for reading: No such file or directory", dpkgStatus)
		return 2
	}
	if len(p.Args) < 2 {
		p.Errorf("dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];\n" +
			"Use 'apt' or 'aptitude' for user-friendly package management;\nType dpkg -Dhelp for a list of dpkg debug flag values;\n" +
			"Type dpkg --force-help for a list of forcing options;\nType dpkg-deb --help for help about manipulating *.deb files;\n\n" +
			"Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !")
		return 2
	}
	have, names := dpkgPackages(string(status)), p.Args[2:]
	switch p.Args[1] {
	case "--version":
		if i := slices.IndexFunc(have, func(pk dpkgPackage) bool { return pk.name == "dpkg" }); i >= 0 {
			p.Printf("Debian 'dpkg' package management program version %s (%s).\nThis is free software; see the GNU General Public License version 2 or\n"+
				"later for copying conditions. There is NO warranty.\n", have[i].version, v.Arch)
		}
		return 0
	case "--print-architecture":
		p.Printf("%s\n", v.Arch)
		return 0
	case "--print-foreign-architectures", "--configure", "--audit", "-C":
		return 0
	case "-l", "--list":
		rows, code := have, 0
		if len(names) > 0 {
			rows = nil
			for _, n := range names {
				before := len(rows)
				for i := range have {
					if ok, err := path.Match(n, have[i].name); ok && err == nil {
						rows = append(rows, have[i])
					}
				}
				if len(rows) == before {
					p.Errorf("dpkg-query: no packages found matching %s", n)
					code = 1
				}
			}
			slices.SortFunc(rows, func(a, b dpkgPackage) int { return strings.Compare(a.name, b.name) })
		}
		if len(rows) > 0 {
			printPackages(p, rows)
		}
		return code
	case "-s", "--status":
		code := 0
		for _, n := range names {
			i := slices.IndexFunc(have, func(pk dpkgPackage) bool { return pk.name == n })
			if i < 0 {
				p.Errorf("dpkg-query: package '%s' is not installed and no information is available\n"+
					"Use dpkg --info (= dpkg-deb --info) to examine archive files.", n)
				code = 1
				continue
			}
			p.Printf("%s\n", have[i].record)
		}
		return code
	case "-S", "--search":
		ix, err := aptIndexes.get(v.Arch + "/" + v.image)
		if err != nil || len(names) == 0 || globChars.MatchString(names[0]) {
			return p.Delegate(ctx)
		}
		for i := range have {
			for _, b := range ix.Info[have[i].name].Bin {
				if b == names[0] || !path.IsAbs(names[0]) && strings.Contains(b, names[0]) {
					p.Printf("%s: %s\n", have[i].full(), b)
					return 0
				}
			}
		}
		return p.Delegate(ctx)
	case "-L", "--listfiles":
		ix, err := aptIndexes.get(v.Arch + "/" + v.image)
		if err != nil || len(names) != 1 {
			return p.Delegate(ctx)
		}
		if !slices.ContainsFunc(have, func(pk dpkgPackage) bool { return pk.name == names[0] }) {
			p.Errorf("dpkg-query: package '%s' is not installed\nUse dpkg --contents (= dpkg-deb --contents) to list archive files contents.",
				names[0])
			return 1
		}
		bin := ix.Info[names[0]].Bin
		if len(bin) == 0 {
			return p.Delegate(ctx)
		}
		last := ""
		p.Printf("/.\n/usr\n")
		for _, b := range bin {
			if d := path.Dir(b); d != last {
				p.Printf("%s\n", d)
				last = d
			}
			p.Printf("%s\n", b)
		}
		p.Printf("/usr/share\n/usr/share/doc\n/usr/share/doc/%[1]s\n/usr/share/doc/%[1]s/changelog.Debian.gz\n/usr/share/doc/%[1]s/copyright\n",
			names[0])
		return 0
	case "-i", "--install":
		if len(names) == 0 {
			p.Errorf("dpkg: error: --install needs at least one package archive file argument")
			return 2
		}
		if _, err := p.Sh.FS.Stat(p.Abs(names[0])); err != nil {
			p.Errorf("dpkg: error: cannot access archive '%s': No such file or directory", names[0])
			return 2
		}
		return p.Delegate(ctx)
	default:
		return p.Delegate(ctx)
	}
}

// printPackages is dpkg -l's table, which a terminal's width cuts.
func printPackages(p *shell.Proc, rows []dpkgPackage) {
	name, version, desc := 14, 12, 33
	if !p.StdoutIsTerminal() {
		for i := range rows {
			name, version, desc = max(name, len(rows[i].full())), max(version, len(rows[i].version)), max(desc, len(rows[i].description))
		}
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n"+
		"| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"+
		"|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"+
		"||/ %-*s %-*s %-12s %s\n", name, "Name", version, "Version", "Architecture", "Description")
	rule := func(n int) string { return strings.Repeat("=", n) }
	p.Printf("+++-%s-%s-%s-%s\n", rule(name), rule(version), rule(12), rule(desc))
	for i := range rows {
		p.Printf("ii  %-*.*s %-*.*s %-12s %.*s\n", name, name, rows[i].full(), version, version, rows[i].version, rows[i].arch, desc,
			rows[i].description)
	}
}

// aptUsage is the help of apt-get and, if true, of apt.
var aptUsage = map[bool]string{
	false: `Usage: apt-get [options] command
       apt-get [options] install|remove pkg1 [pkg2 ...]
       apt-get [options] source pkg1 [pkg2 ...]

apt-get is a command line interface for retrieval of packages
and information about them from authenticated sources and
for installation, upgrade and removal of packages together
with their dependencies.

Most used commands:
  update - Retrieve new lists of packages
  upgrade - Perform an upgrade
  install - Install new packages (pkg is libc6 not libc6.deb)
  reinstall - Reinstall packages (pkg is libc6 not libc6.deb)
  remove - Remove packages
  purge - Remove packages and config files
  autoremove - Remove automatically all unused packages
  dist-upgrade - Distribution upgrade, see apt-get(8)
  dselect-upgrade - Follow dselect selections
  build-dep - Configure build-dependencies for source packages
  satisfy - Satisfy dependency strings
  clean - Erase downloaded archive files
  autoclean - Erase old downloaded archive files
  check - Verify that there are no broken dependencies
  source - Download source archives
  download - Download the binary package into the current directory
  changelog - Download and display the changelog for the given package

See apt-get(8) for more information about the available commands.
` + aptSeeAlso,
	true: `Usage: apt [options] command

apt is a commandline package manager and provides commands for
searching and managing as well as querying information about packages.
It provides the same functionality as the specialized APT tools,
like apt-get and apt-cache, but enables options more suitable for
interactive use by default.

Most used commands:
  list - list packages based on package names
  search - search in package descriptions
  show - show package details
  install - install packages
  reinstall - reinstall packages
  remove - remove packages
  autoremove - automatically remove all unused packages
  update - update list of available packages
  upgrade - upgrade the system by installing/upgrading packages
  full-upgrade - upgrade the system by removing/installing/upgrading packages
  edit-sources - edit the source information file
  satisfy - satisfy dependency strings

See apt(8) for more information about the available commands.
` + aptSeeAlso,
}

const aptSeeAlso = `Configuration options and syntax is detailed in apt.conf(5).
Information about how to configure sources can be found in sources.list(5).
Package and version choices can be expressed via apt_preferences(5).
Security details are available in apt-secure(8).
                                        This APT has Super Cow Powers.
`
