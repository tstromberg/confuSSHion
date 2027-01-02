package container

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// apkIndex is what Alpine's repositories have: the packages attackers ask
// for, and what each brings.
type apkIndex struct {
	Add map[string]struct {
		Order   []string // installed, in order
		Scripts []string // run, besides BusyBox's trigger
		Files   [][5]any // programs: path, mode, size, time and link
	}
	Info map[string][6]any // version, installed size, licence, origin, description and URL
}

var apkIndexes = once[*apkIndex]{load: func(image string) (*apkIndex, error) {
	var ix apkIndex
	return &ix, unpack("apk/"+image+".json", &ix)
}}

const (
	apkDB    = "/lib/apk/db/installed"
	apkWorld = "/etc/apk/world"
)

// apkPackage is one the database has as installed.
type apkPackage struct {
	name, version, origin, license string
	size                           int64
	record                         string
}

func installedApks(text string) []apkPackage {
	var out []apkPackage
	for rec := range strings.SplitSeq(text, "\n\n") {
		pk := apkPackage{record: rec}
		for line := range strings.Lines(rec) {
			key, val, _ := strings.Cut(strings.TrimSuffix(line, "\n"), ":")
			switch key {
			case "P":
				pk.name = val
			case "V":
				pk.version = val
			case "I":
				pk.size, _ = strconv.ParseInt(val, 10, 64) //nolint:errcheck // zero will do
			case "o":
				pk.origin = val
			case "L":
				pk.license = val
			default:
			}
		}
		if pk.name != "" {
			out = append(out, pk)
		}
	}
	slices.SortFunc(out, func(a, b apkPackage) int { return strings.Compare(a.name, b.name) })
	return out
}

// apk is apk-tools 2.14 or 3.0.
func (v *view) apk(ctx context.Context, p *shell.Proc) int {
	v2 := v.image == alpine320
	version := "3.0.12-r0"
	if v2 {
		version = "2.14.4"
	}
	version = "apk-tools " + version + ", compiled for " + v.machine() + ".\n"
	var sub string
	var args []string
	quiet, refresh, verbose, simulate, onlyInstalled, exists := false, false, false, false, false, false
	for i := 1; i < len(p.Args); i++ {
		switch a := p.Args[i]; a {
		case "--version", "-V":
			p.Printf("%s", version)
			return 0
		case "-q", "--quiet":
			quiet = true
		case "-v", "--verbose", "-vv", "-vvv":
			verbose = true
		case "--no-cache", "-U", "--update-cache", "--update":
			refresh = true
		case "-s", "--simulate":
			simulate = true
		case "-I", "--installed":
			onlyInstalled = true
		case "-e":
			exists = true
		case "-X", "--repository", "-t", "--virtual", "-p", "--root", "--arch", "--keys-dir", "--repositories-file", "--cache-dir", "--wait",
			"--timeout":
			i++
		default:
			switch {
			case strings.HasPrefix(a, "-"):
			case sub == "":
				sub = a
			default:
				args = append(args, a)
			}
		}
	}
	ix, err := apkIndexes.get(variant(v.image, v.Arch))
	db, err2 := p.Sh.FS.ReadFile(apkDB)
	if err != nil || err2 != nil {
		p.Errorf("ERROR: Unable to open apk database: No such file or directory")
		return 99
	}
	have := installedApks(string(db))
	find := func(name string) int {
		return slices.IndexFunc(have, func(pk apkPackage) bool { return pk.name == name })
	}
	tool := apkRun{v: v, p: p, ix: ix, have: have, quiet: quiet, simulate: simulate}
	if slices.Contains([]string{"add", "del", "update", "upgrade", "fix"}, sub) {
		if p.Sh.FS.User != "root" {
			p.Errorf("ERROR: Unable to lock database: Permission denied\nERROR: Failed to open apk database: Permission denied")
			return 99
		}
		if sub != "del" && v.OnOutbound != nil {
			v.OnOutbound("apk", p.Args[1:])
		}
	}
	cached := p.Sh.FS.Over != nil
	if _, err := p.Sh.FS.Stat("/var/cache/apk/APKINDEX.main.tar.gz"); err != nil {
		cached = false
	}
	repos := v.repositories(p)
	switch sub {
	case "add", "upgrade", "fix", "update":
		if sub == "update" || refresh || !cached {
			if v2 && !quiet {
				for _, r := range repos {
					p.Printf("fetch %s/%s/APKINDEX.tar.gz\n", r, v.machine())
				}
			}
			env.SleepJitter(ctx, 500, 1100)
		}
		if sub == "update" {
			if quiet {
				return 0
			}
			revisions, total := []string{"v3.25.1-148-g43f5570bc37", "v3.25.1-152-gee525bf2651"}, 28533
			if v2 {
				revisions, total = []string{"v3.20.10-127-g63f2a2a01af", "v3.20.10-120-gef6cf7f0ba5"}, 24053
			}
			for i, r := range repos {
				p.Printf("%s [%s]\n", revisions[i%2], r)
			}
			p.Printf("OK: %d distinct packages available\n", total)
			index := &vfs.Node{
				Mode: 0o644, Owner: "root", Group: "root", MTime: time.Now().UTC(), Size: 501_266,
				Source: &env.PaddedReader{Size: 501_266},
			}
			p.Sh.FS.Over.Restore(map[string]*vfs.Node{"/var/cache/apk/APKINDEX.main.tar.gz": index})
			return 0
		}
		if sub != "add" {
			tool.total()
			return 0
		}
		return tool.add(ctx, args)
	case "del":
		return tool.del(args)
	case "info":
		if exists || len(args) > 0 {
			status := 0
			for _, a := range args {
				i := find(a)
				about, known := ix.Info[a]
				switch {
				case exists && i >= 0:
					p.Printf("%s\n", a)
				case i >= 0:
					pk, lines := have[i], map[string]string{}
					for line := range strings.Lines(pk.record) {
						key, val, _ := strings.Cut(strings.TrimSpace(line), ":")
						lines[key] = val
					}
					printApk(p, pk.name+"-"+pk.version, lines["T"], lines["U"], pk.size)
				case known && !exists:
					size, _ := about[1].(float64) //nolint:errcheck // the archive has a number
					printApk(p, fmt.Sprintf("%s-%v", a, about[0]), fmt.Sprint(about[4]), fmt.Sprint(about[5]), int64(size))
				default:
					status = 1
				}
			}
			return status
		}
		if v2 && !cached {
			for _, r := range repos {
				p.Errorf("WARNING: opening from cache %s: No such file or directory", r)
			}
		}
		for _, pk := range have {
			if verbose {
				p.Printf("%s-%s\n", pk.name, pk.version)
			} else {
				p.Printf("%s\n", pk.name)
			}
		}
		return 0
	case "list":
		if !onlyInstalled {
			return p.Delegate(ctx)
		}
		for _, pk := range have {
			p.Printf("%s-%s %s {%s} (%s) [installed]\n", pk.name, pk.version, v.machine(), pk.origin, pk.license)
		}
		return 0
	case "cache":
		return 0
	case "search":
		for _, a := range args {
			for _, n := range slices.Sorted(maps.Keys(ix.Info)) {
				if strings.Contains(n, a) {
					p.Printf("%s-%v\n", n, ix.Info[n][0])
				}
			}
		}
		return 0
	case "policy":
		for _, a := range args {
			if info, ok := ix.Info[a]; ok && len(repos) > 0 {
				p.Printf("%s policy:\n  %v:\n", a, info[0])
				if find(a) >= 0 {
					p.Printf("    lib/apk/db/installed\n")
				}
				p.Printf("    %s\n", repos[0])
			}
		}
		return 0
	case "":
		p.Printf("%s%s", version, apkUsage(v2))
		return 1
	default:
		return p.Delegate(ctx)
	}
}

func printApk(p *shell.Proc, name, description, url string, size int64) {
	p.Printf("%[1]s description:\n%[2]s\n\n%[1]s webpage:\n%[3]s\n\n%[1]s installed size:\n%[4]s\n\n", name, description, url, apkSize(size))
}

// repositories are those the container is set up with.
func (*view) repositories(p *shell.Proc) []string {
	text, err := p.Sh.FS.ReadFile("/etc/apk/repositories")
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(strings.Fields(string(text)), func(s string) bool { return !strings.HasPrefix(s, "http") })
}

// apkSize writes n bytes as apk-tools 3 does.
func apkSize(n int64) string {
	if n < 10_000 {
		return fmt.Sprintf("%d B", n)
	}
	val, units := float64(n)/1024, []string{"KiB", "MiB", "GiB"}
	if val < 10_000 {
		return fmt.Sprintf("%d KiB", int64(val))
	}
	i := 0
	for val >= 10_000 && i < 2 {
		val /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", val, units[i])
}

// apkRun is one that changes what is installed.
type apkRun struct {
	v               *view
	p               *shell.Proc
	ix              *apkIndex
	have            []apkPackage
	quiet, simulate bool
}

func (t *apkRun) say(format string, args ...any) {
	if !t.quiet {
		t.p.Printf(format, args...)
	}
}

func (t *apkRun) total() {
	var sum int64
	for _, pk := range t.have {
		sum += pk.size
	}
	size := apkSize(sum)
	if t.v.image == alpine320 {
		size = fmt.Sprintf("%d MiB", sum>>20)
	}
	t.say("OK: %s in %d packages\n", size, len(t.have))
}

func (t *apkRun) trigger() {
	if i := slices.IndexFunc(t.have, func(pk apkPackage) bool { return pk.name == "busybox" }); i >= 0 {
		t.say("Executing busybox-%s.trigger\n", t.have[i].version)
	}
}

func (t *apkRun) installed(name string) bool {
	return slices.ContainsFunc(t.have, func(pk apkPackage) bool { return pk.name == name })
}

func (t *apkRun) add(ctx context.Context, names []string) int {
	p, ix := t.p, t.ix
	var todo, missing, scripts []string
	var files [][5]any
	for i, a := range names {
		if j := strings.IndexAny(a, "=<>~@"); j > 0 {
			a = a[:j]
		}
		names[i] = a
		set, ok := ix.Add[a]
		if !ok {
			if !t.installed(a) {
				missing = append(missing, a)
			}
			continue
		}
		fresh := false
		for _, n := range set.Order {
			if !t.installed(n) && !slices.Contains(todo, n) {
				todo, fresh = append(todo, n), true
			}
		}
		if fresh {
			files = append(files, set.Files...)
			for _, s := range set.Scripts {
				if !slices.Contains(scripts, s) {
					scripts = append(scripts, s)
				}
			}
		}
	}
	if len(missing) > 0 {
		p.Errorf("ERROR: unable to select packages:")
		for _, m := range missing {
			p.Errorf("  %s (no such package):\n    required by: world[%s]", m, m)
		}
		return len(missing)
	}
	width, indent := 1, ""
	if t.v.image == alpine325 {
		width, indent = len(strconv.Itoa(len(todo))), "  "
	}
	var records strings.Builder
	for i, n := range todo {
		version, size := "", int64(0)
		if info, ok := ix.Info[n]; ok {
			version, _ = info[0].(string) //nolint:errcheck // the archive has a string
			f, _ := info[1].(float64)     //nolint:errcheck // and a number
			size = int64(f)
		}
		t.say("(%*d/%d) Installing %s (%s)\n", width, i+1, len(todo), n, version)
		if !t.simulate {
			env.SleepJitter(ctx, 30, 160)
			for _, s := range scripts {
				if strings.HasPrefix(s, n+"-"+version) && !strings.HasSuffix(s, ".trigger") {
					t.say("%sExecuting %s\n", indent, s)
				}
			}
		}
		about := ix.Info[n]
		rec := fmt.Sprintf("P:%s\nV:%s\nA:%s\nI:%d\nT:%v\nU:%v\nL:%v\no:%v\n", n, version, t.v.machine(), size, about[4], about[5], about[2],
			about[3])
		records.WriteString(rec + "\n")
		t.have = append(t.have, apkPackage{name: n, version: version, origin: n, size: size})
	}
	if len(todo) > 0 && !t.simulate {
		t.trigger()
		for _, s := range scripts {
			if strings.HasSuffix(s, ".trigger") {
				t.say("Executing %s\n", s)
			}
		}
		nodes := map[string]*vfs.Node{}
		for _, f := range files {
			at, n := fileNode(f, t.v.Arch)
			nodes[at] = n
		}
		p.Sh.FS.Over.Restore(nodes)
		t.write(apkDB, records.String())
	}
	if !t.simulate {
		if world, err := p.Sh.FS.ReadFile(apkWorld); err == nil {
			for _, n := range names {
				if !slices.Contains(strings.Fields(string(world)), n) {
					t.write(apkWorld, n+"\n")
				}
			}
		}
	}
	t.total()
	return 0
}

// write appends text to one of apk's own files, which are no samples.
func (t *apkRun) write(name, text string) {
	c := *t.p.Sh.FS
	c.SkipSampleHooks = true
	c.WriteFile(name, []byte(text), 0o644, true) //nolint:errcheck // a full disk loses it
}

// fileNode decodes a program of the index.
func fileNode(f [5]any, arch string) (string, *vfs.Node) {
	at, _ := f[0].(string)                     //nolint:errcheck // the archive has these types
	mode, _ := f[1].(string)                   //nolint:errcheck // see above
	size, _ := f[2].(float64)                  //nolint:errcheck // see above
	stamp, _ := f[3].(string)                  //nolint:errcheck // see above
	target, _ := f[4].(string)                 //nolint:errcheck // see above
	when, _ := time.Parse(time.RFC3339, stamp) //nolint:errcheck // see above
	if target != "" {
		return at, link(when.UTC(), target, "")
	}
	n := program(at, int64(size), when.UTC(), arch)
	n.Mode = 0
	for i, c := range mode[1:] {
		if c != '-' && c != 'S' && c != 'T' {
			n.Mode |= 1 << (8 - i)
		}
	}
	if mode[3] == 's' || mode[3] == 'S' {
		n.Mode |= fs.ModeSetuid
	}
	return at, n
}

func (t *apkRun) del(names []string) int {
	var gone []string
	for _, a := range names {
		if !t.installed(a) {
			t.p.Errorf("ERROR: No such package: %s", a)
			return 1
		}
		order := []string{a}
		if set, ok := t.ix.Add[a]; ok {
			order = slices.Clone(set.Order)
			slices.Reverse(order)
		}
		for _, n := range order {
			if n == a || t.installed(n) && !t.needed(n, names) {
				gone = append(gone, n)
			}
		}
	}
	nodes := map[string]*vfs.Node{}
	var keep strings.Builder
	var left []apkPackage
	for _, pk := range t.have {
		if !slices.Contains(gone, pk.name) {
			left = append(left, pk)
			keep.WriteString(pk.record + "\n\n")
			continue
		}
	}
	for i, n := range gone {
		at := slices.IndexFunc(t.have, func(pk apkPackage) bool { return pk.name == n })
		t.say("(%d/%d) Purging %s (%s)\n", i+1, len(gone), n, t.have[at].version)
		for _, f := range t.ix.Add[n].Files {
			if name, ok := f[0].(string); ok {
				nodes[name] = nil
				// BusyBox has its own again.
				if stock, err := trees.get(t.v.Arch + "/" + t.v.image); err == nil && stock[name] != nil {
					nodes[name] = stock[name]
				}
			}
		}
	}
	if !t.simulate {
		t.p.Sh.FS.Over.Restore(nodes)
		c := *t.p.Sh.FS
		c.SkipSampleHooks = true
		c.WriteFile(apkDB, []byte(keep.String()), 0o644, false) //nolint:errcheck // a full disk loses it
		if world, err := c.ReadFile(apkWorld); err == nil {
			stay := slices.DeleteFunc(strings.Fields(string(world)), func(s string) bool { return slices.Contains(names, s) })
			c.WriteFile(apkWorld, []byte(strings.Join(stay, "\n")+"\n"), 0o644, false) //nolint:errcheck // see above
		}
	}
	t.have = left
	t.trigger()
	t.total()
	return 0
}

// needed reports whether something besides the packages going away, or the
// image itself, brought name.
func (t *apkRun) needed(name string, going []string) bool {
	world, err := t.p.Sh.FS.ReadFile(apkWorld)
	if err != nil {
		return true
	}
	for w := range strings.FieldsSeq(string(world)) {
		if set, ok := t.ix.Add[w]; ok && !slices.Contains(going, w) && slices.Contains(set.Order, name) {
			return true
		}
	}
	stock, err := trees.get(t.v.Arch + "/" + t.v.image)
	return err != nil || strings.Contains(string(stock[path.Clean(apkDB)].Data), "\nP:"+name+"\n")
}

func apkUsage(v2 bool) string {
	if v2 {
		return `
usage: apk [<OPTIONS>...] COMMAND [<ARGUMENTS>...]

Package installation and removal:
  add        Add packages to WORLD and commit changes
  del        Remove packages from WORLD and commit changes

System maintenance:
  fix        Fix, reinstall or upgrade packages without modifying WORLD
  update     Update repository indexes
  upgrade    Install upgrades available from repositories
  cache      Manage the local package cache

Querying package information:
  info       Give detailed information about packages or repositories
  list       List packages matching a pattern or other criteria
  dot        Render dependencies as graphviz graphs
  policy     Show repository policy for packages
  search     Search for packages by name or description

Repository maintenance:
  index      Create repository index file from packages
  fetch      Download packages from repositories to a local directory
  manifest   Show checksums of package contents
  verify     Verify package integrity and signature

Miscellaneous:
  audit      Audit system for changes
  stats      Show statistics about repositories and installations
  version    Compare package versions or perform tests on version strings

This apk has coffee making abilities.
For more information: man 8 apk
`
	}
	return `
Usage: apk [<GLOBAL OPTIONS>...] COMMAND [<OPTIONS>...] [<ARGUMENTS>...]

Package installation and removal:
  add        Add or modify constraints in WORLD and commit changes
  del        Remove constraints from WORLD and commit changes

System maintenance:
  fix        Fix, reinstall or upgrade packages without modifying WORLD
  update     Update repository indexes
  upgrade    Install upgrades available from repositories
  cache      Manage the local package cache

Querying package information:
  query      Query information about packages by various criteria
  list       List packages matching a pattern or other criteria
  dot        Render dependencies as graphviz graphs
  policy     Show repository policy for packages
  search     Search for packages by name or description
  info       Give detailed information about packages or repositories

Repository and package maintenance:
  mkndx      Create repository index (v3) file from packages
  mkpkg      Create package (v3)
  index      Create repository index (v2) file from packages
  fetch      Download packages from repositories to a local directory
  manifest   Show checksums of package contents
  extract    Extract package file contents
  verify     Verify package integrity and signature
  adbsign    Sign, resign or recompress v3 packages and indexes

Miscellaneous:
  audit      Audit system for changes
  stats      Show statistics about repositories and installations
  version    Compare package versions or perform tests on version strings
  adbdump    Dump v3 files in textual representation
  adbgen     Generate v3 files from text representation
  convdb     Convert v2 installed database to v3 format
  convndx    Convert v2 indexes to v3 format

This apk has coffee making abilities.
For more information: man 8 apk
`
}
