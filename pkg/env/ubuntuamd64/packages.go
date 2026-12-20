package ubuntuamd64

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const dpkgStatus = "/var/lib/dpkg/status"

// addedPackages are those the host has beyond Ubuntu's base image. Versions
// not shown by some other command are from memory and unverified.
var addedPackages = []struct{ name, version, desc string }{
	{"apache2", "2.4.58-1ubuntu8.8", "Apache HTTP Server"},
	{"containerd.io", "1.7.22-1", "An open and reliable container runtime"},
	{"cron", "3.0pl1-184ubuntu2", "process scheduling daemon"},
	{"curl", "8.5.0-2ubuntu10.6", "command line tool for transferring data with URL syntax"},
	{"dbus", "1.14.10-4ubuntu4.1", "simple interprocess messaging system (system message bus)"},
	{"docker-ce", "5:27.3.1-1~ubuntu.24.04~noble", "Docker: the open-source application container engine"},
	{"docker-ce-cli", "5:27.3.1-1~ubuntu.24.04~noble", "Docker CLI: the open-source application container engine"},
	{"iproute2", "6.1.0-1ubuntu6", "networking and traffic control tools"},
	{"irqbalance", "1.9.3-2ubuntu5", "Daemon to balance interrupts for SMP systems"},
	{"linux-image-6.8.0-57-generic", "6.8.0-57.59", "Signed kernel image generic"},
	{"multipath-tools", "0.9.4-5ubuntu8", "maintain multipath block device access"},
	{"net-tools", "2.10-0.1ubuntu4", "NET-3 networking toolkit"},
	{"nginx", "1.24.0-2ubuntu7.3", "small, powerful, scalable web/proxy server"},
	{"nodejs", "22.21.1-1nodesource1", "Node.js event-based server-side javascript engine"},
	{"nvidia-driver-550", "550.144.03-0ubuntu0.24.04.1", "NVIDIA driver metapackage"},
	{"nvidia-utils-550", "550.144.03-0ubuntu0.24.04.1", "NVIDIA driver support binaries"},
	{"openssh-server", "1:9.6p1-3ubuntu13.9", "secure shell (SSH) server, for secure access from remote machines"},
	{"php8.3-fpm", "8.3.6-0ubuntu0.24.04.5", "server-side, HTML-embedded scripting language (FPM-CGI binary)"},
	{"polkitd", "124-2ubuntu1.24.04.2", "framework for managing administrative policies and privileges"},
	{"postgresql-16", "16.10-0ubuntu0.24.04.1", "The World's Most Advanced Open Source Relational Database"},
	{"python3", "3.12.3-0ubuntu2", "interactive high-level object-oriented language (default python3 version)"},
	{"redis-server", "5:7.0.15-1ubuntu0.24.04.1", "Persistent key-value database with network interface"},
	{"rsyslog", "8.2312.0-3ubuntu9", "reliable system and kernel logging daemon"},
	{"sudo", "1.9.15p5-3ubuntu5", "Provide limited super user privileges to specific users"},
	{"systemd", "255.4-1ubuntu8.6", "system and service manager"},
	{"unattended-upgrades", "2.9.1+nmu4ubuntu1", "automatic installation of security upgrades"},
	{"vim", "2:9.1.0016-1ubuntu7.8", "Vi IMproved - enhanced vi editor"},
}

// addPackages records addedPackages in dpkg's database.
func addPackages(nodes map[string]*vfs.Node, installed time.Time) {
	status := strings.TrimRight(env.ReadNodeText(nodes[dpkgStatus]), "\n")
	var b strings.Builder
	if status != "" {
		b.WriteString(status + "\n\n")
	}
	for _, p := range addedPackages {
		if strings.Contains("\n"+status, "\nPackage: "+p.name+"\n") {
			continue
		}
		fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nPriority: optional\nArchitecture: amd64\nVersion: %s\nDescription: %s\n\n",
			p.name, p.version, p.desc)
	}
	setFile(nodes, dpkgStatus, b.String(), 0o644, "root", "root", installed)
}

type dpkgEntry struct{ name, version, arch, desc, stanza string }

func dpkgEntries(p *shell.Proc) []dpkgEntry {
	data, _ := p.Sh.FS.ReadFile(dpkgStatus) //nolint:errcheck // no database means no packages
	var out []dpkgEntry
	for stanza := range strings.SplitSeq(string(data), "\n\n") {
		e := dpkgEntry{stanza: stanza}
		multi := false
		for line := range strings.Lines(stanza) {
			key, val, _ := strings.Cut(strings.TrimSpace(line), ": ")
			switch key {
			case "Package":
				e.name = val
			case "Version":
				e.version = val
			case "Architecture":
				e.arch = val
			case "Description":
				e.desc = val
			case "Multi-Arch":
				multi = val == "same"
			default:
			}
		}
		if e.name == "" {
			continue
		}
		if multi {
			e.name += ":" + e.arch
		}
		out = append(out, e)
	}
	return out
}

func cmdDpkg(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];\n" +
			"Use 'apt' or 'aptitude' for user-friendly package management;")
		return 2
	}
	switch op, rest := p.Args[1], p.Args[2:]; op {
	case "--print-architecture":
		p.Printf("amd64\n")
		return 0
	case "--version":
		p.Printf("Debian 'dpkg' package management program version 1.22.6 (amd64).\n" +
			"This is free software; see the GNU General Public License version 2 or\n" +
			"later for copying conditions. There is NO warranty.\n")
		return 0
	case "-l", "--list":
		return dpkgList(p, rest)
	case "-s", "--status":
		status := 0
		for _, name := range rest {
			found := false
			for _, e := range dpkgEntries(p) {
				if base, _, _ := strings.Cut(e.name, ":"); base == name {
					p.Printf("%s\n", strings.Trim(e.stanza, "\n"))
					found = true
				}
			}
			if !found {
				p.Errorf("dpkg-query: package '%s' is not installed and no information is available\n"+
					"Use dpkg --info (= dpkg-deb --info) to examine archive files.", name)
				status = 1
			}
		}
		return status
	case "--get-selections":
		for _, e := range dpkgEntries(p) {
			p.Printf("%-47s install\n", e.name)
		}
		return 0
	default:
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("dpkg: error: requested operation requires superuser privilege")
		return 2
	}
	p.Errorf("dpkg: error: unable to access dpkg frontend lock: Resource temporarily unavailable")
	return 2
}

// dpkgList prints dpkg -l, whose columns are as wide as their contents and,
// on a terminal, whose descriptions are cut to fit.
func dpkgList(p *shell.Proc, patterns []string) int {
	var rows []dpkgEntry
	nameW, verW := 14, 12
	for _, e := range dpkgEntries(p) {
		keep := len(patterns) == 0
		for _, pat := range patterns {
			base, _, _ := strings.Cut(e.name, ":")
			if ok, err := path.Match(pat, base); err == nil && ok {
				keep = true
			}
		}
		if keep {
			rows = append(rows, e)
			nameW, verW = max(nameW, len(e.name)), max(verW, len(e.version))
		}
	}
	if len(rows) == 0 {
		p.Errorf("dpkg-query: no packages found matching %s", strings.Join(patterns, " "))
		return 1
	}
	const archW = 12
	descW := 0
	for i := range rows {
		descW = max(descW, len(rows[i].desc))
	}
	if p.Terminal() {
		cols, _ := p.Sh.WindowSize()
		descW = max(cols-nameW-verW-archW-7, 11)
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n" +
		"| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n" +
		"|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
	p.Printf("||/ %-*s %-*s %-*s %s\n", nameW, "Name", verW, "Version", archW, "Architecture", "Description")
	p.Printf("+++-%s-%s-%s-%s\n", strings.Repeat("=", nameW), strings.Repeat("=", verW), strings.Repeat("=", archW), strings.Repeat("=", descW))
	for _, e := range rows {
		p.Printf("ii  %-*s %-*s %-*s %.*s\n", nameW, e.name, verW, e.version, archW, e.arch, descW, e.desc)
	}
	return 0
}

// bootID is this boot's random ID, which also names services' private
// temporary directories.
func (e *Env) bootID() string {
	n := uint64(e.BootTime.Unix()) //nolint:gosec // after 1970, so positive
	return fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x",
		n*2654435761&0xffffffff, n*40503&0xffff, n*7919&0xfff, n*104729&0xfff, n*0x9e3779b97f4a7c15&0xffffffffffff)
}

// settleDirs gives the tree what any booted ext4 system has: directories a
// block in size, lost+found, and the temporary directories systemd makes.
func (e *Env) settleDirs(nodes map[string]*vfs.Node) {
	boot := e.BootTime.Add(9 * time.Second)
	id := e.bootID()
	setFile(nodes, "/proc/sys/kernel/random/boot_id", id+"\n", 0o444, "root", "root", boot)
	dir := func(p string, mode fs.FileMode, mtime time.Time) {
		nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: mtime, Size: 4096}
	}
	for _, name := range []string{".X11-unix", ".ICE-unix", ".XIM-unix", ".font-unix"} {
		dir("/tmp/"+name, fs.ModeSticky|0o777, boot)
	}
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	for i, unit := range []string{
		"apache2", "ModemManager", "polkit", "redis-server", "systemd-logind", "systemd-resolved", "systemd-timesyncd",
	} {
		n := uint64(e.BootTime.Unix()+int64(i)*7919) * 0x9e3779b97f4a7c15 //nolint:gosec // as above
		suffix := make([]byte, 6)
		for k := range suffix {
			suffix[k] = letters[n>>(k*9+8)%uint64(len(letters))]
		}
		for _, parent := range []string{"/tmp", "/var/tmp"} {
			p := parent + "/systemd-private-" + strings.ReplaceAll(id, "-", "") + "-" + unit + ".service-" + string(suffix)
			dir(p, 0o700, boot.Add(time.Duration(i)*time.Second))
			dir(p+"/tmp", fs.ModeSticky|0o777, boot.Add(time.Duration(i)*time.Second))
		}
	}
	installed := e.BootTime.AddDate(0, 0, -211)
	dir("/lost+found", 0o700, installed)
	nodes["/lost+found"].Size = 16384
	for _, p := range slices.Collect(maps.Keys(nodes)) {
		for parent := path.Dir(p); nodes[parent] == nil; parent = path.Dir(parent) {
			dir(parent, 0o755, installed)
		}
	}
	for p, n := range nodes {
		top, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		pseudo := top == "proc" || top == "sys" || top == "dev" || top == "run"
		if !n.Mode.IsDir() || n.Size >= 4096 && !pseudo {
			continue
		}
		c := *n // base nodes may be shared with other personas
		switch top {
		case "proc", "sys":
			c.Size = 0
			if rest == "" {
				c.Mode, c.MTime = fs.ModeDir|0o555, e.BootTime
			}
		case "dev", "run": // tmpfs counts 20 bytes an entry
			c.Size = 60
			if rest == "" {
				c.Size, c.MTime = map[string]int64{"dev": 4_420, "run": 1_160}[top], e.BootTime.Add(40*time.Second)
			}
		default:
			c.Size = 4096
		}
		nodes[p] = &c
	}
}
