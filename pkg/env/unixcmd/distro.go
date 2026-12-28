package unixcmd

import (
	"context"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Hostid returns a hostid(1) command that prints id.
func Hostid(id string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s\n", id)
		return 0
	}
}

// RPM returns an rpm(8) command supporting --version, -q <pkg>, and -qa
// against pkgs.
func RPM(version string, pkgs []string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "--version") {
			p.Printf("RPM version %s\n", version)
			return 0
		}
		queryAll := false
		query := false
		var targets []string
		for _, a := range p.Args[1:] {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
				if strings.Contains(a, "q") {
					query = true
				}
				if strings.Contains(a, "a") {
					queryAll = true
				}
				continue
			}
			if !strings.HasPrefix(a, "-") {
				targets = append(targets, a)
			}
		}
		if query && !queryAll && len(targets) > 0 {
			code := 0
			for _, t := range targets {
				found := false
				for _, pkg := range pkgs {
					if pkg == t || strings.HasPrefix(pkg, t+"-") {
						p.Printf("%s\n", pkg)
						found = true
						break
					}
				}
				if !found {
					p.Printf("package %s is not installed\n", t)
					code = 1
				}
			}
			return code
		}
		for _, pkg := range pkgs {
			p.Printf("%s\n", pkg)
		}
		return 0
	}
}

// SELinux returns getenforce(8), setenforce(8), and sestatus(8) commands
// reporting an enabled targeted SELinux policy in mode ("enforcing" or
// "permissive").
func SELinux(mode string) (getenforce, setenforce, sestatus shell.Command) {
	if mode == "" {
		mode = "enforcing"
	}
	title := strings.ToUpper(mode[:1]) + mode[1:]
	getenforce = func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s\n", title)
		return 0
	}
	setenforce = func(_ context.Context, p *shell.Proc) int {
		if len(p.Args) < 2 {
			p.Errorf("usage:  setenforce [ Enforcing | Permissive | 1 | 0 ]")
			return 1
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("setenforce: setenforce() failed")
			return 1
		}
		return 0
	}
	sestatus = func(_ context.Context, p *shell.Proc) int {
		p.Printf("SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\n"+
			"Current mode:                   %s\nMode from config file:          %s\n"+
			"Loaded policy name:             targeted\n", mode, mode)
		return 0
	}
	return getenforce, setenforce, sestatus
}

// Firewalld returns a firewall-cmd(1) command for an active firewalld zone.
func Firewalld(zone, iface, services string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if p.Sh.FS.User != "root" && !slices.Contains(p.Args[1:], "--version") {
			p.Errorf("Authorization failed.\n    Make sure polkit agent is running or run the application as superuser.")
			return 254
		}
		if slices.Contains(p.Args[1:], "--state") {
			p.Printf("running\n")
			return 0
		}
		if slices.Contains(p.Args[1:], "--reload") {
			p.Printf("success\n")
			return 0
		}
		p.Printf("%s\n  target: default\n  interfaces: %s\n  services: %s\n  ports: \n", zone, iface, services)
		return 0
	}
}

// LVMVolume describes one logical volume reported by lvs(8).
type LVMVolume struct {
	Name string
	Size string
}

// LVMConfig describes a single-PV LVM layout for pvs(8), vgs(8), and lvs(8).
type LVMConfig struct {
	PV   string
	VG   string
	Size string
	Free string
	LVs  []LVMVolume
}

func checkLVMRoot(p *shell.Proc) bool {
	if p.Sh.FS.User != "root" {
		p.Errorf("  WARNING: Running as a non-root user. Functionality may be unavailable.\n" +
			"  /run/lock/lvm/P_global:aux: open failed: Permission denied")
		return false
	}
	return true
}

// LVM returns pvs(8), vgs(8), and lvs(8) commands backed by cfg.
func LVM(cfg LVMConfig) (pvs, vgs, lvs shell.Command) {
	pvs = func(_ context.Context, p *shell.Proc) int {
		if !checkLVMRoot(p) {
			return 5
		}
		p.Printf("  PV             VG        Fmt  Attr PSize    PFree\n")
		p.Printf("  %-14s %-9s lvm2 a--  %-8s %s\n", cfg.PV, cfg.VG, cfg.Size, cfg.Free)
		return 0
	}
	vgs = func(_ context.Context, p *shell.Proc) int {
		if !checkLVMRoot(p) {
			return 5
		}
		p.Printf("  VG        #PV #LV #SN Attr   VSize    VFree\n")
		p.Printf("  %-9s   1 %3d   0 wz--n- %-8s %s\n", cfg.VG, len(cfg.LVs), cfg.Size, cfg.Free)
		return 0
	}
	lvs = func(_ context.Context, p *shell.Proc) int {
		if !checkLVMRoot(p) {
			return 5
		}
		p.Printf("  LV     VG        Attr       LSize   Pool Origin Data%%  Meta%%  Move Log Cpy%%Sync Convert\n")
		for _, lv := range cfg.LVs {
			p.Printf("  %-6s %-9s -wi-ao---- %7s\n", lv.Name, cfg.VG, lv.Size)
		}
		return 0
	}
	return pvs, vgs, lvs
}

// DebPkg describes one installed Debian/APT package.
type DebPkg struct {
	Name    string
	Version string
	Arch    string
	Desc    string
	Local   bool
}

// AptConfig configures a Debian-family apt/apt-cache/dpkg command trio.
type AptConfig struct {
	Arch        string   // e.g. "amd64", "arm64"
	Suite       string   // e.g. "1.7_x86-64", "bookworm"
	RepoURL     string   // shown in apt-cache policy
	UpdateLines []string // lines printed before "Reading package lists... Done"
	DefaultPkg  string   // default package for bare apt-cache policy
	Packages    []DebPkg
}

// AptDpkg returns apt(8), apt-cache(8), and dpkg(1) commands backed by cfg.
func AptDpkg(cfg AptConfig) (apt, aptCache, dpkg shell.Command) {
	lookup := func(name string) (DebPkg, bool) {
		for _, pkg := range cfg.Packages {
			if pkg.Name == name {
				return pkg, true
			}
		}
		return DebPkg{}, false
	}
	apt = func(_ context.Context, p *shell.Proc) int {
		sub := ""
		for _, a := range p.Args[1:] {
			if !strings.HasPrefix(a, "-") {
				sub = a
				break
			}
		}
		if sub == "list" {
			p.Printf("Listing... Done\n")
			for _, pkg := range cfg.Packages {
				if pkg.Local {
					p.Printf("%s/now %s %s [installed,local]\n", pkg.Name, pkg.Version, pkg.Arch)
				} else {
					p.Printf("%s/%s,now %s %s [installed]\n", pkg.Name, cfg.Suite, pkg.Version, pkg.Arch)
				}
			}
			return 0
		}
		if sub == "show" {
			if len(p.Args) < 3 {
				p.Errorf("E: No packages found")
				return 100
			}
			if pkg, ok := lookup(p.Args[2]); ok {
				p.Printf("Package: %s\nVersion: %s\nArchitecture: %s\nStatus: install ok installed\nDescription: %s\n",
					pkg.Name, pkg.Version, pkg.Arch, pkg.Desc)
				return 0
			}
			p.Errorf("N: Unable to locate package %s", p.Args[2])
			return 100
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/")
			return 100
		}
		if sub == "update" {
			for _, line := range cfg.UpdateLines {
				p.Printf("%s\n", line)
			}
			p.Printf("Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
				"All packages are up to date.\n")
			return 0
		}
		p.Printf("Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
			"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
		return 0
	}
	aptCache = func(_ context.Context, p *shell.Proc) int {
		name := cfg.DefaultPkg
		if len(p.Args) >= 3 && (p.Args[1] == "policy" || p.Args[1] == "show") {
			name = p.Args[2]
		}
		pkg, ok := lookup(name)
		if !ok {
			if len(p.Args) >= 2 && p.Args[1] == "show" {
				p.Errorf("N: Unable to locate package %s\nE: No packages found", name)
				return 100
			}
			p.Printf("N: Unable to locate package %s\n", name)
			return 0
		}
		if len(p.Args) >= 2 && p.Args[1] == "show" {
			p.Printf("Package: %s\nVersion: %s\nArchitecture: %s\nDescription: %s\n", pkg.Name, pkg.Version, pkg.Arch, pkg.Desc)
			return 0
		}
		p.Printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n"+
			" *** %s 500\n        500 %s\n"+
			"        100 /var/lib/dpkg/status\n", pkg.Name, pkg.Version, pkg.Version, pkg.Version, cfg.RepoURL)
		return 0
	}
	dpkg = func(_ context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "--print-architecture") {
			p.Printf("%s\n", cfg.Arch)
			return 0
		}
		if len(p.Args) >= 3 && (p.Args[1] == "-s" || p.Args[1] == "--status") {
			if pkg, ok := lookup(p.Args[2]); ok {
				p.Printf("Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\nDescription: %s\n",
					pkg.Name, pkg.Arch, pkg.Version, pkg.Desc)
				return 0
			}
			p.Errorf("dpkg-query: package '%s' is not installed and no information is available", p.Args[2])
			return 1
		}
		p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n" +
			"+++-===========================-==========================-============-==============================================\n")
		for _, pkg := range cfg.Packages {
			p.Printf("ii  %-26s %-26s %-12s %s\n", pkg.Name, pkg.Version, pkg.Arch, pkg.Desc)
		}
		return 0
	}
	return apt, aptCache, dpkg
}
