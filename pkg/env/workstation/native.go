package workstation

import (
	"context"
	"encoding/xml"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func (e *Env) native(ctx context.Context, proc *shell.Proc, name string) int {
	switch name {
	case "arch":
		if e.Profile.Name == "macos" {
			proc.Printf("i386\n")
		} else {
			proc.Printf("%s\n", e.Profile.Arch)
		}
	case "sw_vers":
		product, version, build := "macOS", "12.7.6", "21H1320"
		if e.Profile.Name == "rhapsody" {
			product, version, build = "Rhapsody", "5.1", "DR2"
		}
		if len(proc.Args) == 1 {
			proc.Printf("ProductName:\t%s\nProductVersion:\t%s\nBuildVersion:\t%s\n", product, version, build)
			return 0
		}
		switch proc.Args[1] {
		case "-productName":
			proc.Printf("%s\n", product)
		case "-productVersion":
			proc.Printf("%s\n", version)
		case "-buildVersion":
			proc.Printf("%s\n", build)
		default:
			return usage(proc, "sw_vers [-productName|-productVersion|-buildVersion]")
		}
	case "sysctl":
		return e.sysctl(proc)
	case "system_profiler":
		if len(proc.Args) == 1 || slices.Contains(proc.Args[1:], "SPHardwareDataType") {
			proc.Printf("%s", e.Profile.Hardware)
		}
		if len(proc.Args) == 1 || slices.Contains(proc.Args[1:], "SPSoftwareDataType") {
			proc.Printf(`Software:

    System Software Overview:

      System Version: macOS 12.7.6 (21H1320)
      Kernel Version: Darwin 21.6.0
      Boot Volume: Macintosh HD
      Boot Mode: Normal
      System Integrity Protection: Enabled
      Time since boot: %d days
`, int(time.Since(e.BootTime).Hours())/24)
		}
	case "hostinfo":
		out := e.Profile.Hardware
		if strings.Contains(out, "Load average: 0.08, Mach factor: 0.92") {
			l := e.host().LoadFor(proc.Sh.FS)
			mach := max(1.0-l[0], 0.01)
			out = strings.Replace(out, "Load average: 0.08, Mach factor: 0.92",
				fmt.Sprintf("Load average: %.2f, Mach factor: %.2f", l[0], mach), 1)
		}
		proc.Printf("%s", out)
	case "diskutil":
		if len(proc.Args) < 2 {
			return usage(proc, "diskutil list | info device")
		}
		switch proc.Args[1] {
		case "list":
			proc.Printf(`/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *500.1 GB   disk0
   1:                        EFI EFI                     209.7 MB   disk0s1
   2:                 Apple_APFS Container disk1         499.9 GB   disk0s2

/dev/disk1 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                       +499.9 GB   disk1
                                 Physical Store disk0s2
   1:                APFS Volume Macintosh HD - Data     312.5 GB   disk1s1
   2:                APFS Volume Preboot                  363.4 MB   disk1s2
   3:                APFS Volume Recovery                 1.1 GB     disk1s3
   4:                APFS Volume VM                       2.1 GB     disk1s4
   5:                APFS Volume Macintosh HD             15.4 GB    disk1s5
   6:              APFS Snapshot com.apple.os.update-...  15.4 GB    disk1s5s1
`)
		case "info":
			proc.Printf(`   Device Identifier:         disk1s5s1
   Device Node:               /dev/disk1s5s1
   Volume Name:               Macintosh HD
   Mounted:                   Yes
   Mount Point:               /
   File System Personality:   APFS
   Type (Bundle):             apfs
   Read-Only Volume:          Yes
   APFS Snapshot:             Yes
`)
		default:
			proc.Errorf("diskutil: operation not supported")
			return 1
		}
	case "launchctl":
		return e.launchctl(proc)
	case "dscl", "niutil", "nidump", "nidomain":
		return e.directory(proc, name)
	case "defaults":
		return e.defaults(proc)
	case "plutil":
		if len(proc.Args) < 2 {
			return usage(proc, "plutil [-lint|-p] file")
		}
		code := 0
		for _, arg := range proc.Args[1:] {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			data, err := proc.Sh.FS.ReadFile(proc.Abs(arg))
			if err != nil {
				proc.Errorf("%s: file does not exist or is not readable", arg)
				code = 1
				continue
			}
			var doc any
			if err := xml.Unmarshal(data, &doc); err != nil {
				proc.Errorf("%s: Unexpected character at line 1", arg)
				code = 1
				continue
			}
			if slices.Contains(proc.Args, "-p") {
				proc.Printf("%s", data)
			} else {
				proc.Printf("%s: OK\n", arg)
			}
		}
		return code
	case "xcode-select":
		if !slices.Contains(proc.Args, "-p") {
			return usage(proc, "xcode-select -p")
		}
		proc.Printf("/Library/Developer/CommandLineTools\n")
	case "csrutil":
		if !slices.Contains(proc.Args, "status") {
			proc.Errorf("csrutil: This tool needs to be executed from Recovery OS.")
			return 1
		}
		proc.Printf("System Integrity Protection status: enabled.\n")
	case "ditto":
		if len(proc.Args) != 3 {
			return usage(proc, "ditto src dst")
		}
		cp := solaris11.PortableCommands()["cp"]
		sub := *proc
		sub.Args = []string{"cp", "-R", proc.Args[1], proc.Args[2]}
		return cp(ctx, &sub)
	case "sudo":
		return solaris11.RunSudo(ctx, proc, "sudo")
	case "hinv", "versions", "chkconfig", "nvram", "gfxinfo", "sysinfo", "gr_osview":
		return e.irixNative(proc, name)
	default:
		proc.Errorf("%s: unsupported option", path.Base(proc.Args[0]))
		return 1
	}
	return 0
}

func (e *Env) irixNative(proc *shell.Proc, name string) int {
	switch name {
	case "hinv":
		return e.hinv(proc)
	case "versions":
		installed := e.BootTime.Add(e.Profile.BootAge).Add(-215 * 24 * time.Hour).Format("01/02/2006")
		products := []struct {
			name,
			description string
		}{
			{
				"eoe",
				"IRIX Execution Environment, 6.5.30f",
			},
			{
				"eoe.sw.base",
				"IRIX Base Execution Environment",
			},
			{
				"desktop_base",
				"IRIX Interactive Desktop Base",
			},
			{
				"fw_openssh",
				"OpenSSH 3.7.1p2",
			},
		}
		var filter string
		for _, arg := range proc.Args[1:] {
			if !strings.HasPrefix(arg, "-") {
				filter = arg
			}
		}
		proc.Printf("I = Installed, R = Removed\n\n   Name                 Date        Description\n")
		for _, product := range products {
			if filter != "" && product.name != filter && !strings.HasPrefix(product.name, filter+".") {
				continue
			}
			proc.Printf("I  %-20s %-11s %s\n", product.name, installed, product.description)
		}

	case "chkconfig":
		return e.chkconfig(proc)
	case "nvram":
		values := map[string]string{
			"netaddr":         e.Config.IPv4,
			"eaddr":           e.Profile.MAC,
			"console":         "g",
			"AutoLoad":        "Yes",
			"SystemPartition": "pci(0)scsi(0)disk(1)rdisk(0)partition(8)",
			"OSLoadFilename":  "/unix",
		}
		if len(proc.Args) > 2 {
			proc.Errorf("nvram: cannot set PROM variables in this session")
			return 1
		}
		if len(proc.Args) == 2 {
			if value, ok := values[proc.Args[1]]; ok {
				proc.Printf("%s\n", value)
				return 0
			}
			proc.Errorf("nvram: unknown variable %s", proc.Args[1])
			return 1
		}
		keys := slices.Sorted(maps.Keys(values))
		for _, key := range keys {
			proc.Printf("%s=%s\n", key, values[key])
		}
	case "gfxinfo":
		proc.Printf(`Graphics board 0 is "CRM" graphics.
	Managed (":0.0") 1280x1024
	32 bitplanes
	board revision 2, CRM revision C, GBE revision B
	Display 1280x1024 @ 60Hz, monitor type: SGX
`)
	case "sysinfo":
		proc.Printf("%s\n", e.Config.Hostname)
	case "gr_osview":
		proc.Errorf("gr_osview: cannot open display")
		return 1
	default:
		proc.Errorf("%s: unsupported option", path.Base(proc.Args[0]))
		return 1
	}
	return 0
}
func usage(p *shell.Proc, s string) int { p.Errorf("usage: %s", s); return 1 }
func (e *Env) sysctl(p *shell.Proc) int {
	values := map[string]string{
		"kern.ostype":              e.Profile.Sysname,
		"kern.osrelease":           e.Profile.Release,
		"kern.version":             e.Profile.Version,
		"kern.hostname":            e.Config.Hostname,
		"hw.machine":               "x86_64",
		"hw.model":                 "Macmini6,2",
		"hw.ncpu":                  "8",
		"hw.physicalcpu":           "4",
		"hw.logicalcpu":            "8",
		"hw.memsize":               "8589934592",
		"machdep.cpu.brand_string": "Intel(R) Core(TM) i7-3615QM CPU @ 2.30GHz",
		"kern.boottime": fmt.Sprintf("{ sec = %d, usec = 0 } %s",
			e.BootTime.Unix(),
			e.BootTime.Format("Mon Jan _2 15:04:05 2006")),
		"vm.loadavg": func() string {
			l := e.host().LoadFor(p.Sh.FS)
			return fmt.Sprintf("{ %.2f %.2f %.2f }", l[0], l[1], l[2])
		}(),
	}
	keys := []string{}
	namesOnly := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-n":
			namesOnly = true
		case "-a":
			keys = slices.Sorted(maps.Keys(values))
		default:
			if strings.Contains(arg, "=") {
				p.Errorf("sysctl: permission denied")
				return 1
			}
			keys = append(keys, arg)
		}
	}
	if len(keys) == 0 {
		return usage(p, "sysctl [-n] name ... | -a")
	}
	code := 0
	for _, key := range keys {
		value, ok := values[key]
		if !ok {
			p.Errorf("sysctl: unknown oid '%s'", key)
			code = 1
			continue
		}
		if namesOnly {
			p.Printf("%s\n", value)
		} else {
			p.Printf("%s: %s\n", key, value)
		}
	}
	return code
}

func (*Env) launchctl(p *shell.Proc) int {
	if len(p.Args) < 2 {
		return usage(p, "launchctl list | print domain/service")
	}
	jobs := map[string]string{"com.openssh.sshd": "206\t0\tcom.openssh.sshd", "local.studio.scanarchive": "411\t0\tlocal.studio.scanarchive"}
	switch p.Args[1] {
	case "list":
		if len(p.Args) == 3 {
			if row, ok := jobs[p.Args[2]]; ok {
				p.Printf("%s\n", row)
				return 0
			}
			p.Errorf("Could not find service \"%s\" in domain for system", p.Args[2])
			return 113
		}
		p.Printf("PID\tStatus\tLabel\n")
		for _, key := range slices.Sorted(maps.Keys(jobs)) {
			p.Printf("%s\n", jobs[key])
		}
	case "print":
		if len(p.Args) != 3 {
			return usage(p, "launchctl print domain/service")
		}
		target := p.Args[2]
		if target == "system" {
			p.Printf("system = {\n\ttype = system\n\tservices = {\n\t\t206 = com.openssh.sshd\n\t\t411 = local.studio.scanarchive\n\t}\n}\n")
			return 0
		}
		if target == "system/local.studio.scanarchive" {
			p.Printf(`system/local.studio.scanarchive = {
	path = /Library/LaunchDaemons/local.studio.scanarchive.plist
	state = running
	program = /bin/bash
	username = mara
	pid = 411
}
`)
			return 0
		}
		p.Errorf("Could not find service in domain for system")
		return 113
	default:
		p.Errorf("launchctl: unsupported subcommand %s", p.Args[1])
		return 1
	}
	return 0
}

func (e *Env) directory(p *shell.Proc, name string) int {
	if name == "nidomain" {
		p.Printf("Domain: local\nServer: %s\n", e.Config.Hostname)
		return 0
	}
	if name == "nidump" {
		if len(p.Args) != 3 {
			return usage(p, "nidump format domain")
		}
		file := "/etc/" + p.Args[1]
		if p.Args[1] != "passwd" && p.Args[1] != "group" && p.Args[1] != "hosts" {
			p.Errorf("nidump: unknown format")
			return 1
		}
		data, err := p.Sh.FS.ReadFile(file)
		if err != nil {
			p.Errorf("nidump: %v", err)
			return 1
		}
		p.Printf("%s", data)
		return 0
	}
	args := p.Args[1:]
	if len(args) < 3 {
		return usage(p, name+" -list|-read domain path")
	}
	op, entry := "", ""
	for _, arg := range args {
		if arg == "-list" || arg == "-read" {
			op = arg
		}
		if strings.HasPrefix(arg, "/") {
			entry = arg
		}
	}
	if entry == "/users" || entry == "/Users" {
		data, _ := p.Sh.FS.ReadFile("/etc/passwd") //nolint:errcheck // installed user table
		for line := range strings.Lines(string(data)) {
			fields := strings.Split(line, ":")
			if len(fields) >= 7 {
				if name == "dscl" {
					p.Printf("%s\n", fields[0])
				} else {
					p.Printf("%s\t%s\n", fields[2], fields[0])
				}
			}
		}
		return 0
	}
	user := path.Base(entry)
	data, _ := p.Sh.FS.ReadFile("/etc/passwd") //nolint:errcheck // installed user table
	if op == "-read" {
		for line := range strings.Lines(string(data)) {
			f := strings.Split(line, ":")
			if len(f) < 7 || f[0] != user {
				continue
			}
			if name == "dscl" {
				p.Printf("RecordName: %s\nRealName: %s\nUniqueID: %s\nPrimaryGroupID: %s\nNFSHomeDirectory: %s\nUserShell: %s\n",
					f[0],
					f[4],
					f[2],
					f[3],
					f[5],
					f[6])
			} else {
				p.Printf("name: %s\nuid: %s\ngid: %s\nhome: %s\nshell: %s\n", f[0], f[2], f[3], f[5], f[6])
			}
			return 0
		}
	}
	p.Errorf("%s: No such key", name)
	return 1
}

func (*Env) defaults(p *shell.Proc) int {
	if len(p.Args) < 3 || p.Args[1] != "read" {
		return usage(p, "defaults read domain [key]")
	}
	domain := p.Args[2]
	if domain == "NSGlobalDomain" || domain == "-g" {
		p.Printf("{\n    NSGlobalDomain = {NSLanguages = (English);};\n}\n")
		return 0
	}
	// Arbitrary preference paths reflect the session's actual files.
	target := domain
	if !strings.HasPrefix(target, "/") {
		target = path.Join(p.Env["HOME"], "Library/Preferences", domain)
	}
	if !strings.HasSuffix(target, ".plist") {
		target += ".plist"
	}
	data, err := p.Sh.FS.ReadFile(target)
	if err != nil {
		p.Errorf("The domain/default pair of (%s, %s) does not exist", domain, strings.Join(p.Args[3:], " "))
		return 1
	}
	p.Printf("%s", data)
	return 0
}

func (e *Env) hinv(p *shell.Proc) int {
	category := ""
	for i, arg := range p.Args[1:] {
		if (arg == "-c" || arg == "-t") && i+2 < len(p.Args) {
			category = p.Args[i+2]
		}
	}
	groups := map[string][]string{
		"processor": {
			"Processor",
			"CPU:",
			"FPU:",
		},
		"cpu": {
			"Processor",
			"CPU:",
		},
		"memory":   {"memory"},
		"network":  {"Ethernet"},
		"graphics": {"Graphics"},
		"disk":     {"Disk drive"},
		"scsi":     {"SCSI"},
		"audio":    {"Audio"},
		"video":    {"Video"},
	}
	selected := 0
	for line := range strings.Lines(e.Profile.Hardware) {
		if category != "" {
			matches := false
			for _, word := range groups[category] {
				matches = matches || strings.Contains(line, word)
			}
			if !matches {
				continue
			}
		}
		selected++
		if !slices.Contains(p.Args, "-s") {
			p.Printf("%s\n", line)
		}
	}
	if selected == 0 {
		return 1
	}
	return 0
}

func (*Env) chkconfig(p *shell.Proc) int {
	flags := []string{"desktop", "network", "nfs", "sshd", "yp"}
	if len(p.Args) > 2 {
		flags = []string{p.Args[1]}
	}
	if len(p.Args) == 3 {
		if p.Sh.FS.User != "root" {
			p.Errorf("chkconfig: must be root")
			return 1
		}
		if p.Args[2] != "on" && p.Args[2] != "off" {
			return usage(p, "chkconfig [flag [on|off]]")
		}
		if !slices.Contains([]string{"desktop", "network", "nfs", "sshd", "yp"}, p.Args[1]) {
			p.Errorf("chkconfig: unknown flag %s", p.Args[1])
			return 1
		}
		if err := p.Sh.FS.WriteFile("/etc/config/"+p.Args[1], []byte(p.Args[2]+"\n"), 0o644, false); err != nil {
			p.Errorf("chkconfig: %v", err)
			return 1
		}
		return 0
	}
	if len(p.Args) == 2 {
		data, err := p.Sh.FS.ReadFile("/etc/config/" + p.Args[1])
		if err != nil || strings.TrimSpace(string(data)) != "on" {
			return 1
		}
		return 0
	}
	p.Printf("\tFlag                 State\n")
	for _, flag := range flags {
		data, _ := p.Sh.FS.ReadFile("/etc/config/" + flag) //nolint:errcheck // installed configuration
		p.Printf("\t%-20s %s\n", flag, strings.TrimSpace(string(data)))
	}
	return 0
}
