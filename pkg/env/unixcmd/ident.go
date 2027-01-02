package unixcmd

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// unameLong maps uname's long options to their letters.
var unameLong = map[string]rune{
	"--all": 'a', "--kernel-name": 's', "--nodename": 'n', "--kernel-release": 'r', "--kernel-version": 'v',
	"--machine": 'm', "--processor": 'p', "--hardware-platform": 'i', "--operating-system": 'o',
}

// Uname returns GNU coreutils uname(1).
func Uname(h *Host) shell.Command {
	// coreutils before 8.25 quoted operands `like this'.
	lq := "'"
	if h.Style == LinuxLegacy {
		lq = "`"
	}
	try := "\nTry " + lq + "uname --help' for more information."
	kern := &h.Kernel
	fields := []struct {
		val   string
		opt   rune
		inAll bool // -a omits -p and -i when they are unknown
	}{
		{kern.Name, 's', true},
		{h.Hostname, 'n', true},
		{kern.Release, 'r', true},
		{kern.Version, 'v', true},
		{kern.Machine, 'm', true},
		{cmp.Or(kern.Processor, "unknown"), 'p', kern.Processor != ""},
		{cmp.Or(kern.Platform, "unknown"), 'i', kern.Platform != ""},
		{kern.OS, 'o', true},
	}
	return func(_ context.Context, proc *shell.Proc) int {
		if len(proc.Args) == 2 && proc.Args[1] == "--help" {
			proc.Printf("%s", unameHelp(h.Style))
			return 0
		}
		if len(proc.Args) == 2 && proc.Args[1] == "--version" {
			proc.Printf("%s", coreutilsVersion("uname", h.Coreutils, "David MacKenzie"))
			return 0
		}
		want := map[rune]bool{}
		endOpts := false
		for _, arg := range proc.Args[1:] {
			switch {
			case !endOpts && arg == "--":
				endOpts = true
			case endOpts || arg == "-" || !strings.HasPrefix(arg, "-"):
				proc.Errorf("uname: extra operand %s%s'%s", lq, arg, try)
				return 1
			case strings.HasPrefix(arg, "--"):
				opt, ok := unameLong[arg]
				if !ok {
					proc.Errorf("uname: unrecognized option %s%s'%s", lq, arg, try)
					return 1
				}
				want[opt] = true
			default:
				for _, opt := range arg[1:] {
					if !strings.ContainsRune("asnrvmpio", opt) {
						proc.Errorf("uname: invalid option -- '%c'%s", opt, try)
						return 1
					}
					want[opt] = true
				}
			}
		}
		if len(want) == 0 {
			want['s'] = true
		}
		var out []string
		for _, f := range fields {
			if want[f.opt] || want['a'] && f.inAll {
				out = append(out, f.val)
			}
		}
		proc.Printf("%s\n", strings.Join(out, " "))
		return 0
	}
}

// unameHelp returns uname --help for coreutils 8.4 (LinuxLegacy) or a
// modern release.
func unameHelp(style Style) string {
	const opts = `Usage: uname [OPTION]...
Print certain system information.  With no OPTION, same as -s.

  -a, --all                print all information, in the following order,
                             except omit -p and -i if unknown:
  -s, --kernel-name        print the kernel name
  -n, --nodename           print the network node hostname
  -r, --kernel-release     print the kernel release
  -v, --kernel-version     print the kernel version
  -m, --machine            print the machine hardware name
  -p, --processor          print the processor type or "unknown"
  -i, --hardware-platform  print the hardware platform or "unknown"
  -o, --operating-system   print the operating system
      --help     display this help and exit
      --version  output version information and exit
`
	if style == LinuxLegacy {
		return opts + `
Report uname bugs to bug-coreutils@gnu.org
GNU coreutils home page: <http://www.gnu.org/software/coreutils/>
General help using GNU software: <http://www.gnu.org/gethelp/>
For complete documentation, run: info coreutils 'uname invocation'
`
	}
	return opts + `
GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/uname>
or available locally via: info '(coreutils) uname invocation'
`
}

// coreutilsYears maps a coreutils release to its copyright year.
var coreutilsYears = map[string]string{
	"8.4": "2010", "8.16": "2012", "8.22": "2013", "8.30": "2018", "8.32": "2020",
	"9.1": "2022", "9.4": "2023", "9.5": "2024", "9.6": "2025", "9.7": "2025",
	"9.8": "2025", "9.9": "2025", "9.10": "2026", "9.11": "2026", "9.12": "2026",
}

// coreutilsVersion returns a coreutils program's --version text.
func coreutilsVersion(prog, version, author string) string {
	license := "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>."
	if version == "8.4" || version == "8.22" {
		license = "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>."
	}
	return fmt.Sprintf("%s (GNU coreutils) %s\nCopyright (C) %s Free Software Foundation, Inc.\n%s\n"+
		"This is free software: you are free to change and redistribute it.\n"+
		"There is NO WARRANTY, to the extent permitted by law.\n\nWritten by %s.\n",
		prog, version, cmp.Or(coreutilsYears[version], "2025"), license, author)
}

// Arch returns arch(1), which prints the machine hardware name.
func Arch(h *Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		p.Printf("%s\n", h.Kernel.Machine)
		return 0
	}
}

// Nproc returns GNU coreutils nproc(1) for a machine with cpus processors.
func Nproc(h *Host, cpus int) shell.Command {
	style := Linux
	ver := "9.4"
	if h != nil {
		style = h.Style
		ver = cmp.Or(h.Coreutils, ver)
	}
	lq := "'"
	if style == LinuxLegacy {
		lq = "`"
	}
	try := "\nTry " + lq + "nproc --help' for more information."
	return func(_ context.Context, p *shell.Proc) int {
		var all bool
		var ignore uint64
		endOpts := false
		for i := 1; i < len(p.Args); i++ {
			arg := p.Args[i]
			switch {
			case !endOpts && arg == "--":
				endOpts = true
			case endOpts || arg == "-" || !strings.HasPrefix(arg, "-"):
				p.Errorf("nproc: extra operand %s%s'%s", lq, arg, try)
				return 1
			case arg == "--help":
				p.Printf("%s", nprocHelp(style))
				return 0
			case arg == "--version":
				p.Printf("%s", coreutilsVersion("nproc", ver, "Giuseppe Scrivano"))
				return 0
			case arg == "--all":
				all = true
			case arg == "--ignore" || strings.HasPrefix(arg, "--ignore="):
				raw, hasVal := strings.CutPrefix(arg, "--ignore=")
				if !hasVal {
					if i+1 >= len(p.Args) {
						p.Errorf("nproc: option %s--ignore' requires an argument%s", lq, try)
						return 1
					}
					i++
					raw = p.Args[i]
				}
				v, err := strconv.ParseUint(strings.TrimLeft(raw, " \t"), 10, 64)
				if err != nil {
					p.Errorf("nproc: invalid number: %s%s'", lq, raw)
					return 1
				}
				ignore = v
			case strings.HasPrefix(arg, "--"):
				p.Errorf("nproc: unrecognized option %s%s'%s", lq, arg, try)
				return 1
			default:
				p.Errorf("nproc: invalid option -- '%c'%s", arg[1], try)
				return 1
			}
		}

		n := uint64(max(cpus, 1))
		if !all {
			limit := parseOMPCount(p.Env["OMP_THREAD_LIMIT"])
			if omp := parseOMPCount(p.Env["OMP_NUM_THREADS"]); omp > 0 {
				n = omp
			}
			if limit > 0 && n > limit {
				n = limit
			}
		}
		if ignore < n {
			n -= ignore
		} else {
			n = 1
		}
		p.Printf("%d\n", n)
		return 0
	}
}

func parseOMPCount(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	head, _, _ := strings.Cut(s, ",")
	v, err := strconv.ParseUint(strings.TrimSpace(head), 10, 64)
	if err != nil || v == 0 {
		return 0
	}
	return v
}

func nprocHelp(style Style) string {
	const opts = `Usage: nproc [OPTION]...
Print the number of processing units available to the current process,
which may be less than the number of online processors

      --all      print the number of installed processors
      --ignore=N  if possible, exclude N processing units
      --help     display this help and exit
      --version  output version information and exit
`
	if style == LinuxLegacy {
		return opts + `
Report nproc bugs to bug-coreutils@gnu.org
GNU coreutils home page: <http://www.gnu.org/software/coreutils/>
General help using GNU software: <http://www.gnu.org/gethelp/>
For complete documentation, run: info coreutils 'nproc invocation'
`
	}
	return opts + `
GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/nproc>
or available locally via: info '(coreutils) nproc invocation'
`
}

// Hostname returns net-tools/hostname hostname(1) as shipped by Linux
// distributions.
func Hostname(h *Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		for _, arg := range p.Args[1:] {
			switch arg {
			case "-f", "--fqdn", "--long", "-A", "--all-fqdns":
				p.Printf("%s.%s\n", h.Hostname, h.Domain)
				return 0
			case "-d", "--domain":
				p.Printf("%s\n", h.Domain)
				return 0
			case "-s", "--short":
				p.Printf("%s\n", h.Hostname)
				return 0
			case "-I", "--all-ip-addresses":
				// Each address is followed by a space, the last one too.
				for _, a := range h.Addrs {
					p.Printf("%s ", a)
				}
				p.Printf("\n")
				return 0
			case "-i", "--ip-address":
				addrs := resolveHost(p, h)
				if len(addrs) == 0 {
					p.Errorf("hostname: Name or service not known")
					return 1
				}
				p.Printf("%s\n", strings.Join(addrs, " "))
				return 0
			default:
			}
		}
		if slices.ContainsFunc(p.Args[1:], func(a string) bool { return !strings.HasPrefix(a, "-") }) {
			p.Errorf("hostname: you must be root to change the host name")
			return 1
		}
		p.Printf("%s\n", h.Hostname)
		return 0
	}
}

// resolveHost returns the addresses /etc/hosts gives h's name, as the
// resolver would for hostname -i, falling back to h.Addrs.
func resolveHost(p *shell.Proc, h *Host) []string {
	data, err := p.Sh.FS.ReadFile("/etc/hosts")
	if err != nil {
		return h.Addrs
	}
	fqdn := h.Hostname + "." + h.Domain
	var addrs []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if slices.ContainsFunc(fields[1:], func(n string) bool { return n == h.Hostname || n == fqdn }) {
			addrs = append(addrs, fields[0])
		}
	}
	if len(addrs) == 0 {
		return h.Addrs
	}
	return addrs
}

// ID returns coreutils id(1) for the accounts lookup knows. suffix follows
// the full form, as an SELinux host appends " context=...".
func ID(lookup func(name string) (env.User, bool), suffix string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		s := suffix
		if s == SELinuxContext {
			app, _ := p.Sh.FS.Meta(env.MetaEntryApp)
			svc, _ := p.Sh.FS.Meta(env.MetaService)
			if app != "" || (svc != "" && svc != "ssh" && svc != "telnet") {
				s = SELinuxServiceContext
			}
		}
		return shell.RunID(p, func(name string) shell.IDInfo {
			u, _ := lookup(name)
			return shell.IDInfo{User: u.Name, Group: u.Group, UID: u.UID, GID: u.GID, Suffix: s}
		})
	}
}

// SELinuxContext is the id(1) suffix of an unconfined user on a targeted
// SELinux host such as RHEL or Fedora.
const SELinuxContext = " context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"

// SELinuxServiceContext is the id(1) suffix of a systemd-launched daemon
// process on a targeted SELinux host such as RHEL, Fedora, or openEuler.
const SELinuxServiceContext = " context=system_u:system_r:unconfined_service_t:s0"

// Power handles shutdown(8), reboot(8), halt(8), and poweroff(8): the
// session ends as the connection would.
func Power(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

// RootPower returns shutdown(8), reboot(8), halt(8), and poweroff(8) as
// only root may run them. Anyone else gets denied, formatted with the
// program's name (as in "%s: Operation not permitted"), and keeps the
// session. Root sees banner, if any, before the session ends.
func RootPower(denied, banner string) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if !p.Sh.FS.Superuser() {
			p.Errorf(denied, path.Base(p.Args[0]))
			return 1
		}
		if banner != "" {
			p.Printf("%s\n", banner)
		}
		return Power(ctx, p)
	}
}

// Outbound returns a client such as ssh(1) or nc(1) whose network is
// unreachable, reporting each attempt to record.
func Outbound(record func(cmd string, args []string)) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		name := path.Base(p.Args[0])
		if code, ok := p.Netcat(ctx); ok {
			return code
		}
		if record != nil {
			record(name, p.Args[1:])
		}
		p.Errorf("%s: connect to host: Network is unreachable", name)
		return 1
	}
}
