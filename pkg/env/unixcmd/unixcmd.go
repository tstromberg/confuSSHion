// Package unixcmd implements commands whose behavior is shared by many Unix
// userlands. A persona describes what makes its machine distinct (a Host)
// and which lineage its userland descends from (a Style); the commands here
// supply the parsing, formatting, and error texts that the lineage shares.
//
// Commands live here once they are the same program across personas: two
// Linux distributions run the same procps uptime, and FreeBSD, NetBSD, and
// OpenBSD share 4.4BSD w(1). Behavior that is truly unique to one system
// stays in that persona's package.
package unixcmd

import (
	"net"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Style is the userland lineage a command imitates.
type Style int

const (
	// Linux is a modern GNU/Linux userland: procps-ng 3.3+ and coreutils 8.22+.
	Linux Style = iota
	// LinuxLegacy is an EL5/EL6-era GNU/Linux userland: procps 3.2.x and
	// coreutils 8.4, which quote with `backtick' and lack getopt in uptime.
	LinuxLegacy
	// BSD is a 4.4BSD descendant: FreeBSD, NetBSD, OpenBSD, Darwin.
	BSD
	// SysV is a System V descendant whose w(1) is Solaris's.
	SysV
	// BSD43 is a 4.3BSD descendant: ULTRIX, NeXTSTEP, IRIX's BSD-derived w(1).
	BSD43
	// Darwin is macOS and its predecessors, whose w(1) prints a 24-hour
	// clock and load averages without commas.
	Darwin
)

// Kernel is what uname(1) reports.
type Kernel struct {
	Name      string // -s: "Linux"
	Release   string // -r
	Version   string // -v
	Machine   string // -m: "x86_64"
	Processor string // -p; "" prints "unknown" and is omitted from -a
	Platform  string // -i; "" prints "unknown" and is omitted from -a
	OS        string // -o: "GNU/Linux"
}

// Host is the session-visible identity of one machine.
type Host struct {
	Boot     time.Time
	Zone     *time.Location // local time shown to users; nil means UTC
	Kernel   Kernel
	Hostname string
	Domain   string
	// JumpIP is where an interactive login appears to come from when the
	// real peer address is unknown.
	JumpIP string
	// Procps is the procps version reported by -V, such as "4.0.4" or "3.2.8".
	Procps string
	// NoUser is the noun uptime gives no sessions, as in "0 user" of Ubuntu
	// 24.04's procps; empty means "users".
	NoUser string
	// Coreutils is the GNU coreutils version, such as "9.4" or "8.4".
	Coreutils string
	// BadFlag formats a rejected single-letter option for BSD and SysV
	// uptime(1), as in "uptime: illegal option -- %c\nusage: uptime".
	BadFlag string
	// TTY is the session's terminal as utmp names it; "" means "pts/0".
	TTY string
	// Addrs are the host's configured IP addresses, as hostname -I lists them.
	Addrs []string
	Load  [3]float64
	CPUs  int // logical CPUs; 0 means top does not scale by them
	Style Style
	Who   WhoLayout
	// RunLevel is the init state SysV who -r reports, such as '3'; zero
	// means the system keeps no run-level record.
	RunLevel byte
}

// WhoLayout is which BSD who(1) a BSD or Darwin host ships.
type WhoLayout int

const (
	// Who44BSD is 4.4BSD-Lite's who: 8-column names and no -b.
	Who44BSD WhoLayout = iota
	// WhoFreeBSD is FreeBSD's utmpx who, which macOS shares: 16-column
	// names, 12-column lines and times, and a "system boot" record.
	WhoFreeBSD
	// WhoNetBSD is NetBSD's utmpentry who, which DragonFly shares: columns
	// at least 8 wide, the host after a tab, and the boot record as
	// reboot(8) writes it, user "reboot" on line "~".
	WhoNetBSD
)

// Login returns when p's session began, in the host's zone.
func (h *Host) Login(p *shell.Proc) time.Time {
	if p.Sh.Login.IsZero() {
		return h.Now()
	}
	return p.Sh.Login.In(h.zone())
}

// Now returns the current time in the host's zone.
func (h *Host) Now() time.Time {
	return time.Now().In(h.zone())
}

func (h *Host) zone() *time.Location {
	if h.Zone == nil {
		return time.UTC
	}
	return h.Zone
}

func (h *Host) tty() string {
	if h.TTY == "" {
		return "pts/0"
	}
	return h.TTY
}

// Up returns how long the host has been up, never less than a minute.
func (h *Host) Up() time.Duration {
	return max(time.Since(h.Boot), time.Minute)
}

// CurrentLoad returns the host's 1-, 5-, and 15-minute load averages with
// smooth time-varying drift around h.Load, consistent with /proc/loadavg.
func (h *Host) CurrentLoad() [3]float64 {
	return env.LoadAverages(h.Load, h.Boot, time.Now())
}

// LoadFor includes the resident jobs visible to this client.
func (h *Host) LoadFor(fsys *vfs.FS) [3]float64 {
	return fsys.Workload().AddLoad(h.CurrentLoad())
}

// From returns the address the session logged in from: the real peer when
// known, otherwise the host's jump box.
func (h *Host) From(p *shell.Proc) string {
	peer, ok := p.Sh.FS.Meta(env.MetaPeer)
	if !ok || peer == "" {
		return h.JumpIP
	}
	if host, _, err := net.SplitHostPort(peer); err == nil && host != "" {
		return host
	}
	return peer
}

// Users returns how many login sessions utmp records. sshd writes a utmp
// entry only when it allocates a pseudo-terminal, so a non-interactive exec
// session is invisible to w(1) and who(1).
func Users(p *shell.Proc) int {
	if !p.Sh.OnTerminal() {
		return 0
	}
	return 1
}
