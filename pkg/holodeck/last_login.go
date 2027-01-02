package holodeck

import (
	"strings"
	"time"
)

// loginProgramBanner turns banner, which starts a shell over SSH on the
// persona named, into what login(1) prints to a telnet visitor. sshd words
// the previous login alike everywhere, with the year; the login programs each
// have a way of their own. Times are in loc.
func loginProgramBanner(persona, banner string, loc *time.Location) string {
	before, rest, found := strings.Cut(banner, "Last login: ")
	line, after, _ := strings.Cut(rest, "\n")
	stamp, host, hasHost := strings.Cut(line, " from ")
	at, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", stamp, loc)
	if !found || !hasHost || err != nil {
		return banner
	}
	host, _, _ = strings.Cut(host, " ")
	short, zoned := at.Format("Mon Jan _2 15:04:05"), at.Format("Mon Jan _2 15:04:05 MST 2006")
	switch persona {
	case "debian-amd64", "debian-riscv", "raspios", "hurd", "inferno", "ubuntu-amd64", "fedora", "endeavouros", "nixos":
		// Since pam_lastlog went away with 32-bit times, these say nothing.
		return before + after
	case "astra-linux": // pam_lastlog, which Debian put before pam_motd
		return "Last login: " + zoned + " from " + host + " on pts/0\n" + before + after
	case "almalinux-ua", "opensuse-leap", "redstar", // util-linux up to 2.39
		"freebsd-amd64", "freebsd-arm64", "dragonflybsd", "ultrix", "nextstep", "rhapsody", "solaris11", "macos":
		line = short + " from " + host
	case "openbsd-arm64":
		line = short + " on ttyp0 from " + host
	case "netbsd-vax":
		line = stamp + " from " + host + " on pts/0"
	case "aix": // after the message of the day
		return before + after + "Last login: " + zoned + " on /dev/pts/0 from " + host + "\n"
	case "irix":
		line = zoned + " by UNKNOWN@" + host
	case "unixware":
		return before + after + "Last login: " + stamp + " on pts/0\n\n"
	default:
		return banner
	}
	return before + "Last login: " + line + "\n" + after
}
