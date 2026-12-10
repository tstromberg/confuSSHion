// Package personality defines the operating systems simulated by the honeypot.
package personality

import "k8s.io/klog/v2"

// NodeConfig represents the server configuration.
type NodeConfig struct {
	OS              string
	OSVersion       string
	Arch            string
	IP              string
	Hostname        string
	RoleDescription string
}

// Personality is a common interface for OS personalities.
type Personality interface {
	// ShellPrompt returns the OS-specific shell prompt or empty to defer to AI
	Name() string
	ShellPrompt() string
	Hints() string
	Arch() string
	Hostname() string
}

// New returns a new personality for a given environment.
func New(nc NodeConfig) Personality {
	klog.Infof("Creating personality for: %+v", nc)
	switch nc.OS {
	case "aix":
		return &AIX{NodeConfig: nc}
	case "arcaos", "os2", "os/2", "warp", "arcaos5":
		return &ArcaOS{NodeConfig: nc}
	case "almalinux-ua", "almalinux", "alma", "alma9", "ukraine", "ua":
		return &AlmaLinuxUA{NodeConfig: nc}
	case "astra-linux", "astra", "astralinux", "smolensk", "russia", "ru":
		return &AstraLinux{NodeConfig: nc}
	case "beos", "haiku":
		return &BeOS{NodeConfig: nc}
	case "debian-amd64", "debian", "debian14", "debian-forky", "debian-x86_64", "gandalf":
		return &Debian{NodeConfig: nc}
	case "debian-riscv", "debian-riscv64", "debianriscv":
		return &DebianRISCV{NodeConfig: nc}
	case "dragonflybsd", "dragonfly", "dfly", "dflybsd", "dragonfly-bsd":
		return &DragonFlyBSD{NodeConfig: nc}
	case "endeavouros", "endeavour", "eos", "galadriel", "arch", "archlinux":
		return &EndeavourOS{NodeConfig: nc}
	case "fedora":
		return &Fedora{NodeConfig: nc}
	case "freebsd", "freebsd-amd64", "freebsd-bilbo", "freebsd-arm64", "freebsd-smaug":
		return &FreeBSD{NodeConfig: nc}
	case "gentoo":
		return &Gentoo{NodeConfig: nc}
	case "hpux":
		return &HPUX{NodeConfig: nc}
	case "hisilicon-dvr", "hisilicon", "hilinux", "hi3520d", "dvr":
		return &HiSiliconDVR{NodeConfig: nc}
	case "hurd", "hurdos", "gnu-hurd", "gnu":
		return &Hurd{NodeConfig: nc}
	case "inferno", "inferno-os", "lucent", "styx":
		return &Inferno{NodeConfig: nc}
	case "macos", "mac", "osx", "darwin":
		return &Workstation{NodeConfig: nc, Kind: "macos"}
	case "rhapsody", "rhapsodyos", "rhapsody-dr2":
		return &Workstation{NodeConfig: nc, Kind: "rhapsody"}
	case "irix", "irix65", "sgi":
		return &IRIX{NodeConfig: nc}
	case "nextstep", "next", "nextstep33":
		return &NeXTStep{NodeConfig: nc}
	case "netbsd", "netbsd-vax":
		return &NetBSD{NodeConfig: nc}
	case "netlink-gpon", "netlink", "gpon":
		return &NetlinkGPON{NodeConfig: nc}
	case "nixos", "nix", "minas-tirith", "minastirith":
		return &NixOS{NodeConfig: nc}
	case "openbsd", "openbsd-arm64":
		return &OpenBSD{NodeConfig: nc}
	case "openeuler", "openeuler-loongarch", "openeuler-loongarch64", "openeuler-loong64", "loongson", "loongarch", "loongarch64", "euler":
		return &OpenEuler{NodeConfig: nc}
	case "opensuse-leap", "opensuse", "suse", "sles", "leap", "leap15":
		return &OpenSUSE{NodeConfig: nc}
	case "openvms":
		return &OpenVMS{NodeConfig: nc}
	case "openwrt", "openwrt-mipsel", "openwrt-mips":
		return &OpenWrt{NodeConfig: nc}
	case "plan9", "9front":
		return &Plan9{NodeConfig: nc}
	case "raspios", "raspbian", "raspberry-pi-os", "raspberrypi", "rpi", "rpi-os", "raspberry":
		return &Raspios{NodeConfig: nc}
	case "redstar", "redstar3", "redstar-os", "dprk", "nk", "kaesong", "pyongyang":
		return &RedStar{NodeConfig: nc}
	case "rhel":
		return &RHEL{NodeConfig: nc}
	case "solaris", "solaris11":
		return &Solaris{NodeConfig: nc}
	case "ubuntu", "ubuntu-amd64":
		return &Ubuntu{NodeConfig: nc}
	case "ultrix":
		return &Ultrix{NodeConfig: nc}
	case "unixware", "unixware7", "uw7", "uw714", "sco", "sco-unixware":
		return &UnixWare{NodeConfig: nc}
	case "unicos":
		return &UNICOS{NodeConfig: nc}
	case "windows", "windows11", "win11",
		"windows-xp", "winxp", "xp", "windowsxp", "windows-xp-apache",
		"windows-server-2022", "win2022", "winserver2022", "ws2022", "server2022",
		"windows-server-2025", "win2025", "winserver2025", "ws2025", "server2025",
		"windows-311", "win311", "wfw311", "wfw", "win31", "windows-3.11", "windows311",
		"windows-95", "win95", "win95osr2", "windows95", "windows-95-osr2",
		"windows-nt-351", "nt351", "winnt351", "windows-nt351", "nt-351",
		"windows-nt-40", "nt4", "nt40", "winnt4", "winnt40", "windows-nt4", "windows-nt", "windows-nt-4.0":
		return &Windows{NodeConfig: nc}
	case "wolfi":
		return &Wolfi{NodeConfig: nc}
	default:
		klog.Errorf("unknown personality: %q", nc.OS)
		return nil
	}
}
