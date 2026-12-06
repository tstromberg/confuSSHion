package personality

// UnixWare represents an SCO UnixWare 7.1.4 (SVR5 i386) server personality.
type UnixWare struct {
	NodeConfig NodeConfig
}

func (UnixWare) Name() string {
	return "UnixWare"
}

func (UnixWare) Hints() string {
	return `Use SCO UnixWare 7.1.4 (SVR5 i386) ksh/sh conventions: uname -X, pkginfo, psrinfo, memsize, sdiconfig, hw, swap -l, Veritas VxFS (/etc/vfstab), /stand/unix, and SVR4-style /proc without Linux /proc/cpuinfo.`
}

func (UnixWare) ShellPrompt() string {
	return ""
}

func (p UnixWare) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "i386"
}

func (p UnixWare) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "uw7-srv01"
}
