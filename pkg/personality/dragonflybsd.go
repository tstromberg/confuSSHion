package personality

// DragonFlyBSD represents a DragonFly BSD 6.4.0-RELEASE (x86_64) server personality.
type DragonFlyBSD struct {
	NodeConfig NodeConfig
}

func (DragonFlyBSD) Name() string {
	return "DragonFly BSD"
}

func (DragonFlyBSD) Hints() string {
	return `Use DragonFly BSD 6.4.0-RELEASE (x86_64) conventions: hammer2(8) filesystem, DPorts pkg(8), sysctl, disklabel64, kldstat, pfctl, sockstat, /etc/rc.conf, and /bin/sh or /bin/csh.`
}

func (DragonFlyBSD) ShellPrompt() string {
	return ""
}

func (p DragonFlyBSD) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p DragonFlyBSD) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "dfly-01"
}
