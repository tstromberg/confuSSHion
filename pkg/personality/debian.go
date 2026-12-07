package personality

type Debian struct {
	NodeConfig NodeConfig
}

func (Debian) Name() string {
	return "Debian GNU/Linux"
}

func (Debian) Hints() string {
	return `Use Debian GNU/Linux forky/sid bash conventions, apt/dpkg package managers, sudo/opendoas (doas), systemd, nftables, and OpenZFS (zpool/zfs).`
}

func (Debian) ShellPrompt() string {
	return ""
}

func (p Debian) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p Debian) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "gandalf"
}
