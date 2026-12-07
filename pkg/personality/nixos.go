package personality

type NixOS struct {
	NodeConfig NodeConfig
}

func (NixOS) Name() string {
	return "NixOS"
}

func (NixOS) Hints() string {
	return `Use NixOS 26.05 (Yarara) bash conventions, /run/current-system/sw/bin PATH layout, nix/nixos-version/nixos-rebuild, OpenZFS (zpool/zfs), PostgreSQL 18.7, zrepl, systemd 260, sudo, and doas.`
}

func (NixOS) ShellPrompt() string {
	return ""
}

func (p NixOS) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p NixOS) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "minas-tirith"
}
