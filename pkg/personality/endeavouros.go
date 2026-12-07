package personality

type EndeavourOS struct {
	NodeConfig NodeConfig
}

func (EndeavourOS) Name() string {
	return "EndeavourOS"
}

func (EndeavourOS) Hints() string {
	return `Use Arch Linux / EndeavourOS bash conventions, pacman/yay package managers, opendoas (doas), systemd, OpenZFS (zpool/zfs), and NVIDIA RTX PRO 6000 Blackwell (nvidia-smi, CUDA 13.5).`
}

func (EndeavourOS) ShellPrompt() string {
	return ""
}

func (p EndeavourOS) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p EndeavourOS) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "galadriel"
}
