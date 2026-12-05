package personality

// OpenEuler represents an openEuler 24.03 LTS LoongArch64 server personality.
type OpenEuler struct {
	NodeConfig NodeConfig
}

func (OpenEuler) Name() string {
	return "openEuler"
}

func (OpenEuler) Hints() string {
	return `Use bash shell conventions, dnf/rpm package manager, SELinux enforcing, and LoongArch64 (Loongson-3C5000) hardware semantics.`
}

func (OpenEuler) ShellPrompt() string {
	return ""
}

func (p OpenEuler) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "loongarch64"
}

func (p OpenEuler) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "loong-srv-01"
}
