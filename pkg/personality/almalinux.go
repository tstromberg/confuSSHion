package personality

// AlmaLinuxUA represents a Ukrainian AlmaLinux 9 x86_64 server personality.
type AlmaLinuxUA struct {
	NodeConfig NodeConfig
}

func (AlmaLinuxUA) Name() string {
	return "AlmaLinux"
}

func (AlmaLinuxUA) Hints() string {
	return `Use bash shell conventions, dnf/rpm, SELinux enforcing, firewalld, NUT UPS telemetry (upsc), and Kyiv datacenter semantics.`
}

func (AlmaLinuxUA) ShellPrompt() string {
	return ""
}

func (p AlmaLinuxUA) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p AlmaLinuxUA) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "kyiv-alma-01"
}
