package personality

// AstraLinux represents a Russian Astra Linux SE 1.7.5 ("Smolensk") server personality.
type AstraLinux struct {
	NodeConfig NodeConfig
}

func (AstraLinux) Name() string {
	return "Astra Linux"
}

func (AstraLinux) Hints() string {
	return `Use bash shell conventions, apt/dpkg, PARSEC MAC/MIC (pdp-id, pdp-ls, astra-modeswitch), and Moscow M9 datacenter semantics.`
}

func (AstraLinux) ShellPrompt() string {
	return ""
}

func (p AstraLinux) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p AstraLinux) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "msk-astra-01"
}
