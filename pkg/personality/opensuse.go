package personality

// OpenSUSE represents a German openSUSE Leap 15.6 x86_64 server personality.
type OpenSUSE struct {
	NodeConfig NodeConfig
}

func (OpenSUSE) Name() string {
	return "openSUSE Leap"
}

func (OpenSUSE) Hints() string {
	return `Use bash shell conventions, zypper/rpm, YaST, Snapper/Btrfs, AppArmor, wicked, and German Nuremberg datacenter semantics.`
}

func (OpenSUSE) ShellPrompt() string {
	return ""
}

func (p OpenSUSE) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p OpenSUSE) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "nbg-suse-01"
}
