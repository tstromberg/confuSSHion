package personality

// RedStar represents a North Korean Red Star OS 3.0 Server ("Pyongyang") personality.
type RedStar struct {
	NodeConfig NodeConfig
}

func (RedStar) Name() string {
	return "Red Star OS"
}

func (RedStar) Hints() string {
	return `Use RHEL6-era bash, yum/rpm, SysV service/chkconfig, Juche calendar dates, Kwangmyong intranet, and rtscan/opprc/scnprc/rsbav semantics.`
}

func (RedStar) ShellPrompt() string {
	return ""
}

func (p RedStar) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p RedStar) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "pyongyang-srv01"
}
