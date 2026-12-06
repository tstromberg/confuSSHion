package personality

import "github.com/tstromberg/confuSSHion/pkg/env/workstation"

// Workstation describes the same release as the native VFS personality.
type Workstation struct {
	NodeConfig NodeConfig
	Kind       string
}

func (p Workstation) profile() workstation.Profile {
	switch p.Kind {
	case "macos":
		return workstation.MacOS()
	case "rhapsody":
		return workstation.Rhapsody()
	case "irix":
		return workstation.IRIX()
	default:
		return workstation.NeXTSTEP()
	}
}
func (p Workstation) Name() string { return p.profile().Display }
func (p Workstation) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return p.profile().Hostname
}

func (p Workstation) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return p.profile().Arch
}
func (p Workstation) ShellPrompt() string { return p.Hostname() + " $ " }
func (p Workstation) Hints() string {
	return p.profile().Display + ". Remote accounts explicitly use " + p.profile().Shell + ". Use this release's native command syntax and filesystem; no Linux /proc or GNU package manager. Locally installed maintenance ports are under /usr/local or /usr/freeware."
}
