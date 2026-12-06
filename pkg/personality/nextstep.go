package personality

// NeXTStep describes the same NeXTstation as the native personality.
type NeXTStep struct{ NodeConfig NodeConfig }

func (p NeXTStep) workstation() Workstation {
	return Workstation{NodeConfig: p.NodeConfig, Kind: "nextstep"}
}
func (p NeXTStep) Name() string        { return p.workstation().Name() }
func (p NeXTStep) Hostname() string    { return p.workstation().Hostname() }
func (p NeXTStep) Arch() string        { return p.workstation().Arch() }
func (p NeXTStep) ShellPrompt() string { return p.workstation().ShellPrompt() }
func (p NeXTStep) Hints() string       { return p.workstation().Hints() }
