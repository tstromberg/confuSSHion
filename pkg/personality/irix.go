package personality

// IRIX describes the same SGI O2 as the native personality.
type IRIX struct{ NodeConfig NodeConfig }

func (p IRIX) workstation() Workstation { return Workstation{NodeConfig: p.NodeConfig, Kind: "irix"} }
func (p IRIX) Name() string             { return p.workstation().Name() }
func (p IRIX) Hostname() string         { return p.workstation().Hostname() }
func (p IRIX) Arch() string             { return p.workstation().Arch() }
func (p IRIX) ShellPrompt() string      { return p.workstation().ShellPrompt() }
func (p IRIX) Hints() string            { return p.workstation().Hints() }
