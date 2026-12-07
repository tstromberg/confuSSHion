package personality

type DebianRISCV struct {
	NodeConfig NodeConfig
}

func (DebianRISCV) Name() string        { return "Debian GNU/Linux 13 (trixie) riscv64" }
func (DebianRISCV) ShellPrompt() string { return "" }
func (DebianRISCV) Hints() string {
	return "Use Debian 13 RISC-V bash, apt/dpkg, systemd, and SiFive U74-MC conventions."
}
func (p DebianRISCV) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "riscv64"
}
func (p DebianRISCV) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "rv64-01"
}

type OpenWrt struct {
	NodeConfig NodeConfig
}

func (OpenWrt) Name() string        { return "OpenWrt 24.10.1" }
func (OpenWrt) ShellPrompt() string { return "" }
func (OpenWrt) Hints() string {
	return "Use OpenWrt BusyBox ash, uci, opkg, procd, and Dropbear conventions."
}
func (p OpenWrt) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "mips"
}
func (p OpenWrt) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "OpenWrt"
}

type Plan9 struct {
	NodeConfig NodeConfig
}

func (Plan9) Name() string        { return "Plan 9 from Bell Labs (9front)" }
func (Plan9) ShellPrompt() string { return "" }
func (Plan9) Hints() string {
	return "Use Plan 9 / 9front rc shell, /dev, /net, /proc, and plumber conventions."
}
func (p Plan9) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "amd64"
}
func (p Plan9) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "glenda"
}

type Inferno struct {
	NodeConfig NodeConfig
}

func (Inferno) Name() string        { return "Inferno Fourth Edition" }
func (Inferno) ShellPrompt() string { return "" }
func (Inferno) Hints() string {
	return "Use Inferno emu sh (; prompt), Limbo/Dis, Styx 9P, and /dev /net namespaces."
}
func (p Inferno) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "amd64"
}
func (p Inferno) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "virgil"
}

type NetlinkGPON struct {
	NodeConfig NodeConfig
}

func (NetlinkGPON) Name() string        { return "Netlink GPON Router (Realtek MIPS Linux 3.18)" }
func (NetlinkGPON) ShellPrompt() string { return "" }
func (NetlinkGPON) Hints() string {
	return "Use Realtek MIPS Linux 3.18 BusyBox ash and GPON ONU router conventions."
}
func (p NetlinkGPON) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "mips"
}
func (p NetlinkGPON) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "GPON-ONU"
}

type HiSiliconDVR struct {
	NodeConfig NodeConfig
}

func (HiSiliconDVR) Name() string        { return "HiLinux (HiSilicon Hi3520D ARMv7 DVR)" }
func (HiSiliconDVR) ShellPrompt() string { return "" }
func (HiSiliconDVR) Hints() string {
	return "Use HiLinux ARMv7 Linux 3.0.8 BusyBox v1.20.2 ash and Sofia DVRIP appliance conventions."
}
func (p HiSiliconDVR) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "armv7l"
}
func (p HiSiliconDVR) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "hi3520d"
}
