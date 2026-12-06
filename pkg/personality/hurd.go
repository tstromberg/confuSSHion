package personality

type Hurd struct {
	NodeConfig NodeConfig
}

func (Hurd) Name() string {
	return "Hurd"
}

func (Hurd) Hints() string {
	return `This is a machine running Debian GNU/Hurd 0.9 (GNU Mach 1.8 microkernel, i686-AT386, hurd-i386).
- Use bash shell conventions, apt/dpkg (hurd-i386), sysvinit (no systemd), and GNU/Hurd translators (/hurd/*, /servers/*, showtrans, settrans, fsysopts, portinfo, vminfo, storeinfo, devprobe).
- GNU/Hurd is not Linux. Never claim to be a Linux distribution.`
}

func (Hurd) ShellPrompt() string {
	return ""
}

func (p Hurd) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "i686-AT386"
}

func (p Hurd) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "wildebeest"
}
