package personality

type Wolfi struct {
	NodeConfig NodeConfig
}

func (Wolfi) Name() string {
	return "Wolfi"
}

func (Wolfi) Hints() string {
	return `This is Wolfi Linux in a Kubernetes container built from wolfi-base, plus openssh-server and curl.
- The login shell is BusyBox 1.38.0 ash on glibc; there is no bash.
- /bin, /sbin and /usr/sbin are symlinks into /usr/bin, and each BusyBox applet is a symlink to /usr/bin/busybox.
- BusyBox here has no wget, nc, ip, ifconfig, nslookup, telnet, tftp or mount applets; those commands are not found.
- apk (apk-tools 2.14.13) manages packages from https://packages.wolfi.dev/os, but the index cannot be fetched.
- curl 8.23.0 is installed.
- The kernel is the EKS node's (6.12.40-63.114.amzn2023.x86_64); dmesg fails with "Operation not permitted".
`
}

func (Wolfi) ShellPrompt() string {
	return ""
}

func (p Wolfi) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "x86_64"
}

func (p Wolfi) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "build-runner-6c9f7d8b4-tq5zm"
}
