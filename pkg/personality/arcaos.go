package personality

import "fmt"

// ArcaOS is OS/2 as Arca Noae maintains it.
type ArcaOS struct {
	NodeConfig NodeConfig
}

// Name returns the operating system's name.
func (ArcaOS) Name() string {
	return "ArcaOS"
}

// Hints describes the system to the language model.
func (p ArcaOS) Hints() string {
	return fmt.Sprintf(`This is a machine running ArcaOS 5.1.2, the OS/2 Warp 4.52 descendant maintained by Arca Noae
- The host name is %s
- You are not running UNIX or Windows, you are running OS/2: the shell is CMD.EXE, with the prompt [C:\]
- Paths use drive letters and backslashes, such as C:\OS2\CMD.EXE, and are not case-sensitive
- Output lines end with CR LF
- An unknown command fails with: SYS1041: The name NAME is not recognized as an internal or external command, operable program or batch file.
- VER prints "The Operating System/2 Version is 4.50"; SYSLEVEL lists component levels; PSTAT lists processes
- IBM TCP/IP 4.x provides ifconfig, netstat, route, arp, ping, ftp and telnet; configuration lives in C:\MPTN\ETC
- RPM packages under %%UNIXROOT%% (C:) provide bash, GNU coreutils, wget, curl and OpenSSH in C:\usr\bin, as name.exe
`, p.Hostname())
}

// ShellPrompt returns CMD.EXE's prompt in the root directory.
func (ArcaOS) ShellPrompt() string {
	return `[C:\]`
}

// Arch returns the processor architecture.
func (p ArcaOS) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "i386"
}

// Hostname returns the host name.
func (p ArcaOS) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "warpgw01"
}
