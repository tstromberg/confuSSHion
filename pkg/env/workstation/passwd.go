package workstation

import (
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// passwd returns this release's passwd(1).
func (e *Env) passwd() shell.Command {
	switch e.Profile.Name {
	case "macos":
		// The Mac's first administrator holds the SecureToken.
		return unixcmd.MacOSPasswd(e.Profile.User)
	case "rhapsody":
		return unixcmd.RhapsodyPasswd()
	case "nextstep":
		return unixcmd.BSD43Passwd()
	default: // irix
		return unixcmd.SysVPasswd("passwd: User %s does not exist.")
	}
}
