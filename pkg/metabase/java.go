package metabase

import (
	"path"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// JavaCommand returns the persona's java launcher, which reports the
// installed runtime and refuses to start a second Metabase on its ports.
func (a *App) JavaCommand() shell.Command {
	return webapp.JavaCommand(a.JavaVersion, runJar)
}

func runJar(p *shell.Proc, jar string, args []string) int {
	if path.Base(p.Abs(jar)) != "metabase.jar" && path.Base(p.Abs(jar)) != "METABASE.JAR" {
		return 0
	}
	if len(args) > 0 && args[0] == "version" {
		p.Printf("Metabase %s (1bb88f5 release-x.46.x)\n", Version)
		return 0
	}
	p.Errorf("ERROR metabase.server :: Failed to start embedded Jetty webserver")
	return webapp.AddressInUse(p, HTTPPort)
}
