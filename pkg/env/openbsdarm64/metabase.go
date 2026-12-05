package openbsdarm64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase under rc.d on the jdk-17 package. OpenBSD
// reserves ports below 1024 for root, so the JVM runs as root to serve 80
// and 443 directly.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(39 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "root",
		Group:    "wheel",
		Dir:      "/var/metabase",
		Java:     "/usr/local/jdk-17/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 17.0.13+11-1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.13+11-1, mixed mode)",
		ConfigFile: "/etc/metabase.env",
		LogFile:    "/var/log/metabase.log",
		PID:        437,
		Init:       metabase.OpenBSDRC,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -77))
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
