package freebsdamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase under rc.d on the openjdk17 package. The
// metabase account binds ports 80 and 443 because sysctl.conf lowers
// net.inet.ip.portrange.reservedhigh.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(44 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      877,
		GID:      877,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/usr/local/metabase",
		Java:     "/usr/local/openjdk17/bin/java",
		JavaLink: "/usr/local/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 17.0.13+11-1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.13+11-1, mixed mode, sharing)",
		ConfigFile: "/usr/local/etc/metabase.conf",
		LogFile:    "/var/log/metabase.log",
		PID:        921,
		Init:       metabase.FreeBSDRC,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -83))
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
