package haiku

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase on the HaikuPorts openjdk17 package as a
// user launch job. Haiku is single-user, so the JVM runs as "user".
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(29 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "user",
		Group:    "root",
		Dir:      "/boot/home/metabase",
		Java:     "/boot/system/lib/openjdk17/bin/java",
		JavaLink: "/boot/system/bin/java",
		JavaVersion: "openjdk version \"17.0.12\" 2024-07-16\n" +
			"OpenJDK Runtime Environment (build 17.0.12+7-haiku)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.12+7-haiku, mixed mode)",
		ConfigFile: "/boot/home/config/settings/metabase.env",
		LogFile:    "/boot/home/metabase/metabase.log",
		PID:        347,
		Init:       metabase.HaikuLaunch,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -36))
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
