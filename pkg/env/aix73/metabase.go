package aix73

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase on IBM Semeru Runtime 11, started from
// /etc/inittab. AIX reserves ports below 1024 for root, so the JVM runs as
// root to serve 80 and 443 directly.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(73 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "root",
		Group:    "system",
		Dir:      "/opt/metabase",
		Java:     "/usr/java11_64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.24\" 2024-07-16\n" +
			"IBM Semeru Runtime Open Edition 11.0.24.0 (build 11.0.24+8)\n" +
			"Eclipse OpenJ9 VM 11.0.24.0 (build openj9-0.46.0, JRE 11 AIX ppc64-64-Bit Compressed References " +
			"20240716_1048 (JIT enabled, AOT enabled)\n" +
			"OpenJ9   - 1a6f6128a\nOMR      - 840a9adba\nJCL      - 0f0b2bd4c49 based on jdk-11.0.24+8)",
		ConfigFile: "/etc/metabase.env",
		LogFile:    "/var/adm/metabase.log",
		PID:        3866722,
		Init:       metabase.AIXInittab,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -140))
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
