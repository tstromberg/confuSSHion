package ubuntuamd64

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase as a systemd service on the distribution's
// OpenJDK 11 and adds its account and unit.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(41 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      995,
		GID:      995,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-11-openjdk-amd64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 11.0.25+9-post-Ubuntu-1ubuntu124.04)\n" +
			"OpenJDK 64-Bit Server VM (build 11.0.25+9-post-Ubuntu-1ubuntu124.04, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1098,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -96))
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
	})
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
