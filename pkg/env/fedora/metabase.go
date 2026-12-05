package fedora

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase as a systemd service on Eclipse Temurin 17
// from the Adoptium repository and adds its account and unit.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(38 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      985,
		GID:      985,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/temurin-17-jdk/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: "/etc/sysconfig/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1047,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -64))
	e.Units = append(e.Units, debianriscv.Unit{
		Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
	})
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
