package debianriscv

import (
	"cmp"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase as a systemd service on Eclipse Temurin 17,
// which publishes riscv64 builds, and adds its account, process, and unit.
// It runs after the persona's processes and units are built.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(47 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      111,
		GID:      116,
		GECOS:    "Metabase BI,,,",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/temurin-17-jdk-riscv64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        497,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -58))
	e.Processes = append(e.Processes, Process{
		PID: e.mb.PID, PPID: 1, UID: e.mb.UID, User: e.mb.User, TTY: "?", Stat: "Ssl", Start: e.mb.Started,
		VSZKB: 4_118_336, RSSKB: 1_066_412, CPUTime: 5*time.Hour + 2*time.Minute, Cmd: "java", Args: e.mb.Cmdline(),
	})
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units, Unit{
		Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
		Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
	})
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }
