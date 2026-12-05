package solaris11

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addMetabase installs Metabase under SMF on Oracle JDK 11, the last Java
// release built for SPARC, and adds its account, process, and service.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(52 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      121,
		GID:      121,
		GECOS:    "Metabase BI",
		Shell:    "/usr/bin/false",
		Dir:      "/opt/metabase",
		Java:     "/usr/jdk/instances/jdk-11.0.20/bin/java",
		JavaVersion: "java version \"11.0.20\" 2023-07-18 LTS\n" +
			"Java(TM) SE Runtime Environment 18.9 (build 11.0.20+9-LTS-256)\n" +
			"Java HotSpot(TM) 64-Bit Server VM 18.9 (build 11.0.20+9-LTS-256, mixed mode)",
		ConfigFile: "/etc/opt/metabase/metabase.env",
		LogFile:    "/var/opt/metabase/metabase.log",
		PID:        817,
		Init:       metabase.SMF,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -71))

	passwd, _ := readBaseNode(nodes, "/etc/passwd") //nolint:errcheck // Seed just wrote it
	group, _ := readBaseNode(nodes, "/etc/group")   //nolint:errcheck // Seed just wrote it
	e.Users = parsePasswd(filterColonLines(passwd), parseGroupNames(filterColonLines(group)))
	e.Processes = append(e.Processes, Process{
		PID: e.mb.PID, PPID: 1, UID: e.mb.UID, User: e.mb.User, TTY: "?", State: "S", Zone: "global",
		Start: e.mb.Started, CPUTime: 3*time.Hour + 17*time.Minute, VSZKB: 3_262_464, RSSKB: 1_180_672,
		Cmd: "java", Args: e.mb.Cmdline(),
	})
	e.Services = append(e.Services, Service{State: "online", Since: e.mb.Started, FMRI: "svc:/application/metabase:default"})
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }

// transferConfig configures wget and curl, which reach Metabase on this host.
func (e *Env) transferConfig() TransferConfig {
	return TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
		WgetUA:     wgetUserAgent,
		CurlUA:     curlUserAgent,
	}
}
