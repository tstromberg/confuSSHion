package metabase

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Magic headers for the large binary files, which are synthesized on read
// rather than held in memory.
var (
	magicH2  = []byte("H:2,block:2,blockSize:1000,chunk:1b4,created:18e2f1c7a40,format:2,version:1b4,fletcher:6c1d0b12\n")
	magicJKS = []byte{0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01}
)

// Seed adds the service account, install tree, configuration, log, and
// service-manager files to a persona's base nodes. It runs before the persona
// parses its user database, so the account is visible to every user lookup.
// installed is when Metabase was set up, some time before the JVM started.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	if !a.windows() {
		webapp.AddAccount(nodes, webapp.Account{
			Name: a.User, Group: a.Group, GECOS: a.GECOS, Home: a.Dir, Shell: a.Shell, UID: a.UID, GID: a.GID,
		}, installed)
	}
	owner, group := a.User, a.Group
	s := webapp.Files{Nodes: nodes, Owner: "root", Group: webapp.RootGroup(nodes), MTime: installed}
	switch {
	case a.windows():
		s.Owner, s.Group = "Administrator", "Administrators"
	case a.vms():
		s.Owner, s.Group = "SYSTEM", "SYSTEM"
	default:
	}
	launcher := webapp.MagicELF
	if len(a.JavaMagic) > 0 {
		launcher = a.JavaMagic
	} else if a.windows() {
		launcher = webapp.MagicPE
	}
	if _, ok := nodes[webapp.VFSPath(a.Java)]; !ok {
		s.Synthetic(webapp.VFSPath(a.Java), s.Owner, s.Group, 0o755, launcher, 12_808)
	}
	if _, ok := nodes[a.JavaLink]; a.JavaLink != "" && !ok {
		s.Link(a.JavaLink, a.Java)
	}
	s.Dir(webapp.VFSPath(a.Dir), owner, group, 0o755)
	s.Dir(webapp.VFSPath(a.join("plugins")), owner, group, 0o755)
	s.Synthetic(webapp.VFSPath(a.Jar()), owner, group, 0o644, webapp.MagicJar, 291_843_617)
	if a.servesHTTPS() {
		s.Synthetic(webapp.VFSPath(a.join("keystore.jks")), owner, group, 0o600, magicJKS, 2_718)
	}
	s.MTime = a.Started.Add(-3 * time.Minute)
	s.Synthetic(webapp.VFSPath(a.join("metabase.db.mv.db")), owner, group, 0o600, magicH2, 7_340_032)
	s.File(webapp.VFSPath(a.ConfigFile), s.Owner, group, 0o640, a.config())
	s.MTime = a.Started.Add(42 * time.Second)
	s.File(webapp.VFSPath(a.LogFile), owner, group, 0o644, a.startupLog())
	s.MTime = installed
	a.seedService(&s)
	a.seedProc(&s)
}

// seedProc populates /proc/<PID> on Linux personas so both shell inspections
// and /api/geojson?url=file:///proc/self/environ see Metabase's JVM process.
func (a *App) seedProc(s *webapp.Files) {
	if a.windows() || a.vms() || a.PID <= 0 {
		return
	}
	if !s.Exists("/proc/1") && !s.Exists("/proc/version") {
		return
	}
	u, g := a.User, a.Group
	dir := "/proc/" + strconv.Itoa(a.PID)
	vars := []string{
		"USER=" + u,
		"LOGNAME=" + u,
		"HOME=" + a.Dir,
		"PWD=" + a.Dir,
		"SHELL=" + a.Shell,
		"LANG=en_US.UTF-8",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	for line := range strings.SplitSeq(a.config(), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "=") {
			vars = append(vars, line)
		}
	}
	s.MTime = a.Started
	s.Dir(dir, u, g, 0o555)
	s.File(dir+"/environ", u, g, 0o400, strings.Join(vars, "\x00")+"\x00")
	s.File(dir+"/cmdline", u, g, 0o444, strings.Join(strings.Fields(a.Cmdline()), "\x00")+"\x00")
	s.File(dir+"/comm", u, g, 0o444, "java\n")
	ids := func(n int) string { v := strconv.Itoa(n); return v + "\t" + v + "\t" + v + "\t" + v }
	s.File(dir+"/status", u, g, 0o444, fmt.Sprintf("Name:\tjava\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t1\nTracerPid:\t0\nUid:\t%s\nGid:\t%s\nThreads:\t42\n",
		a.PID, a.PID, ids(a.UID), ids(a.GID)))
	s.Link(dir+"/cwd", a.Dir)
	s.Link(dir+"/exe", a.Java)
}

// config returns the environment file the service reads. On OpenVMS it is
// a DCL procedure defining logical names, which Java reads as environment
// variables.
func (a *App) config() string {
	nl := "\n"
	if a.windows() || a.vms() {
		nl = "\r\n"
	}
	lines := []string{
		"# Metabase " + Version + " -- managed by ops, see runbook BI-114",
		"MB_JETTY_HOST=" + cmp.Or(a.JettyHost, "0.0.0.0"),
		"MB_JETTY_PORT=" + strconv.Itoa(a.HTTPPort),
	}
	if !a.servesHTTPS() {
		lines = append(lines, "MB_JETTY_SSL=false")
	} else {
		lines = append(lines, "MB_JETTY_SSL=true",
			"MB_JETTY_SSL_PORT="+strconv.Itoa(HTTPSPort),
			"MB_JETTY_SSL_KEYSTORE="+a.join("keystore.jks"),
			"MB_JETTY_SSL_KEYSTORE_PASSWORD=changeit")
	}
	lines = append(lines,
		"MB_DB_TYPE=h2",
		"MB_DB_FILE="+a.join("metabase.db"),
		"MB_PLUGINS_DIR="+a.join("plugins"),
		"MB_SITE_URL="+a.siteURL(),
		"MB_ANON_TRACKING_ENABLED=false",
		"MB_CHECK_FOR_UPDATES=false",
		"JAVA_OPTS=-Xms512m -Xmx2g",
	)
	if a.vms() {
		for i, l := range lines {
			if c, ok := strings.CutPrefix(l, "# "); ok {
				lines[i] = "$! " + c
				continue
			}
			k, v, _ := strings.Cut(l, "=")
			lines[i] = "$ DEFINE/JOB/NOLOG " + k + ` "` + v + `"`
		}
		lines = append(lines, "$ EXIT")
	}
	return strings.Join(lines, nl) + nl
}

// startupLog returns the log written while the JVM started.
func (a *App) startupLog() string {
	t := a.Started
	var b strings.Builder
	line := func(offset time.Duration, logger, msg string) {
		fmt.Fprintf(&b, "%s INFO %s :: %s\n", t.Add(offset).UTC().Format("2006-01-02 15:04:05,000"), logger, msg)
	}
	line(0, "metabase.util", "Maximum memory available to JVM: 2.0 GB")
	line(2*time.Second, "util.encryption", "Saved credentials encryption is DISABLED for this Metabase instance. 🔓")
	line(5*time.Second, "metabase.core", "\nMetabase "+releaseLabel+"\n\n"+
		"Metabase Enterprise Edition extensions are NOT PRESENT.")
	line(5*time.Second, "metabase.core", "Starting Metabase in STANDALONE mode")
	line(5*time.Second, "metabase.server", fmt.Sprintf("Launching Embedded Jetty Webserver on 0.0.0.0:%d", a.HTTPPort))
	line(6*time.Second, "metabase.core", "Starting Metabase version "+releaseLabel+" ...")
	line(6*time.Second, "metabase.core", "System info:\n {\"file.encoding\" \"UTF-8\",\n"+
		" \"java.runtime.name\" \"OpenJDK Runtime Environment\",\n \"user.name\" \""+a.User+"\"}\n")
	line(9*time.Second, "metabase.plugins", "Loading plugins in "+a.join("plugins")+"...")
	line(14*time.Second, "db.setup", "Verifying h2 Database Connection ...")
	line(15*time.Second, "db.setup", "Successfully verified H2 application database connection. ✅")
	line(15*time.Second, "db.setup", "Running Database Migrations...")
	line(17*time.Second, "db.setup", "Database Migrations Current ... ✅")
	line(21*time.Second, "metabase.task", "Initializing task SyncDatabases 📆")
	line(24*time.Second, "metabase.core", "Metabase Initialization COMPLETE")
	return b.String()
}

// seedService writes the files that make the service manager start the JVM.
func (a *App) seedService(files *webapp.Files) {
	exec, args := a.Java, strings.TrimPrefix(a.Cmdline(), a.Java+" ")
	switch {
	case a.windows():
		args = strings.Replace(args, a.Jar(), `"`+a.Jar()+`"`, 1)
	case a.vms():
		exec, args = "java", `-Xms512m -Xmx2g "-Dfile.encoding=UTF-8" -jar `+a.Jar()
	default:
	}
	var launchEnv map[string]string
	if a.Init == webapp.DarwinLaunchAgent {
		launchEnv = make(map[string]string)
		for line := range strings.SplitSeq(a.config(), "\n") {
			if key, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(key, "#") {
				launchEnv[key] = value
			}
		}
	}
	webapp.Service{
		Name: "metabase", Description: "Metabase BI server", User: a.User, Group: a.Group, Dir: a.Dir,
		Exec: exec, Args: args, EnvFile: a.ConfigFile, LogFile: a.LogFile, Match: "metabase.jar",
		Privileged: a.servesHTTPS(), Init: a.Init, Env: launchEnv,
	}.Write(files)
}
