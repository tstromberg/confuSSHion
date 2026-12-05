package metabase

import (
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Magic headers for the large binary files, which are synthesized on read
// rather than held in memory.
var (
	magicJar = []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x08, 0x08, 0x08, 0x00}
	magicH2  = []byte("H:2,block:2,blockSize:1000,chunk:1b4,created:18e2f1c7a40,format:2,version:1b4,fletcher:6c1d0b12\n")
	magicJKS = []byte{0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01}
	magicELF = []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}
	magicPE  = []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
)

// Seed adds the service account, install tree, configuration, log, and
// service-manager files to a persona's base nodes. It runs before the persona
// parses its user database, so the account is visible to every user lookup.
// installed is when Metabase was set up, some time before the JVM started.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	if !a.windows() {
		a.seedAccount(nodes, installed)
	}
	owner, group := a.User, a.Group
	s := seeder{nodes: nodes, owner: "root", group: rootGroup(nodes), mtime: installed}
	switch {
	case a.windows():
		s.owner, s.group = "Administrator", "Administrators"
	case a.vms():
		s.owner, s.group = "SYSTEM", "SYSTEM"
	default:
	}
	launcher := magicELF
	if a.windows() {
		launcher = magicPE
	}
	if _, ok := nodes[a.vfs(a.Java)]; !ok {
		s.synthetic(a.vfs(a.Java), s.owner, s.group, 0o755, launcher, 12_808)
	}
	if _, ok := nodes[a.JavaLink]; a.JavaLink != "" && !ok {
		s.link(a.JavaLink, a.Java)
	}
	s.dir(a.vfs(a.Dir), owner, group, 0o755)
	s.dir(a.vfs(a.join("plugins")), owner, group, 0o755)
	s.synthetic(a.vfs(a.Jar()), owner, group, 0o644, magicJar, 291_843_617)
	s.synthetic(a.vfs(a.join("keystore.jks")), owner, group, 0o600, magicJKS, 2_718)
	s.mtime = a.Started.Add(-3 * time.Minute)
	s.synthetic(a.vfs(a.join("metabase.db.mv.db")), owner, group, 0o600, magicH2, 7_340_032)
	s.file(a.vfs(a.ConfigFile), s.owner, group, 0o640, a.config())
	s.mtime = a.Started.Add(42 * time.Second)
	s.file(a.vfs(a.LogFile), owner, group, 0o644, a.startupLog())
	s.mtime = installed
	a.seedService(&s)
}

// seedAccount merges the service account into /etc/passwd and /etc/group,
// copying the password-field style of the persona's root entries, and into
// the shadow database it keeps (/etc/shadow, BSD /etc/master.passwd, or AIX
// /etc/security/passwd).
func (a *App) seedAccount(nodes map[string]*vfs.Node, mtime time.Time) {
	passwd, ok := nodes["/etc/passwd"]
	if !ok || !passwd.Mode.IsRegular() || a.User == "root" {
		return
	}
	text := env.ReadNodeText(passwd)
	entry := fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", a.User, secondField(text, "x"), a.UID, a.GID, a.GECOS, a.Dir, a.Shell)
	merged := env.MergeColonEntries(text, "", []string{entry})
	replace(nodes, "/etc/passwd", merged, mtime)
	if g, ok := nodes["/etc/group"]; ok {
		text := env.ReadNodeText(g)
		replace(nodes, "/etc/group", env.MergeColonEntries(text, "", []string{
			fmt.Sprintf("%s:%s:%d:", a.Group, secondField(text, "x"), a.GID),
		}), mtime)
	}
	if sh, ok := nodes["/etc/shadow"]; ok {
		replace(nodes, "/etc/shadow", env.EnsureShadowSync(env.ReadNodeText(sh), merged, nil, "*"), mtime)
	}
	if mp, ok := nodes["/etc/master.passwd"]; ok {
		replace(nodes, "/etc/master.passwd", env.EnsureMasterPasswdSync(env.ReadNodeText(mp), merged, nil), mtime)
	}
	if sp, ok := nodes["/etc/security/passwd"]; ok {
		if text := env.ReadNodeText(sp); !strings.Contains("\n"+text, "\n"+a.User+":\n") {
			replace(nodes, "/etc/security/passwd", strings.TrimRight(text, "\n")+"\n\n"+a.User+":\n\tpassword = *\n", mtime)
		}
	}
}

// secondField returns the password field of the first entry in a
// colon-separated database, or dflt if there is none.
func secondField(db, dflt string) string {
	line, _, _ := strings.Cut(db, "\n")
	if f := strings.Split(line, ":"); len(f) >= 3 {
		return f[1]
	}
	return dflt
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
		"MB_JETTY_HOST=0.0.0.0",
		"MB_JETTY_PORT=" + strconv.Itoa(HTTPPort),
		"MB_JETTY_SSL=true",
		"MB_JETTY_SSL_PORT=" + strconv.Itoa(HTTPSPort),
		"MB_JETTY_SSL_KEYSTORE=" + a.join("keystore.jks"),
		"MB_JETTY_SSL_KEYSTORE_PASSWORD=changeit",
		"MB_DB_TYPE=h2",
		"MB_DB_FILE=" + a.join("metabase.db"),
		"MB_PLUGINS_DIR=" + a.join("plugins"),
		"MB_SITE_URL=http://" + a.Hostname,
		"MB_ANON_TRACKING_ENABLED=false",
		"MB_CHECK_FOR_UPDATES=false",
		"JAVA_OPTS=-Xms512m -Xmx2g",
	}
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
	line(5*time.Second, "metabase.core", "\nMetabase "+Version+" (1bb88f5 release-x.46.x) \n\nCopyright © 2023 Metabase, Inc. \n\n"+
		"Metabase Enterprise Edition extensions are NOT PRESENT.")
	line(5*time.Second, "metabase.core", "Starting Metabase in STANDALONE mode")
	line(5*time.Second, "metabase.server", fmt.Sprintf("Launching Embedded Jetty Webserver with config:\n"+
		" {:port %d, :host \"0.0.0.0\", :ssl-port %d, :keystore %q}\n", HTTPPort, HTTPSPort, a.join("keystore.jks")))
	line(6*time.Second, "metabase.core", "Starting Metabase version "+Version+" (1bb88f5 release-x.46.x) ...")
	line(6*time.Second, "metabase.core", "System info:\n {\"file.encoding\" \"UTF-8\",\n"+
		" \"java.runtime.name\" \"OpenJDK Runtime Environment\",\n \"user.name\" \""+a.User+"\"}\n")
	line(9*time.Second, "metabase.plugins", "Loading plugins in "+a.join("plugins")+"...")
	line(14*time.Second, "db.setup", "Verifying h2 Database Connection ...")
	line(15*time.Second, "db.setup", "Successfully verified H2 2.1.214 (2022-06-13) application database connection. ✅")
	line(15*time.Second, "db.setup", "Running Database Migrations...")
	line(17*time.Second, "db.setup", "Database Migrations Current ... ✅")
	line(21*time.Second, "metabase.task", "Initializing task SyncDatabases 📆")
	line(24*time.Second, "metabase.core", "Metabase Initialization COMPLETE")
	return b.String()
}

// seedService writes the files that make the service manager start the JVM.
func (a *App) seedService(files *seeder) {
	switch a.Init {
	case Systemd:
		unit := "[Unit]\nDescription=Metabase server\nAfter=syslog.target network.target\n\n" +
			"[Service]\nWorkingDirectory=" + a.Dir + "\nExecStart=" + a.Cmdline() + "\n" +
			"EnvironmentFile=" + a.ConfigFile + "\nUser=" + a.User + "\nType=simple\n" +
			"StandardOutput=append:" + a.LogFile + "\nStandardError=append:" + a.LogFile + "\n" +
			"SyslogIdentifier=metabase\nSuccessExitStatus=143\nTimeoutStopSec=120\nRestart=always\n" +
			"AmbientCapabilities=CAP_NET_BIND_SERVICE\n\n[Install]\nWantedBy=multi-user.target\n"
		files.file("/etc/systemd/system/metabase.service", "root", files.group, 0o644, unit)
		files.link("/etc/systemd/system/multi-user.target.wants/metabase.service", "/etc/systemd/system/metabase.service")
	case FreeBSDRC:
		files.file("/usr/local/etc/rc.d/metabase", "root", "wheel", 0o555, "#!/bin/sh\n\n"+
			"# PROVIDE: metabase\n# REQUIRE: LOGIN\n# KEYWORD: shutdown\n\n"+
			". /etc/rc.subr\n\nname=metabase\nrcvar=metabase_enable\nload_rc_config $name\n\n"+
			": ${metabase_enable:=NO}\n: ${metabase_user:="+a.User+"}\n\n"+
			"pidfile=/var/run/metabase/metabase.pid\nprocname="+a.Java+"\ncommand=/usr/sbin/daemon\n"+
			"command_args=\"-f -p ${pidfile} -o "+a.LogFile+" /bin/sh -c '. "+a.ConfigFile+
			"; export $(grep -v ^# "+a.ConfigFile+" | cut -d= -f1); exec "+a.Cmdline()+"'\"\n\n"+
			"run_rc_command \"$1\"\n")
		files.appendFile("/etc/rc.conf", "metabase_enable=\"YES\"\n")
		files.appendFile("/etc/sysctl.conf", "# let the metabase JVM bind :80/:443 without root\nnet.inet.ip.portrange.reservedhigh=0\n")
	case OpenBSDRC:
		files.file("/etc/rc.d/metabase", "root", "wheel", 0o555, "#!/bin/ksh\n\ndaemon=\""+a.Java+"\"\n"+
			"daemon_flags=\"-Xms512m -Xmx2g -Dfile.encoding=UTF-8 -Dlog4j2.formatMsgNoLookups=true -jar "+a.Jar()+"\"\n"+
			"daemon_user="+a.User+"\ndaemon_logger=daemon.info\n\n. /etc/rc.d/rc.subr\n\n"+
			"pexp=\"${daemon} .*metabase.jar.*\"\nrc_bg=YES\nrc_reload=NO\n\n"+
			"rc_pre() {\n\tset -a; . "+a.ConfigFile+"; set +a\n}\n\nrc_cmd $1\n")
		files.appendFile("/etc/rc.conf.local", "pkg_scripts=metabase\n")
	case SMF:
		files.file("/lib/svc/manifest/site/metabase.xml", "root", "sys", 0o444, `<?xml version="1.0"?>
<!DOCTYPE service_bundle SYSTEM "/usr/share/lib/xml/dtd/service_bundle.dtd.1">
<service_bundle type="manifest" name="site:metabase">
  <service name="application/metabase" type="service" version="1">
    <create_default_instance enabled="true"/>
    <single_instance/>
    <dependency name="network" grouping="require_all" restart_on="error" type="service">
      <service_fmri value="svc:/milestone/network:default"/>
    </dependency>
    <method_context working_directory="`+a.Dir+`">
      <method_credential user="`+a.User+`" group="`+a.Group+`" privileges="basic,net_privaddr"/>
    </method_context>
    <exec_method type="method" name="start" exec="/lib/svc/method/metabase" timeout_seconds="120"/>
    <exec_method type="method" name="stop" exec=":kill" timeout_seconds="60"/>
    <template>
      <common_name><loctext xml:lang="C">Metabase BI server</loctext></common_name>
    </template>
  </service>
</service_bundle>
`)
		files.file("/lib/svc/method/metabase", "root", "bin", 0o555, "#!/sbin/sh\n. /lib/svc/share/smf_include.sh\n\nset -a\n. "+
			a.ConfigFile+"\nset +a\n\n"+a.Cmdline()+" >> "+a.LogFile+" 2>&1 &\nexit $SMF_EXIT_OK\n")
	case AIXInittab:
		files.file("/etc/rc.d/init.d/metabase", "root", "system", 0o755, "#!/usr/bin/ksh\n# Metabase BI server\n\ncase \"$1\" in\n"+
			"start)\n\tset -a; . "+a.ConfigFile+"; set +a\n\tcd "+a.Dir+" && nohup "+a.Cmdline()+" >> "+a.LogFile+" 2>&1 &\n\t;;\n"+
			"stop)\n\tkill $(ps -eo pid,args | awk '/metabase.jar/ && !/awk/ {print $1}')\n\t;;\n"+
			"*)\n\techo \"Usage: $0 {start|stop}\"\n\texit 1\n\t;;\nesac\n")
		files.link("/etc/rc.d/rc2.d/S99metabase", "/etc/rc.d/init.d/metabase")
		files.appendFile("/etc/inittab", "metabase:2:once:/etc/rc.d/init.d/metabase start >/dev/console 2>&1\n")
	case HaikuLaunch:
		files.file("/boot/home/config/settings/launch/metabase", a.User, a.Group, 0o644, "job metabase {\n\tlaunch "+a.Cmdline()+"\n\tenv "+
			a.ConfigFile+"\n\tlegacy\n}\n")
	case WindowsService:
		files.file(a.vfs(a.join("metabase-service.xml")), files.owner, files.group, 0o644,
			"<service>\r\n  <id>metabase</id>\r\n  <name>Metabase</name>\r\n"+
				"  <description>Metabase BI server</description>\r\n  <executable>"+a.Java+"</executable>\r\n"+
				"  <arguments>-Xms512m -Xmx2g -Dfile.encoding=UTF-8 -jar \""+a.Jar()+"\"</arguments>\r\n"+
				"  <env name=\"MB_JETTY_PORT\" value=\"80\"/>\r\n  <env name=\"MB_JETTY_SSL\" value=\"true\"/>\r\n"+
				"  <env name=\"MB_JETTY_SSL_PORT\" value=\"443\"/>\r\n  <log mode=\"roll\"/>\r\n  <startmode>Automatic</startmode>\r\n</service>\r\n")
		files.synthetic(a.vfs(a.join("metabase-service.exe")), files.owner, files.group, 0o755, magicPE, 667_136)
	case OpenVMSStartup:
		run := a.join("METABASE_RUN.COM")
		files.file(run, a.User, a.Group, 0o750, "$! Run by METABASE$STARTUP.COM in a detached process\r\n"+
			"$ SET NOON\r\n$ SET PROCESS/PARSE_STYLE=EXTENDED\r\n$ @"+a.ConfigFile+"\r\n"+
			"$ SET DEFAULT "+a.Dir+"\r\n$ java -Xms512m -Xmx2g \"-Dfile.encoding=UTF-8\" -jar "+a.Jar()+"\r\n$ EXIT\r\n")
		files.file("/SYS$SYSROOT/SYSMGR/METABASE$STARTUP.COM", files.owner, files.group, 0o750,
			"$! Start the Metabase BI server; needs SYSPRV to bind ports 80 and 443\r\n"+
				"$ RUN/DETACHED/PROCESS_NAME=\"METABASE\"/UIC=["+a.User+"]/PRIVILEGES=(NETMBX,TMPMBX,SYSPRV) -\r\n"+
				"      /INPUT="+run+"/OUTPUT="+a.LogFile+"/ERROR="+a.LogFile+" -\r\n"+
				"      /WORKING_SET=65536/MAXIMUM_WORKING_SET=262144/PAGE_FILE=4000000 SYS$SYSTEM:LOGINOUT.EXE\r\n$ EXIT\r\n")
		const startup = "/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.COM"
		if n, ok := files.nodes[startup]; ok {
			text := env.ReadNodeText(n)
			line := "$ @SYS$MANAGER:METABASE$STARTUP.COM\r\n"
			if i := strings.LastIndex(text, "$ EXIT"); i >= 0 && !strings.Contains(text, line) {
				replace(files.nodes, startup, text[:i]+line+text[i:], files.mtime)
			}
		}
	default:
	}
}

// vfs maps a persona path to its VFS path: C:\metabase becomes /C/metabase.
func (a *App) vfs(p string) string {
	if a.windows() && len(p) >= 2 && p[1] == ':' {
		return "/" + p[:1] + strings.ReplaceAll(p[2:], `\`, "/")
	}
	return p
}

func rootGroup(nodes map[string]*vfs.Node) string {
	if n, ok := nodes["/etc"]; ok && n.Group != "" {
		return n.Group
	}
	return "root"
}

func replace(nodes map[string]*vfs.Node, p, content string, mtime time.Time) {
	n := *nodes[p]
	n.Data, n.Size, n.Source, n.MTime = []byte(content), int64(len(content)), nil, mtime
	nodes[p] = &n
}

// seeder adds nodes, creating missing parent directories owned by owner.
type seeder struct {
	nodes        map[string]*vfs.Node
	mtime        time.Time
	owner, group string
}

func (s *seeder) parents(p string) bool {
	var missing []string
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		n, ok := s.nodes[d]
		if ok {
			if !n.Mode.IsDir() {
				return false // under a symlink or file: leave the persona's layout alone
			}
			break
		}
		missing = append(missing, d)
	}
	for _, d := range missing {
		s.nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: s.owner, Group: s.group, MTime: s.mtime, Size: 512}
	}
	return true
}

func (s *seeder) dir(p, owner, group string, mode fs.FileMode) {
	if p == "" || !s.parents(p) {
		return
	}
	s.nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: s.mtime, Size: 512}
}

func (s *seeder) file(p, owner, group string, mode fs.FileMode, content string) {
	if p == "" || !s.parents(p) {
		return
	}
	s.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: s.mtime, Data: []byte(content), Size: int64(len(content))}
}

func (s *seeder) appendFile(p, content string) {
	n, ok := s.nodes[p]
	if !ok {
		s.file(p, "root", s.group, 0o644, content)
		return
	}
	text := env.ReadNodeText(n)
	if strings.Contains(text, content) {
		return
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	replace(s.nodes, p, text+content, s.mtime)
}

func (s *seeder) link(p, target string) {
	if !s.parents(p) {
		return
	}
	s.nodes[p] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: s.group, MTime: s.mtime, Target: target, Size: int64(len(target))}
}

func (s *seeder) synthetic(p, owner, group string, mode fs.FileMode, header []byte, size int64) {
	if !s.parents(p) {
		return
	}
	s.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: s.mtime, Source: padded(header), Size: size}
}

// padded reads as header followed by zero bytes, so large files cost no
// memory.
type padded []byte

func (h padded) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	n := 0
	if off < int64(len(h)) {
		n = copy(p, h[off:])
	}
	clear(p[n:])
	return len(p), nil
}
