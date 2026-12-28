package webapp

import (
	"html"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// AppDaemons returns the processes represented by an application or a shared listener.
func AppDaemons(app App) []Daemon {
	switch a := app.(type) {
	case interface{ Daemons() []Daemon }:
		return a.Daemons()
	case interface{ Daemon() Daemon }:
		return []Daemon{a.Daemon()}
	default:
		return nil
	}
}

// ServiceCommandEnvironment reads the matching daemon's initial environment
// and working directory from the persona image under the service identity.
func ServiceCommandEnvironment(host Host, base *vfs.Base, family string, user env.User) (map[string]string, string) {
	if family == "" || base == nil {
		return nil, ""
	}
	pid := 0
	for _, site := range host.WebSites() {
		for _, daemon := range AppDaemons(site.App) {
			if daemon.PID <= 1 || daemon.User != user.Name || daemonApp(&daemon) != family {
				continue
			}
			if pid != 0 && pid != daemon.PID {
				return nil, "" // Multiple services match; the originating process is ambiguous.
			}
			pid = daemon.PID
		}
	}
	if pid == 0 {
		return nil, ""
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user.Name, Group: user.Group}
	proc := "/proc/" + strconv.Itoa(pid)
	node, err := fsys.Lstat(proc + "/environ")
	if err != nil || !node.Mode.IsRegular() || node.Owner != user.Name {
		return nil, ""
	}
	data, err := fsys.ReadFileLimit(proc+"/environ", MaxReadBytes+1)
	if err != nil || len(data) > MaxReadBytes {
		return nil, ""
	}
	environ := make(map[string]string)
	for entry := range strings.SplitSeq(string(data), "\x00") {
		if key, value, ok := strings.Cut(entry, "="); ok && key != "" {
			environ[key] = value
		}
	}
	if len(environ) == 0 {
		return nil, ""
	}
	dir, _ := fsys.Real(proc + "/cwd")
	return environ, dir
}

// Init names the service manager that starts a daemon on a persona.
type Init int

// Service managers.
const (
	Systemd           Init = iota
	FreeBSDRC              // /usr/local/etc/rc.d script run through daemon(8)
	OpenBSDRC              // /etc/rc.d script enabled in pkg_scripts
	SMF                    // Solaris service manifest and method
	AIXInittab             // /etc/rc.d/init.d script started from /etc/inittab
	HaikuLaunch            // launch_daemon job
	WindowsService         // WinSW wrapper
	OpenVMSStartup         // detached process started from SYSTARTUP_VMS.COM
	NetBSDRC               // /etc/rc.d script enabled in rc.conf
	DarwinLaunchAgent      // per-user macOS launchd property list
)

// Service describes how an init system starts a daemon.
type Service struct {
	Env         map[string]string // launchd environment (does not source an env file)
	Name        string            // service name, such as kestra
	Description string
	User        string
	Group       string
	Dir         string // working directory
	Exec        string // program
	Args        string // its arguments
	EnvFile     string // optional KEY=VALUE file (a DCL procedure on OpenVMS)
	LogFile     string
	Match       string // text identifying the process in ps, such as metabase.jar
	Privileged  bool   // binds ports below 1024
	Init        Init
}

func (s Service) cmdline() string { return strings.TrimSpace(s.Exec + " " + s.Args) }

// redirect sends a backgrounded command's output to LogFile, or discards it.
func (s Service) redirect() string {
	if s.LogFile == "" {
		return " >/dev/null 2>&1"
	}
	return " >> " + s.LogFile + " 2>&1"
}

// Write adds the service's init files: the unit, rc script, manifest, or
// startup procedure, and whatever enables it at boot.
func (s Service) Write(f *Files) {
	switch s.Init {
	case Systemd:
		s.writeSystemd(f)
	case FreeBSDRC, NetBSDRC:
		s.writeRCSubr(f)
	case OpenBSDRC:
		s.writeOpenBSD(f)
	case SMF:
		s.writeSMF(f)
	case AIXInittab:
		s.writeAIX(f)
	case HaikuLaunch:
		envSetup := ""
		if s.EnvFile != "" {
			envSetup = "\tenv " + s.EnvFile + "\n"
		}
		f.File("/boot/home/config/settings/launch/"+s.Name, s.User, s.Group, 0o644,
			"job "+s.Name+" {\n\tlaunch "+s.cmdline()+"\n"+envSetup+"\tlegacy\n}\n")
	case WindowsService:
		s.writeWinSW(f)
	case OpenVMSStartup:
		s.writeVMS(f)
	case DarwinLaunchAgent:
		s.writeLaunchAgent(f)
	default:
	}
}

func (s Service) writeLaunchAgent(f *Files) {
	const plistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
`
	field := func(key, value string) string {
		return "<key>" + key + "</key><string>" + html.EscapeString(value) + "</string>\n"
	}
	label := "local." + s.Name
	var b strings.Builder
	b.WriteString(plistHeader + "<plist version=\"1.0\"><dict>\n" + field("Label", label) +
		field("WorkingDirectory", s.Dir) + field("StandardOutPath", s.LogFile) + field("StandardErrorPath", s.LogFile) +
		"<key>RunAtLoad</key><true/>\n<key>ProgramArguments</key><array>\n")
	for _, arg := range append([]string{s.Exec}, strings.Fields(s.Args)...) {
		b.WriteString("<string>" + html.EscapeString(arg) + "</string>\n")
	}
	b.WriteString("</array>\n")
	if len(s.Env) > 0 {
		b.WriteString("<key>EnvironmentVariables</key><dict>\n")
		for _, key := range slices.Sorted(maps.Keys(s.Env)) {
			b.WriteString(field(html.EscapeString(key), s.Env[key]))
		}
		b.WriteString("</dict>\n")
	}
	b.WriteString("</dict></plist>\n")
	f.File("/Users/"+s.User+"/Library/LaunchAgents/"+label+".plist", s.User, s.Group, 0o644, b.String())
}

func (s Service) writeSystemd(f *Files) {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=" + s.Description + "\nAfter=network.target\n\n[Service]\nType=simple\n")
	b.WriteString("User=" + s.User + "\nGroup=" + s.Group + "\nWorkingDirectory=" + s.Dir + "\n")
	if s.EnvFile != "" {
		b.WriteString("EnvironmentFile=" + s.EnvFile + "\n")
	}
	b.WriteString("ExecStart=" + s.cmdline() + "\n")
	if s.LogFile != "" {
		b.WriteString("StandardOutput=append:" + s.LogFile + "\nStandardError=append:" + s.LogFile + "\n")
	}
	b.WriteString("SyslogIdentifier=" + s.Name + "\nSuccessExitStatus=143\nTimeoutStopSec=120\nRestart=always\nRestartSec=5\n")
	if s.Privileged {
		b.WriteString("AmbientCapabilities=CAP_NET_BIND_SERVICE\n")
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	unit := "/etc/systemd/system/" + s.Name + ".service"
	f.File(unit, "root", f.Group, 0o644, b.String())
	f.Link("/etc/systemd/system/multi-user.target.wants/"+s.Name+".service", unit)
}

// writeRCSubr writes an rc.subr script starting the daemon through
// daemon(8) on FreeBSD, or in the background on NetBSD.
func (s Service) writeRCSubr(f *Files) {
	rcName := strings.ReplaceAll(s.Name, "-", "_")
	envSetup := ""
	if s.EnvFile != "" {
		envSetup = "set -a; . " + s.EnvFile + "; set +a; "
	}
	logOpt := ""
	if s.LogFile != "" {
		logOpt = " -o " + s.LogFile
	}
	script, group := "/usr/local/etc/rc.d/"+s.Name, "wheel"
	body := "pidfile=/var/run/" + s.Name + ".pid\nprocname=" + s.Exec + "\ncommand=/usr/sbin/daemon\n" +
		"command_args=\"-f -p ${pidfile}" + logOpt + " /bin/sh -c '" + envSetup + "cd " + s.Dir + " && exec " + s.cmdline() + "'\"\n"
	if s.Init == NetBSDRC {
		script = "/etc/rc.d/" + s.Name
		body = "command=" + s.Exec + "\ncommand_args=\"" + s.Args + s.redirect() + " &\"\n" +
			s.Name + "_user=" + s.User + "\n"
	}
	f.File(script, "root", group, 0o555, "#!/bin/sh\n#\n# PROVIDE: "+rcName+"\n# REQUIRE: LOGIN\n# KEYWORD: shutdown\n\n"+
		". /etc/rc.subr\n\nname="+rcName+"\nrcvar="+rcName+"\nload_rc_config $name\n\n"+
		": ${"+rcName+"_enable:=NO}\n: ${"+rcName+"_user:="+s.User+"}\n\n"+body+"\nrun_rc_command \"$1\"\n")
	if s.Init == NetBSDRC {
		f.Append("/etc/rc.conf", rcName+"=YES\n")
		return
	}
	f.Append("/etc/rc.conf", rcName+"_enable=\"YES\"\n")
	if s.Privileged {
		f.Append("/etc/sysctl.conf", "# let "+s.Name+" bind ports below 1024 without root\nnet.inet.ip.portrange.reservedhigh=0\n")
	}
}

func (s Service) writeOpenBSD(f *Files) {
	pre := ""
	if s.EnvFile != "" {
		pre = "rc_pre() {\n\tset -a; . " + s.EnvFile + "; set +a\n}\n\n"
	}
	f.File("/etc/rc.d/"+s.Name, "root", "wheel", 0o555, "#!/bin/ksh\n\ndaemon=\""+s.Exec+"\"\n"+
		"daemon_flags=\""+s.Args+"\"\ndaemon_user="+s.User+"\ndaemon_logger=daemon.info\n\n. /etc/rc.d/rc.subr\n\n"+
		"pexp=\".*"+s.Match+".*\"\nrc_bg=YES\nrc_reload=NO\n\n"+pre+"rc_cmd $1\n")
	f.addPkgScript(s.Name)
}

// addPkgScript enables name in rc.conf.local's pkg_scripts list.
func (f *Files) addPkgScript(name string) {
	const conf = "/etc/rc.conf.local"
	n, ok := f.Nodes[conf]
	if !ok {
		f.File(conf, "root", "wheel", 0o644, "pkg_scripts="+name+"\n")
		return
	}
	lines := strings.Split(env.ReadNodeText(n), "\n")
	for i, l := range lines {
		if v, ok := strings.CutPrefix(l, "pkg_scripts="); ok {
			if !strings.Contains(" "+v+" ", " "+name+" ") {
				lines[i] = strings.TrimSpace("pkg_scripts=" + v + " " + name)
				Replace(f.Nodes, conf, strings.Join(lines, "\n"), f.MTime)
			}
			return
		}
	}
	f.Append(conf, "pkg_scripts="+name+"\n")
}

func (s Service) writeSMF(f *Files) {
	privs := "basic"
	if s.Privileged {
		privs = "basic,net_privaddr"
	}
	f.File("/lib/svc/manifest/site/"+s.Name+".xml", "root", "sys", 0o444, `<?xml version="1.0"?>
<!DOCTYPE service_bundle SYSTEM "/usr/share/lib/xml/dtd/service_bundle.dtd.1">
<service_bundle type="manifest" name="site:`+s.Name+`">
  <service name="application/`+s.Name+`" type="service" version="1">
    <create_default_instance enabled="true"/>
    <single_instance/>
    <dependency name="network" grouping="require_all" restart_on="error" type="service">
      <service_fmri value="svc:/milestone/network:default"/>
    </dependency>
    <method_context working_directory="`+s.Dir+`">
      <method_credential user="`+s.User+`" group="`+s.Group+`" privileges="`+privs+`"/>
    </method_context>
    <exec_method type="method" name="start" exec="/lib/svc/method/`+s.Name+`" timeout_seconds="120"/>
    <exec_method type="method" name="stop" exec=":kill" timeout_seconds="60"/>
    <template>
      <common_name><loctext xml:lang="C">`+s.Description+`</loctext></common_name>
    </template>
  </service>
</service_bundle>
`)
	envSetup := ""
	if s.EnvFile != "" {
		envSetup = "set -a\n. " + s.EnvFile + "\nset +a\n\n"
	}
	f.File("/lib/svc/method/"+s.Name, "root", "bin", 0o555, "#!/sbin/sh\n. /lib/svc/share/smf_include.sh\n\n"+envSetup+
		s.cmdline()+s.redirect()+" &\nexit $SMF_EXIT_OK\n")
}

func (s Service) writeAIX(f *Files) {
	envSetup := ""
	if s.EnvFile != "" {
		envSetup = "\tset -a; . " + s.EnvFile + "; set +a\n"
	}
	script := "/etc/rc.d/init.d/" + s.Name
	f.File(script, "root", "system", 0o755, "#!/usr/bin/ksh\n# "+s.Description+"\n\ncase \"$1\" in\n"+
		"start)\n"+envSetup+"\tcd "+s.Dir+" && nohup "+s.cmdline()+s.redirect()+" &\n\t;;\n"+
		"stop)\n\tkill $(ps -eo pid,args | awk '/"+s.Match+"/ && !/awk/ {print $1}')\n\t;;\n"+
		"*)\n\techo \"Usage: $0 {start|stop}\"\n\texit 1\n\t;;\nesac\n")
	f.Link("/etc/rc.d/rc2.d/S99"+s.Name, script)
	id := s.Name
	if len(id) > 14 {
		id = id[:14] // inittab identifiers are at most 14 characters
	}
	f.Append("/etc/inittab", id+":2:once:"+script+" start >/dev/console 2>&1\n")
}

func (s Service) writeWinSW(f *Files) {
	dir := strings.TrimRight(s.Dir, `\`)
	f.File(VFSPath(dir+`\`+s.Name+"-service.xml"), f.Owner, f.Group, 0o644,
		"<service>\r\n  <id>"+s.Name+"</id>\r\n  <name>"+s.Description+"</name>\r\n"+
			"  <description>"+s.Description+"</description>\r\n  <executable>"+s.Exec+"</executable>\r\n"+
			"  <arguments>"+s.Args+"</arguments>\r\n  <workingdirectory>"+s.Dir+"</workingdirectory>\r\n"+
			"  <log mode=\"roll\"/>\r\n  <startmode>Automatic</startmode>\r\n</service>\r\n")
	f.Synthetic(VFSPath(dir+`\`+s.Name+"-service.exe"), f.Owner, f.Group, 0o755, MagicPE, 667_136)
}

func (s Service) writeVMS(f *Files) {
	name := strings.ToUpper(s.Name)
	run := strings.ToUpper(strings.TrimRight(s.Dir, "/") + "/" + name + "_RUN.COM")
	envSetup := ""
	if s.EnvFile != "" {
		envSetup = "$ @" + s.EnvFile + "\r\n"
	}
	f.File(run, s.User, s.Group, 0o750, "$! Run by "+name+"$STARTUP.COM in a detached process\r\n"+
		"$ SET NOON\r\n$ SET PROCESS/PARSE_STYLE=EXTENDED\r\n"+envSetup+"$ SET DEFAULT "+s.Dir+"\r\n$ "+s.cmdline()+"\r\n$ EXIT\r\n")
	log := s.LogFile
	if log == "" {
		log = "NLA0:"
	}
	privs := "NETMBX,TMPMBX"
	if s.Privileged {
		privs += ",SYSPRV"
	}
	f.File("/SYS$SYSROOT/SYSMGR/"+name+"$STARTUP.COM", f.Owner, f.Group, 0o750, "$! Start "+s.Description+"\r\n"+
		"$ RUN/DETACHED/PROCESS_NAME=\""+name+"\"/UIC=["+strings.ToUpper(s.User)+"]/PRIVILEGES=("+privs+") -\r\n"+
		"      /INPUT="+run+"/OUTPUT="+log+"/ERROR="+log+" -\r\n"+
		"      /WORKING_SET=65536/MAXIMUM_WORKING_SET=262144/PAGE_FILE=4000000 SYS$SYSTEM:LOGINOUT.EXE\r\n$ EXIT\r\n")
	f.InsertBefore("/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.COM", "$ EXIT", "$ @SYS$MANAGER:"+name+"$STARTUP.COM\r\n")
}

// VFSPath maps a Windows path such as C:\metabase to its VFS path,
// /C/metabase. Other paths are returned as is.
func VFSPath(p string) string {
	if len(p) >= 2 && p[1] == ':' {
		return "/" + p[:1] + strings.ReplaceAll(p[2:], `\`, "/")
	}
	return p
}
