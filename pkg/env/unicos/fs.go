package unicos

import (
	"fmt"
	"hash/fnv"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// installed is when UNICOS 10.0.0.5 was installed on the J90, replacing
// 10.0.0.3; the system files carry this date unless edited since.
var installed = time.Date(1999, 8, 14, 15, 20, 0, 0, time.UTC)

// sshBuilt is when dk built and installed OpenSSH 3.4p1 into /usr/local.
var sshBuilt = time.Date(2002, 7, 30, 13, 12, 0, 0, time.UTC)

// seedSystem builds the UNICOS file system: directories, devices, the
// kernel, system configuration, and a program file for every command.
func (e *Env) seedSystem(nodes map[string]*vfs.Node) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "sys", MTime: installed}
	nodes["/"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: installed, Size: 4096}
	for _, d := range []string{
		"/bin", "/etc", "/etc/config", "/dev", "/dev/dsk", "/dev/pty", "/dev/tape", "/lib", "/usr", "/usr/bin",
		"/usr/ucb", "/usr/lib", "/usr/lib/acct", "/usr/lib/nqs", "/usr/lib/dm", "/usr/lib/tp", "/usr/lib/msg",
		"/usr/lib/sam", "/usr/lib/uucp", "/usr/include", "/usr/include/sys", "/usr/adm", "/usr/adm/acct",
		"/usr/adm/acct/day", "/usr/adm/acct/nite", "/usr/adm/acct/sum", "/usr/adm/sa", "/usr/adm/sl",
		"/usr/spool", "/usr/spool/cron", "/usr/spool/cron/crontabs", "/usr/spool/lp", "/usr/spool/nqs",
		"/usr/spool/nqs/private", "/usr/spool/nqs/private/root", "/usr/spool/nqs/private/root/chkt",
		"/usr/spool/dm", "/usr/spool/msg", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc",
		"/usr/local/lib", "/usr/local/man", "/usr/src", "/opt", "/opt/ctl", "/opt/ctl/bin", "/opt/ctl/cf90",
		"/opt/ctl/cf90/3.3.0.2", "/opt/ctl/craylibs", "/opt/ctl/craylibs/craylibs", "/opt/ctl/scc", "/opt/ctl/scc/6.3.0.2",
		"/home", "/core", "/mnt",
	} {
		f.Dir(d, "root", "sys", 0o755)
	}
	for _, d := range []string{"/tmp", "/usr/tmp"} {
		f.Dir(d, "root", "sys", fs.ModeSticky|0o777)
	}
	f.Dir("/usr/mail", "root", "mail", 0o775)
	f.Dir("/usr/spool/uucppublic", "uucp", "uucp", 0o777)
	f.Dir(nqsSpool, "root", "root", 0o700)
	f.Dir(nqsDeleted, "root", "root", 0o700)
	f.Dir("/dmf", "root", "sys", 0o755)
	nodes["/proc"] = &vfs.Node{Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root", MTime: e.BootTime, Size: 4096}

	// The kernel, and the one it replaced, kept for falling back.
	f.Synthetic("/unicos", "root", "sys", 0o644, crayExecHeader(4718592), 4718592)
	f.MTime = time.Date(1998, 11, 2, 18, 4, 0, 0, time.UTC)
	f.Synthetic("/unicos.10.0.0.3", "root", "sys", 0o644, crayExecHeader(4653056), 4653056)
	f.MTime = installed

	e.seedDevices(nodes)
	e.seedEtc(&f)
	f.MTime = installed

	// A program file for every command, as Cray a.out executables.
	for p := range e.Commands() {
		if _, ok := nodes[p]; ok {
			continue
		}
		mode := fs.FileMode(0o755)
		switch p {
		case "/bin/su", "/bin/passwd", "/usr/bin/qsub", "/usr/bin/qdel", "/usr/bin/qstat", "/usr/bin/qmgr",
			"/usr/bin/dmget", "/usr/bin/dmput", "/bin/udbsee", "/usr/bin/ja", "/usr/bin/jstat":
			mode = fs.ModeSetuid | 0o755
		default:
		}
		size := realisticSize(p, 40960, 491520)
		owner, group := "bin", "bin"
		if strings.HasPrefix(p, "/usr/local/") || strings.HasPrefix(p, "/opt/") {
			owner, group = "root", "sys"
		}
		f.MTime = installed
		if strings.HasPrefix(p, "/usr/local/") && strings.Contains(p, "ssh") || strings.HasPrefix(p, "/usr/local/bin/scp") {
			f.MTime = sshBuilt
		}
		f.Synthetic(p, owner, group, mode, crayExecHeader(size), size)
	}
	f.MTime = installed
	for link, target := range map[string]string{
		"/usr/bin/cc":    "/opt/ctl/bin/cc",
		"/usr/bin/f90":   "/opt/ctl/bin/f90",
		"/usr/bin/CC":    "/opt/ctl/bin/CC",
		"/usr/bin/cft77": "/opt/ctl/bin/cft77",
		"/usr/bin/sh":    "/bin/sh",
		"/usr/bin/ksh":   "/bin/ksh",
		"/usr/bin/csh":   "/bin/csh",
	} {
		f.Link(link, target)
	}
	f.Dir("/opt/ctl/cf90/3.3.0.2/bin", "root", "sys", 0o755)
	f.Link("/opt/ctl/cf90/3.3.0.2/bin/f90", "/opt/ctl/bin/f90")
	f.Synthetic("/opt/ctl/craylibs/craylibs/libsci.a", "root", "sys", 0o644, []byte("!<arch>\n"), 9_437_184)
	f.Synthetic("/opt/ctl/craylibs/craylibs/libf.a", "root", "sys", 0o644, []byte("!<arch>\n"), 3_145_728)
	f.MTime = sshBuilt
	f.Synthetic("/usr/local/libexec/sftp-server", "root", "sys", 0o755, crayExecHeader(118784), 118784)
	f.MTime = installed
	f.Synthetic("/usr/local/lib/libnetcdf.a", "root", "sys", 0o644, []byte("!<arch>\n"), 1_048_576)

	// /proc holds one entry per process, named by zero-padded PID: every
	// process ps shows but the visitor's own session.
	procs := e.systemProcs()
	for i := range procs {
		pr := &procs[i]
		mtime := e.BootTime
		for j := range requests {
			if r := &requests[j]; r.jid == pr.jid {
				mtime = e.ago(r.started)
			}
		}
		if pr.cmd == "httpd" {
			mtime = e.web.started
		}
		nodes[fmt.Sprintf("/proc/%05d", pr.pid)] = &vfs.Node{
			Mode: 0o600, Owner: pr.user, Group: groupOf(pr.user), MTime: mtime, Size: int64(pr.sz) * 4096,
		}
	}
	e.seedMan(&f)
}

func groupOf(user string) string {
	a, ok := lookupAccount(user)
	if !ok {
		return "other"
	}
	return groupName(a.gid)
}

func (e *Env) seedDevices(nodes map[string]*vfs.Node) {
	dev := func(p string, mode fs.FileMode, major, minor int) {
		nodes[p] = &vfs.Node{Mode: mode, Owner: "root", Group: "sys", MTime: e.BootTime, Major: major, Minor: minor}
	}
	chr := fs.ModeDevice | fs.ModeCharDevice
	dev("/dev/null", chr|0o666, 4, 2)
	dev("/dev/zero", chr|0o666, 4, 3)
	dev("/dev/mem", chr|0o640, 4, 0)
	dev("/dev/kmem", chr|0o640, 4, 1)
	dev("/dev/console", chr|0o622, 0, 0)
	dev("/dev/tty", chr|0o666, 2, 0)
	dev("/dev/syscon", chr|0o622, 0, 0)
	for i := range 8 {
		dev(fmt.Sprintf("/dev/ttyp%03d", i), chr|0o620, 5, i)
		dev(fmt.Sprintf("/dev/pty/%03d", i), chr|0o666, 6, i)
	}
	for i, d := range []string{"root", "usr", "tmp", "home", "usr_tmp", "src", "opt", "dmf", "core", "bkroot", "bkusr", "swap"} {
		dev("/dev/dsk/"+d, fs.ModeDevice|0o600, 34, i)
	}
	for i := range 4 {
		dev(fmt.Sprintf("/dev/tape/tp%d", i), chr|0o660, 40, i)
	}
}

func (e *Env) seedEtc(f *webapp.Files) {
	host, fq := e.Config.Hostname, e.fqdn()
	f.File("/etc/passwd", "root", "sys", 0o644, passwdFile())
	f.File("/etc/group", "root", "sys", 0o644, groupFile())
	f.Synthetic("/etc/udb", "root", "sys", 0o600, []byte("UDB\x00\x00\x00\x00\x06"), 98304)
	f.Synthetic("/etc/udb.public", "root", "sys", 0o644, []byte("UDB\x00\x00\x00\x00\x06"), 65536)
	f.File("/etc/motd", "root", "sys", 0o644, e.MOTD)
	f.File("/etc/hosts", "root", "sys", 0o644, fmt.Sprintf(
		"#\n# Internet host table\n#\n127.0.0.1\tlocalhost loopback\n%s\t%s %s cray j90\n"+
			"%s\tgw-atmos\n10.62.8.20\toper1\t\t# operator console X terminal\n"+
			"10.62.8.31\tkoala\t\t# dkowalsk Indigo2\n10.62.8.44\tbanff\t\t# mrivera O2\n"+
			"10.62.8.57\tjasper\t\t# hpark Octane\n10.62.8.90\tnimbus\t\t# Lindqvist (old Indy)\n"+
			"10.62.8.5\tstratus\t\t# NFS server, /export/data\n10.10.0.3\t%s-sws\t# SWS (SPARCstation 5)\n"+
			"10.10.0.10\t%s-ios0\n10.10.0.11\t%s-ios1\n",
		e.Config.IPv4, fq, host, e.Config.Gateway, host, host, host))
	f.File("/etc/resolv.conf", "root", "sys", 0o644, "domain "+e.Config.Domain+"\nnameserver 10.62.8.5\nnameserver "+e.Config.Gateway+"\n")
	f.File("/etc/hosts.equiv", "root", "sys", 0o644, host+"-sws\nkoala\nstratus\n")
	f.File("/etc/inetd.conf", "root", "sys", 0o644, inetdConf)
	f.File("/etc/services", "root", "sys", 0o644, servicesFile)
	f.File("/etc/profile", "root", "sys", 0o644, etcProfile)
	f.File("/etc/cshrc", "root", "sys", 0o644, etcCshrc)
	f.File("/etc/inittab", "root", "sys", 0o644, inittab)
	f.File("/etc/fstab", "root", "sys", 0o644, fstab)
	f.File("/etc/syslog.conf", "root", "sys", 0o644,
		"*.err;kern.debug;auth.notice\t/dev/console\n*.info;mail.none\t\t/usr/adm/syslog\n"+
			"auth.info\t\t\t/usr/adm/authlog\nmail.debug\t\t\t/usr/spool/mqueue/syslog\n")
	f.File("/etc/rc", "root", "sys", 0o744, etcRc)
	f.File("/etc/config/daemons", "root", "sys", 0o644, configDaemons)
	f.File("/etc/config/interfaces", "root", "sys", 0o644,
		"#\n# Network interface configuration (see initif(8))\n#\n# name family address destination parameters\n"+
			"lo0   -   inet   localhost   -\nen0   -   inet   "+host+"   -   netmask 0xffffff00\n")
	f.File("/etc/config/rcoptions", "root", "sys", 0o644, rcoptions)
	f.File("/etc/config/nqs_config", "root", "sys", 0o644, nqsConfig(host))
	f.File("/etc/shells", "root", "sys", 0o644, "/bin/sh\n/bin/ksh\n/bin/csh\n")
	f.File("/etc/networks", "root", "sys", 0o644, "#\n# Internet networks\n#\nloopback\t127\natmos-net\t"+e.subnet()+"\n")
	f.File("/etc/acid", "root", "sys", 0o644, "root:0\noper:20\nsysprog:100\nclimate:110\ncfd:120\n")
	f.File("/etc/magic", "root", "sys", 0o644, etcMagic)
	f.File("/etc/bcheckrc", "root", "sys", 0o744, bcheckrc)
	f.File("/etc/brc", "root", "sys", 0o744, brc)
	f.File("/etc/rc.pre", "root", "sys", 0o744, "#!/bin/sh\n# Local pre-startup hook\nexit 0\n")
	f.File("/etc/rc.post", "root", "sys", 0o744, "#!/bin/sh\n# Local post-startup hook\nexit 0\n")
	f.File("/etc/newsys", "root", "sys", 0o744, "#!/bin/sh\n# Rotate syslog and restart syslogd\nexec /etc/syslogd \"$@\"\n")
	f.Dir("/etc/udb_2", "root", "sys", 0o700)
	f.Synthetic("/etc/udb_2/udb.index", "root", "sys", 0o600, []byte("UDB\x00\x00\x00\x00\x06"), 8192)
	f.Synthetic("/etc/udb_2/udb.pubva", "root", "sys", 0o600, []byte("UDB\x00\x00\x00\x00\x06"), 65536)
	f.Synthetic("/etc/udb_2/udb.priva", "root", "sys", 0o600, []byte("UDB\x00\x00\x00\x00\x06"), 32768)
	// Binary records the kernel and init keep current.
	f.MTime = e.BootTime
	f.Synthetic("/etc/mnttab", "root", "sys", 0o644, []byte("/dev/dsk/root\x00"), int64(len(mounts))*96)
	f.Synthetic("/etc/utmp", "root", "sys", 0o644, []byte("system boot\x00"), 3*108)
	f.MTime = e.clock
	f.Synthetic("/etc/wtmp", "root", "adm", 0o644, []byte("~\x00\x00\x00"), int64(len(wtmp)*2+4)*108)
	f.MTime = installed

	f.MTime = time.Date(2002, 7, 30, 13, 12, 0, 0, time.UTC)
	f.File("/usr/local/etc/sshd_config", "root", "sys", 0o644, sshdConfig)
	f.File("/usr/local/etc/ssh_host_rsa_key.pub", "root", "sys", 0o644,
		"ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAIEAt2wV9Qk3mE4h0cR1dXn6pL8sZ5yJ0uV7bN2aQ4fG1iK3oP9rT6wE8xC5vB7nM0lS2dF4gH6"+
			"jK8zX1cV3bN5mQ7wE9rT2yU4iO6pA8sD0fG2hJ4kL6zX8cV0bN2mQ4= root@"+host+"\n")
	f.Synthetic("/usr/local/etc/ssh_host_rsa_key", "root", "sys", 0o600, []byte("-----BEGIN RSA PRIVATE KEY-----\n"), 887)
	f.File("/usr/local/etc/ssh_config", "root", "sys", 0o644, "Host *\n    ForwardX11 no\n    Protocol 2,1\n")
}

// realisticSize returns a size for program p, stable across restarts.
func realisticSize(p string, minSz, maxSz int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return (minSz + int64(h.Sum32())%(maxSz-minSz)) &^ 7
}

const inetdConf = `#
# Internet server configuration database
#
ftp	stream	tcp	nowait	root	/etc/ftpd	ftpd -l
telnet	stream	tcp	nowait	root	/etc/telnetd	telnetd
shell	stream	tcp	nowait	root	/etc/rshd	rshd
login	stream	tcp	nowait	root	/etc/rlogind	rlogind
exec	stream	tcp	nowait	root	/etc/rexecd	rexecd
finger	stream	tcp	nowait	nobody	/etc/fingerd	fingerd
#tftp	dgram	udp	wait	nobody	/etc/tftpd	tftpd
#talk	dgram	udp	wait	root	/etc/talkd	talkd
`

const servicesFile = `#
# Network services, Internet style
#
ftp		21/tcp
ssh		22/tcp				# local addition, 7/2002
telnet		23/tcp
smtp		25/tcp		mail
finger		79/tcp
http		80/tcp		www
sunrpc		111/tcp
sunrpc		111/udp
ntp		123/udp
exec		512/tcp
login		513/tcp
shell		514/tcp		cmd
syslog		514/udp
printer		515/tcp		spooler
nqs		607/tcp				# Network Queuing System
nfs		2049/udp
`

const etcProfile = `#	@(#)profile	UNICOS 10.0
trap "" 1 2 3
umask 022
TZ=CST6CDT
export TZ
case "$0" in
-sh | -ksh | -rsh)
	cat /etc/motd
	if [ -s "$MAIL" ]
	then
		echo "you have mail"
	fi
	;;
esac
PATH=/bin:/usr/bin:/usr/ucb:/opt/ctl/bin:/usr/local/bin:.
TARGET=cray-j90
export PATH TARGET
trap 1 2 3
`

const etcCshrc = `#	@(#)cshrc	UNICOS 10.0
umask 022
setenv TZ CST6CDT
setenv TARGET cray-j90
set path=(/bin /usr/bin /usr/ucb /opt/ctl/bin /usr/local/bin .)
if ($?prompt) then
	set history=100
	set prompt="` + "`hostname`" + `% "
endif
`

// inittab is Cray's, as the J90 administration guide (SG-2416 10.0, 3.4)
// prints it: the system comes up single-user, and the operator takes it to
// init state 2 once the IOS and file systems check out.
const inittab = `is:S:initdefault:
tz::timezone:TZ=CST6CDT
sd::sysinit:/etc/setdate 1>/dev/console 2>&1 #setdate from iop
bl::bootwait:/etc/bcheckrc </dev/console >/dev/console 2>&1 #bootlog
bc::bootwait:/etc/brc </dev/console >/dev/console 2>&1 #bootrun command
rc:2:wait:/etc/rc </dev/console 1>/dev/console 2>&1 #run com norm not just 2
pf::powerfail:/etc/powerfail 1>/dev/console 2>&1 #powerfail routines
fe:2:generic:#no command to execute
co::respawn:/etc/getty console console
lt::ldsynctm:300
`

const bcheckrc = `#!/bin/sh
#	@(#)bcheckrc	UNICOS 10.0
# Run by init at boot: check the root file system before anything else.
PATH=/bin:/etc
export PATH
/etc/fsck -y /dev/dsk/root
`

const brc = `#!/bin/sh
#	@(#)brc	UNICOS 10.0
# Run by init at boot: clear the records a crash leaves behind.
rm -f /etc/mnttab
> /etc/utmp
`

const etcMagic = `#	@(#)magic	UNICOS 10.0
#
#	file(1) magic numbers
#
0	string		!<arch>		archive
0	string		#!		commands text
0	short		070707		cpio archive
257	string		ustar		tar archive
0	short		0x1f9d		compressed data
`

const fstab = `/dev/dsk/root      /           NC1FS   CRI_RC=NO,rw    1  1
/dev/dsk/usr       /usr        NC1FS   CRI_RC=NO,rw    1  2
/dev/dsk/tmp       /tmp        NC1FS   CRI_RC=NO,rw    1  2
/dev/dsk/home      /home       NC1FS   rw              1  2
/dev/dsk/usr_tmp   /usr/tmp    NC1FS   rw              1  2
/dev/dsk/src       /usr/src    NC1FS   rw              1  3
/dev/dsk/opt       /opt        NC1FS   rw              1  3
/dev/dsk/dmf       /dmf        NC1FS   rw,dmf          1  3
/proc              /proc       PROC    rw              0  0
`

const etcRc = `#!/bin/sh
#	@(#)rc	UNICOS 10.0
# Run commands executed when the system changes to multiuser mode.
PATH=/bin:/usr/bin:/etc:/usr/lib
export PATH
. /etc/config/rcoptions
set ` + "`who -r`" + `
if [ "$7" = "2" ]
then
	echo "Multiuser startup ` + "`date`" + `" >> $RC_LOG
	/etc/rc.pre
	/etc/mount -a
	/etc/initif
	/etc/sdaemon -s TCP
	[ "$RC_NFS" = YES ] && /etc/sdaemon -s NFS
	/etc/sdaemon -s SYS1
	/etc/sdaemon -s SYS2
	/usr/local/sbin/sshd
	/usr/local/apache/bin/apachectl start
	/etc/rc.post
fi
`

const configDaemons = `# Configuration file for daemons (and other commands) started by /etc/rc
# and other startup scripts (through /etc/sdaemon).
#
# File format is:
#
# group tag           start kill           pathname                 arguments
#
SYS1    errdemon      YES   /etc/errstop        /etc/errdemon
SYS1    share         NO    *                   /etc/shrdaemon
SYS1    cron          YES   *                   /etc/cron
SYS1    msgdaemon     YES   /etc/msgdstop       /usr/lib/msg/msgdaemon
SYS1    fsdaemon      NO    *                   /etc/fsdaemon
TCP     gated         NO    /etc/gated.pid      /etc/gated          /usr/spool/gated.log
TCP     named         NO    *                   /etc/named          /etc/named.boot
TCP     inetd         YES   *                   /etc/inetd          /etc/inetd.conf
TCP     talkd         NO    *                   /etc/talkd
TCP     sendmail      YES   *                   /usr/lib/sendmail   -bd -q30m
TCP     printer       YES   -                   /bin/rm -f /dev/printer
                                                                    /usr/spool/lpd.lock
TCP     printer       YES   /usr/spool/lpd.lock /usr/lib/lpd        -l
TCP     snmpd         NO    snmpd               /etc/snmpd
TCP     portmap       YES   *                   /etc/portmap        -i
TCP     ntpd          YES   *                   /etc/ntpd           -r4
NFS     nfsd          YES   *                   /etc/nfsd           4
NFS     -             YES   -                   /etc/exportfs       -av
NFS     mountd        YES   *                   /etc/mountd
NFS     biod          YES   *                   /etc/biod           4
SYS2    syslogd       YES   *                   /etc/newsys         -s
SYS2    tpdaemon      YES   /etc/tpdstop        /usr/lib/tp/tpdaemon -cr
SYS2    dmdaemon      YES   /usr/lib/dm/dmdstop /usr/lib/dm/dmdaemon
SYS2    NQS           YES   /usr/bin/qstop      /usr/bin/qstart      -i
                                                /etc/config/nqs_config -c
                                                /usr/tmp/nqs.log
SYS2    samdaemon     YES   *                   /usr/lib/sam/samdaemon
`

const rcoptions = `# /etc/config/rcoptions -- options read by /etc/rc
RC_LOG=/etc/rc.log
RC_NFS=YES
RC_YP=NO
RC_TCP=YES
RC_SDS=NO
RC_DMF=YES
RC_NQS=YES
RC_ACCT=YES
`

func nqsConfig(host string) string {
	return `# NQS configuration, loaded by qstart -i.  dk 9/2002
set debug 0
set log_file /usr/spool/nqs/log
set default batch_request queue short
set default batch_request priority 20
set global batch_limit 6
set global user_limit 2
add managers root:m dkowalsk:m oper:o
create batch_queue express priority=60 run_limit=2
set per_request cpu_limit = (10:00) express
set per_request memory_limit = (8Mw) express
create batch_queue short priority=40 run_limit=4
set per_request cpu_limit = (1:00:00) short
set per_request memory_limit = (16Mw) short
create batch_queue medium priority=30 run_limit=3 user_limit=1
set per_request cpu_limit = (4:00:00) medium
set per_request memory_limit = (32Mw) medium
create batch_queue long priority=20 run_limit=2 user_limit=1
set per_request cpu_limit = (120:00:00) long
set per_request memory_limit = (64Mw) long
create batch_queue weekend priority=10 run_limit=1
set per_request cpu_limit = (60:00:00) weekend
set per_request memory_limit = (100Mw) weekend
set accounting on
# ` + host + ` is the only NQS host; the SGI desktops submit with cqsub
`
}

const sshdConfig = `# sshd_config for OpenSSH 3.4p1 on UNICOS.  dk 7/2002
Port 22
Protocol 2,1
HostKey /usr/local/etc/ssh_host_rsa_key
ServerKeyBits 768
LoginGraceTime 600
KeyRegenerationInterval 3600
PermitRootLogin yes
StrictModes yes
RSAAuthentication yes
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
RhostsAuthentication no
IgnoreRhosts yes
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding yes
PrintMotd yes
SyslogFacility AUTH
UsePrivilegeSeparation no
Subsystem sftp /usr/local/libexec/sftp-server
`
