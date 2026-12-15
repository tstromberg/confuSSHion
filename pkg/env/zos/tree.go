package zos

import (
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// programHeader begins every native executable: a z/OS program object, as
// the binder stores one in a z/OS UNIX file.
var programHeader = []byte("\x03\x00\x00\x00IEWPLMH \x00\x00\x00\x01")

// tree adds nodes to the base map, stamping each with its owner and time.
type tree struct {
	nodes map[string]*vfs.Node
	mtime time.Time
}

func (t *tree) dir(p, owner, group string, mode fs.FileMode) {
	if n, ok := t.nodes[p]; ok && n.Mode.IsDir() {
		n.Owner, n.Group = owner, group
		return
	}
	t.nodes[p] = &vfs.Node{Mode: fs.ModeDir | mode, Owner: owner, Group: group, MTime: t.mtime, Size: 8192}
}

func (t *tree) file(p, owner, group string, mode fs.FileMode, body string) {
	t.fileAt(p, owner, group, mode, t.mtime, body)
}

func (t *tree) fileAt(p, owner, group string, mode fs.FileMode, at time.Time, body string) {
	t.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: at, Data: []byte(body), Size: int64(len(body))}
}

func (t *tree) link(p, target string) {
	t.nodes[p] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "OMVSKERN", Group: "SYS1", MTime: t.mtime,
		Target: target, Size: int64(len(target)),
	}
}

func (t *tree) exec(p string, minSz, maxSz int64) {
	if _, ok := t.nodes[p]; ok {
		return
	}
	sz := realisticSize(p, minSz, maxSz)
	t.nodes[p] = &vfs.Node{
		Mode: 0o755, Owner: "OMVSKERN", Group: "SYS1", MTime: t.mtime,
		Source: paddedReader{head: programHeader, size: sz}, Size: sz,
	}
}

// Commands of the z/OS shell and utilities in /bin.
var binCommands = []string{
	"sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "chmod", "chown", "chgrp", "ln", "echo", "pwd",
	"ps", "kill", "df", "du", "find", "grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort",
	"uniq", "cut", "tr", "tee", "xargs", "env", "printenv", "date", "sleep", "touch", "uname", "id",
	"hostname", "who", "tty", "stty", "test", "expr", "basename", "dirname", "file", "strings", "od", "pax",
	"tar", "diff", "cmp", "more", "nohup", "crontab", "logname", "chtag", "iconv", "tso", "tsocmd", "submit",
	"onetstat", "netstat", "oping", "ping", "su", "passwd", "true", "false", "printf", "dd", "cksum", "man",
	"ssh", "scp", "sftp", "ssh-keygen", "extattr", "obrowse", "oedit", "whoami", "uptime", "ipcs", "sysvar",
	"locale", "getconf", "logger", "vi", "view",
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	installed := time.Date(2024, 3, 17, 7, 40, 0, 0, time.UTC)
	t := &tree{nodes: nodes, mtime: installed}
	for _, d := range []string{
		"/", "/bin", "/usr", "/usr/sbin", "/usr/lib", "/usr/lpp", "/usr/man", "/usr/mail", "/lib", "/opt", "/samples",
		"/etc", "/etc/ssh", "/var", "/var/log", "/var/hod", "/dev", "/u", "/global", "/usr/lpp/IBM",
		"/usr/local",
	} {
		t.dir(d, "OMVSKERN", "SYS1", 0o755)
	}
	t.dir("/tmp", "OMVSKERN", "SYS1", 0o1777)
	t.dir("/var/tmp", "OMVSKERN", "SYS1", 0o1777)
	t.dir("/usr/mail", "OMVSKERN", "SYS1", 0o1777)

	for _, name := range binCommands {
		t.exec("/bin/"+name, 24576, 393216)
	}
	for _, name := range []string{"sshd", "otelnetd", "cron", "syslogd", "inetd", "zfsadm", "mount", "unmount", "chmount"} {
		t.exec("/usr/sbin/"+name, 32768, 524288)
	}
	// Character special files, with the z/OS UNIX device numbers: the
	// pseudoterminal pairs, the controlling terminal, and the null family.
	char := func(p, group string, mode fs.FileMode, major, minor int) {
		t.nodes[p] = &vfs.Node{
			Mode: fs.ModeDevice | fs.ModeCharDevice | mode, Owner: "OMVSKERN", Group: group,
			MTime: e.BootTime, Major: major, Minor: minor,
		}
	}
	char("/dev/tty", "TTY", 0o666, 2, 0)
	char("/dev/console", "SYS1", 0o620, 3, 0)
	for i, d := range []string{"null", "zero", "random", "urandom"} {
		char("/dev/"+d, "SYS1", 0o666, 4, i)
	}
	for i := range 4 {
		char(fmt.Sprintf("/dev/ptyp%04d", i), "TTY", 0o666, 1, i)
		char(fmt.Sprintf("/dev/ttyp%04d", i), "TTY", 0o620, 2, i)
	}

	e.etcFiles(t)
	e.productTrees(t)
	e.homes(t)
	e.addWebFiles(t)
}

func (e *Env) etcFiles(files *tree) {
	sys := e.Config.Hostname
	lower := strings.ToLower(sys)
	files.file("/etc/motd", "OMVSKERN", "SYS1", 0o644, e.MOTD)
	files.file("/etc/profile", "OMVSKERN", "SYS1", 0o755, `# /etc/profile - system-wide z/OS UNIX login profile
# Based on IBM sample /samples/profile; local changes marked KM.
if [ -z "$STEPLIB" ] && tty -s;
then
    export STEPLIB=none
    exec -a $0 $SHELL -
fi
TZ=EST5EDT
export TZ
export _BPXK_AUTOCVT=ON
export _CEE_RUNOPTS="FILETAG(AUTOCVT,AUTOTAG) POSIX(ON)"
export _TAG_REDIR_ERR=txt
export _TAG_REDIR_IN=txt
export _TAG_REDIR_OUT=txt
export PATH=/bin:/usr/sbin:/usr/lpp/java/J17.0_64/bin
# KM 2024-06: ZOAU for the ansible playbooks
export ZOAU_HOME=/usr/lpp/IBM/zoautil
export PATH=$PATH:$ZOAU_HOME/bin:.
export LIBPATH=/lib:/usr/lib:$ZOAU_HOME/lib:.
export NLSPATH=/usr/lib/nls/msg/%L/%N
export MANPATH=/usr/man/%L
export MAIL=/usr/mail/$LOGNAME
export JAVA_HOME=/usr/lpp/java/J17.0_64
umask 022
PS1='$LOGNAME':'$PWD':' >'
export PS1
`)
	files.file("/etc/rc", "OMVSKERN", "SYS1", 0o744, `# /etc/rc - run by BPXOINIT at z/OS UNIX initialization
export _BPX_JOBNAME='ETCRC'
# Remove temporary files and the last PID files
rm -f /etc/utmpx /var/run/*.pid
# Start the syslog daemon
_BPX_JOBNAME='SYSLOGD' /usr/sbin/syslogd -f /etc/syslog.conf &
sleep 2
# Start inetd (otelnetd on port 23, see /etc/inetd.conf)
_BPX_JOBNAME='INETD' /usr/sbin/inetd /etc/inetd.conf &
# Start cron
_BPX_JOBNAME='CRON' /usr/sbin/cron &
echo /etc/rc script executed, `+"`date`"+`
`)
	files.file("/etc/init.options", "OMVSKERN", "SYS1", 0o644, "Options for /usr/sbin/init; lines without a hyphen are comments.\n"+
		"Seconds /etc/rc may run, and let it run on after that:\n-a 300\n-t 0\n-sc /etc/rc\n"+
		"-e TZ=EST5EDT\n-e LANG=C\n-e NLSPATH=/usr/lib/nls/msg/%L/%N\n")
	files.file("/etc/hosts", "OMVSKERN", "SYS1", 0o644, fmt.Sprintf(
		"127.0.0.1       localhost\n%s     %s %s\n10.20.4.12      sysb.%s sysb\n10.20.0.53      ns1.%s\n",
		e.Config.IPv4, e.fqdn(), lower, e.Config.Domain, e.Config.Domain))
	files.file("/etc/resolv.conf", "OMVSKERN", "SYS1", 0o644, "TCPIPJOBNAME TCPIP\nHOSTNAME "+lower+"\nDOMAINORIGIN "+
		e.Config.Domain+"\nNSINTERADDR 10.20.0.53\nNSINTERADDR 10.20.0.54\n")
	files.file("/etc/services", "OMVSKERN", "SYS1", 0o644, "ftp-data  20/tcp\nftp       21/tcp\nssh       22/tcp\n"+
		"otelnet   23/tcp      telnet\nsmtp      25/tcp\ndomain    53/udp\nhttp      80/tcp\nhttps     443/tcp\n"+
		"printer   515/tcp\ntelnets   992/tcp\nhod-sm    8999/tcp\nzowe-gw   7554/tcp\n")
	files.file("/etc/inetd.conf", "OMVSKERN", "SYS1", 0o644, "# /etc/inetd.conf\n"+
		"# rlogin disabled per SEC-2019-114 (use SSH).\n"+
		"# otelnet re-enabled 2024-03-11 for the TWS agent scripts and the claims print\n"+
		"# vendor's expect jobs: exception SEC-EXC-2291, expired 2025-06-30. -KM\n"+
		"# -D login: log logins to syslogd (STIG), -c 900: 15 minute idle timeout\n"+
		"otelnet stream tcp nowait OMVSKERN /usr/sbin/otelnetd otelnetd -D login -c 900\n"+
		"#login  stream tcp nowait OMVSKERN /usr/sbin/rlogind rlogind -m\n")
	files.file("/etc/otelnetd.banner", "OMVSKERN", "SYS1", 0o644, e.banner())
	files.file("/etc/syslog.conf", "OMVSKERN", "SYS1", 0o644, "*.err      /var/log/%Y/%m/%d/errors\n"+
		"auth.*     /var/log/auth.log\n*.info;auth.none /var/log/syslogd.log\n")
	files.file("/etc/ssh/sshd_config", "OMVSKERN", "SYS1", 0o644, `#	$OpenBSD: sshd_config,v 1.103 2018/04/09 20:41:22 tj Exp $
# z/OS OpenSSH server configuration for `+sys+`
Port 22
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
PermitRootLogin no
MaxAuthTries 6
PubkeyAuthentication yes
AuthorizedKeysFile	.ssh/authorized_keys
PasswordAuthentication yes
PermitEmptyPasswords no
PrintMotd yes
PrintLastLog no
Banner none
UsePrivilegeSeparation sandbox
Subsystem	sftp	/usr/lib/ssh/sftp-server
`)
	files.file("/etc/ssh/zos_sshd_config", "OMVSKERN", "SYS1", 0o644, "# z/OS-specific sshd options\n"+
		"CiphersSource any\nMACsSource any\nKexAlgorithmsSource any\nSMFRecording yes\n")
	files.file("/etc/ssh/sshd.sh", "OMVSKERN", "SYS1", 0o755, "#!/bin/sh\nexport _BPX_JOBNAME=SSHD\n/usr/sbin/sshd -f /etc/ssh/sshd_config &\n")
	files.file("/etc/ssh/ssh_host_rsa_key.pub", "OMVSKERN", "SYS1", 0o644,
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vZ0n4X2kq8mT1p9d3Ywz1Jx0GmF8sKcV5hN2rB7qLtP4eUo6aDiR9yWcS3fH1lQ"+
			"kM5nE8bT2uZ4xV7gA0jK6oY3pC9wF1sD5hL8rN2mQ4tB7vX0zG6cJ3kI9eU1yR5aS8dW2fH4nM7pQ0lT3gV6bZ9xC1oK5jE8uY2iA4 root@"+lower+"\n")
	files.file("/etc/ssh/ssh_host_ecdsa_key.pub", "OMVSKERN", "SYS1", 0o644,
		"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFq3vK9mT0pX2dL8nR4wY7sB1cE6hJ5uA3zG9iF0oQ2"+
			"tV8kM1xP4yS7bD3nW6eH0lU5rC9jT2aZ8gK1fI4vO7s= root@"+lower+"\n")
	files.file("/etc/ualiastable", "OMVSKERN", "SYS1", 0o644, "*USERIDS\nKMORGAN kmorgan\nRPATEL rpatel\n")
	files.link("/usr/spool", "/var/spool")
	files.dir("/var/spool", "OMVSKERN", "SYS1", 0o755)
	files.dir("/var/spool/cron", "OMVSKERN", "SYS1", 0o755)
	files.dir("/var/spool/cron/crontabs", "OMVSKERN", "SYS1", 0o700)
	files.file("/var/spool/cron/crontabs/KMORGAN", "KMORGAN", "SYSPROG", 0o600,
		"# zFS usage report to the sysprog list, weekdays 06:30\n30 6 * * 1-5 /u/kmorgan/bin/zfsfree.sh >/u/kmorgan/zfsfree.out 2>&1\n")
	files.file("/var/spool/cron/crontabs/RPATEL", "RPATEL", "CLMDEV", 0o600,
		"# purge old joblogs\n0 7 * * 1 find /u/rpatel/joblogs -name '*.txt' -mtime +45 -exec rm {} \\;\n")

	// Logs, dated around the last IPL.
	now := time.Now().UTC()
	files.fileAt("/var/log/sshd.err", "OMVSKERN", "SYS1", 0o600, now.Add(-3*time.Hour), e.sshdLog(now))
	files.fileAt("/var/log/syslogd.log", "OMVSKERN", "SYS1", 0o640, now.Add(-12*time.Minute), e.syslog(now))
	files.fileAt("/etc/utmpx", "OMVSKERN", "SYS1", 0o644, now.Add(-2*time.Hour), "")
}

func (e *Env) sshdLog(now time.Time) string {
	ny := e.TimeZone()
	var b strings.Builder
	for _, ev := range []struct {
		text string
		ago  time.Duration
	}{
		{"Server listening on 0.0.0.0 port 22.", time.Since(e.BootTime) - 4*time.Minute},
		{"Accepted keyboard-interactive/pam for KMORGAN from 10.20.8.41 port 52144 ssh2", 51 * time.Hour},
		{"Failed password for invalid user oracle from 10.20.9.77 port 40112 ssh2", 27 * time.Hour},
		{"Accepted publickey for RPATEL from 10.20.8.63 port 61203 ssh2: RSA SHA256:q2V9mXo1Ld7c0pZ4tRk8wY3nB6hJ5sE1aG7uF2iO0cM", 26 * time.Hour},
		{"Received disconnect from 10.20.8.41 port 52201:11: disconnected by user", 5 * time.Hour},
	} {
		fmt.Fprintf(&b, "%s sshd[%d]: %s\n", now.Add(-ev.ago).In(ny).Format("Jan _2 15:04:05"), 50397188+int(ev.ago/time.Minute)%9000, ev.text)
	}
	return b.String()
}

func (e *Env) syslog(now time.Time) string {
	ny := e.TimeZone()
	lower := strings.ToLower(e.Config.Hostname)
	lines := []string{
		e.BootTime.Add(2*time.Minute).In(ny).Format("Jan _2 15:04:05") + " " + lower + " syslogd: restart",
		now.Add(-26*time.Hour).In(ny).Format("Jan _2 15:04:05") + " " + lower + " cron[33619971]: KMORGAN /u/kmorgan/bin/zfsfree.sh",
		now.Add(-3*time.Hour).In(ny).Format("Jan _2 15:04:05") + " " + lower +
			" IZUSVR1: IZUG400I The z/OSMF Web application services are initialized.",
	}
	return strings.Join(lines, "\n") + "\n"
}

func (e *Env) productTrees(files *tree) {
	for _, d := range []string{
		"/usr/lpp/java", "/usr/lpp/java/J17.0_64", "/usr/lpp/java/J17.0_64/bin", "/usr/lpp/java/J8.0_64",
		"/usr/lpp/java/J8.0_64/bin", "/usr/lpp/zosmf", "/usr/lpp/zosmf/liberty", "/usr/lpp/zosmf/liberty/lib",
		"/usr/lpp/ihsa_zos", "/usr/lpp/ihsa_zos/bin", "/usr/lpp/HOD", "/usr/lpp/HOD/hostondemand",
		"/usr/lpp/HOD/hostondemand/HOD", "/usr/lpp/HOD/hostondemand/lib", "/usr/lpp/HOD/hostondemand/lib/samples",
		"/usr/lpp/zowe", "/usr/lpp/zowe/bin", "/usr/lpp/zowe/components", "/usr/lpp/IBM/zoautil", "/usr/lpp/IBM/zoautil/bin",
		"/usr/lpp/IBM/zoautil/lib", "/usr/lpp/tcpip", "/usr/lpp/tcpip/bin", "/usr/local/zopen", "/usr/local/zopen/etc",
		"/usr/local/zopen/usr", "/usr/local/zopen/usr/local", "/usr/local/zopen/usr/local/bin", "/usr/lib/ssh",
	} {
		files.dir(d, "OMVSKERN", "SYS1", 0o755)
	}
	files.exec("/usr/lpp/java/J17.0_64/bin/java", 98304, 196608)
	files.exec("/usr/lpp/java/J8.0_64/bin/java", 98304, 196608)
	files.exec("/usr/lpp/ihsa_zos/bin/httpd", 1048576, 2097152)
	files.exec("/usr/lpp/ihsa_zos/bin/apachectl", 4096, 8192)
	files.exec("/usr/lpp/zowe/bin/zwe", 4096, 16384)
	files.exec("/usr/lib/ssh/sftp-server", 131072, 262144)
	for _, n := range []string{"dls", "dcat", "opercmd", "jls", "jsub", "mvscmd", "drm"} {
		files.exec("/usr/lpp/IBM/zoautil/bin/"+n, 65536, 262144)
	}
	files.exec("/usr/local/zopen/usr/local/bin/curl", 524288, 1048576)
	files.file("/usr/local/zopen/etc/zopen-config", "OMVSKERN", "SYS1", 0o755, "#!/bin/sh\n"+
		"# zopen community environment, generated by zopen init. Source it from .profile.\n"+
		"ZOPEN_ROOTFS=\"/usr/local/zopen\"\nexport ZOPEN_ROOTFS\n"+
		"PATH=\"$ZOPEN_ROOTFS/usr/local/bin:$PATH\"\nexport PATH\n")
	files.file("/usr/lpp/HOD/hostondemand/lib/samples/smstart.sh", "OMVSKERN", "SYS1", 0o755,
		"#!/bin/sh\n# Host On-Demand Service Manager start\ncd /usr/lpp/HOD/hostondemand/lib\n"+
			"export JAVA_HOME=/usr/lpp/java/J8.0_64\n_BPX_JOBNAME=HODSRV $JAVA_HOME/bin/java -Xmx256m "+
			"-Djava.security.manager=allow -classpath .:../HOD com.ibm.eNetwork.HODUtil.services.admin.ServiceManager\n")
	files.file("/usr/lpp/zowe/manifest.json", "OMVSKERN", "SYS1", 0o644,
		`{"name":"Zowe","version":"2.18.0","description":"Zowe is an open source project created to host technologies `+
			`that benefit the Z platform.","license":"EPL-2.0","homepage":"https://zowe.org","build":{"branch":"v2.x/master",`+
			`"number":"1074","commitHash":"8b3a2d6","timestamp":"1721329560000"}}`+"\n")
	files.dir("/global/zowe", "ZWESVUSR", "ZWEADMIN", 0o755)
	files.file("/global/zowe/zowe.yaml", "ZWESVUSR", "ZWEADMIN", 0o640, `zowe:
  setup:
    dataset:
      prefix: ZWE.V2R18
      parmlib: ZWE.CUST.PARMLIB
      jcllib: ZWE.CUST.JCLLIB
      authLoadlib: ZWE.SZWEAUTH
    security:
      product: RACF
      groups:
        admin: ZWEADMIN
        stc: ZWEADMIN
        sysProg: ZWEADMIN
      users:
        zowe: ZWESVUSR
        zis: ZWESIUSR
  runtimeDirectory: /usr/lpp/zowe
  logDirectory: /global/zowe/logs
  workspaceDirectory: /global/zowe/workspace
  job:
    name: ZWE1SV
    prefix: ZWE1
  externalDomains:
    - `+e.fqdn()+`
  externalPort: 7554
  certificate:
    keystore:
      type: JCERACFKS
      file: safkeyring://ZWESVUSR/ZoweKeyring
java:
  home: /usr/lpp/java/J17.0_64
zOSMF:
  host: `+e.fqdn()+`
  port: 443
  applId: IZUDFLT
components:
  gateway:
    enabled: true
    port: 7554
  discovery:
    enabled: true
    port: 7552
  api-catalog:
    enabled: true
    port: 7553
  app-server:
    enabled: false
`)
	files.dir("/global/zowe/logs", "ZWESVUSR", "ZWEADMIN", 0o750)
	files.dir("/global/zowe/workspace", "ZWESVUSR", "ZWEADMIN", 0o750)
	files.dir("/global/zosmf", "IZUSVR", "IZUADMIN", 0o750)
	files.dir("/global/zosmf/configuration", "IZUSVR", "IZUADMIN", 0o750)
	files.file("/global/zosmf/configuration/server.env", "IZUSVR", "IZUADMIN", 0o640,
		"JAVA_HOME=/usr/lpp/java/J17.0_64\nWLP_USER_DIR=/global/zosmf\n")
}

// realisticSize returns a size between minSz and maxSz that depends only
// on p, so a binary is the same size on every visit.
func realisticSize(p string, minSz, maxSz int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	return minSz + int64(h.Sum32())%(maxSz-minSz)
}

// paddedReader reads as head followed by zeros, so synthetic binaries cost
// no memory.
type paddedReader struct {
	head []byte
	size int64
}

func (r paddedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	clear(p[:n])
	if off < int64(len(r.head)) {
		copy(p[:n], r.head[off:])
	}
	if off+int64(n) >= r.size {
		return n, io.EOF
	}
	return n, nil
}

// newSynthetic returns a file that reads as header followed by zeros.
func newSynthetic(owner, group string, mtime time.Time, header []byte, size int64) *vfs.Node {
	return &vfs.Node{Mode: 0o644, Owner: owner, Group: group, MTime: mtime, Source: paddedReader{head: header, size: size}, Size: size}
}
