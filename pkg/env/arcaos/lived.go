package arcaos

import (
	"encoding/base64"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"hash/fnv"
	"io/fs"
	"math/rand/v2"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const day = 24 * time.Hour

// story writes the files that months of use leave behind, all dated from the
// last boot: ArcaOS was installed some seven months before it, the host link
// was repointed at a new AS/400, packages were updated, and the boot itself
// followed a HOSTLINK trap.
type story struct {
	nodes              map[string]*vfs.Node
	dir                func(string)
	rng                *rand.Rand
	boot, now          time.Time
	host               string
	as400, mesgw, jump string
}

func (s *story) put(p, owner string, mode fs.FileMode, at time.Time, body string) {
	s.dir(path.Dir(p))
	group := "users"
	if owner == "root" {
		group = "root"
	}
	data := []byte(body)
	s.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: at, Data: data, Size: int64(len(data))}
}

// text writes an OS/2 text file, with CR LF line ends.
func (s *story) text(p, owner string, at time.Time, lines ...string) {
	s.put(p, owner, 0o644, at, strings.Join(lines, "\r\n")+"\r\n")
}

// unix writes a file a kLIBC program keeps, with LF line ends.
func (s *story) unix(p, owner string, mode fs.FileMode, at time.Time, lines ...string) {
	s.put(p, owner, mode, at, strings.Join(lines, "\n")+"\n")
}

// before is a time the given days and hours before the boot.
func (s *story) before(days, hours int) time.Time {
	return s.boot.Add(-time.Duration(days)*day - time.Duration(hours)*time.Hour)
}

// ago is a time shortly before now, but never before the boot.
func (s *story) ago(d time.Duration) time.Time {
	if t := s.now.Add(-d); t.After(s.boot) {
		return t
	}
	return s.boot.Add(time.Minute)
}

func date(t time.Time) string { return t.Format("2006-01-02") }

// history adds the months of use the machine shows as of now.
func (e *Env) history(nodes map[string]*vfs.Node, dir func(string), now time.Time) {
	s := &story{
		nodes: nodes, dir: dir, boot: e.BootTime, now: now, host: e.Config.Hostname,
		rng:   rand.New(rand.NewPCG(seed(e.Config.Hostname), 2)), //nolint:gosec // deterministic synthetic data
		as400: subnetHost(e.Config.IPv4, 5), mesgw: subnetHost(e.Config.IPv4, 31), jump: subnetHost(e.Config.IPv4, 2),
	}
	s.configHistory(e.configSys(), e.Config)
	s.hostLink()
	s.logs()
	s.homes()

	// kLIBC programs expect the null device.
	dir("/dev")
	nodes["/dev/null"] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "root", MTime: s.boot}

	// Files changed since the installation.
	for p, at := range map[string]time.Time{
		"/CONFIG.SYS": s.boot.Add(2 * day), "/STARTUP.CMD": s.before(205, 0),
		"/PROGRAMS/HOSTLINK/HOSTLINK.INI": s.before(131, 1), "/MPTN/ETC/HOSTS": s.before(131, 2),
		"/MPTN/ETC/INETD.LST": s.before(200, 2), "/etc/ssh/sshd_config": s.before(214, 0),
		"/etc/passwd": s.before(120, 3), "/etc/group": s.before(120, 3),
		"/usr/sbin/sshd.exe": s.before(214, 0), "/usr/bin/curl.exe": s.before(96, 0), "/usr/lib/libc066.dll": s.before(96, 0),
	} {
		if n := nodes[p]; n != nil {
			n.MTime = at
		}
	}

	// What a user's home holds is theirs.
	for p, n := range nodes {
		if rest, ok := strings.CutPrefix(p, "/home/"); ok {
			if user, _, below := strings.Cut(rest, "/"); below {
				n.Owner, n.Group = user, "users"
			}
		}
	}

	// A directory changes when something in it does.
	for p, n := range nodes {
		for d := path.Dir(p); p != "/"; p, d = d, path.Dir(d) {
			if parent := nodes[d]; parent != nil && n.MTime.After(parent.MTime) {
				parent.MTime = n.MTime
			}
		}
	}
}

// configHistory adds the numbered and .BAK copies of the configuration that
// ArcaOS, its installer and its administrators leave behind.
func (s *story) configHistory(current []string, cfg Config) {
	without := func(substr ...string) []string {
		var out []string
		for _, l := range current {
			drop := false
			for _, sub := range substr {
				drop = drop || strings.Contains(l, sub)
			}
			if !drop {
				out = append(out, l)
			}
		}
		return out
	}
	s.text("/CONFIG.001", "root", installed(s.boot), without("E1000E", "THREADS", "SET HOSTNAME", "ACPIDAEM")...)
	s.text("/CONFIG.BAK", "root", s.before(131, 3), without("THREADS", "ACPIDAEM")...)
	s.text("/MPTN/ETC/HOSTS.BAK", "root", s.before(131, 2),
		"127.0.0.1 localhost",
		fmt.Sprintf("%s %s.%s %s", cfg.IPv4, s.host, cfg.Domain, s.host),
		fmt.Sprintf("%s as400.%s as400", subnetHost(cfg.IPv4, 4), cfg.Domain))
	s.text("/OS2/INSTALL/INSTALL.LOG", "root", installed(s.boot),
		date(installed(s.boot))+" ArcaOS "+arcaVersion+" installation started",
		date(installed(s.boot))+" Volume C: formatted JFS",
		date(installed(s.boot))+" Network adapter: Intel PRO/1000 (MultiMac E1000E)",
		date(installed(s.boot))+" TCP/IP hostname "+s.host+", address "+cfg.IPv4,
		date(installed(s.boot))+" Installation completed successfully")

	// The trap that led to the last reboot. OS/2 appends a register dump to
	// C:\POPUPLOG.OS2 for each one.
	trap := func(at time.Time, eip string) []string {
		return []string{
			at.Format("01-02-2006  15:04:05") + "  SYS3175  PID 000d  TID 0004  Slot 004b",
			`C:\PROGRAMS\HOSTLINK\HOSTLINK.EXE`, "c0000005", eip,
			"P1=00000001  P2=0000002c  P3=XXXXXXXX  P4=XXXXXXXX  ",
			"EAX=00000000  EBX=0013f2a0  ECX=00000010  EDX=0002e3b4  ",
			"ESI=0013f2a0  EDI=00000000  ",
			"DS=0053  DSACC=f0f3  DSLIM=ffffffff  ",
			"ES=0053  ESACC=f0f3  ESLIM=ffffffff  ",
			"FS=150b  FSACC=00f3  FSLIM=00000030",
			"GS=0000  GSACC=****  GSLIM=********",
			"CS:EIP=005b:" + eip + "  CSACC=f0df  CSLIM=ffffffff",
			"SS:ESP=0053:0013f1fc  SSACC=f0f3  SSLIM=ffffffff",
			"EBP=0013f230  FLG=00012246", "",
		}
	}
	s.text("/POPUPLOG.OS2", "root", s.before(0, 1), append(trap(s.before(74, 5), "1e04a7c1"), trap(s.before(0, 1), "1e04a7c1")...)...)
}

// hostLink adds HOSTLINK, the program the machine exists to run.
func (s *story) hostLink() {
	s.text("/PROGRAMS/HOSTLINK/README.TXT", "posadmin", s.before(205, 0),
		"HOSTLINK 3.2 - MES to AS/400 record forwarder",
		"",
		"Runs detached from C:\\STARTUP.CMD.  Settings: HOSTLINK.INI",
		"MES terminals connect to port 5150; records are spooled in SPOOL\\",
		"and forwarded to the AS/400 on port 8471.",
		"",
		"CHKLINK.CMD   check the link",
		"CLEANSPL.CMD  remove forwarded spool files",
		"STATUS.CMD    one-line status for the shift log",
		"",
		"The vendor went out of business in 2014. There is no source code.")
	s.text("/PROGRAMS/HOSTLINK/CHANGES.LOG", "jkrueger", s.before(0, -30),
		date(s.before(205, 0))+" jk  moved HOSTLINK to the new ArcaOS box from the old eCS PC",
		date(s.before(131, 2))+" jk  AS/400 replaced: host now "+s.as400+" (was .4)",
		date(s.before(74, 0))+" jk  HOSTLINK trapped (SYS3175), restarted by hand",
		date(s.before(0, 0))+" op  trapped again, rebooted the box",
		date(s.boot.Add(2*day))+" jk  raised THREADS in CONFIG.SYS did not help; watch POPUPLOG")
	s.text("/PROGRAMS/HOSTLINK/CHKLINK.CMD", "jkrueger", s.before(88, 4),
		"@ECHO OFF",
		"REM Is the host link up?",
		"ping -c 2 "+s.as400,
		`pstat | find "HOSTLINK"`,
		`netstat -s | find "8471"`,
		`dir /b C:\PROGRAMS\HOSTLINK\SPOOL`)
	s.text("/PROGRAMS/HOSTLINK/CLEANSPL.CMD", "jkrueger", s.before(61, 7),
		"@ECHO OFF",
		"REM Spool files older than the Retain= setting are already on the host.",
		`IF NOT EXIST C:\PROGRAMS\HOSTLINK\SPOOL\*.SPL GOTO NONE`,
		`DEL C:\PROGRAMS\HOSTLINK\SPOOL\*.SPL`,
		"ECHO spool cleared",
		"GOTO END",
		":NONE",
		"ECHO nothing to do",
		":END")
	s.text("/PROGRAMS/HOSTLINK/STATUS.CMD", "jkrueger", s.before(47, 2),
		"/* STATUS.CMD - line for the shift log */",
		"site = 'plant 2'",
		"say 'HOSTLINK status for' site 'on' date()",
		`'pstat | find "HOSTLINK"'`,
		"exit")
	for i := range 3 {
		month := time.Date(s.now.Year(), s.now.Month()-3+time.Month(i), 1, 2, 10, 0, 0, time.UTC)
		at := month.AddDate(0, 1, 0)
		if at.After(s.now) {
			at = s.ago(day)
		}
		p := "/PROGRAMS/HOSTLINK/ARCHIVE/HL" + month.Format("0601") + ".ZIP"
		s.dir(path.Dir(p))
		sz := env.RealisticSize(p, 180_000, 420_000)
		s.nodes[p] = &vfs.Node{
			Mode: 0o644, Owner: "posadmin", Group: "users", MTime: at,
			Source: &env.PaddedReader{Header: []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), Size: sz}, Size: sz,
		}
	}
}

// logs adds the system and HOSTLINK logs.
func (s *story) logs() {
	// One forwarding summary a day since the boot.
	stamp := func(t time.Time) string { return t.Format("2006-01-02 15:04:05") }
	linkLog := []string{stamp(s.boot.Add(time.Minute)) + " HOSTLINK 3.2 started, session AS400 connected"}
	for t := s.boot.Add(day); t.Before(s.now); t = t.Add(day) {
		linkLog = append(linkLog, fmt.Sprintf("%s spool: %d records forwarded", stamp(t), 900+s.rng.IntN(700)))
		if s.rng.IntN(9) == 0 {
			linkLog = append(linkLog, stamp(t.Add(3*time.Minute))+" AS400 session dropped, reconnected after 12s")
		}
	}
	s.text("/var/log/hostlink.log", "posadmin", s.ago(7*time.Minute), linkLog...)
	s.text("/var/log/hostlink.1", "posadmin", s.before(0, 1),
		stamp(s.before(2, 0))+" spool: 1188 records forwarded",
		stamp(s.before(1, 0))+" spool: 1301 records forwarded",
		stamp(s.before(0, 1))+" internal error, terminating")

	syslog := func(t time.Time, msg string) string { return t.Format(time.Stamp) + " " + s.host + " " + msg }
	s.unix("/var/log/messages.1", "root", 0o640, s.before(0, 1),
		syslog(s.before(9, 2), "sshd[9]: Accepted publickey for jkrueger from "+s.jump+" port 50114 ssh2"),
		syslog(s.before(6, 20), "ftpd[33]: FTP LOGIN FROM "+s.mesgw+" as svcftp"),
		syslog(s.before(3, 4), "sshd[9]: Failed password for invalid user admin from "+s.mesgw+" port 4022 ssh2"),
		syslog(s.before(0, 1), "syslogd: exiting on signal 15"))
	msgs := []string{
		syslog(s.boot, "syslogd: restart"),
		syslog(s.boot.Add(40*time.Second), "sshd[9]: Server listening on 0.0.0.0 port 22."),
		syslog(s.boot.Add(75*time.Second), "inetd[11]: ready"),
	}
	for t := s.boot.Add(26 * time.Hour); t.Before(s.now.Add(-day)); t = t.Add(time.Duration(40+s.rng.IntN(70)) * time.Hour) {
		who := []string{"jkrueger", "jkrueger", "mhoang", "operator"}[s.rng.IntN(4)]
		msgs = append(msgs, syslog(t, fmt.Sprintf("sshd[9]: Accepted password for %s from %s port %d ssh2",
			who, s.jump, 49000+s.rng.IntN(12000))))
	}
	s.unix("/var/log/messages", "root", 0o640, s.ago(3*time.Hour), msgs...)
	s.unix("/var/log/yum.log", "root", 0o600, s.before(96, 0),
		s.before(214, 0).Format(time.Stamp)+" Installed: openssh-server-8.8p1-1.oc00.pentium4",
		s.before(214, 0).Format(time.Stamp)+" Installed: wget-1.21.4-1.oc00.pentium4",
		s.before(96, 0).Format(time.Stamp)+" Updated: curl-8.4.0-1.oc00.pentium4",
		s.before(96, 0).Format(time.Stamp)+" Updated: libc-1:0.1.14-1.oc00.pentium4")
}

// homes adds what each account keeps, and the SSH host keys.
func (s *story) homes() {
	// SSH host keys, made at installation. The contents are not real keys.
	for _, alg := range []string{"rsa", "ecdsa", "ed25519"} {
		p := "/etc/ssh/ssh_host_" + alg + "_key"
		s.put(p, "root", 0o600, installed(s.boot), fakePrivateKey(s.host+alg, s.rng))
		s.put(p+".pub", "root", 0o644, installed(s.boot), fmt.Sprintf("ssh-%s %s root@%s\n", alg, fakeBase64(s.rng, 51), s.host))
	}

	s.text("/root/README.TXT", "root", s.before(210, 0),
		"Do not work as root.  Log in as yourself; the plant account is operator.",
		"HOSTLINK is documented in C:\\PROGRAMS\\HOSTLINK\\README.TXT")

	// jkrueger: the administrator, who prefers bash.
	s.unix("/home/jkrueger/.bash_history", "jkrueger", 0o600, s.ago(20*time.Hour),
		"cd /home/jkrueger/projects/spoolrpt", "vi spoolrpt.sh", "sh spoolrpt.sh",
		"rpm -qa | grep openssh", "yum update openssh", "cat /etc/ssh/sshd_config",
		"tail -20 /var/log/hostlink.log", "df -h", "grep SYS3175 /POPUPLOG.OS2",
		"scp /var/log/hostlink.log jkrueger@mesgw01:/tmp/", "pstat | grep -i hostlink", "exit")
	s.unix("/home/jkrueger/.profile", "jkrueger", 0o644, s.before(180, 0),
		"export EDITOR=vi", "[ -f ~/.bashrc ] && . ~/.bashrc")
	s.unix("/home/jkrueger/.bashrc", "jkrueger", 0o644, s.before(180, 0),
		"export PAGER=less", "alias ll='ls -l'", "alias hl='tail -f /var/log/hostlink.log'")
	s.unix("/home/jkrueger/projects/spoolrpt/spoolrpt.sh", "jkrueger", 0o755, s.before(12, 0),
		"#!/bin/sh", "# records forwarded per day", "grep 'records forwarded' /var/log/hostlink.log | tail -14")
	s.unix("/home/jkrueger/projects/spoolrpt/spoolrpt.sh.bak", "jkrueger", 0o755, s.before(58, 0),
		"#!/bin/sh", "grep forwarded /var/log/hostlink.log")
	s.unix("/home/jkrueger/projects/spoolrpt/README", "jkrueger", 0o644, s.before(58, 0),
		"Small report for the shift leads. TODO: mail it instead of copying by hand.")
	s.unix("/home/jkrueger/todo.txt", "jkrueger", 0o644, s.ago(4*day),
		"- ask Becker whether the HOSTLINK trap happens at shift change",
		"- replace telnet on the MES terminals (vendor says no ssh, again)",
		"- test restore of the HL archive from the vault",
		"- AS/400 password for HLNKSVC expires in March")
	s.unix("/var/spool/mail/jkrueger", "jkrueger", 0o600, s.ago(2*day),
		"From operator@"+s.host+" "+s.ago(2*day).Format(time.ANSIC),
		"Subject: link slow this morning",
		"",
		"Terminals on line 3 waited about a minute at 06:00. CHKLINK looked fine",
		"afterwards. Can you look at the log?", "")
	s.unix("/var/spool/mail/root", "root", 0o600, s.before(95, 0),
		"From jkrueger@"+s.host+" "+s.before(95, 0).Format(time.ANSIC),
		"Subject: updates applied",
		"",
		"Updated curl and libc with yum. Did not reboot.", "")

	// operator: the shift account, which lives in CMD.EXE.
	s.text("/home/operator/NOTES.TXT", "operator", s.before(40, 0),
		`- HOSTLINK spool cleared on Mondays: C:\PROGRAMS\HOSTLINK\CLEANSPL.CMD`,
		"- telnet kept for the MES terminals; ssh for everything else",
		"- do NOT apply the E1000E driver update before the plant shutdown",
		"- if HOSTLINK traps: reboot, then call J. Krueger")
	s.text("/home/operator/SHIFTLOG.TXT", "operator", s.ago(9*time.Hour),
		date(s.before(0, 0))+" early  HOSTLINK trap, box rebooted, link ok 10 min later (TB)",
		date(s.ago(16*day))+" late   nothing to report (TB)",
		date(s.ago(9*day))+" early  label printer on line 3 offline, not ours (MH)",
		date(s.ago(2*day))+" early  terminals slow at 06:00, mailed JK (TB)",
		date(s.ago(9*time.Hour))+" late   all green (TB)")
	s.text("/home/operator/TODO.TXT", "operator", s.ago(5*day),
		"[ ] new toner for the console printer",
		"[x] copy "+time.Date(s.now.Year(), s.now.Month()-1, 1, 0, 0, 0, 0, time.UTC).Format("January")+" archive to the vault",
		"[ ] ask JK about the second SYS3175")
	s.text("/home/tbecker/PHONES.TXT", "tbecker", s.before(170, 0),
		"J. Krueger (IT)      ext 4410", "M. Hoang (MES)       ext 4417", "AS/400 operator      ext 2201")
	s.unix("/home/mhoang/.bash_history", "mhoang", 0o600, s.ago(6*day),
		"cd projects/mesbridge", "ls -l", "cat CHANGES", "cp mesbridge.c mesbridge.c.bak", "netstat -s", "exit")
	s.unix("/home/mhoang/projects/mesbridge/mesbridge.c", "mhoang", 0o644, s.before(33, 5),
		"/* mesbridge: replacement for the HOSTLINK listener. Built on the MES dev PC. */",
		"#include <stdio.h>", "#include <sys/socket.h>", "",
		"#define MES_PORT 5150", "#define HOST_PORT 8471", "",
		"int main(void)", "{", "    puts(\"mesbridge: not ready for production\");", "    return 1;", "}")
	s.unix("/home/mhoang/projects/mesbridge/mesbridge.c.bak", "mhoang", 0o644, s.before(52, 0),
		"/* first sketch */", "#define MES_PORT 5150")
	s.unix("/home/mhoang/projects/mesbridge/CHANGES", "mhoang", 0o644, s.before(33, 5),
		date(s.before(52, 0))+" started", date(s.before(33, 5))+" listens, does not forward yet")
	s.text("/home/posadmin/HLNKSVC.TXT", "posadmin", s.before(131, 1),
		"AS/400 profile HLNKSVC on "+s.as400+" (port 8471).",
		"Password is held in HOSTLINK's own configuration, not here.")
	s.text("/home/svcftp/README", "svcftp", s.before(200, 0),
		"Drop directory for the MES label files. Files are picked up nightly.")
	for i := range 6 {
		at := s.ago(time.Duration(i*i)*time.Hour + 11*time.Minute)
		s.text(fmt.Sprintf("/PROGRAMS/HOSTLINK/SPOOL/%07d.SPL", 1209-i), "posadmin", at,
			fmt.Sprintf("HL01 %04d LOT%06d QTY%04d OK", 1209-i, 418000+s.rng.IntN(999), 10+s.rng.IntN(400)))
	}
}

// installed is when ArcaOS was installed: some seven months before the last
// boot, and never before the release existed.
func installed(boot time.Time) time.Time {
	t := boot.Add(-222 * day).Truncate(day).Add(14*time.Hour + 22*time.Minute)
	if earliest := time.Date(2026, 3, 9, 9, 5, 0, 0, time.UTC); t.Before(earliest) {
		return earliest
	}
	return t
}

func seed(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func fakeBase64(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.UintN(256) & 0xff)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// fakePrivateKey returns text shaped like an OpenSSH private key file whose
// body is random.
func fakePrivateKey(comment string, rng *rand.Rand) string {
	body := base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00"+comment)) + fakeBase64(rng, 240)
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(body) > 70 {
		b.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	b.WriteString(body + "\n-----END OPENSSH PRIVATE KEY-----\n")
	return b.String()
}
