package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedSolaris() {
	// Augment existing Solaris 11 signs-of-use with messy history, config scars,
	// mail spools, explorer archive stub, and Documents siblings.
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"svcs -a | grep -i ssh",
		"ipfstat -hio",
		"cp /etc/ipf/ipf.conf /etc/ipf/ipf.conf.pre-change",
		"vi /etc/ipf/ipf.conf",
		"svcadm refresh network/ipfilter",
		"prtdiag -v | head -n 30",
		"tail -n 40 /var/log/authlog",
	}, "\n")+"\n")

	s.prependOrPut("/export/home/jwalsh/.bash_history", "jwalsh", "staff", 0o600, epochToday, strings.Join([]string{
		"uptime",
		"zpool iostat rpool 2 3",
		"ls -la ~/Documents",
		"grep -i denied /var/adm/messages",
		"mailx -H",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(20), "fwmgmt.corp.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/export/home/jwalsh/.ssh", "jwalsh", "staff", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/export/home/jwalsh", "jwalsh", "staff", "bash")
	s.seedUnixDotfiles("/export/home/ops", "ops", "staff", "bash")

	// Config edit scars & legacy admin leftovers.
	s.backupConfig("/etc/ipf/ipf.conf", "/etc/ipf/ipf.conf.pre-2026", "#", "saved by jwalsh before finance VLAN cutover")
	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.orig", "#", "stock Solaris 11.2 SunSSH config")

	s.putFile("/export/home/jwalsh/scripts/old/check_zones.sh.bak", "jwalsh", "staff", 0o750, epochMaint,
		"#!/usr/bin/sh\n# superseded by nagios check\n/usr/sbin/zoneadm list -cv\n")
	s.putFile("/export/home/jwalsh/dead.letter", "jwalsh", "staff", 0o600, epochMaint,
		"To: ops@corp.local\nSubject: sparky-t4 maintenance\n\n"+
			"Reminder: do not upgrade OpenSSL packages on app01 until batch relay team signs off.\n")

	// Boring Documents siblings + MySQL backup siblings.
	s.seedBoringDocs("/export/home/jwalsh/Documents", "jwalsh", "staff", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)
	s.seedMySQLBackupSiblings("root")

	// Unread Solaris mail spools & Oracle Explorer archive stub.
	s.putFile("/var/mail/root", "root", "mail", 0o660, epochToday, fmt.Sprintf(
		"From root@%s %s\nSubject: Output from \"cron\" command\n\n"+
			"Your \"cron\" job on %s\n/usr/sbin/zpool scrub rpool\n\n"+
			"produced the following output:\n\nscrub already in progress or recently completed; exiting 0.\n",
		s.host, s.now.AddDate(0, 0, -2).Format(time.ANSIC), s.host))
	s.putFile("/var/mail/jwalsh", "jwalsh", "mail", 0o660, epochRecent, fmt.Sprintf(
		"From ops@%s %s\nSubject: RE: ipfilter rule order on %s\n\n"+
			"Jim -- confirmed 10.42.19.0/24 traffic is hitting rule 4 as expected.\n-ops\n",
		s.host, s.now.AddDate(0, 0, -6).Format(time.ANSIC), s.host))

	s.prependOrPut("/var/log/authlog", "root", "sys", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "jwalsh"))
	s.putFile("/var/adm/messages.0", "root", "root", 0o644, epochRecent, fmt.Sprintf(
		"%s %s zfs: [ID 658230 kern.notice] NOTICE: scrub of pool 'rpool' started\n"+
			"%s %s zfs: [ID 658230 kern.notice] NOTICE: scrub of pool 'rpool' completed with 0 errors\n",
		s.now.AddDate(0, 0, -8).Format(time.Stamp), s.host,
		s.now.AddDate(0, 0, -8).Add(18*time.Minute).Format(time.Stamp), s.host,
	))
	s.putSynthetic("/var/adm/messages.1.gz", "root", "root", 0o644, epochMaint, magicGzip, 6<<10, 18<<10)
	s.putSynthetic("/var/tmp/explorer.84f2a10c."+s.host+"-2026.10.14.tar.gz",
		"root", "root", 0o600, epochMaint, magicGzip, 2<<20, 6<<20)
	s.putFile("/tmp/truss-sshd.out", "root", "root", 0o644, epochMaint,
		"519: pollsys(0xFFBFEA10, 2, 0x00000000, 0x00000000) = 1\n"+
			"519: accept(4, 0xFFBFEB40, 0xFFBFEB3C, SOV_DEFAULT) = 6\n")
	s.seedTmpDebris("sys")
	s.putFile("/export/home/lchen/.profile", "lchen", "staff", 0o644, epochInstall,
		"export PATH=/usr/bin:/usr/sbin:/usr/gnu/bin\n")
	s.putFile("/export/home/lchen/.bash_history", "lchen", "staff", 0o600, epochRecent,
		"svcs -xv\nzoneadm list -cv\nexit\n")
	s.putFile("/export/home/rshaw/.profile", "rshaw", "staff", 0o644, epochInstall,
		"# offboarded account\n")
}

func (s *seeder) seedAIX() {
	s.putFile("/.sh_history", "root", "system", 0o600, epochToday, strings.Join([]string{
		"oslevel -s",
		"lparstat -i | head -n 20",
		"errpt | head -n 20",
		"lsvg -o",
		"df -g",
		"lssrc -g ssh",
		"smit tcpip",
	}, "\n")+"\n")

	s.putFile("/home/ops/.sh_history", "ops", "staff", 0o600, epochToday, strings.Join([]string{
		"uptime",
		"df -g",
		"ls -la ~/Documents",
		"errpt -d H",
		"cat ~/lpar-notes.txt",
		"exit",
	}, "\n")+"\n")

	s.putFile("/home/padmin/.sh_history", "padmin", "staff", 0o600, epochRecent, strings.Join([]string{
		"lparstat 1 3",
		"lsdev -Cc disk",
		"lsattr -El en0",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(10), "hmc01.bank.internal", "nim01.bank.internal"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "system", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "staff", peers)
	s.seedUnixDotfiles("/root", "root", "system", "ksh")
	s.seedUnixDotfiles("/home/ops", "ops", "staff", "ksh")
	s.seedUnixDotfiles("/home/padmin", "padmin", "staff", "ksh")

	// Classic AIX SMIT logs in / and /root!
	smitLog := fmt.Sprintf(
		"[%s]\nSMIT Session started on %s (AIX 7.3)\n"+
			"Command_to_Execute follows below:\n>> /usr/sbin/chdev -l 'en0' -a netaddr='%s' -a state='up'\n"+
			"Output from Command_to_Execute follows below:\nen0 changed\n",
		s.now.AddDate(0, 0, -48).Format("Mon Jan _2 15:04:05 UTC 2006"), s.host, s.ipv4,
	)
	s.putFile("/smit.log", "root", "system", 0o644, epochMaint, smitLog)
	s.putFile("/root/smit.log", "root", "system", 0o644, epochMaint, smitLog)
	s.putFile("/root/smit.script", "root", "system", 0o644, epochMaint,
		"# SMIT generated script\n/usr/sbin/lssrc -s sshd\n/usr/sbin/df -g\n")

	s.putFile("/home/ops/lpar-notes.txt", "ops", "staff", 0o644, epochRecent,
		"POWER9 LPAR ("+s.host+") ops notes:\n"+
			"- Managed by hmc01.bank.internal (profile: prod_4c_32g)\n"+
			"- Weekly mksysb runs Sunday 01:00 UTC to NIM server\n"+
			"- Keep /var below 75% so errdemon does not wrap\n")

	s.seedBoringDocs("/home/ops/Documents", "ops", "staff", false)
	s.seedBoringDocs("/root/Documents", "root", "system", false)
	s.seedMySQLBackupSiblings("system")

	s.backupConfig("/etc/filesystems", "/etc/filesystems.orig", "*", "saved before extending /var lv")
	s.putFile("/var/adm/ras/conslog", "root", "system", 0o644, epochToday, fmt.Sprintf(
		"%s %s console: AIX 7.3 TL2 boot completed on %s\n"+
			"%s %s srcmstr: subsystem sshd started (PID 3408124)\n",
		s.now.AddDate(0, 0, -118).Format(time.Stamp), s.host, s.host,
		s.now.AddDate(0, 0, -118).Add(19*time.Second).Format(time.Stamp), s.host,
	))
	s.putFile("/var/adm/sulog", "root", "system", 0o600, epochRecent, fmt.Sprintf(
		"SU %s + /dev/pts/0 ops-root\nSU %s + /dev/pts/1 padmin-root\n",
		s.now.AddDate(0, 0, -9).Format("01/02 15:04"),
		s.now.AddDate(0, 0, -3).Format("01/02 15:04"),
	))
	s.putFile("/var/spool/mail/root", "root", "mail", 0o600, epochRecent, fmt.Sprintf(
		"From root@%s %s\nSubject: mksysb weekly status\n\n"+
			"0512-038 mksysb: Backup Completed Successfully.\n",
		s.host, s.now.AddDate(0, 0, -5).Format(time.ANSIC)))
	s.putFile("/home/bkowalski/.profile", "bkowalski", "staff", 0o644, epochInstall,
		"export EDITOR=vi\n")
	s.putFile("/home/bkowalski/.sh_history", "bkowalski", "staff", 0o600, epochRecent,
		"lparstat -i\ndf -g\nerrpt | head -n 10\nexit\n")
	s.seedTmpDebris("system")
}

func (s *seeder) seedUltrix() {
	s.putFile("/.profile", "root", "system", 0o644, epochInstall,
		"PATH=/bin:/usr/bin:/etc:/usr/etc:/usr/ucb:/usr/local/bin\nexport PATH\nTERM=vt220\nexport TERM\n")
	s.putFile("/usr/users/ops/.profile", "ops", "users", 0o644, epochInstall,
		"PATH=/bin:/usr/bin:/usr/ucb:/usr/local/bin\nexport PATH\nTERM=vt220\nexport TERM\n")
	s.putFile("/usr/users/ops/notes.txt", "ops", "users", 0o644, epochRecent,
		"DECstation 5000/240 ("+s.host+") log:\n"+
			"- RZ25 SCSI disk on target 0 (watch for soft read retries in uerf)\n"+
			"- /usr/local/sbin/sshd built with old OpenSSH port; keep inetd telnetd commented out\n"+
			"- Tape backup drive tz5 offline since last lab move\n")
	s.putFile("/usr/users/ops/Makefile.old", "ops", "users", 0o644, epochMaint,
		"# Old telemetry parser build\nCC=cc\nCFLAGS=-O\nall: parse\nparse: parse.c\n\t$(CC) $(CFLAGS) -o parse parse.c\n")
	s.putFile("/usr/users/ops/dead.letter", "ops", "users", 0o600, epochMaint,
		"To: root\nSubject: rz0 disk space\n\n/usr is at 78%, clearing old core files under /usr/tmp.\n")

	s.backupConfig("/etc/rc.local", "/etc/rc.local.orig", "#", "original rc.local before sshd added")
	s.backupConfig("/etc/inetd.conf", "/etc/inetd.conf.bak", "#", "prior inetd.conf with telnetd enabled")
	s.putFile("/usr/adm/sulog", "root", "system", 0o600, epochRecent, fmt.Sprintf(
		"SU %s + ttyp0 ops-root\n", s.now.AddDate(0, 0, -11).Format("01/02 15:04")))
	s.prependOrPut("/usr/adm/messages", "root", "system", 0o644, epochToday, fmt.Sprintf(
		"%s %s sshd[218]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s sshd[402]: Accepted password for ops from %s port 44120\n",
		s.now.Add(-18*time.Hour).Format(time.Stamp), s.host,
		s.now.Add(-5*time.Hour).Format(time.Stamp), s.host, s.jumpIP,
	))
	s.putFile("/usr/spool/mail/root", "root", "system", 0o600, epochRecent, fmt.Sprintf(
		"From ops@%s %s\nSubject: DECstation console check\n\n"+
			"Serial console responding fine at 9600 8N1. uerf shows 0 hard errors.\n",
		s.host, s.now.AddDate(0, 0, -7).Format(time.ANSIC)))
	// 32-bit MIPS ULTRIX core dump (u-area header, not 64-bit ELF).
	ultrixCoreMagic := []byte{0x00, 0x00, 0x00, 0x00, 0x62, 0x01, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00}
	s.putSynthetic("/usr/tmp/core", "ops", "users", 0o600, epochMaint, ultrixCoreMagic, 180<<10, 420<<10)
	s.putFile("/usr/users/dreed/.cshrc", "dreed", "users", 0o644, epochInstall,
		"set path=(/bin /usr/bin /usr/ucb /usr/local/bin)\nalias ll 'ls -la'\n")
	s.putFile("/usr/users/dreed/README", "dreed", "users", 0o644, epochMaint,
		"Old FORTRAN plots moved to tape archive.\n")
	s.seedTmpDebris("system")
}

func (s *seeder) seedUnixWare() {
	s.putFile("/.sh_history", "root", "sys", 0o600, epochToday, strings.Join([]string{
		"uname -X",
		"pkginfo | grep -i uw714",
		"psrinfo -v",
		"sdiconfig -l",
		"df -k",
		"tail -n 25 /var/adm/log/osmlog",
		"idtune -g SHMMAX",
	}, "\n")+"\n")

	s.putFile("/home/ops/.sh_history", "ops", "other", 0o600, epochToday, strings.Join([]string{
		"uptime",
		"df -k",
		"swap -l",
		"sar -u 1 3",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")

	s.putFile("/home/mhenderson/.sh_history", "mhenderson", "other", 0o600, epochRecent, strings.Join([]string{
		"ps -ef | grep odbc",
		"cat ~/erp-notes.txt",
		"df -k /home /var",
		"exit",
	}, "\n")+"\n")

	s.putFile("/home/mhenderson/erp-notes.txt", "mhenderson", "other", 0o644, epochRecent,
		"Northbridge Manufacturing — UnixWare 7.1.4 ("+s.host+") notes:\n"+
			"- Nightly general ledger batch runs 01:30 UTC via cron\n"+
			"- Do NOT lower SHMMAX below 512MB in /etc/conf/cf.d/stune (ERP bridge fails to start)\n"+
			"- Compaq Smart Array 5i battery replaced 2025-09; RAID-1 logical volume c0b0t0d0 healthy\n")
	s.putFile("/home/mhenderson/backup-ledger.sh", "mhenderson", "other", 0o750, epochMaint,
		"#!/usr/bin/ksh\n# Archive monthly ERP CSV exports before tape rotation\n"+
			"STAMP=$(date +%Y%m%d)\ntar cf /var/tmp/ledger-${STAMP}.tar /home/mhenderson/erp-notes.txt\n")

	peers := []string{s.jumpIP, s.peerIP(1), "erp-gw.corp.local", "backup-tape.corp.local"}
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "other", peers)
	s.seedUnixDotfiles("/home/ops", "ops", "other", "ksh")
	s.seedUnixDotfiles("/home/mhenderson", "mhenderson", "other", "ksh")
	s.seedBoringDocs("/home/ops/Documents", "ops", "other", false)

	s.backupConfig("/etc/vfstab", "/etc/vfstab.bak", "#", "saved before /home VxFS resize")
	s.backupConfig("/etc/conf/cf.d/stune", "/etc/conf/cf.d/stune.orig", "#", "stock MP4 tunables")
	s.putFile("/var/adm/sulog", "root", "sys", 0o600, epochRecent, fmt.Sprintf(
		"SU %s + /dev/pts/0 ops-root\nSU %s + /dev/pts/0 mhenderson-root\n",
		s.now.AddDate(0, 0, -6).Format("01/02 15:04"),
		s.now.AddDate(0, 0, -2).Format("01/02 15:04"),
	))
	s.prependOrPut("/var/adm/syslog", "root", "sys", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.seedTmpDebris("sys")
}

func (s *seeder) seedHurd() {
	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"uname -a",
		"showtrans /servers/socket/2",
		"fsysopts /",
		"ps aux | grep /hurd/",
		"devprobe hd0 eth0",
		"dpkg --print-architecture",
		"tail -n 25 /var/log/auth.log",
	}, "\n")+"\n")

	s.prependOrPut("/home/gnu/.bash_history", "gnu", "gnu", 0o600, epochToday, strings.Join([]string{
		"showtrans /dev/null /proc /mnt/ftp",
		"portinfo 1",
		"storeinfo /",
		"cat ~/hurd-notes.txt",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")

	s.putFile("/home/gnu/hurd-notes.txt", "gnu", "gnu", 0o644, epochRecent,
		"Debian GNU/Hurd ("+s.host+") notes:\n"+
			"- pfinet translator bound on /servers/socket/2 -> /dev/eth0 ("+s.ipv4+")\n"+
			"- Passive ftpfs hostmux set on /mnt/ftp (check with showtrans /mnt/ftp)\n"+
			"- Remember: 32-bit hurd-i386 Mach VM space caps at ~2GB; keep build jobs at -j1\n"+
			"- SysV init only (no systemd on Hurd); use 'service <name> status'\n")
	s.putFile("/home/gnu/check-translators.sh", "gnu", "gnu", 0o755, epochMaint,
		"#!/bin/sh\nfor p in / /proc /tmp /servers/socket/2 /dev/null; do\n  echo \"$p -> $(showtrans \"$p\")\"\ndone\n")

	peers := []string{s.jumpIP, s.peerIP(1), "buildd-hurd.gnu.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/gnu/.ssh", "gnu", "gnu", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/gnu", "gnu", "gnu", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")

	s.backupConfig("/etc/network/interfaces", "/etc/network/interfaces.orig", "#", "before static pfinet address")
	s.seedBoringDocs("/home/gnu/Documents", "gnu", "gnu", false)
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)

	s.prependOrPut("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "gnu"))
	s.putFile("/var/log/syslog", "root", "adm", 0o640, epochToday, fmt.Sprintf(
		"%s %s rsyslogd: [origin software=\"rsyslogd\"] start\n"+
			"%s %s sshd[248]: Server listening on 0.0.0.0 port 22.\n",
		s.now.Add(-5*time.Hour).Format(time.Stamp), s.host,
		s.now.Add(-5*time.Hour).Format(time.Stamp), s.host,
	))
	s.seedTmpDebris("root")
}
