package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedSolaris() {
	s.prependOrPut("/export/home/admin/.bash_history", "admin", "staff", 0o600, epochToday,
		"svcs -xv\nzpool status -x\nbeadm list\nprtdiag -v | head -n 30\nexit\n")
	s.prependOrPut("/export/home/oracle/.bash_history", "oracle", "staff", 0o600, epochRecent,
		"df -h /export/home/oracle\nps -ef | grep ora_\nls -la\nexit\n")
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
	s.seedKornHistory("/home/nimadm/.sh_history", "nimadm", "staff",
		"lsnim -t mksysb\nlsnim -l master\ndf -g\nerrpt | head\nexit\n")
	s.seedKornHistory("/home/admin/.sh_history", "admin", "staff",
		"lparstat -i\nlsvg -o\nlsdev -Cc disk\nerrpt | head\nexit\n")
	s.seedKornHistory("/home/oracle/.sh_history", "oracle", "staff",
		"df -g /home/oracle\nps -ef | grep ora_\nuptime\nexit\n")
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
		"set path=(/bin /usr/bin /usr/ucb /usr/local/bin)\nalias ll 'ls -la'\nset history=100\nset savehist=100\n")
	s.prependOrPut("/usr/users/dreed/.history", "dreed", "users", 0o600, epochRecent,
		"df\nls -lt\nps aux\nmore README\nlogout\n")
	s.putFile("/usr/users/dreed/README", "dreed", "users", 0o644, epochMaint,
		"Old FORTRAN plots moved to tape archive.\n")
	s.seedTmpDebris("system")
}

func (s *seeder) seedUnixWare() {
	s.seedKornHistory("/home/admin/.sh_history", "admin", "other",
		"uname -X\npsrinfo -v\nswap -l\ntail -n 25 /var/adm/log/osmlog\nexit\n")
	s.seedKornHistory("/home/deploy/.sh_history", "deploy", "other",
		"pkginfo\ndf -k\nls -lt /var/spool/pkg\nexit\n")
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

// The Hurd node is a porter's box: gnu builds the Hurd and chases hurd-i386
// FTBFS bugs, ops keeps it patched, and it moved from gnumach's in-kernel
// IDE driver to rumpdisk in the summer.
func (s *seeder) seedHurd() {
	stamp := func(ago time.Duration) string { return s.now.Add(-ago).Format(time.Stamp) }
	day := func(ago time.Duration) string { return s.now.Add(-ago).Format("2006-01-02 15:04:05") }

	s.prependOrPut("/root/.bash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"uname -a",
		"showtrans /servers/socket/2",
		"fsysopts /",
		"ps -ef | grep /hurd/",
		"showtrans /dev/wd0s1",
		"apt update && apt upgrade",
		"dpkg --print-architecture",
		"vmstat",
		"tail -n 25 /var/log/auth.log",
	}, "\n")+"\n")

	s.prependOrPut("/home/gnu/.bash_history", "gnu", "gnu", 0o600, epochToday, strings.Join([]string{
		"showtrans /dev/null /proc /mnt/ftp",
		"portinfo 1",
		"storeinfo /",
		"cd ~/src/hurd && git log --oneline | head",
		"make -j1 2>&1 | tail -n 40",
		"rpctrace ls /servers 2>&1 | head",
		"settrans -ac ~/ftp /hurd/hostmux /hurd/ftpfs /",
		"ls ~/ftp/ftp.gnu.org/gnu/hurd",
		"cat ~/hurd-notes.txt",
		"exit",
	}, "\n")+"\n")
	s.prependOrPut("/home/ops/.bash_history", "ops", "ops", 0o600, epochRecent, strings.Join([]string{
		"sudo apt update",
		"apt list --upgradable",
		"sudo service ssh status",
		"df -h",
		"free -m",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/deploy/.bash_history", "deploy", "deploy", 0o600, epochMaint, "ls\nuname -a\nexit\n")

	s.putFile("/home/gnu/hurd-notes.txt", "gnu", "gnu", 0o644, epochRecent,
		"Debian GNU/Hurd ("+s.host+") notes:\n"+
			"- pfinet translator bound on /servers/socket/2 -> /dev/eth0 ("+s.ipv4+"); /dev/eth0 is devnode on netdde\n"+
			"- Disk is rumpdisk (wd0) since Aug; grub passes noide. Old hd0 lines left commented in fstab.\n"+
			"- Passive ftpfs hostmux set on /mnt/ftp (check with showtrans /mnt/ftp)\n"+
			"- 32-bit hurd-i386 Mach VM space caps at ~2GB; keep build jobs at -j1\n"+
			"- SysV init only (no systemd on Hurd); use 'service <name> status'\n"+
			"- No netstat/ss/lsof here; use 'fuser -n tcp 22' or portinfo\n"+
			"- If ext2fs comes up read-only after a crash: fsysopts / --writable\n")
	s.putFile("/home/gnu/check-translators.sh", "gnu", "gnu", 0o755, epochMaint,
		"#!/bin/sh\nfor p in / /proc /tmp /servers/socket/2 /dev/null /dev/eth0; do\n  echo \"$p -> $(showtrans \"$p\")\"\ndone\n")
	s.putFile("/home/gnu/.gitconfig", "gnu", "gnu", 0o644, epochInstall,
		"[user]\n\tname = GNU Hurd Hacker\n\temail = gnu@"+s.host+"\n[sendemail]\n\tto = bug-hurd@gnu.org\n")
	s.putFile("/home/gnu/src/hurd/.git/config", "gnu", "gnu", 0o644, epochInstall,
		"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"+
			"[remote \"origin\"]\n\turl = https://git.savannah.gnu.org/git/hurd/hurd.git\n"+
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"master\"]\n\tremote = origin\n\tmerge = refs/heads/master\n")
	s.putFile("/home/gnu/src/hurd/.git/HEAD", "gnu", "gnu", 0o644, epochRecent, "ref: refs/heads/master\n")
	s.putFile("/home/gnu/build.log", "gnu", "gnu", 0o644, epochToday,
		"make[1]: Entering directory '/home/gnu/src/hurd/build/ext2fs'\n"+
			"gcc -std=gnu99 -O2 -g -Wall -D_GNU_SOURCE -c ../../ext2fs/pager.c -o pager.o\n"+
			"../../ext2fs/pager.c:1410:7: warning: unused variable 'err' [-Wunused-variable]\n"+
			"make[1]: Leaving directory '/home/gnu/src/hurd/build/ext2fs'\n"+
			"make[1]: Entering directory '/home/gnu/src/hurd/build/pfinet'\n"+
			"make[1]: Nothing to be done for 'all'.\n")
	s.putFile("/home/gnu/patches/0001-pfinet-fix-SIOCGIFHWADDR-on-devnode.patch", "gnu", "gnu", 0o644, epochRecent,
		"From 3f2c9a1e Mon Sep 17 00:00:00 2001\nFrom: GNU Hurd Hacker <gnu@"+s.host+">\n"+
			"Subject: [PATCH] pfinet: fix SIOCGIFHWADDR on devnode interfaces\n\n---\n"+
			" pfinet/iioctl-ops.c | 4 ++--\n 1 file changed, 2 insertions(+), 2 deletions(-)\n")

	peers := []string{s.jumpIP, s.peerIP(1), "buildd-hurd.gnu.local", "git.savannah.gnu.org"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "root", peers)
	s.seedSSHKnownHosts("/home/gnu/.ssh", "gnu", "gnu", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "root", "bash")
	s.seedUnixDotfiles("/home/gnu", "gnu", "gnu", "bash")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "bash")

	s.backupConfig("/etc/network/interfaces", "/etc/network/interfaces.orig", "#", "before static pfinet address")
	s.backupConfig("/etc/fstab", "/etc/fstab.hd0", "#", "pre-rumpdisk fstab")
	s.seedBoringDocs("/home/gnu/Documents", "gnu", "gnu", false)
	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "root", false)

	s.prependOrPut("/var/log/auth.log", "root", "adm", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "gnu"))
	s.putFile("/var/log/syslog", "root", "adm", 0o640, epochToday, fmt.Sprintf(
		"%s %s rsyslogd: [origin software=\"rsyslogd\" swVersion=\"8.2408.0\"] rsyslogd was HUPed\n"+
			"%s %s CRON[3121]: (gnu) CMD (cd $HOME/src/hurd && git pull -q && make -j1 >$HOME/build.log 2>&1)\n"+
			"%s %s CRON[3410]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)\n"+
			"%s %s sshd[%d]: Server listening on 0.0.0.0 port 22.\n"+
			"%s %s CRON[3802]: (gnu) CMD ($HOME/check-translators.sh >/dev/null 2>&1)\n",
		stamp(20*time.Hour), s.host, stamp(18*time.Hour), s.host, stamp(5*time.Hour+43*time.Minute), s.host,
		stamp(5*time.Hour), s.host, 248, stamp(14*time.Minute), s.host,
	))
	s.putSynthetic("/var/log/syslog.1.gz", "root", "adm", 0o640, epochRecent, magicGzip, 6<<10, 21<<10)
	s.putFile("/var/log/dmesg", "root", "adm", 0o640, epochToday,
		"GNU Mach 1.8+git20240714-486\nAT386 boot: physical memory from 0x0 to 0x7ffdf000\n"+
			"module 2: rumpdisk --next-task=${fs-task}\nrumpdisk: wd0 at atabus0 drive 0\n"+
			"Hurd server bootstrap: pci-arbiter acpi rumpdisk ext2fs exec startup proc auth.\n")
	s.putFile("/var/log/apt/history.log", "root", "adm", 0o640, epochRecent, fmt.Sprintf(
		"\nStart-Date: %s\nCommandline: apt upgrade\nRequested-By: ops (1001)\n"+
			"Upgrade: hurd:hurd-i386 (1:0.9.git20240620-1, 1:0.9.git20240714-4), "+
			"hurd-libs0.3:hurd-i386 (1:0.9.git20240620-1, 1:0.9.git20240714-4), "+
			"gnumach-image-1.8-486:hurd-i386 (2:1.8+git20240615-1, 2:1.8+git20240714-2)\nEnd-Date: %s\n"+
			"\nStart-Date: %s\nCommandline: apt install git build-essential mig\nRequested-By: gnu (1000)\n"+
			"Install: git:hurd-i386 (1:2.45.2-1), mig:hurd-i386 (1.8+git20231217-2)\nEnd-Date: %s\n",
		day(9*24*time.Hour), day(9*24*time.Hour-14*time.Minute),
		day(40*24*time.Hour), day(40*24*time.Hour-6*time.Minute),
	))
	s.putFile("/var/log/dpkg.log", "root", "adm", 0o644, epochRecent, fmt.Sprintf(
		"%s upgrade hurd:hurd-i386 1:0.9.git20240620-1 1:0.9.git20240714-4\n"+
			"%s status installed hurd:hurd-i386 1:0.9.git20240714-4\n"+
			"%s upgrade gnumach-image-1.8-486:hurd-i386 2:1.8+git20240615-1 2:1.8+git20240714-2\n"+
			"%s status installed gnumach-image-1.8-486:hurd-i386 2:1.8+git20240714-2\n",
		day(9*24*time.Hour), day(9*24*time.Hour-3*time.Minute), day(9*24*time.Hour-5*time.Minute), day(9*24*time.Hour-9*time.Minute),
	))
	s.putFile("/var/mail/root", "root", "mail", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nSubject: Cron <root@%s> test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n\n"+
			"/etc/cron.daily/apt-compat:\nW: Failed to fetch http://deb.debian.org/debian-ports/dists/unreleased/InRelease  "+
			"Temporary failure resolving 'deb.debian.org'\n",
		s.host, s.now.Add(-17*time.Hour).Format(time.ANSIC), s.host,
	))
	s.seedTmpDebris("root")
}

// AT&T Korn shell histories have a version header and NUL-terminated records
// starting at even offsets. The recorded command includes its newline.
func (s *seeder) seedKornHistory(file, owner, group, commands string) {
	if _, _, exists := s.readBase(file); exists {
		return
	}
	var data strings.Builder
	data.WriteString("\x81\x01")
	for command := range strings.Lines(commands) {
		data.WriteString(command)
		data.WriteByte(0)
		if data.Len()%2 != 0 {
			data.WriteByte(0)
		}
	}
	s.putFile(file, owner, group, 0o600, epochRecent, data.String())
}

func (s *seeder) seedMacOS() {
	s.prependOrPut("/private/var/root/.bash_history", "root", "wheel", 0o600, epochToday,
		"sw_vers\nlaunchctl list | grep ssh\ndiskutil list\nsoftwareupdate --history\nexit\n")
	s.prependOrPut("/private/var/root/.zsh_history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"sw_vers",
		"launchctl list | grep ssh",
		"df -h",
		"pmset -g",
	}, "\n")+"\n")
	s.prependOrPut("/Users/mara/.zsh_history", "mara", "staff", 0o600, epochRecent, strings.Join([]string{
		"ls -la ~/bin",
		"tail -n 20 /tmp/archive-scan.log",
		"diskutil list",
		"exit",
	}, "\n")+"\n")
	s.putFile("/Users/mara/Desktop/studio-checklist.txt", "mara", "staff", 0o644, epochMaint,
		"1. Check Time Machine snapshot on studio-nas\n2. Verify archive-scan.sh completed cleanly\n")
	s.putFile("/private/var/log/system.log", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "mara"))
	s.putFile("/private/tmp/archive-scan.log", "mara", "staff", 0o644, epochRecent,
		"archive-scan: verified 412 reels (0 checksum mismatches)\n")
}

func (s *seeder) seedRhapsody() {
	s.putFile("/private/var/root/.cshrc", "root", "wheel", 0o644, epochInstall,
		"set path = (/sbin /usr/sbin /bin /usr/bin /usr/local/bin)\n")
	s.prependOrPut("/Users/mara/.history", "mara", "wheel", 0o600, epochRecent,
		"uname -a\nnidump passwd .\nps aux\n")
	s.putFile("/Users/mara/Documents/yellowbox-notes.txt", "mara", "wheel", 0o644, epochMaint,
		"Rhapsody DR2 build checklist: check NetInfo local domain and OpenSSH 2.x host key.\n")
	s.putFile("/private/var/log/system.log", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "mara"))
}

func (s *seeder) seedNeXTStep() {
	s.prependOrPut("/Users/mara/.history", "mara", "wheel", 0o600, epochRecent,
		"hostinfo\nnidump hosts .\nps aux\n")
	s.putFile("/Users/mara/README.txt", "mara", "wheel", 0o644, epochMaint,
		"NeXTstation Turbo (MC68040): NetInfo backup stored on optical cartridge #3.\n")
	s.putFile("/usr/adm/messages", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "mara"))
	s.putFile("/private/tmp/npd.log", "root", "wheel", 0o644, epochRecent,
		"npd: LaserPrinter queue idle\n")
}

func (s *seeder) seedIRIX() {
	s.putFile("/usr/people/mara/.cshrc", "mara", "users", 0o644, epochInstall,
		"setenv PATH /usr/sbin:/usr/bsd:/sbin:/usr/bin:/bin:/usr/freeware/bin\nset history=100\nset savehist=100\n")
	s.prependOrPut("/usr/people/mara/.history", "mara", "users", 0o600, epochRecent,
		"hinv\ndf -k /shots\nversions | grep xfs\nls -lt /shots\nlogout\n")
	s.putFile("/usr/people/mara/render-notes.txt", "mara", "users", 0o644, epochMaint,
		"O2 R5000SC (IP32): /shots XFS partition checked; Maya batch queue paused overnight.\n")
	s.putFile("/var/adm/SYSLOG", "root", "sys", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "mara"))
	s.putFile("/usr/tmp/xfs_check.log", "root", "sys", 0o644, epochRecent,
		"xfs_check: /dev/dsk/dks0d2s0 clean\n")
}
