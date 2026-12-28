package livedin

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedOpenBSD() {
	for _, account := range []struct{ home, user, group string }{
		{"/root", "root", "wheel"},
		{"/home/ops", "ops", "ops"},
		{"/home/admin", "admin", "admin"},
	} {
		s.prependOrPut(account.home+"/.profile", account.user, account.group, 0o644, epochInstall,
			"export HISTFILE=\"$HOME/.ksh_history\"\n")
	}
	s.prependOrPut("/home/admin/.ksh_history", "admin", "admin", 0o600, epochRecent,
		"syspatch -c\ndoas pfctl -s info\nrcctl ls failed\ndf -h\nexit\n")
	s.prependOrPut("/root/.ksh_history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"pfctl -nf /etc/pf.conf",
		"pfctl -f /etc/pf.conf",
		"pfctl -si | head -n 20",
		"rcctl check",
		"syspatch -c",
		"tail -n 30 /var/log/authlog",
		"mail",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.ksh_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"doas pfctl -sr",
		"tail -n 25 /var/log/authlog",
		"df -h",
		"cat /etc/rc.conf.local",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(20), "fw-secondary.lab.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "wheel", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "wheel", "ksh")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "ksh")

	// Authentic OpenBSD /etc/security daily backups under /var/backups.
	s.backupConfig("/etc/pf.conf", "/etc/pf.conf.old", "#", "previous ruleset before wireguard peer update")
	s.backupConfig("/etc/pf.conf", "/var/backups/etc_pf.conf.current", "#", "OpenBSD security(8) backup")
	s.backupConfig("/etc/pf.conf", "/var/backups/etc_pf.conf.backup", "#", "previous security(8) backup")
	s.backupConfig("/etc/rc.conf.local", "/var/backups/etc_rc.conf.local.current", "#", "OpenBSD security(8) backup")
	s.putFile("/root/syspatch.log", "root", "wheel", 0o644, epochMaint,
		"Get/Verify syspatch80-001_x509.tgz 100%\nInstalling patch 001_x509\n"+
			"Get/Verify syspatch80-002_pf.tgz 100%\nInstalling patch 002_pf\n")

	// Classic OpenBSD daily(8) / security(8) mail in /var/mail/root.
	s.putFile("/var/mail/root", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nTo: root\nSubject: %s daily insecurity output\n\n"+
			"Checking special files and directories.\n"+
			"======\n/etc/pf.conf diffs (-OLD  +NEW)\n======\n"+
			"--- /var/backups/etc_pf.conf.current\n+++ /etc/pf.conf\n"+
			"@@ -2,1 +2,2 @@\n block return\n+pass in on egress proto udp to port 51820\n\n"+
			"From root@%s %s\nTo: root\nSubject: %s daily output\n\n"+
			"Uptime: 31 days, 8:14, 0 users, load averages: 0.04, 0.06, 0.05\n"+
			"Filesystem     Size    Used   Avail Capacity  Mounted on\n"+
			"/dev/sd0a     1005M    142M    813M    15%%    /\n",
		s.host, s.now.Add(-9*time.Hour).Format(time.ANSIC), s.host,
		s.host, s.now.Add(-8*time.Hour).Format(time.ANSIC), s.host,
	))

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "wheel", false)

	// Enrich OpenBSD logs & rotated gzips.
	s.prependOrPut("/var/log/authlog", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/authlog.0.gz", "root", "wheel", 0o640, epochRecent, magicGzip, 5<<10, 18<<10)
	s.putSynthetic("/var/log/messages.0.gz", "root", "wheel", 0o640, epochMaint, magicGzip, 8<<10, 24<<10)
	s.seedTmpDebris("wheel")
	s.prependOrPut("/home/mellis/.profile", "mellis", "mellis", 0o644, epochInstall,
		"export HISTFILE=\"$HOME/.ksh_history\"\nexport PS1='\\h\\$ '\n")
	s.putFile("/home/mellis/.ksh_history", "mellis", "mellis", 0o600, epochRecent, "doas pfctl -si\nrcctl ls started\nexit\n")
}

func (s *seeder) seedFreeBSD() {
	s.seedFreeBSDHistory("/home/admin/.sh_history", "admin", "admin", epochRecent,
		"freebsd-version -ku\nzpool status -x\nservice sshd status\npkg audit -F\nexit\n")
	s.seedFreeBSDHistory("/home/deploy/.sh_history", "deploy", "deploy", epochRecent,
		"sockstat -4 -l\nservice nginx status\nls -lt /usr/local/www\nexit\n")
	s.seedFreeBSDHistory("/root/.sh_history", "root", "wheel", epochToday, strings.Join([]string{
		"zpool status -x",
		"zfs list -t snapshot | tail -n 15",
		"pkg audit -F",
		"freebsd-update fetch",
		"service sshd status",
		"tail -n 30 /var/log/auth.log",
		"mail",
	}, "\n")+"\n")

	s.seedFreeBSDHistory("/home/ops/.sh_history", "ops", "ops", epochToday, strings.Join([]string{
		"zfs list",
		"df -h",
		"ls -la ~/Documents",
		"sockstat -4 -l",
		"cat /etc/rc.conf",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50), "dr-zfs.lab.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "wheel", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "wheel", "sh")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "sh")

	s.backupConfig("/etc/rc.conf", "/etc/rc.conf.bak", "#", "saved before enabling pf_enable")
	s.backupConfig("/etc/pf.conf", "/etc/pf.conf.20261012", "#", "backup prior to ssh rate limit test")
	s.putFile("/var/backups/master.passwd.bak", "root", "wheel", 0o600, epochRecent,
		"# periodic(8) backup of /etc/master.passwd\n")
	s.putFile("/var/backups/group.bak", "root", "wheel", 0o644, epochRecent,
		"wheel:*:0:root,ops\noperator:*:5:root\n")

	s.putFile("/var/mail/root", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nSubject: %s daily run output\n\n"+
			"Checking status of zfs pools:\nall pools are healthy\n\n"+
			"Network interface status:\nName    Mtu Network       Address              Ipkts Ierrs\n"+
			"igb0   1500 %s0/24     %s        4821902     0\n\n"+
			"Security check:\n    (output mailed separately)\n",
		s.host, s.now.Add(-7*time.Hour).Format(time.ANSIC), s.host, s.subnetPfx, s.ipv4,
	))

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "wheel", false)
	s.seedMySQLBackupSiblings("wheel")

	s.prependOrPut("/var/log/auth.log", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/auth.log.0.bz2", "root", "wheel", 0o640, epochRecent, []byte{'B', 'Z', 'h', '9'}, 6<<10, 22<<10)
	s.putSynthetic("/var/log/messages.0.bz2", "root", "wheel", 0o644, epochMaint, []byte{'B', 'Z', 'h', '9'}, 12<<10, 38<<10)
	s.seedTmpDebris("wheel")
	s.putFile("/tmp/zfs-send.err", "ops", "ops", 0o644, epochMaint,
		"cannot receive incremental stream: most recent snapshot of backup/beastie-01 does not match incremental source\n")
	s.putFile("/home/ahansen/.shrc", "ahansen", "ahansen", 0o644, epochInstall, "PS1=\"\\u@\\h:\\w \\$ \"\n")
	s.seedFreeBSDHistory("/home/ahansen/.sh_history", "ahansen", "ahansen", epochRecent, "zpool status\npkg info | wc -l\nexit\n")
}

func (s *seeder) seedFreeBSDHistory(file, owner, group string, age ageEpoch, commands string) {
	const header = "_HiStOrY_V2_\n"
	if previous, _, ok := s.readBase(file); ok {
		commands = strings.TrimSuffix(previous, "\n") + "\n" + commands
		commands = strings.TrimPrefix(commands, header)
	}
	s.putFile(file, owner, group, 0o600, age, header+commands)
}

func (s *seeder) seedNetBSDVax() {
	s.putFile("/root/.sh_history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"dmesg | head -n 30",
		"df -k",
		"npfctl show",
		"ps aux",
		"tail -n 20 /var/log/authlog",
		"ls -la /root",
	}, "\n")+"\n")
	s.putFile("/home/ops/.sh_history", "ops", "users", 0o600, epochRecent, strings.Join([]string{
		"uptime",
		"vmstat 1 3",
		"cat notes.txt",
		"ls -la /tmp",
		"exit",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), "simh-host.retro.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "wheel", peers)
	s.seedUnixDotfiles("/root", "root", "wheel", "sh")
	s.seedUnixDotfiles("/home/ops", "ops", "users", "sh")

	s.backupConfig("/etc/rc.conf", "/etc/rc.conf.old", "#", "previous rc.conf before npf=YES")
	s.backupConfig("/etc/npf.conf", "/etc/npf.conf.bak", "#", "saved working npf rules")

	s.putFile("/home/ops/notes.txt", "ops", "users", 0o644, epochRecent,
		"VAXstation 4000/90 (KA49) maintenance log:\n"+
			"- 64MB RAM populated; avoid running parallel cc builds (swaps hard on sd0b)\n"+
			"- Original DEC RZ26 (1001 MB) on internal SCSI bus (asc0 target 0) still spins cleanly\n"+
			"- Keep serial console cable attached to terminal server port 4\n")
	s.putFile("/home/ops/dead.letter", "ops", "users", 0o600, epochMaint,
		"Subject: serial console cable\nCheck pinout on MMJ adapter before next reboot.\n")
	s.putFile("/root/README-vax.txt", "root", "wheel", 0o644, epochInstall,
		"NetBSD 10.1/vax host ("+s.host+").\nBinary packages cached in /var/tmp/pkgin.\n")

	s.putFile("/var/mail/root", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nSubject: %s daily output\n\n"+
			"Uptime: 64 days, 2:11, load averages: 0.12, 0.14, 0.10\n"+
			"Checking disk space:\n/dev/sd0a  912M  418M  448M  48%% /\n",
		s.host, s.now.Add(-8*time.Hour).Format(time.ANSIC), s.host,
	))
	s.putFile("/var/log/authlog", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/messages.0.gz", "root", "wheel", 0o644, epochMaint, magicGzip, 4<<10, 14<<10)
	s.putFile("/var/tmp/dmesg.boot.old", "root", "wheel", 0o644, epochMaint,
		"NetBSD 10.1 (GENERIC) #0: Sun Dec 15 14:22:08 UTC 2024\n"+
			"VAXstation 4000/90\ntotal memory = 65536 KB\nle0 at vsbus0 csr 0x200e0000\n")
	s.prependOrPut("/home/pberg/.profile", "pberg", "users", 0o644, epochInstall,
		"export EDITOR=vi\nexport HISTFILE=\"$HOME/.ksh_history\"\n")
	if _, _, exists := s.readBase("/home/pberg/.ksh_history"); !exists {
		// NetBSD pdksh stores each command with a big-endian event number.
		history := []byte{0xab, 0xcd}
		event := uint32(1)
		for _, command := range []string{"uname -a", "dmesg | tail -n 20", "vmstat 1 5", "ls -lh /var/tmp", "exit"} {
			history = append(history, 0xff)
			history = binary.BigEndian.AppendUint32(history, event)
			history = append(history, command...)
			history = append(history, 0)
			event++
		}
		s.putFile("/home/pberg/.ksh_history", "pberg", "users", 0o600, epochRecent, string(history))
	}
	s.putFile("/home/pberg/vax-notes.txt", "pberg", "users", 0o644, epochMaint,
		"SIMH vs real KA49 benchmarks saved on /var/tmp.\n")
	s.seedTmpDebris("wheel")
}

// The DragonFly node is a storage and reporting box: Matthew (dillon) looks
// after HAMMER2 and the nightly snapshots, ops runs it day to day, and the
// deploy account pushes the Next.js portal. Root and dillon use csh, so
// their history is ~/.history; the others use sh.
func (s *seeder) seedDragonFlyBSD() {
	stamp := func(ago time.Duration) string { return s.now.Add(-ago).Format(time.Stamp) }

	s.prependOrPut("/root/.history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"hammer2 pfs-list",
		"hammer2 stat /",
		"cat /var/log/cron | tail -n 20",
		"pkg audit -F",
		"pkg upgrade -n",
		"pfctl -sr",
		"sockstat -4 -l",
		"service postgresql status",
		"tail -n 30 /var/log/auth.log",
		"mail",
	}, "\n")+"\n")
	s.putFile("/root/.cshrc", "root", "wheel", 0o644, epochInstall,
		"# $DragonFly: src/etc/root/dot.cshrc$\n"+
			"alias h\t\thistory 25\nalias j\t\tjobs -l\nalias la\tls -aF\nalias lf\tls -FA\nalias ll\tls -lAF\n\n"+
			"umask 22\nset path = (/sbin /bin /usr/sbin /usr/bin /usr/pkg/bin /usr/local/sbin /usr/local/bin $HOME/bin)\n"+
			"setenv EDITOR vi\nsetenv PAGER less\nsetenv BLOCKSIZE K\n\n"+
			"if ($?prompt) then\n\tset prompt = \"%N@%m:%~ %# \"\n\tset filec\n\tset history = 1000\n"+
			"\tset savehist = (1000 merge)\n\tset autolist = ambiguous\nendif\n")

	s.prependOrPut("/home/ops/.sh_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"hammer2 pfs-list",
		"df -h",
		"sysctl vfs.hammer2.dedup_enable",
		"sudo service opsportal restart",
		"tail -f /var/log/opsportal.log",
		"psql -U postgres hammer_meta -c 'select count(*) from volumes'",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/ops/.shrc", "ops", "ops", 0o644, epochInstall,
		"# $DragonFly: src/share/skel/dot.shrc$\nEDITOR=vi; export EDITOR\nPAGER=less; export PAGER\n"+
			"PS1=\"\\u@\\h:\\w \\\\$ \"\nalias ll='ls -laFo'\n")

	s.prependOrPut("/home/dillon/.cshrc", "dillon", "dillon", 0o644, epochInstall,
		"set prompt = '%n@%m:%~ %# '\nsetenv EDITOR vi\nset history = 2000\nset savehist = (2000 merge)\n")
	s.putFile("/home/dillon/.history", "dillon", "dillon", 0o600, epochRecent, strings.Join([]string{
		"hammer2 -s / info",
		"hammer2 bulkfree /",
		"hammer2 pfs-list",
		"sudo hammer2 snapshot / ROOT.pre-upgrade",
		"vi ~/hammer2-notes.txt",
		"logout",
	}, "\n")+"\n")
	s.putFile("/home/dillon/hammer2-notes.txt", "dillon", "dillon", 0o644, epochRecent,
		"DragonFly BSD 6.4 ("+s.host+") HAMMER2 notes:\n"+
			"- Nightly snapshot ROOT.YYYYMMDD.HHMMSS from root's crontab (/root/bin/h2snap.sh);\n"+
			"  hammer2 cleanup prunes anything past 14 days\n"+
			"- BUILD PFS holds /var/log, /var/tmp, /usr/obj, ... via null mounts so they stay\n"+
			"  out of ROOT snapshots. Do NOT move the postgres data dir there.\n"+
			"- dedup is on (vfs.hammer2.dedup_enable=1); bulkfree weekly frees ~1.5G\n"+
			"- DPorts mirror pinned to Avalon LATEST; run pkg audit before upgrades\n"+
			"- igb1 is cabled to the backup VLAN but unconfigured until the switch port is tagged\n")

	s.putFile("/home/deploy/.sh_history", "deploy", "deploy", 0o600, epochRecent, strings.Join([]string{
		"cd /usr/local/www/opsportal",
		"git pull --ff-only",
		"npm ci --omit=dev",
		"npm run build",
		"sudo service opsportal restart",
		"exit",
	}, "\n")+"\n")
	s.putFile("/home/deploy/deploy-opsportal.sh", "deploy", "deploy", 0o755, epochMaint,
		"#!/bin/sh\nset -e\ncd /usr/local/www/opsportal\ngit fetch origin && git checkout -q \"${1:-main}\"\n"+
			"npm ci --omit=dev && npm run build\nsudo service opsportal restart\n"+
			"logger -t deploy \"opsportal deployed $(git rev-parse --short HEAD)\"\n")
	s.putFile("/home/deploy/.gitconfig", "deploy", "deploy", 0o644, epochInstall,
		"[user]\n\tname = Release Deploy\n\temail = deploy@"+s.host+"\n[pull]\n\tff = only\n")
	s.putFile("/home/admin/.sh_history", "admin", "admin", 0o600, epochMaint,
		"passwd\nsudo pw usermod deploy -G www\nid deploy\nexit\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50), "mirror-dfly.corp.local", "backup01.corp.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "wheel", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedSSHKnownHosts("/home/dillon/.ssh", "dillon", "dillon", peers)
	s.seedSSHKnownHosts("/home/deploy/.ssh", "deploy", "deploy", []string{"git.corp.local", s.jumpIP})
	s.seedUnixDotfiles("/root", "root", "wheel", "csh")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "sh")
	s.seedUnixDotfiles("/home/dillon", "dillon", "dillon", "csh")

	s.backupConfig("/etc/rc.conf", "/etc/rc.conf.bak", "#", "saved before enabling pf_enable")
	s.backupConfig("/etc/pf.conf", "/etc/pf.conf.orig", "#", "pre-audit ruleset")
	s.backupConfig("/etc/fstab", "/etc/fstab.20261012", "#", "before moving /var/log onto the BUILD PFS")
	s.putFile("/var/backups/master.passwd.bak", "root", "wheel", 0o600, epochRecent,
		"# periodic(8) backup of /etc/master.passwd\n")
	s.putSynthetic("/var/backups/hammer_meta.sql.gz", "root", "wheel", 0o640, epochToday, magicGzip, 180<<10, 640<<10)

	s.putFile("/var/mail/root", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nTo: root\nSubject: %s daily run output\n\n"+
			"Removing stale files from /var/preserve:\n\n"+
			"Cleaning out old system announcements:\n\n"+
			"Backup passwd and group files:\n\n"+
			"Verifying group file syntax:\n/etc/group is fine\n\n"+
			"Disk status:\nFilesystem                       Size   Used  Avail Capacity  Mounted on\n"+
			"/dev/serno/S4P2NF0M318417.s1d    457G    48G   408G    11%%    /\n\n"+
			"Network interface status:\nName    Mtu Network       Address              Ipkts Ierrs\n"+
			"igb0   1500 %s0/24     %s        6802417     0\n\n"+
			"Checking status of HAMMER2 filesystems:\n"+
			"/: 14 snapshots, bulkfree last run %s\n\n"+
			"-- End of daily output --\n",
		s.host, s.now.Add(-21*time.Hour).Format(time.ANSIC), s.host, s.subnetPfx, s.ipv4,
		s.now.AddDate(0, 0, -3).Format("2006-01-02"),
	))

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "wheel", false)
	s.seedMySQLBackupSiblings("wheel")

	s.prependOrPut("/var/log/auth.log", "root", "wheel", 0o600, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/auth.log.0.bz2", "root", "wheel", 0o600, epochRecent, []byte{'B', 'Z', 'h', '9'}, 5<<10, 19<<10)
	s.prependOrPut("/var/log/messages", "root", "wheel", 0o644, epochToday, fmt.Sprintf(
		"%s %s h2snap: snapshot ROOT.%s created\n"+
			"%s %s dntpd[528]: issuing offset adjustment: 0.004128s\n"+
			"%s %s kernel: igb0: link state changed to DOWN\n"+
			"%s %s kernel: igb0: link state changed to UP\n"+
			"%s %s sudo[41022]:      ops : TTY=pts/1 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/sbin/service opsportal restart\n",
		stamp(21*time.Hour), s.host, s.now.Add(-21*time.Hour).Format("20060102.150405"),
		stamp(14*time.Hour), s.host,
		stamp(9*time.Hour), s.host,
		stamp(9*time.Hour-4*time.Second), s.host,
		stamp(4*time.Hour), s.host,
	))
	s.putSynthetic("/var/log/messages.0.bz2", "root", "wheel", 0o644, epochMaint, []byte{'B', 'Z', 'h', '9'}, 9<<10, 31<<10)
	s.putFile("/var/log/cron", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"%s %s /usr/sbin/cron[61204]: (root) CMD (/usr/local/bin/pg_dump -U postgres hammer_meta | gzip > /var/backups/hammer_meta.sql.gz)\n"+
			"%s %s /usr/sbin/cron[61377]: (root) CMD (periodic daily)\n"+
			"%s %s /usr/sbin/cron[61402]: (root) CMD (/root/bin/h2snap.sh >/dev/null 2>&1)\n"+
			"%s %s /usr/sbin/cron[63118]: (root) CMD (newsyslog)\n",
		stamp(22*time.Hour), s.host, stamp(21*time.Hour+9*time.Minute), s.host,
		stamp(21*time.Hour), s.host, stamp(time.Hour), s.host,
	))
	s.putFile("/var/log/maillog", "root", "wheel", 0o640, epochToday, fmt.Sprintf(
		"%s %s dma[61390]: new mail from user=root uid=0 envelope_from=<root@%s>\n"+
			"%s %s dma[61390]: mail to=<ops@corp.local> delivered to mail.corp.local\n",
		stamp(21*time.Hour), s.host, s.host, stamp(21*time.Hour), s.host,
	))
	s.seedTmpDebris("wheel")
}
