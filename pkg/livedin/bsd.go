package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedOpenBSD() {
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
	s.putFile("/home/mellis/.profile", "mellis", "mellis", 0o644, epochInstall, "export PS1='\\h\\$ '\n")
	s.putFile("/home/mellis/.ksh_history", "mellis", "mellis", 0o600, epochRecent, "doas pfctl -si\nrcctl ls started\nexit\n")
}

func (s *seeder) seedFreeBSD() {
	s.prependOrPut("/root/.sh_history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"zpool status -x",
		"zfs list -t snapshot | tail -n 15",
		"pkg audit -F",
		"freebsd-update fetch",
		"service sshd status",
		"tail -n 30 /var/log/auth.log",
		"mail",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.sh_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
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
	s.putFile("/home/ahansen/.sh_history", "ahansen", "ahansen", 0o600, epochRecent, "zpool status\npkg info | wc -l\nexit\n")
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
	s.putFile("/home/pberg/.profile", "pberg", "users", 0o644, epochInstall, "export EDITOR=vi\n")
	s.putFile("/home/pberg/vax-notes.txt", "pberg", "users", 0o644, epochMaint,
		"SIMH vs real KA49 benchmarks saved on /var/tmp.\n")
	s.seedTmpDebris("wheel")
}

func (s *seeder) seedDragonFlyBSD() {
	s.prependOrPut("/root/.sh_history", "root", "wheel", 0o600, epochToday, strings.Join([]string{
		"hammer2 pfs-list",
		"hammer2 stat /",
		"pkg info | head -n 20",
		"pfctl -sr",
		"sockstat -4 -l",
		"disklabel64 nvme0s1",
		"tail -n 30 /var/log/auth.log",
	}, "\n")+"\n")

	s.prependOrPut("/home/ops/.sh_history", "ops", "ops", 0o600, epochToday, strings.Join([]string{
		"hammer2 pfs-list",
		"df -h",
		"sysctl vfs.hammer2.dedup_enable",
		"ls -la ~/Documents",
		"exit",
	}, "\n")+"\n")

	s.prependOrPut("/home/dillon/.cshrc", "dillon", "dillon", 0o644, epochInstall,
		"set prompt = '%n@%m:%~ %# '\nsetenv EDITOR vi\n")
	s.putFile("/home/dillon/hammer2-notes.txt", "dillon", "dillon", 0o644, epochRecent,
		"DragonFly BSD 6.4 ("+s.host+") HAMMER2 notes:\n"+
			"- Nightly snapshot ROOT.YYYYMMDD pruned after 14 days by periodic daily\n"+
			"- DPorts mirror pinned to Avalon LATEST; verify pkg audit before upgrades\n"+
			"- Keep /build/usr.obj on separate null mount outside ROOT snapshots\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50), "mirror-dfly.corp.local"}
	s.seedSSHKnownHosts("/root/.ssh", "root", "wheel", peers)
	s.seedSSHKnownHosts("/home/ops/.ssh", "ops", "ops", peers)
	s.seedUnixDotfiles("/root", "root", "wheel", "sh")
	s.seedUnixDotfiles("/home/ops", "ops", "ops", "sh")

	s.backupConfig("/etc/rc.conf", "/etc/rc.conf.bak", "#", "saved before enabling pf_enable")
	s.backupConfig("/etc/pf.conf", "/etc/pf.conf.orig", "#", "pre-audit ruleset")
	s.putFile("/var/mail/root", "root", "wheel", 0o600, epochToday, fmt.Sprintf(
		"From root@%s %s\nSubject: %s daily run output\n\n"+
			"HAMMER2 filesystem check:\nnvme0s1d@ROOT: healthy (dedup ratio 1.18x)\n\n"+
			"Security check:\n    No changes to /etc/master.passwd\n",
		s.host, s.now.Add(-8*time.Hour).Format(time.ANSIC), s.host,
	))

	s.seedBoringDocs("/home/ops/Documents", "ops", "ops", false)
	s.seedBoringDocs("/root/Documents", "root", "wheel", false)
	s.seedMySQLBackupSiblings("wheel")

	s.prependOrPut("/var/log/auth.log", "root", "wheel", 0o640, epochToday, s.buildSSHNoiseLines(false, "sshd", "ops"))
	s.putSynthetic("/var/log/auth.log.0.bz2", "root", "wheel", 0o640, epochRecent, []byte{'B', 'Z', 'h', '9'}, 5<<10, 19<<10)
	s.seedTmpDebris("wheel")
}
