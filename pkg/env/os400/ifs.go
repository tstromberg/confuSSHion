package os400

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// xcoff64 is the head of a 64-bit XCOFF executable, the only kind besides
// 32-bit XCOFF (0x01DF) that PASE loads.
var xcoff64 = []byte{0x01, 0xf7, 0x00, 0x04, 0x63, 0x2a, 0x91, 0x1c}

// paseBin are the PASE for i utilities in /QOpenSys/usr/bin, from IBM's
// list of PASE commands, plus OpenSSH from 5733-SC1.
var paseBin = []string{
	"awk", "basename", "bsh", "cat", "chgrp", "chmod", "chown", "clear", "cmp", "compress", "cp", "cpio", "csh",
	"cut", "date", "dd", "df", "diff", "dirname", "du", "echo", "egrep", "env", "expr", "false", "fgrep", "file",
	"find", "getconf", "getjobid", "grep", "head", "hostname", "iconv", "id", "kill", "ksh", "ksh93", "ln",
	"locale", "logger", "logname", "ls", "mkdir", "mkfifo", "more", "mv", "nawk", "nice", "nl", "nohup", "od",
	"pax", "printenv", "printf", "ps", "pwd", "qsh", "qsh_inout", "qsh_out", "rev", "rm", "rmdir", "sed", "sh",
	"sleep", "sort", "strings", "strip", "stty", "sysval", "system", "tail", "tar", "tee", "test", "touch", "tr",
	"true", "tty", "uname", "uncompress", "uniq", "vi", "view", "wc", "which", "xargs", "yes", "zcat", "java",
	"jar", "keytool", "ssh", "scp", "sftp", "ssh-keygen", "ssh-add", "ssh-agent",
}

// rpmBin are programs from IBM's open-source RPMs in /QOpenSys/pkgs/bin.
// The GNU coreutils are not installed, so PASE's AIX utilities answer.
var rpmBin = []string{
	"bash", "curl", "wget", "git", "gzip", "gunzip", "unzip", "zip", "less", "nano", "vim", "python3", "python3.9",
	"python2", "python2.7", "yum", "rpm", "openssl", "node", "npm",
}

// rpmPackages are the RPMs installed, as rpm -qa lists them: what yum,
// bash, PostgreSQL and Node.js need from IBM's repositories, with the
// .ibmi7.x release tags those builds carry.
var rpmPackages = []string{
	"bash-5.2-3.ibmi7.3.ppc64", "ca-certificates-mozilla-2026.2.92-1.ibmi7.3.noarch", "curl-8.12.0-1.ibmi7.3.ppc64",
	"git-2.47.0-2.ibmi7.3.ppc64", "gzip-1.13-1.ibmi7.3.ppc64", "ibmi-repos-7.3-6.ibmi7.3.noarch",
	"less-668-1.ibmi7.3.ppc64", "libbz2-1-1.0.8-1.ibmi7.3.ppc64", "libcurl4-8.12.0-1.ibmi7.3.ppc64",
	"libexpat1-2.6.4-1.ibmi7.3.ppc64", "libffi8-3.4.7-1.ibmi7.3.ppc64", "libgcc_s1-12.5.0-2.ibmi7.3.ppc64",
	"libiconv2-1.17-1.ibmi7.3.ppc64", "libidn2-0-2.3.0-4.ibmi7.3.ppc64", "libncurses6-6.5-1.ibmi7.3.ppc64",
	"libopenssl3-3.5.9-1.ibmi7.3.ppc64", "libpcre1-8.45-2.ibmi7.3.ppc64", "libreadline8-8.1-3.ibmi7.3.ppc64",
	"libsqlite3-0-3.48.0-2.ibmi7.3.ppc64", "libssh2-1-1.11.1-1.ibmi7.3.ppc64", "libstdcplusplus6-12.5.0-2.ibmi7.3.ppc64",
	"libutil2-0.13.0-2.ibmi7.3.ppc64", "libz1-1.3.2-1.ibmi7.3.ppc64", "libzstd1-1.5.2-3.ibmi7.3.ppc64",
	"nano-8.3-1.ibmi7.3.ppc64", "nodejs20-20.20.1-1.ibmi7.3.ppc64", "openssl-3.5.9-1.ibmi7.3.ppc64",
	"postgresql12-12.17-2.ibmi7.3.ppc64", "postgresql12-contrib-12.17-2.ibmi7.3.ppc64",
	"postgresql12-libpq-12.17-2.ibmi7.3.ppc64", "postgresql12-server-12.17-2.ibmi7.3.ppc64",
	"python2-2.7.18-10.ibmi7.3.ppc64", "python2-iniparse-0.4-2.ibmi7.2.noarch", "python2-pycurl-7.43.0-5.ibmi7.3.ppc64",
	"python2-rpm-4.16.1.3-10.ibmi7.3.ppc64", "python2-six-1.10.0-2.ibmi7.2.noarch",
	"python2-urlgrabber-3.10.2-3.ibmi7.2.noarch", "python39-3.9.21-2.ibmi7.3.ppc64", "rpm-4.16.1.3-10.ibmi7.3.ppc64",
	"service-commander-1.7.1-1.ibmi7.3.ppc64", "unzip-6.0-4.ibmi7.3.ppc64", "vim-9.1-1.ibmi7.3.ppc64",
	"wget-1.20.3-4.ibmi7.3.ppc64", "yum-3.4.3-23.ibmi7.3.noarch", "zip-3.0-4.ibmi7.3.ppc64",
}

// seedIFS adds the integrated file system's root, the PASE tree in
// /QOpenSys, and the licensed program trees in /QIBM.
func (e *Env) seedIFS(nodes map[string]*vfs.Node) {
	installed := time.Date(2022, 9, 18, 8, 40, 0, 0, time.UTC)
	tr := tree{nodes: nodes, mtime: installed}
	tr.dirs("/QOpenSys/usr/bin", "/QOpenSys/usr/sbin", "/QOpenSys/usr/lib", "/QOpenSys/usr/ccs/bin",
		"/QOpenSys/etc", "/QOpenSys/var/run", "/QOpenSys/pkgs/bin", "/QOpenSys/pkgs/lib",
		"/QOpenSys/QIBM/ProdData", "/QOpenSys/QIBM/UserData", "/QIBM/ProdData/OS400", "/QIBM/UserData/OS400",
		"/QDLS", "/QOPT", "/QFileSvr.400", "/QNTC", "/QSR", "/QSYS.LIB", "/dev", "/home", "/www", "/usr/bin")
	tr.dir("/tmp", "qsys", "0", 0o1777)
	tr.dir("/QOpenSys/tmp", "qsys", "0", 0o1777)
	nodes["/QSYS.LIB"].Size = 1_548_288

	for _, name := range []string{"null", "zero", "random", "urandom", "tty"} {
		nodes["/dev/"+name] = &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "qsys", Group: "0", MTime: installed}
	}
	nodes["/dev/xti"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "qsys", Group: "0", MTime: installed, Size: 8192}

	for _, name := range paseBin {
		p := "/QOpenSys/usr/bin/" + name
		tr.synthetic(p, "qsys", 0o555, xcoff64, env.RealisticSize(p, 18_432, 212_992))
	}
	tr.synthetic("/QOpenSys/usr/sbin/sshd", "qsys", 0o555, xcoff64, 1_204_224)
	tr.synthetic("/QOpenSys/usr/lib/libc.a", "qsys", 0o555, []byte("<bigaf>\n"), 7_852_340)
	tr.synthetic("/QOpenSys/usr/lib/libiconv.a", "qsys", 0o555, []byte("<bigaf>\n"), 1_482_156)

	rpms := installed.AddDate(1, 3, 2)
	tr.mtime = rpms
	for _, name := range rpmBin {
		p := "/QOpenSys/pkgs/bin/" + name
		tr.synthetic(p, "qsys", 0o755, xcoff64, env.RealisticSize(p, 98_304, 2_621_440))
	}
	tr.file("/QOpenSys/etc/yum/repos.d/ibmi-base.repo", "qsys", "0", 0o644, rpms,
		"[ibmi-base]\nname=IBM i base repository\n"+
			"baseurl=https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/repo-base-7.3\n"+
			"enabled=1\ngpgcheck=1\ngpgkey=https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/Rpm-GPG-Key-ibm\n")
	tr.file("/QOpenSys/etc/yum/repos.d/ibmi-release.repo", "qsys", "0", 0o644, rpms,
		"[ibmi-release]\nname=IBM i 7.5 release repository\n"+
			"baseurl=https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/repo-release-7.5\n"+
			"enabled=1\ngpgcheck=1\ngpgkey=https://public.dhe.ibm.com/software/ibmi/products/pase/rpms/Rpm-GPG-Key-ibm\n")
	tr.file("/QOpenSys/etc/profile", "qsys", "0", 0o644, rpms,
		"# Added by DM 2023-12 so bash finds the open source tools first\n"+
			"PATH=/QOpenSys/pkgs/bin:$PATH\nexport PATH\n")
	tr.dirs("/QOpenSys/var/lib/rpm")
	tr.synthetic("/QOpenSys/var/lib/rpm/Packages", "qsys", 0o644, nil, 9_437_184)

	// OpenSSH from 5733-SC1, started by STRTCPSVR SERVER(*SSHD).
	ssh := "/QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/"
	tr.mtime = installed
	tr.file(ssh+"sshd_config", "qsecofr", "0", 0o644, installed.AddDate(3, 2, 1),
		"#\t$OpenBSD: sshd_config,v 1.104 2021/07/02 05:11:21 dtucker Exp $\n\n"+
			"# This is the sshd server system-wide configuration file.  See\n# sshd_config(5) for more information.\n\n"+
			"#Port 22\n#ListenAddress 0.0.0.0\n\n"+
			"HostKey /QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/ssh_host_rsa_key\n"+
			"HostKey /QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/ssh_host_ecdsa_key\n"+
			"HostKey /QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/ssh_host_ed25519_key\n\n"+
			"#PermitRootLogin prohibit-password\nPasswordAuthentication yes\n\n"+
			"AuthorizedKeysFile\t.ssh/authorized_keys\n\n"+
			"# override default of no subsystems\nSubsystem\tsftp\t/QOpenSys/QIBM/ProdData/SC1/OpenSSH/libexec/sftp-server\n")
	for _, k := range hostKeys {
		tr.file(ssh+"ssh_host_"+k.name+"_key", "qsecofr", "0", 0o600, installed, k.private)
		tr.file(ssh+"ssh_host_"+k.name+"_key.pub", "qsecofr", "0", 0o644, installed,
			k.public+" qsecofr@"+e.Config.Hostname+"\n")
	}
	tr.synthetic("/QOpenSys/QIBM/ProdData/SC1/OpenSSH/libexec/sftp-server", "qsys", 0o555, xcoff64, 187_392)
	tr.file("/QOpenSys/var/run/sshd.pid", "qsecofr", "0", 0o644, e.BootTime.Add(4*time.Minute), "4587542\n")

	// Java: IBM Technology for Java 8 (5770-JV1 option 17).
	jdk := "/QOpenSys/QIBM/ProdData/JavaVM/jdk80/64bit"
	tr.synthetic(jdk+"/bin/java", "qsys", 0o555, xcoff64, 94_208)
	tr.synthetic(jdk+"/jre/lib/ppc64/default/libj9vm29.so", "qsys", 0o555, xcoff64, 2_785_280)

	// Licensed program trees and the products' user data.
	tr.synthetic("/QIBM/ProdData/OS400/jt400/lib/jt400.jar", "qsys", 0o444, jarMagic, 5_102_644)
	tr.synthetic("/QIBM/ProdData/OS400/jt400/lib/jt400Native.jar", "qsys", 0o444, jarMagic, 5_731_028)
	tr.synthetic("/QIBM/ProdData/Access/ACS/Base/acsbundle.jar", "qsys", 0o444, jarMagic, 66_481_309)
	tr.file("/QIBM/ProdData/Access/ACS/Base/AcsConfig.properties", "qsys", "0", 0o644, installed.AddDate(3, 0, 0),
		"# IBM i Access Client Solutions deployment configuration\n"+
			"com.ibm.iaccess.autoimport=true\ncom.ibm.iaccess.AcsBaseDirectory=/QIBM/ProdData/Access/ACS/Base\n"+
			"com.ibm.iaccess.ExcludeComps=\n")
	tr.dirs("/QIBM/ProdData/HTTPA/admin/conf", "/QIBM/ProdData/OS/WebSphere", "/QIBM/ProdData/SQLLib",
		"/QIBM/UserData/HTTPA/admin/logs", "/QIBM/UserData/OS400/MGTC", "/QIBM/UserData/OS400/SQLLib",
		"/QIBM/UserData/Java400")
	tr.file("/QIBM/UserData/Java400/SystemDefault.properties", "qsys", "0", 0o644, installed,
		"java.version=1.8\n")
}

// jarMagic is a zip local file header, as every .jar begins.
var jarMagic = []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x08, 0x08, 0x08, 0x00}

// seedHomes adds the profiles' home directories and what years of use
// left in them.
func (e *Env) seedHomes(nodes map[string]*vfs.Node) {
	now := e.built
	tr := tree{nodes: nodes, mtime: e.BootTime}
	day := func(n, hh, mm int) time.Time {
		return localDay(now, n, hh, mm)
	}
	for _, u := range e.Users {
		switch u.Name {
		case "qsecofr", "dmueller", "rpatel", "jkowalski", "tschmidt", "postgres":
			tr.dir(u.Home, u.Name, u.Group, 0o755)
		default:
		}
	}
	sys := e.systemName()

	tr.file("/home/QSECOFR/.bash_history", "qsecofr", "0", 0o600, day(2, 22, 58),
		"system \"WRKACTJOB SBS(QHTTPSVR)\"\n"+
			"system \"STRTCPSVR SERVER(*HTTP) HTTPSVR(*ADMIN)\"\n"+
			"system \"DSPSYSVAL QSECURITY\"\n"+
			"ls -l /QSYS.LIB/ERPOBJ.LIB\n"+
			"system \"CHGUSRPRF USRPRF(TSCHMIDT) STATUS(*DISABLED)\"\n"+
			"system \"DSPLOG PERIOD((*AVAIL *BEGIN))\"\n"+
			"cd /www/ERPWEB/logs\n"+
			"ls -lt | head\n"+
			"tail -50 error_log.Q1"+day(2, 0, 0).In(shopZone).Format("060102")+"00\n"+
			"system \"ENDTCPSVR SERVER(*HTTP) HTTPSVR(ERPWEB)\"\n"+
			"system \"STRTCPSVR SERVER(*HTTP) HTTPSVR(ERPWEB)\"\n"+
			"exit\n")

	tr.file("/home/DMUELLER/.bash_profile", "dmueller", "opsgrp", 0o644, day(380, 10, 4),
		"# .bash_profile\nexport PATH=/QOpenSys/pkgs/bin:$PATH\nexport EDITOR=nano\n"+
			"alias wrkactjob='system \"WRKACTJOB\" | less'\nalias qsysopr='system \"DSPMSG QSYSOPR\" | less'\n")
	tr.file("/home/DMUELLER/.bash_history", "dmueller", "opsgrp", 0o600, day(0, 8, 21),
		"yum list installed | grep postgres\n"+
			"system \"WRKSYSSTS\"\n"+
			"system \"DSPMSG QSYSOPR\" | grep -i backup\n"+
			"system -i \"DSPUSRPRF QSECOFR\" | grep -i expir\n"+
			"cat notes/TODO.txt\n"+
			"nano notes/TODO.txt\n"+
			"system \"DSPOBJD OBJ(ERPOBJ/NIGHTBKUP) OBJTYPE(*PGM)\"\n"+
			"cat /QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE/NIGHTBKUP.MBR\n"+
			"system \"DSPJOBLOG\"\n"+
			"psql -U postgres -d wmsbridge -c 'select count(*) from shipment_events'\n"+
			"ls -l /home/postgres\n"+
			"system \"DSPLIBL\"\n"+
			"qsh -c \"db2 'select count(*) from erpdta.ordhdr'\"\n"+
			"system \"CHGUSRPRF USRPRF(JKOWALSKI) STATUS(*ENABLED)\"\n"+
			"system \"WRKACTJOB SBS(QUSRWRK)\"\n"+
			"ssh-keygen -l -f .ssh/authorized_keys\n"+
			"curl -sI http://localhost:2001/HTTPAdmin\n"+
			"system \"STRTCPSVR SERVER(*HTTP) HTTPSVR(*ADMIN)\"\n"+
			"exit\n")
	tr.file("/home/DMUELLER/notes/TODO.txt", "dmueller", "opsgrp", 0o644, day(6, 15, 40),
		"TODO (DM)\n=========\n"+
			"- QSECOFR password expires "+now.AddDate(0, 0, 4).Format("01/02")+"!! change it on the console, put the new one\n"+
			"  in the sealed envelope in the safe (Rick has the combination). DON'T forget BKUPCFG data area.\n"+
			"- tape TAP01 cleaning cartridge expired, order new one (drive asked for cleaning again last week)\n"+
			"- PTFs: next CUM after year-end close, IPL Sunday 6am\n"+
			"- TSCHMIDT profile: delete after Raj confirms nothing is still owned by it (WRKOBJOWN)\n"+
			"- ERPWEB: the old tn5250j applet page under /tn5250 still gets hits, remove it\n"+
			"- Navigator on 2002 - ask IBM about the ADMIN1 memory use\n"+
			"- pg 12 is EOL, plan move to postgresql15 rpm (wmsbridge db)\n")
	tr.file("/home/DMUELLER/notes/ipl-checklist.txt", "dmueller", "opsgrp", 0o644, day(39, 17, 2),
		"IPL checklist ("+sys+")\n"+
			"1. SNDMSG to all users 30 min before (SNDBRKMSG)\n2. ENDSBS ERPSBS *CNTRLD 600\n"+
			"3. Check nightly SAVLIB finished (DSPMSG QSYSOPR)\n4. PWRDWNSYS *CNTRLD DELAY(600) RESTART(*YES) IPLSRC(B)\n"+
			"5. After IPL: WRKACTJOB, check QHTTPSVR ADMIN* and ERPWEB, STRTCPSVR *SSHD if not up\n"+
			"6. Start postgres: SBMJOB CMD(CALL QGPL/STRPGSQL) USER(POSTGRES)\n")
	tr.file("/home/DMUELLER/.ssh/authorized_keys", "dmueller", "opsgrp", 0o600, day(400, 11, 12),
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx7nQ1x2d5mK9vUQ3wGtA4pYc8H0rZsLd6eFj1oBkqT dana@DM-LAPTOP\n")

	tr.file("/home/RPATEL/.bash_history", "rpatel", "pgmrgrp", 0o600, day(1, 17, 3),
		"cd erp-src\ngit status\ngit pull\n"+
			"system \"CRTBNDRPG PGM(RPATEL/ORD110R) SRCFILE(ERPSRC/QRPGLESRC) DBGVIEW(*SOURCE)\"\n"+
			"system \"CRTBNDRPG PGM(RPATEL/ORD110R) SRCSTMF('/home/RPATEL/erp-src/qrpglesrc/ord110r.rpgle')\"\n"+
			"system \"DSPJOBLOG\" | tail -30\n"+
			"vim qrpglesrc/ord110r.rpgle\n"+
			"system \"CRTBNDRPG PGM(RPATEL/ORD110R) SRCSTMF('/home/RPATEL/erp-src/qrpglesrc/ord110r.rpgle')\"\n"+
			"git add qrpglesrc/ord110r.rpgle\ngit commit -m 'ORD110R: backorder qty when warehouse 020 short'\ngit push\n"+
			"qsh -c \"db2 'select ohord, ohcust, ohstat from erpdta.ordhdr fetch first 5 rows only'\"\n"+
			"system \"WRKOBJ OBJ(ERPOBJ/ORD1*)\"\n"+
			"exit\n")
	tr.file("/home/RPATEL/erp-src/README.md", "rpatel", "pgmrgrp", 0o644, day(220, 14, 1),
		"# ERP source\n\nRPG/CL source for the order entry and inventory modules, mirrored from ERPSRC.\n"+
			"Build into your own library first: `makei build` does not work yet, use CRTBNDRPG with SRCSTMF.\n")
	tr.file("/home/RPATEL/erp-src/.git/config", "rpatel", "pgmrgrp", 0o644, day(220, 14, 1),
		"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"+
			"[remote \"origin\"]\n\turl = git@gitlab.greatlakes-supply.com:erp/erp-src.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"+
			"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	tr.file("/home/RPATEL/erp-src/.git/HEAD", "rpatel", "pgmrgrp", 0o644, day(220, 14, 1), "ref: refs/heads/main\n")
	tr.file("/home/RPATEL/erp-src/qrpglesrc/ord110r.rpgle", "rpatel", "pgmrgrp", 0o644, day(1, 16, 58), ord110rSource)
	tr.file("/home/RPATEL/erp-src/qclsrc/eodproc.clle", "rpatel", "pgmrgrp", 0o644, day(140, 11, 30), eodprocSource)

	tr.file("/home/JKOWALSKI/.bash_history", "jkowalski", "opsgrp", 0o600, day(1, 1, 30),
		"system \"WRKACTJOB SBS(QBATCH)\"\n"+
			"system \"DSPMSG QSYSOPR\"\n"+
			"system \"WRKSYSSTS\"\n"+
			"system \"DSPTAP DEV(TAP01)\"\n"+
			"system \"DSPJOBLOG\"\n"+
			"system \"DSPMSG QSYSOPR\" | tail -20\n"+
			"exit\n")
	tr.file("/home/JKOWALSKI/nightshift.txt", "jkowalski", "opsgrp", 0o644, day(30, 3, 15),
		"Night shift notes\n- NIGHTBKUP runs 23:30 from the job scheduler (WRKJOBSCDE), tape must be in TAP01 by 23:00\n"+
			"- if it hangs on the TAP01 cleaning message reply G after loading the next cartridge\n"+
			"- EOD (EODPROC) after backup, about 01:00, ERPSBS comes back by itself\n"+
			"- call Dana for anything with QSECOFR\n")

	tr.file("/home/TSCHMIDT/.bash_history", "tschmidt", "pgmrgrp", 0o600, day(452, 17, 30),
		"cd /QSYS.LIB/TSCHMIDT.LIB\nls\nsystem \"CPYF FROMFILE(ERPDTA/CUSMST) TOFILE(TSCHMIDT/CUSMST) CRTFILE(*YES)\"\n"+
			"scp /tmp/cusmst.csv tom@10.20.4.97:/home/tom/\nexit\n")

	// Directories made for the files above belong to the home's owner.
	for _, u := range e.Users {
		prefix := u.Home + "/"
		for p, n := range nodes {
			if strings.HasPrefix(p, prefix) && n.Mode.IsDir() && n.Owner == "qsys" {
				n.Owner, n.Group = u.Name, u.Group
			}
		}
	}
	nodes["/home/DMUELLER/.ssh"].Mode = fs.ModeDir | 0o700

	tr.file("/www/ERPWEB/htdocs/robots.txt", "qtmhhttp", "0", 0o644, day(900, 9, 0), "User-agent: *\nDisallow: /cgi-bin/\n")
}

// ord110rSource is a free-form RPG IV program from the order entry module.
var ord110rSource = `**FREE
// ORD110R - Allocate order lines against warehouse stock
// 2023-04-12 RP  created from ORD100R
// 2026-11-30 RP  backorder qty when warehouse 020 is short
ctl-opt dftactgrp(*no) actgrp(*caller) option(*srcstmt:*nodebugio);

dcl-f ORDDTL usage(*update) keyed;
dcl-f INVBAL usage(*update) keyed;

dcl-pi *n;
  pOrder packed(9:0) const;
end-pi;

setll pOrder ORDDTL;
reade pOrder ORDDTL;
dow not %eof(ORDDTL);
  chain (ODITEM:ODWHS) INVBAL;
  if %found(INVBAL);
    if IBONHD >= ODQTY;
      IBONHD -= ODQTY;
      IBALLC += ODQTY;
      ODSTAT = 'A';
    else;
      ODBACK = ODQTY - IBONHD;
      IBALLC += IBONHD;
      IBONHD = 0;
      ODSTAT = 'B';
    endif;
    update INVBALR;
  else;
    ODSTAT = 'E';
  endif;
  update ORDDTLR;
  reade pOrder ORDDTL;
enddo;

*inlr = *on;
return;
`

// eodprocSource is the end-of-day CL program the scheduler runs after the
// nightly backup.
var eodprocSource = `             PGM
/* EODPROC - End of day: close orders, post inventory, start ERPSBS */
             DCL        VAR(&DATE) TYPE(*CHAR) LEN(6)
             RTVSYSVAL  SYSVAL(QDATE) RTNVAR(&DATE)
             CALL       PGM(ERPOBJ/ORD900R) PARM(&DATE)
             CALL       PGM(ERPOBJ/INV900R) PARM(&DATE)
             MONMSG     MSGID(CPF0000) EXEC(DO)
             SNDPGMMSG  MSG('EODPROC: inventory posting failed') TOMSGQ(QSYSOPR)
             ENDDO
             STRSBS     SBSD(ERPOBJ/ERPSBS)
             MONMSG     MSGID(CPF1010)
             ENDPGM
`
