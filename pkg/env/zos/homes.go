package zos

import (
	"fmt"
	"io/fs"
	"strings"
	"time"
)

// jobStep is one step of a batch job as the JES2 job log reports it.
type jobStep struct {
	name, pgm string
	rc        string // "0000", or "" with abend set
	abend     string // such as "S0C7"
}

// jobLog renders a JES2 job log as an SDSF print to a z/OS UNIX file shows
// it: the JESMSGLG section, followed by the JES2 job statistics.
func (e *Env) jobLog(jobname, jobid, user string, start time.Time, steps []jobStep) string {
	ny := e.TimeZone()
	t := start.In(ny)
	ts := func(d time.Duration) string { return t.Add(d).Format("15.04.05") }
	var b strings.Builder
	fmt.Fprintf(&b, "                    J E S 2  J O B  L O G  --  S Y S T E M  %s  --  N O D E  %s\n \n", e.Config.Hostname, jesNode)
	fmt.Fprintf(&b, "%s %s ---- %s ----\n", ts(0), jobid, strings.ToUpper(t.Format("Monday,   02 Jan 2006")))
	fmt.Fprintf(&b, "%s %s  IRR010I  USERID %-8s IS ASSIGNED TO THIS JOB.\n", ts(0), jobid, user)
	fmt.Fprintf(&b, "%s %s  ICH70001I %-8s LAST ACCESS AT %s ON %s\n", ts(time.Second), jobid, user,
		t.Add(-37*time.Minute).Format("15:04:05"), strings.ToUpper(t.Add(-37*time.Minute).Format("Monday, January 2, 2006")))
	fmt.Fprintf(&b, "%s %s  $HASP373 %-8s STARTED - INIT 3    - CLASS A        - SYS %s\n", ts(time.Second), jobid, jobname, e.Config.Hostname)
	fmt.Fprintf(&b, "%s %s  IEF403I %s - STARTED - TIME=%s\n", ts(time.Second), jobid, jobname, ts(time.Second))
	b.WriteString(ts(time.Second) + " " + jobid + "  -                                         --TIMINGS (MINS.)--            ----PAGING COUNTS---\n")
	b.WriteString(ts(time.Second) + " " + jobid +
		"  -JOBNAME  STEPNAME PROCSTEP    RC   EXCP    TCB    SRB  CLOCK   SERV  PG   PAGE   SWAP    VIO SWAPS\n")
	final := "RC=0000"
	off := 2 * time.Second
	for i, s := range steps {
		off += time.Duration(3+i*4) * time.Second
		rc := s.rc
		if s.abend != "" {
			rc = "*" + s.abend
			final = "ABEND=" + s.abend + " U0000 REASON=00000007"
			fmt.Fprintf(&b, "%s %s  IEA995I SYMPTOM DUMP OUTPUT  377\n   %s SYSTEM COMPLETION CODE=%s  REASON CODE=00000007\n",
				ts(off), jobid, strings.Repeat(" ", 18), strings.TrimPrefix(s.abend, "S"))
		} else if rc != "0000" {
			final = "RC=" + rc
		}
		fmt.Fprintf(&b, "%s %s  -%-8s %-8s %-8s %5s %6d    .00    .00     .%d  %5d   0      0      0      0     0\n",
			ts(off), jobid, jobname, s.name, "", rc, 120+i*731, 1+i, 4211+i*9377)
		if s.abend != "" {
			break
		}
	}
	fmt.Fprintf(&b, "%s %s  IEF404I %s - ENDED - TIME=%s\n", ts(off+time.Second), jobid, jobname, ts(off+time.Second))
	fmt.Fprintf(&b, "%s %s  -%-8s ENDED.  NAME-%-20s TOTAL TCB CPU TIME=      .00 TOTAL ELAPSED TIME=    .%d\n",
		ts(off+time.Second), jobid, jobname, user, int(off.Seconds())/6+1)
	fmt.Fprintf(&b, "%s %s  $HASP395 %-8s ENDED - %s\n", ts(off+time.Second), jobid, jobname, final)
	b.WriteString("------ JES2 JOB STATISTICS ------\n")
	fmt.Fprintf(&b, "  %s JOB EXECUTION DATE\n           %d CARDS READ\n         %3d SYSOUT PRINT RECORDS\n"+
		"           0 SYSOUT PUNCH RECORDS\n          %d K  SYSOUT SPOOL KBYTES\n       %.2f MINUTES EXECUTION TIME\n",
		strings.ToUpper(t.Format("02 Jan 2006")), 9+len(steps)*4, 61+len(steps)*40, 4+len(steps)*3, off.Minutes())
	return b.String()
}

func (e *Env) homes(files *tree) {
	now := time.Now().UTC()
	ny := e.TimeZone()
	day := func(daysAgo int, hh, mm int) time.Time {
		d := now.In(ny).AddDate(0, 0, -daysAgo)
		return time.Date(d.Year(), d.Month(), d.Day(), hh, mm, 0, 0, ny).UTC()
	}
	for i := range racfUsers {
		u := &racfUsers[i]
		if !strings.HasPrefix(u.home, "/u/") {
			continue
		}
		files.dir(u.home, u.name, u.group, 0o755)
	}
	profile := func(extra string) string {
		return "# $HOME/.profile\nexport EDITOR=oedit\nset -o vi\nalias ll='ls -laE'\n" + extra
	}

	// IBMUSER: break-glass, revoked, untouched since the security review.
	old := time.Date(2022, 4, 19, 14, 2, 0, 0, time.UTC)
	files.fileAt("/u/ibmuser/.profile", "IBMUSER", "SYS1", 0o644, old, "# IBM supplied\nexport PS1='$LOGNAME':'$PWD':' >'\n")
	files.fileAt("/u/ibmuser/.sh_history", "IBMUSER", "SYS1", 0o600, old, "ls\nd omvs\ntso \"LU\"\nexit\n")

	// KMORGAN: the systems programmer.
	k := "/u/kmorgan"
	for _, d := range []string{"/notes", "/bin", "/joblogs", "/rexx", "/.ssh", "/tmp"} {
		mode := fs.FileMode(0o755)
		if d == "/.ssh" {
			mode = 0o700
		}
		files.dir(k+d, "KMORGAN", "SYSPROG", mode)
	}
	files.fileAt(k+"/.profile", "KMORGAN", "SYSPROG", 0o644, day(300, 9, 12), profile(
		"# zopen tools (curl, git, vim)\n. /usr/local/zopen/etc/zopen-config --quiet 2>/dev/null\n"+
			"export PATH=/usr/local/zopen/usr/local/bin:$PATH\n"))
	files.fileAt(k+"/.sh_history", "KMORGAN", "SYSPROG", 0o600, day(0, 7, 58), strings.Join([]string{
		"df -kP /u", "zfsadm aggrinfo -aggregate OMVS.USERS.ZFS", "cat \"//'SYS1.PARMLIB(BPXPRM00)'\" | grep -i mount",
		"tso \"LISTCAT LEVEL(OMVS)\"", "ps -ef | grep -i zwe", "opercmd 'D OMVS,F'", "tail -50 /global/zowe/logs/zwe-start.log",
		"cd /etc/websrv1/logs", "tail -f error_log", "cd", "vi notes/ipl-checklist.txt",
		"submit \"//'KMORGAN.JCL(IPLCHK)'\"", "tso status", "opercmd 'D IPLINFO'",
		"tso \"LU\"", "tso \"SEARCH CLASS(FACILITY) MASK(BPX.)\"", "cp notes/ipl-checklist.txt \"//'KMORGAN.NOTES'\"",
		"curl -k https://localhost/zosmf/info", "java -version", "onetstat -c | grep -i listen", "exit",
		"cat /var/log/sshd.err | tail", "tso \"LISTDS 'SYS1.PARMLIB' MEMBERS\"", "oedit /etc/ssh/sshd_config",
		"ls -l /etc/ssh", "su", "id", "exit", "exit",
	}, "\n")+"\n")
	files.fileAt(k+"/notes/ipl-checklist.txt", "KMORGAN", "SYSPROG", 0o644, e.BootTime.Add(5*time.Hour),
		"SYSA PLANNED IPL CHECKLIST (rev 14)\n===================================\n"+
			"Before:\n  [ ] change ticket approved by CAB, ops (JBROOKS) and claims on-call notified\n"+
			"  [ ] D A,L  - make sure no batch is running (TWS plan held at 02:00)\n"+
			"  [ ] P ZWESLSTC, P IZUSVR1, P WEBSRV1, P HODSRV, then F OMVS,SHUTDOWN\n"+
			"  [ ] V CN(*),ACTIVATE on the HMC console just in case\n"+
			"IPL:\n  LOAD address 0A80 (Z31RS1), LOADPARM 0A8001M1  (LOAD01, IEASYS00)\n"+
			"  fallback: LOADPARM 0A8002M1 (LOAD02 = old IODF 98)\n"+
			"After:\n  [ ] submit KMORGAN.JCL(IPLCHK) and compare D IPLINFO with the change\n"+
			"  [ ] curl -k https://"+e.fqdn()+"/zosmf/info  -> zosmf_version 29\n"+
			"  [ ] HOD: http://"+e.fqdn()+"/hod/HODMain.html loads the 3270 applet\n"+
			"  [ ] Zowe gateway https://"+e.fqdn()+":7554/apicatalog/ui/v1/ (needs ZWESLSTC up ~4 min)\n\n"+
			"Last IPLs: see KMORGAN.NOTES\nNext window: "+e.BootTime.AddDate(0, 0, 84).In(ny).Format("Mon 2006-01-02")+
			" 03:00 ("+rsu(e.BootTime.AddDate(0, 0, 84))+")\n")
	files.fileAt(k+"/notes/racf-password.txt", "KMORGAN", "SYSPROG", 0o600, day(1, 16, 40),
		"Reminder: RACF password for KMORGAN expires "+now.AddDate(0, 0, 4).In(ny).Format("Monday Jan 2")+
			" (PASS-INTERVAL 90).\nChange it from TSO (PASSWORD command) or at the ISPF logon, NOT through the z/OSMF\n"+
			"login page - last time that left the old password cached in the PassTicket for the Zowe gateway.\n"+
			"Also update the IZUSVR keyring note in the vault after.\n")
	files.fileAt(k+"/rexx/ipldays.rexx", "KMORGAN", "SYSPROG", 0o755, day(220, 11, 3), "/* REXX */\n"+
		"/* z/OS UNIX copy of KMORGAN.EXEC(IPLDAYS) - run with: ./ipldays.rexx */\n"+
		"address syscall 'uname u.'\nsay 'System' u.u_nodename 'release' u.u_release 'version' u.u_version 'machine' u.u_machine\n"+
		"address tso 'IPLINFO'\nexit 0\n")
	files.fileAt(k+"/bin/zfsfree.sh", "KMORGAN", "SYSPROG", 0o755, day(160, 10, 22), "#!/bin/sh\n# daily zFS space report\n"+
		"df -kP | awk 'NR>1 && $5+0 > 75 {print}'\nzfsadm aggrinfo 2>/dev/null | grep -v 'u/' \n")
	files.fileAt(k+"/zfsfree.out", "KMORGAN", "SYSPROG", 0o644, lastCronRun(now.In(ny)), e.zfsfreeReport())
	files.fileAt(k+"/.ssh/authorized_keys", "KMORGAN", "SYSPROG", 0o600, day(400, 15, 1),
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDKm3pX9vL2cQ8rT5wY1nB4hJ7sE0aG6uF3iO9dM2kZ1xP5yS8bD4nW7eH1lU6rC0jT3aZ9gK2fI5vO8s"+
			"Lq4tN7mR1wE3yB6dJ0hK9pF2gS5aX8cV1zM4nQ7rT0uY3iO6lP9kJ2hG5fD8sA1qW4eR7tY0uI3oP6aS9dF2gH5jK8lZ1xC4vB7nM0 kmorgan@ws-km01\n")
	files.fileAt(k+"/.ssh/known_hosts", "KMORGAN", "SYSPROG", 0o644, day(90, 9, 0),
		"sysb."+e.Config.Domain+",10.20.4.12 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJ1uR8\n")
	files.fileAt(k+"/joblogs/KMORGANI.JOB04102.txt", "KMORGAN", "SYSPROG", 0o644, e.BootTime.Add(4*time.Hour),
		e.jobLog("KMORGANI", "JOB04102", "KMORGAN", e.BootTime.Add(4*time.Hour), []jobStep{{name: "STEP1", pgm: "IKJEFT01", rc: "0000"}}))
	files.fileAt(k+"/joblogs/KMORGANZ.JOB05517.txt", "KMORGAN", "SYSPROG", 0o644, day(6, 14, 21),
		e.jobLog("KMORGANZ", "JOB05517", "KMORGAN", day(6, 14, 20), []jobStep{{name: "GROW", pgm: "IOEZADM", rc: "0008"}})+
			"\nIOEZ00326E Error 133 extending OMVS.USERS.ZFS - ASK STORAGE (SMS POOL USRPOOL FULL)\n")

	// RPATEL: claims batch developer with a Git checkout and a Zowe config.
	r := "/u/rpatel"
	repo := r + "/claims-batch"
	for _, d := range []string{"/joblogs", "/claims-batch", "/claims-batch/.git", "/claims-batch/src", "/claims-batch/jcl", "/.ssh"} {
		mode := fs.FileMode(0o755)
		if d == "/.ssh" {
			mode = 0o700
		}
		files.dir(r+d, "RPATEL", "CLMDEV", mode)
	}
	files.fileAt(r+"/.profile", "RPATEL", "CLMDEV", 0o644, day(500, 10, 0), profile(
		"export PATH=/usr/local/zopen/usr/local/bin:$PATH\nexport GIT_SSL_CAINFO=/u/rpatel/corp-ca.pem\n"))
	files.fileAt(r+"/.sh_history", "RPATEL", "CLMDEV", 0o600, day(1, 17, 44), strings.Join([]string{
		"cd claims-batch", "git pull", "git status", "cp src/CLMB0410.cbl \"//'RPATEL.CLAIMS.COBOL(CLMB0410)'\"",
		"submit \"//'RPATEL.CLAIMS.JCL(COMPILE)'\"", "tso status", "ls ../joblogs", "cat ../joblogs/CLMB0410.JOB03981.txt",
		"grep S0C7 ../joblogs/*.txt", "vi src/CLMB0410.cbl", "git diff", "git commit -am 'CR-9907 skip closed policies'",
		"git push", "cat \"//'PROD.CLAIMS.DAILY.G0417V00'\" | head", "tso \"LISTCAT LEVEL(PROD.CLAIMS)\"", "exit",
	}, "\n")+"\n")
	files.fileAt(r+"/.gitconfig", "RPATEL", "CLMDEV", 0o644, day(500, 10, 2),
		"[user]\n\tname = Ravi Patel\n\temail = rpatel@"+e.Config.Domain+"\n[core]\n\tautocrlf = false\n"+
			"[http]\n\tsslCAInfo = /u/rpatel/corp-ca.pem\n")
	files.fileAt(repo+"/.git/config", "RPATEL", "CLMDEV", 0o644, day(500, 10, 5),
		"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"+
			"[remote \"origin\"]\n\turl = https://git."+e.Config.Domain+"/claims/claims-batch.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"+
			"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	files.fileAt(repo+"/.gitattributes", "RPATEL", "CLMDEV", 0o644, day(500, 10, 5),
		"# z/OS: tag files so they are converted to EBCDIC on checkout\n* git-encoding=ISO8859-1 zos-working-tree-encoding=IBM-1047\n"+
			"*.jar binary\n")
	files.fileAt(repo+"/README.md", "RPATEL", "CLMDEV", 0o644, day(40, 11, 30),
		"# claims-batch\n\nNightly claims extract (CLMB0410) and friends.\n\n"+
			"Build: `zowe zos-jobs submit data-set \"RPATEL.CLAIMS.JCL(COMPILE)\" --vasc` from your workstation,\n"+
			"or `submit \"//'RPATEL.CLAIMS.JCL(COMPILE)'\"` from the z/OS shell.\n\n"+
			"Profiles live in zowe.config.json (no passwords in git - use `zowe config secure`).\n")
	files.fileAt(repo+"/zowe.config.json", "RPATEL", "CLMDEV", 0o644, day(40, 11, 32), `{
    "$schema": "./zowe.schema.json",
    "profiles": {
        "sysa": {
            "properties": {
                "host": "`+e.fqdn()+`"
            },
            "profiles": {
                "zosmf": {
                    "type": "zosmf",
                    "properties": {
                        "port": 443
                    },
                    "secure": []
                },
                "tso": {
                    "type": "tso",
                    "properties": {
                        "account": "CLM0001",
                        "codePage": "1047",
                        "logonProcedure": "IZUFPROC"
                    }
                },
                "ssh": {
                    "type": "ssh",
                    "properties": {
                        "port": 22
                    }
                }
            }
        },
        "apiml": {
            "type": "base",
            "properties": {
                "host": "`+e.fqdn()+`",
                "port": 7554,
                "rejectUnauthorized": false,
                "tokenType": "apimlAuthenticationToken"
            },
            "secure": [
                "tokenValue"
            ]
        },
        "base": {
            "type": "base",
            "properties": {
                "rejectUnauthorized": false,
                "user": "RPATEL"
            },
            "secure": [
                "password"
            ]
        }
    },
    "defaults": {
        "zosmf": "sysa.zosmf",
        "tso": "sysa.tso",
        "ssh": "sysa.ssh",
        "base": "base"
    },
    "autoStore": true
}
`)
	files.fileAt(repo+"/src/CLMB0410.cbl", "RPATEL", "CLMDEV", 0o644, day(10, 16, 2), cobolCLMB0410)
	files.fileAt(repo+"/src/CLMCPY01.cpy", "RPATEL", "CLMDEV", 0o644, day(300, 9, 0), cobolCopybook)
	files.fileAt(repo+"/jcl/CLMB0410.jcl", "RPATEL", "CLMDEV", 0o644, day(300, 9, 0), jclCLMB0410)
	files.fileAt(repo+"/jcl/COMPILE.jcl", "RPATEL", "CLMDEV", 0o644, day(300, 9, 0), jclCompile)
	files.fileAt(r+"/joblogs/CLMB0410.JOB03981.txt", "RPATEL", "CLMDEV", 0o644, day(9, 2, 15),
		e.jobLog("CLMB0410", "JOB03981", "TWSUSR", day(9, 2, 14), []jobStep{{name: "STEP010", pgm: "CLMB0410", abend: "S0C7"}})+
			"\nCEE3207S The system detected a data exception (System Completion Code=0C7).\n"+
			"         From compile unit CLMB0410 at entry point CLMB0410 at compile unit offset +000004A2.\n")
	files.fileAt(r+"/joblogs/CLMB0410.JOB04390.txt", "RPATEL", "CLMDEV", 0o644, day(1, 2, 16),
		e.jobLog("CLMB0410", "JOB04390", "TWSUSR", day(1, 2, 15), []jobStep{{name: "STEP010", pgm: "CLMB0410", rc: "0000"}}))
	files.fileAt(r+"/joblogs/RPATELC.JOB04412.txt", "RPATEL", "CLMDEV", 0o644, day(1, 17, 40),
		e.jobLog("RPATELC", "JOB04412", "RPATEL", day(1, 17, 39), []jobStep{
			{name: "COBOL", pgm: "IGYCRCTL", rc: "0004"}, {name: "LKED", pgm: "IEWL", rc: "0000"},
		}))

	// JBROOKS: operations.
	files.fileAt("/u/jbrooks/.profile", "JBROOKS", "OPER", 0o644, day(700, 8, 0), profile(""))
	files.fileAt("/u/jbrooks/.sh_history", "JBROOKS", "OPER", 0o600, day(2, 6, 5),
		"ps -ef\nopercmd 'D A,L'\nopercmd 'D J,CLMB*'\ncat shift-notes.txt\nvi shift-notes.txt\nexit\n")
	files.fileAt("/u/jbrooks/shift-notes.txt", "JBROOKS", "OPER", 0o644, day(2, 6, 9),
		now.AddDate(0, 0, -9).In(ny).Format("01/02")+" CLMB0410 S0C7 at 02:14, restarted after RPATEL fixed the input, OK at 03:40\n"+
			now.AddDate(0, 0, -6).In(ny).Format("01/02")+" ZFSGROW failed RC8 (SMS pool full) - ticket to storage\n"+
			now.AddDate(0, 0, -2).In(ny).Format("01/02")+" HODSRV restarted, users could not get 3270 sessions (port 8999 hung)\n")

	// DCHEN: new contractor, still learning the system.
	files.fileAt("/u/dchen/.profile", "DCHEN", "CLMDEV", 0o644, day(34, 9, 30), profile(""))
	files.fileAt("/u/dchen/.sh_history", "DCHEN", "CLMDEV", 0o600, day(3, 15, 12),
		"ls\ndir\nls -la\ncat /etc/passwd\ntso LISTCAT\ntso \"LISTCAT\"\ncp hello.jcl //'DCHEN.TEST.JCL(HELLO)'\n"+
			"cp hello.jcl \"//'DCHEN.TEST.JCL(HELLO)'\"\nsubmit hello.jcl\ntso status\nexit\n")
	files.fileAt("/u/dchen/hello.jcl", "DCHEN", "CLMDEV", 0o644, day(3, 15, 8),
		"//DCHENH   JOB (CLM0001),'HELLO',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID\n//STEP1    EXEC PGM=IEBGENER\n"+
			"//SYSPRINT DD SYSOUT=*\n//SYSIN    DD DUMMY\n//SYSUT2   DD SYSOUT=*\n//SYSUT1   DD *\nHELLO FROM DIANA\n/*\n")
}

// lastCronRun is when KMORGAN's crontab entry last ran zfsfree.sh before
// now: 06:30 local time, Monday through Friday.
func lastCronRun(now time.Time) time.Time {
	at := time.Date(now.Year(), now.Month(), now.Day(), 6, 30, 0, 0, now.Location())
	for at.After(now) || at.Weekday() == time.Saturday || at.Weekday() == time.Sunday {
		at = at.AddDate(0, 0, -1)
	}
	return at.UTC()
}
