package zos

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// zfsMount is a zFS file system mounted in the z/OS UNIX tree, as BPXPRMxx
// mounts it and df reports it.
type zfsMount struct {
	dsn    string
	point  string
	total  int // 512-byte blocks
	avail  int
	files  int
	readWr bool
}

// mounts returns the file systems BPXPRM00 mounts at IPL, root first.
func (e *Env) mounts() []zfsMount {
	sys := e.Config.Hostname
	ms := []zfsMount{
		{dsn: "OMVS.ROOT.ZOS31.ZFS", point: "/", total: 8640000, avail: 1215936, files: 4294967295},
		{dsn: "OMVS." + sys + ".ETC.ZFS", point: "/etc", total: 288000, avail: 201824, files: 4294967295, readWr: true},
		{dsn: "OMVS." + sys + ".VAR.ZFS", point: "/var", total: 1440000, avail: 603168, files: 4294967295, readWr: true},
		{dsn: "OMVS." + sys + ".TMP.ZFS", point: "/tmp", total: 2880000, avail: 2650272, files: 4294967295, readWr: true},
		{dsn: "OMVS." + sys + ".DEV.ZFS", point: "/dev", total: 14400, avail: 12816, files: 4294967295, readWr: true},
		{dsn: "OMVS.USERS.ZFS", point: "/u", total: 5760000, avail: 2214944, files: 4294967295, readWr: true},
		{dsn: "IZU.SIZUUSRD", point: "/global/zosmf", total: 1152000, avail: 701344, files: 4294967295, readWr: true},
		{dsn: "ZWE.V2R18.SZWEZFS", point: "/usr/lpp/zowe", total: 2880000, avail: 812448, files: 4294967295},
		{dsn: "ZWE.WORKSPACE.ZFS", point: "/global/zowe", total: 576000, avail: 389120, files: 4294967295, readWr: true},
		{dsn: "OMVS.ZOAU.V1R3.ZFS", point: "/usr/lpp/IBM/zoautil", total: 288000, avail: 96128, files: 4294967295},
	}
	// zFS reports nearly 2**32 free file slots, less a little for each
	// file in use.
	for i := range ms {
		ms[i].files -= (ms[i].total - ms[i].avail) / 65536
	}
	return ms
}

// buildCatalog returns the data sets cataloged on this system.
func (e *Env) buildCatalog() map[string]*dataset {
	boot := e.BootTime
	sys := e.Config.Hostname
	cat := map[string]*dataset{}
	add := func(ds *dataset) {
		if ds.kind == "" {
			ds.kind = "NONVSAM"
		}
		if ds.cat == "" {
			ds.cat = masterCat
		}
		if ds.profile == "" {
			ds.profile = hlq(ds.name) + ".**"
		}
		if ds.dsorg == "PO" && ds.members == nil {
			ds.members = map[string]string{}
		}
		cat[ds.name] = ds
	}
	sysprog := map[string]access{"SYSPROG": accAlter, "OPER": accRead}
	appdev := func(owner string) map[string]access {
		return map[string]access{owner: accAlter}
	}

	add(&dataset{
		name: "SYS1.PARMLIB", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: resVolume,
		created: time.Date(2023, 10, 2, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog, profile: "SYS1.**",
		members: e.parmlib(),
	})
	add(&dataset{
		name: "SYS1.IPLPARM", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: resVolume,
		created: time.Date(2023, 10, 2, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog, profile: "SYS1.**",
		members: map[string]string{
			"LOAD01": "IODF     99 SYS1     ZOSPROD1 01 Y\nSYSCAT   Z31CAT113C" + masterCat + "\nSYSPARM  00\n" +
				"IEASYM   00\nNUCLEUS  1\nSYSPLEX  " + sysplexName + "\nPARMLIB  SYS1.PARMLIB\nPARMLIB  SYS1.IBM.PARMLIB\n" +
				"NUCLST   00\n",
			"LOAD02": "* FALLBACK LOADPARM - OLD IODF 98, KEEP UNTIL Q1 HCD CLEANUP (KM)\n" +
				"IODF     98 SYS1     ZOSPROD1 01 Y\nSYSCAT   Z31CAT113C" + masterCat + "\nSYSPARM  00\n" +
				"IEASYM   00\nNUCLEUS  1\nSYSPLEX  " + sysplexName + "\nPARMLIB  SYS1.PARMLIB\nPARMLIB  SYS1.IBM.PARMLIB\n",
		},
	})
	add(&dataset{
		name: "SYS1.PROCLIB", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: resVolume,
		created: time.Date(2023, 10, 2, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog, profile: "SYS1.**",
		members: proclib(),
	})
	add(&dataset{
		name: "SYS1.LINKLIB", dsorg: "PO", recfm: "U", lrecl: 0, blksize: 32760, vol: resVolume, binary: true,
		created: time.Date(2023, 10, 2, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog, profile: "SYS1.**",
		members: map[string]string{"IEFBR14": "", "IEBGENER": "", "IEBCOPY": "", "IDCAMS": "", "BPXBATCH": "", "IKJEFT01": ""},
	})
	for _, ds := range systemLibraries(boot, sysprog) {
		add(ds)
	}
	add(&dataset{
		name: "SYS1.RACFPRIM", dsorg: "PS", recfm: "F", lrecl: 4096, blksize: 4096, vol: "Z31RAC",
		created: time.Date(2019, 5, 22, 0, 0, 0, 0, time.UTC), uacc: accNone, profile: "SYS1.RACF*",
	})
	add(&dataset{
		name: "SYS1.RACFBACK", dsorg: "PS", recfm: "F", lrecl: 4096, blksize: 4096, vol: "Z31RB1",
		created: time.Date(2019, 5, 22, 0, 0, 0, 0, time.UTC), uacc: accNone, profile: "SYS1.RACF*",
	})
	add(&dataset{
		name: "TCPIP.TCPPARMS", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "Z31SY1",
		created: time.Date(2021, 3, 11, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog,
		members: e.tcpparms(),
	})

	// Catalogs and the zFS file systems (VSAM linear data sets).
	for _, m := range e.mounts() {
		add(&dataset{
			name: m.dsn, kind: "CLUSTER", dsorg: "VS", vol: "Z31SY1", created: boot.AddDate(-1, -2, 0),
			uacc: accRead, permit: sysprog,
		})
	}
	add(&dataset{
		name: "PROD.CLAIMS.MASTER", kind: "CLUSTER", dsorg: "VS", vol: "PRD001", cat: prodCat,
		created: time.Date(2021, 8, 2, 0, 0, 0, 0, time.UTC), permit: map[string]access{"CLMDEV": accRead, "OPER": accUpdate, "SYSPROG": accRead},
	})
	add(&dataset{
		name: "PROD.CLAIMS.DAILY", kind: "GDG", vol: "", cat: prodCat,
		created: time.Date(2021, 8, 2, 0, 0, 0, 0, time.UTC), permit: map[string]access{"CLMDEV": accRead, "OPER": accUpdate},
	})
	for i := 3; i >= 1; i-- {
		day := time.Now().UTC().AddDate(0, 0, -i)
		g := fmt.Sprintf("PROD.CLAIMS.DAILY.G%04dV00", 418-i)
		add(&dataset{
			name: g, dsorg: "PS", recfm: "FB", lrecl: 200, blksize: 27800, vol: "PRD00" + strconv.Itoa(i+1), cat: prodCat,
			created: day, permit: map[string]access{"CLMDEV": accRead, "OPER": accUpdate, "SYSPROG": accRead},
			data: claimsExtract(day), profile: "PROD.CLAIMS.**",
		})
	}

	// KMORGAN, systems programmer.
	add(&dataset{
		name: "KMORGAN.JCL", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR001", cat: userCat,
		created: time.Date(2019, 10, 14, 0, 0, 0, 0, time.UTC), permit: appdev("KMORGAN"),
		members: map[string]string{
			"IPLCHK": "//KMORGANI JOB (SYS0001),'IPL CHECK',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID\n" +
				"//* POST-IPL HEALTH CHECK - RUN AFTER EVERY " + sys + " IPL\n" +
				"//STEP1   EXEC PGM=IKJEFT01\n//SYSTSPRT DD SYSOUT=*\n//SYSTSIN  DD *\n" +
				"  CONSOLE ACTIVATE\n  CONSPROF SOLDISP(NO) UNSOLDISPLAY(NO)\n" +
				"  CONSOLE SYSCMD(D IPLINFO) CART('IPL')\n  CONSOLE SYSCMD(D OMVS,F) CART('OMVS')\n" +
				"  CONSOLE SYSCMD(D TCPIP,,N,CONN) CART('TCP')\n  CONSOLE DEACTIVATE\n/*\n",
			"RACFUNLD": "//KMORGANR JOB (SYS0001),'RACF UNLOAD',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID\n" +
				"//* IRRDBU00 UNLOAD FOR AUDIT (Q4 SOX). OUTPUT GOES TO SECADM ONLY!!\n" +
				"//UNLOAD  EXEC PGM=IRRDBU00,PARM=NOLOCKINPUT\n//SYSPRINT DD SYSOUT=*\n" +
				"//INDD1    DD DISP=SHR,DSN=SYS1.RACFBACK\n" +
				"//OUTDD    DD DSN=SECADM.RACF.UNLOAD.D" + time.Now().UTC().AddDate(0, 0, -9).Format("060102") + ",\n" +
				"//            DISP=(NEW,CATLG),SPACE=(CYL,(50,20),RLSE),\n" +
				"//            DCB=(RECFM=VB,LRECL=4096,BLKSIZE=0)\n",
			"ZFSGROW": "//KMORGANZ JOB (SYS0001),'GROW ZFS',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID\n" +
				"//* /u IS AT 61% - ADD SECONDARY BEFORE YEAR END FREEZE\n" +
				"//GROW    EXEC PGM=IOEZADM,REGION=0M,\n" +
				"// PARM=('grow -aggregate OMVS.USERS.ZFS -size 3600000')\n" +
				"//SYSPRINT DD SYSOUT=*\n",
			"DFDSSBK": "//KMORGAND JOB (SYS0001),'FULL VOL DUMP',CLASS=A,MSGCLASS=X\n" +
				"//DUMP    EXEC PGM=ADRDSSU,REGION=0M\n//SYSPRINT DD SYSOUT=*\n" +
				"//TAPE     DD DSN=BACKUP." + sys + ".Z31RS1.D&LYYMMDD,DISP=(NEW,CATLG),UNIT=3590-1,\n" +
				"//            LABEL=(1,SL),VOL=(,,,99)\n//SYSIN    DD *\n" +
				"  DUMP FULL INDYNAM(" + resVolume + ") OUTDD(TAPE) ALLDATA(*) ALLEXCP -\n       OPT(4) CANCELERROR\n/*\n",
		},
	})
	add(&dataset{
		name: "KMORGAN.EXEC", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR001", cat: userCat,
		created: time.Date(2019, 11, 2, 0, 0, 0, 0, time.UTC), permit: appdev("KMORGAN"),
		members: map[string]string{
			"IPLDAYS": "/* REXX - HOW LONG SINCE THE LAST IPL */\n" +
				"NUMERIC DIGITS 20\ncvt = C2D(STORAGE(10,4))\nsmca = C2D(STORAGE(D2X(cvt+196),4))\n" +
				"ipldate = C2X(STORAGE(D2X(smca+344),4))\n" +
				"SAY 'IPL DATE (0CYYDDDF):' ipldate\nEXIT 0\n",
			"LSTCAT": "/* REXX - LIST ALL DATA SETS UNDER AN HLQ */\nARG hlq .\nIF hlq = '' THEN hlq = USERID()\n" +
				"x = OUTTRAP('cat.')\n\"LISTCAT LEVEL(\"hlq\")\"\nx = OUTTRAP('OFF')\n" +
				"DO i = 1 TO cat.0\n  IF WORD(cat.i,1) = 'NONVSAM' THEN SAY WORD(cat.i,3)\nEND\n",
		},
	})
	add(&dataset{
		name: "KMORGAN.ISPF.ISPPROF", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 3120, vol: "USR001",
		cat: userCat, created: time.Date(2019, 10, 14, 0, 0, 0, 0, time.UTC), permit: appdev("KMORGAN"),
		members: map[string]string{"ISPPROF": "", "ISRPROF": "", "ISPSPROF": ""},
	})
	add(&dataset{
		name: "KMORGAN.NOTES", dsorg: "PS", recfm: "VB", lrecl: 255, blksize: 27998, vol: "USR001",
		cat: userCat, created: time.Date(2020, 2, 3, 0, 0, 0, 0, time.UTC), permit: appdev("KMORGAN"),
		data: "SYSA IPL HISTORY (KEEP IN SYNC WITH CHANGE TICKETS)\n" +
			e.iplHistory() +
			"\nRACF PW EXPIRES " + time.Now().UTC().AddDate(0, 0, 4).Format("01/02") + " - CHANGE IN TSO, NOT VIA ZOSMF (BREAKS PASSTICKET CACHE)\n",
	})

	// RPATEL and DCHEN, claims batch developers.
	add(&dataset{
		name: "RPATEL.CLAIMS.COBOL", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR002", cat: userCat,
		created: time.Date(2021, 7, 23, 0, 0, 0, 0, time.UTC), permit: map[string]access{"RPATEL": accAlter, "CLMDEV": accRead},
		members: map[string]string{"CLMB0410": cobolCLMB0410, "CLMCPY01": cobolCopybook},
	})
	add(&dataset{
		name: "RPATEL.CLAIMS.JCL", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR002", cat: userCat,
		created: time.Date(2021, 7, 23, 0, 0, 0, 0, time.UTC), permit: map[string]access{"RPATEL": accAlter, "CLMDEV": accRead},
		members: map[string]string{"CLMB0410": jclCLMB0410, "COMPILE": jclCompile},
	})
	add(&dataset{
		name: "RPATEL.CLAIMS.LOADLIB", dsorg: "PO", recfm: "U", lrecl: 0, blksize: 32760, vol: "USR002", cat: userCat, binary: true,
		created: time.Date(2021, 7, 23, 0, 0, 0, 0, time.UTC), permit: map[string]access{"RPATEL": accAlter, "CLMDEV": accRead},
		members: map[string]string{"CLMB0410": ""},
	})
	add(&dataset{
		name: "DCHEN.TEST.JCL", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR003", cat: userCat,
		created: time.Now().UTC().AddDate(0, 0, -34), permit: appdev("DCHEN"),
		members: map[string]string{"BR14": "//DCHENA   JOB (CLM0001),'D CHEN',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID\n" +
			"//STEP1    EXEC PGM=IEFBR14\n//DD1      DD DSN=DCHEN.TEST.DATA,DISP=(NEW,CATLG),\n" +
			"//            SPACE=(TRK,(1,1)),DCB=(RECFM=FB,LRECL=80)\n"},
	})
	add(&dataset{
		name: "JBROOKS.OPS.CNTL", dsorg: "PO", recfm: "FB", lrecl: 80, blksize: 27920, vol: "USR001", cat: userCat,
		created: time.Date(2020, 3, 2, 0, 0, 0, 0, time.UTC), permit: map[string]access{"JBROOKS": accAlter, "OPER": accRead},
		members: map[string]string{"SHIFTCHK": "/* REXX - SHIFT START CHECKLIST */\nADDRESS TSO\n\"STATUS\"\n" +
			"SAY 'CHECK SDSF DA FOR LOOPING TASKS, THEN SYSLOG FOR IEA* AND IOS*'\n"},
	})
	return cat
}

// parmlib returns the SYS1.PARMLIB members, consistent with the mounts, the
// TCP/IP profile, and the started tasks.
func (e *Env) parmlib() map[string]string {
	sys := e.Config.Hostname
	var bpx strings.Builder
	bpx.WriteString("/* BPXPRM00 - z/OS UNIX FOR " + sys + " (MONOPLEX, SYSPLEX(NO))      */\n" +
		"MAXPROCSYS(4096)\nMAXPROCUSER(256)\nMAXFILEPROC(65535)\nMAXUIDS(500)\nMAXPTYS(800)\n" +
		"MAXTHREADS(10000)\nMAXTHREADTASKS(5000)\nMAXCPUTIME(2147483647)\nMAXASSIZE(2147483647)\n" +
		"MAXMMAPAREA(40960)\nMAXSHAREPAGES(4096000)\nFORKCOPY(COW)\nSUPERUSER(BPXROOT)\nTTYGROUP(TTY)\n" +
		"STEPLIBLIST('/usr/lib/steplib')\nSYSPLEX(NO)\n" +
		"FILESYSTYPE TYPE(ZFS) ENTRYPOINT(IOEFSCM) ASNAME(ZFS)\n" +
		"FILESYSTYPE TYPE(UDS) ENTRYPOINT(BPXTUINT)\n" +
		"NETWORK DOMAINNAME(AF_UNIX) DOMAINNUMBER(1) MAXSOCK(10000) TYPE(UDS)\n" +
		"FILESYSTYPE TYPE(INET) ENTRYPOINT(EZBPFINI)\n" +
		"NETWORK DOMAINNAME(AF_INET) DOMAINNUMBER(2) MAXSOCK(64000) TYPE(INET)\n" +
		"        INADDRANYPORT(4901) INADDRANYCOUNT(100)\n")
	for i, m := range e.mounts() {
		mode := "READ"
		if m.readWr {
			mode = "RDWR"
		}
		if i == 0 {
			fmt.Fprintf(&bpx, "ROOT     FILESYSTEM('%s')\n         TYPE(ZFS) MODE(%s)\n", m.dsn, mode)
			continue
		}
		dsn := strings.Replace(m.dsn, "."+sys+".", ".&SYSNAME..", 1)
		fmt.Fprintf(&bpx, "MOUNT    FILESYSTEM('%s')\n         MOUNTPOINT('%s')\n         TYPE(ZFS) MODE(%s)\n", dsn, m.point, mode)
	}
	return map[string]string{
		"IEASYS00": "ALLOC=00,\nCLOCK=00,\nCMB=(UNITR,COMM,GRAPH,CHRDR),\nCMD=(00,01),\nCON=00,\nCOUPLE=00,\n" +
			"CSA=(3000,250M),\nDUMP=DASD,\nGRS=NONE,\nGRSRNL=00,\nIOS=00,\nLNKAUTH=LNKLST,\nLOGCLS=L,\n" +
			"LOGLMT=999999,\nLOGREC=LOGR,\nLPA=00,\nMAXUSER=1000,\nMSTRJCL=00,\nOMVS=00,\nOPI=YES,\nOPT=00,\n" +
			"PAGE=(PAGE.&SYSNAME..PLPA,PAGE.&SYSNAME..COMMON,PAGE.&SYSNAME..LOCAL1,\n      PAGE.&SYSNAME..LOCAL2,L),\n" +
			"PROD=00,\nPROG=(00,A0),\nREAL=0,\nRSU=0,\nRSVNONR=5,\nRSVSTRT=5,\nSCH=00,\nSMF=00,\nSMS=00,\n" +
			"SQA=(12,64),\nSSN=00,\nSVC=00,\nVAL=00,\nVRREGN=64,\nZZ=YES\n",
		"IEASYM00": "SYSDEF   SYSCLONE(&SYSNAME(3:2))\n         SYMDEF(&SYSR2='Z31RS2')\n" +
			"SYSDEF   HWNAME(CPCA) LPARNAME(" + sys + ")\n         SYSNAME(" + sys + ")\n         SYMDEF(&LPARTYPE='PROD')\n",
		"BPXPRM00": bpx.String(),
		"IKJTSO00": "AUTHCMD NAMES(  /* AUTHORIZED COMMANDS */ +\n     LISTB   LISTBC  RACONVRT RACLINK  +\n" +
			"     SE      SEND    TRANSMIT XMIT  RECEIVE +\n     LU      LISTUSER LG LISTGRP SR SEARCH RL RLIST)\n" +
			"AUTHPGM NAMES(IEBCOPY ICQASLI0 IKJEFF76 BPXBATCH)\nALLOCATE DEFAULT(OLD)\nSEND OPERSEND(ON) USERSEND(ON)\n",
		"IZUPRM00": "HOSTNAME('" + e.fqdn() + "')\nHTTP_SSL_PORT(443)\nCOMMON_TSO ACCT(IZUACCT) REGION(65536) PROC(IZUFPROC)\n" +
			"INCIDENT_LOG ON\nSAF_PREFIX('IZUDFLT')\nSERVER_PROC(IZUSVR1)\nANGEL_PROC(IZUANG1)\nUSER_DIR('/global/zosmf')\n" +
			"WLM_CLASSES DEFAULT(IZUGHTTP) LONG_WORK(IZUGWORK)\nRESTAPI_FILE ACCT(IZUACCT) REGION(32768) PROC(IZUFPROC)\n" +
			"PLUGINS(INCIDENT_LOG,ISPF,SOFTWARE_MGMT,WORKFLOW_EDITOR,SYSPLEX_MGMT,RESOURCE_MONITORING)\n",
		"COMMND00": "COM='S VLF,SUB=MSTR'\nCOM='S LLA,SUB=MSTR'\nCOM='S TCPIP'\nCOM='S RESOLVER'\n" +
			"COM='S SSHD'\nCOM='S IZUANG1'\nCOM='S IZUSVR1'\nCOM='S WEBSRV1'\nCOM='S HODSRV'\nCOM='S ZWESISTC'\n" +
			"COM='S ZWESLSTC'\n",
		"PROG00": "APF FORMAT(DYNAMIC)\nAPF ADD DSNAME(SYS1.LINKLIB) VOLUME(******)\n" +
			"APF ADD DSNAME(ZWE.SZWEAUTH) SMS\nAPF ADD DSNAME(IZU.SIZUAUTH) SMS\n" +
			"LNKLST DEFINE NAME(LNKLST00) COPYFROM(CURRENT)\nLNKLST ACTIVATE NAME(LNKLST00)\n",
		"ALLOC00":  "SYSTEM IEFBR14_DELMIGDS(NORECALL)\nSPACE PRIMARY(10) SECONDARY(50) TRACKS\nUNIT NAME(SYSALLDA)\n",
		"CLOCK00":  "OPERATOR NOPROMPT\nTIMEZONE W.05.00.00\nETRMODE  NO\nSTPMODE  YES\nSTPZONE  YES\n",
		"COMMND01": "COM='S ZFS'\nCOM='S RRS,SUB=MSTR'\nCOM='S TN3270'\n",
		"CONSOL00": "INIT     CMDDELIM(;) MLIM(3000) RLIM(10) UEXIT(N) MONITOR(DSNAME)\n" +
			"DEFAULT  ROUTCODE(ALL) HOLDMODE(NO)\nHARDCOPY DEVNUM(SYSLOG,OPERLOG) ROUTCODE(ALL) CMDLEVEL(CMDS)\n" +
			"CONSOLE  DEVNUM(HMCS) NAME(" + sys + "HMC) ROUTCODE(ALL) AUTH(MASTER)\n" +
			"CONSOLE  DEVNUM(0700) NAME(" + sys + "CN01) UNIT(3270-X) AUTH(MASTER) ROUTCODE(ALL)\n",
		"COUPLE00": "COUPLE   SYSPLEX(" + sysplexName + ") PCOUPLE(SYS1.XCF.CDS01) ACOUPLE(SYS1.XCF.CDS02)\n",
		"GRSRNL00": "RNLDEF RNL(EXCL) TYPE(GENERIC) QNAME(SYSDSN) RNAME(SYS1.BRODCAST)\n" +
			"RNLDEF RNL(CON)  TYPE(GENERIC) QNAME(SYSIGGV2)\n",
		"IEAOPT00": "IFAHONORPRIORITY=YES\nIIPHONORPRIORITY=YES\n",
		"IECIOS00": "MIH TIME=00:15,DEV=(0A80-0C03)\nHOTIO DFLT110=BOX\n",
		"IEFSSN00": "SUBSYS SUBNAME(JES2) PRIMARY(YES) START(YES)\nSUBSYS SUBNAME(SMS) INITRTN(IGDSSIIN) INITPARM('ID=00,PROMPT=DISPLAY')\n" +
			"SUBSYS SUBNAME(RACF) INITRTN(IRRSSI00) INITPARM('#,M')\n",
		"IEASVC00": "SVCPARM 109,REPLACE,TYPE(3),EPNAME(IGX00011),APF(YES)\n",
		"IFAPRD00": "PRODUCT OWNER('IBM CORP') NAME('z/OS') ID(5655-ZOS) VERSION(*) RELEASE(*) MOD(*) FEATURENAME('z/OS') STATE(ENABLED)\n",
		"IGDSMS00": "SMS ACDS(SYS1.SMS.ACDS) COMMDS(SYS1.SMS.COMMDS)\n",
		"LPALST00": "SYS1.LPALIB,\nSYS1.SIEALNKE,\nISF.SISFLPA\n",
		"MSTJCL00": "//MSTJCL00 JOB MSGLEVEL=(1,1),TIME=1440\n//         EXEC PGM=IEEMB860,DPRTY=(15,15)\n" +
			"//STCINRDR DD SYSOUT=(A,INTRDR)\n//TSOINRDR DD SYSOUT=(A,INTRDR)\n//IEFPDSI  DD DSN=SYS1.PROCLIB,DISP=SHR\n",
		"PROGA0":   "APF ADD DSNAME(RPATEL.CLAIMS.LOADLIB) VOLUME(USR002)  /* CHG4311021 - REMOVE AFTER CUTOVER */\n",
		"SCHED00":  "PPT PGMNAME(IEFBR14) KEY(8) NOSWAP\nPPT PGMNAME(BPXBATCH) KEY(8) NOSWAP\n",
		"VATLST00": "VATDEF IPLUSE(PRIVATE) SYSUSE(PRIVATE)\n" + resVolume + ",0,2,3390    ,Y\nZ31CAT,0,2,3390    ,Y\n",
		"SMFPRM00": "ACTIVE\nRECORDING(LOGSTREAM)\nDEFAULTLSNAME(IFASMF.DEFAULT)\nSYS(NOTYPE(4,5,34,35,40,92),\n" +
			"    EXITS(IEFU83,IEFU84,IEFACTRT,IEFUJV,IEFUSI,IEFUJI,IEFUTL,IEFU29),INTERVAL(SMF,SYNC))\n" +
			"SID(" + sys + ")\nLISTDSN\n",
	}
}

// tcpparms returns the TCP/IP profile and resolver configuration.
func (e *Env) tcpparms() map[string]string {
	return map[string]string{
		"PROFILE": "; TCPIP PROFILE FOR " + e.Config.Hostname + "\nTCPCONFIG RESTRICTLOWPORTS TTLS\nUDPCONFIG RESTRICTLOWPORTS\n" +
			"IPCONFIG NODATAGRAMFWD SYSPLEXROUTING\nINTERFACE OSAQDIO1 DEFINE IPAQENET PORTNAME OSA1E0\n" +
			"  IPADDR " + e.Config.IPv4 + "/24\nPORT\n" +
			"   22 TCP SSHD*            ; z/OS OpenSSH\n" +
			"   23 TCP INETD1           ; z/OS UNIX TELNET (OTELNETD)\n" +
			"   80 TCP WEBSRV1          ; IBM HTTP SERVER (HOST ON-DEMAND)\n" +
			"  443 TCP IZUSVR1          ; z/OSMF\n" +
			"  515 TCP LPSERVE          ; LPD\n" +
			"  992 TCP TN3270           ; TN3270E SERVER, TLS ONLY\n" +
			" 7554 TCP ZWE1AG           ; ZOWE API MEDIATION GATEWAY\n" +
			" 8999 TCP HODSRV           ; HOD SERVICE MANAGER\n" +
			"BEGINROUTES\n  ROUTE " + subnet(e.Config.IPv4) + "/24 = OSAQDIO1 MTU 1492\n" +
			"  ROUTE DEFAULT " + e.Config.Gateway + " OSAQDIO1 MTU 1492\nENDROUTES\nSTART OSAQDIO1\n",
		"TCPDATA": "TCPIPJOBNAME TCPIP\nHOSTNAME " + strings.ToLower(e.Config.Hostname) + "\nDOMAINORIGIN " + e.Config.Domain + "\n" +
			"NSINTERADDR 10.20.0.53\nNSINTERADDR 10.20.0.54\nRESOLVEVIA UDP\nRESOLVERTIMEOUT 10\n",
	}
}

func proclib() map[string]string {
	return map[string]string{
		"SSHD": "//SSHD     PROC\n//SSHD     EXEC PGM=BPXBATCH,REGION=0M,TIME=NOLIMIT,\n" +
			"//            PARM='PGM /bin/sh -c /etc/ssh/sshd.sh'\n//STDERR   DD PATH='/var/log/sshd.err',\n" +
			"//            PATHOPTS=(OWRONLY,OCREAT,OAPPEND),PATHMODE=(SIRUSR,SIWUSR)\n",
		"IZUSVR1": "//IZUSVR1  PROC SESSION=000,\n// ROOT='/usr/lpp/zosmf',\n// WLPDIR='/usr/lpp/zosmf/liberty',\n" +
			"// USERDIR='/global/zosmf',\n// SERVER='zosmfServer'\n" +
			"//IZUSVR1  EXEC PGM=BPXBATSL,REGION=0M,TIME=NOLIMIT,MEMLIMIT=4G,\n" +
			"//  PARM='PGM &WLPDIR./lib/native/zos/s390x/bbgzsrv --clean=N &SERVER'\n" +
			"//WLPUDIR  DD PATH='&USERDIR./configuration'\n//STDOUT   DD SYSOUT=*\n//STDERR   DD SYSOUT=*\n",
		"WEBSRV1": "//WEBSRV1  PROC ACTION='start',\n// DIR='/usr/lpp/ihsa_zos',\n// CONF='/etc/websrv1/conf/httpd.conf'\n" +
			"//WEBSRV1  EXEC PGM=BPXBATCH,REGION=0M,TIME=NOLIMIT,\n" +
			"// PARM='SH &DIR/bin/apachectl -k &ACTION -f &CONF -DNO_DETACH'\n" +
			"//STDOUT   DD PATH='/etc/websrv1/logs/proc.output',\n//            PATHOPTS=(OWRONLY,OCREAT,OTRUNC),PATHMODE=(SIRUSR,SIWUSR)\n",
		"HODSRV": "//HODSRV   PROC\n//HODSRV   EXEC PGM=BPXBATCH,REGION=0M,TIME=NOLIMIT,\n" +
			"// PARM='SH /usr/lpp/HOD/hostondemand/lib/samples/smstart.sh'\n//STDOUT   DD PATH='/var/hod/smstart.out',\n" +
			"//            PATHOPTS=(OWRONLY,OCREAT,OTRUNC),PATHMODE=(SIRUSR,SIWUSR)\n",
		"ZWESLSTC": "//ZWESLSTC PROC RGN=0M,HAINST='__HA_INSTANCE_ID__',\n// CONFIG='/global/zowe/zowe.yaml'\n" +
			"//ZOWESTEP EXEC PGM=BPXBATSL,REGION=&RGN,TIME=NOLIMIT,\n" +
			"// PARM='PGM /bin/sh -c ''/usr/lpp/zowe/bin/zwe internal start -c &CONFIG -ha &HAINST'''\n" +
			"//STDOUT   DD SYSOUT=*\n//STDERR   DD SYSOUT=*\n",
		"TCPIP": "//TCPIP    PROC PARMS='CTRACE(CTIEZB00),IDS=00'\n" +
			"//TCPIP    EXEC PGM=EZBTCPIP,REGION=0M,TIME=1440,PARM=('&PARMS',\n" +
			"//            'ENVAR(\"RESOLVER_CONFIG=//''TCPIP.TCPPARMS(TCPDATA)''\")')\n" +
			"//PROFILE  DD DISP=SHR,DSN=TCPIP.TCPPARMS(PROFILE)\n//SYSTCPD  DD DISP=SHR,DSN=TCPIP.TCPPARMS(TCPDATA)\n",
	}
}

// iplHistory lists the recent IPLs of this system, the last one being the
// one BootTime records.
func (e *Env) iplHistory() string {
	ny := e.TimeZone()
	var b strings.Builder
	for i, gap := range []int{-189, -133, -77, 0} {
		t := e.BootTime.AddDate(0, 0, gap).In(ny)
		why := [...]string{
			rsu(t) + " + IODF 98", "Z16 MICROCODE MCL BUNDLE S29", rsu(t) + ", NEW SSL CERTS FOR ZOSMF", rsu(t) + " + HIPERS, IODF 99, LOAD01",
		}[i]
		fmt.Fprintf(&b, "%s  %s  CHG%07d  %s\n", t.Format("2006-01-02 15:04"), e.Config.Hostname, 4310021+i*977, why)
	}
	return b.String()
}

// rsu names the IBM Recommended Service Upgrade a shop installing service
// at t would be on: the level IBM published a quarter earlier.
func rsu(t time.Time) string {
	return "RSU" + t.AddDate(0, -3, 0).Format("0601")
}

// claimsExtract is one day's claims extract: fixed-length records with a
// header and trailer, as the nightly batch writes it.
func claimsExtract(day time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HDR CLMB0410 %s DAILY CLAIMS EXTRACT %s\n", day.Format("20060102"), strings.Repeat(" ", 20))
	statuses := []string{"OPEN", "PAID", "PEND", "DENY", "PAID", "PAID"}
	for i := range 12 {
		fmt.Fprintf(&b, "DTL %010d %-6s %s %09d %-4s AUTO-%03d %s\n",
			7700420000+day.YearDay()*100+i, "POL"+strconv.Itoa(310+i*7), day.Format("2006-01-02"),
			12500+i*3175+day.Day()*11, statuses[i%len(statuses)], 100+(i*37)%900, strings.Repeat(" ", 12))
	}
	fmt.Fprintf(&b, "TRL %08d\n", 12)
	return b.String()
}

func subnet(ipv4 string) string {
	if net, _, ok := strings.CutLast(ipv4, "."); ok {
		return net + ".0"
	}
	return ipv4
}

const cobolCLMB0410 = `       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMB0410.
      *****************************************************************
      * DAILY CLAIMS EXTRACT - READS PROD.CLAIMS.MASTER (KSDS) AND    *
      * WRITES THE DAILY GDG PROD.CLAIMS.DAILY(+1)                    *
      * 2021-07-23 RP  INITIAL VERSION                                *
      * 2024-03-11 RP  CR-8812 ADD DENY STATUS                        *
      * 2026-11-30 RP  CR-9907 SKIP CLOSED POLICIES - NOT TESTED YET  *
      *****************************************************************
       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT CLAIMS-MASTER ASSIGN TO CLMMAST
               ORGANIZATION IS INDEXED
               ACCESS MODE IS SEQUENTIAL
               RECORD KEY IS CM-CLAIM-ID
               FILE STATUS IS WS-CM-STATUS.
           SELECT DAILY-OUT ASSIGN TO CLMOUT
               FILE STATUS IS WS-OUT-STATUS.
       DATA DIVISION.
       FILE SECTION.
       FD  CLAIMS-MASTER.
           COPY CLMCPY01.
       FD  DAILY-OUT
           RECORDING MODE IS F.
       01  DAILY-REC                  PIC X(200).
       WORKING-STORAGE SECTION.
       01  WS-CM-STATUS               PIC XX.
       01  WS-OUT-STATUS              PIC XX.
       01  WS-COUNT                   PIC 9(8) VALUE ZERO.
       01  WS-EOF                     PIC X VALUE 'N'.
       PROCEDURE DIVISION.
       0000-MAIN.
           OPEN INPUT CLAIMS-MASTER
                OUTPUT DAILY-OUT
           PERFORM UNTIL WS-EOF = 'Y'
               READ CLAIMS-MASTER NEXT
                   AT END MOVE 'Y' TO WS-EOF
                   NOT AT END PERFORM 1000-WRITE
               END-READ
           END-PERFORM
           CLOSE CLAIMS-MASTER DAILY-OUT
           DISPLAY 'CLMB0410 RECORDS WRITTEN: ' WS-COUNT
           GOBACK.
       1000-WRITE.
      *    CR-9907: IF CM-POLICY-STATUS = 'C' GO TO 1000-EXIT.
           MOVE CM-RECORD TO DAILY-REC
           WRITE DAILY-REC
           ADD 1 TO WS-COUNT.
`

const cobolCopybook = `      * CLMCPY01 - CLAIMS MASTER RECORD LAYOUT (KSDS, LRECL 200)
       01  CM-RECORD.
           05  CM-CLAIM-ID            PIC 9(10).
           05  CM-POLICY-NO           PIC X(6).
           05  CM-LOSS-DATE           PIC X(10).
           05  CM-AMOUNT              PIC S9(9) COMP-3.
           05  CM-STATUS              PIC X(4).
           05  CM-ADJUSTER            PIC X(8).
           05  CM-POLICY-STATUS       PIC X.
           05  FILLER                 PIC X(156).
`

const jclCLMB0410 = `//CLMB0410 JOB (CLM0001),'CLAIMS EXTRACT',CLASS=A,MSGCLASS=X,
//         NOTIFY=&SYSUID,REGION=0M
//* NIGHTLY VIA TWS - DO NOT CHANGE WITHOUT TELLING OPS (JBROOKS)
//STEP010  EXEC PGM=CLMB0410
//STEPLIB  DD DISP=SHR,DSN=RPATEL.CLAIMS.LOADLIB
//CLMMAST  DD DISP=SHR,DSN=PROD.CLAIMS.MASTER
//CLMOUT   DD DSN=PROD.CLAIMS.DAILY(+1),DISP=(NEW,CATLG,DELETE),
//            SPACE=(CYL,(5,5),RLSE),DCB=(RECFM=FB,LRECL=200,BLKSIZE=0)
//SYSOUT   DD SYSOUT=*
`

const jclCompile = `//RPATELC  JOB (CLM0001),'COMPILE',CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//COMPILE  EXEC IGYWCL,PARM.COBOL='LIB,APOST,MAP,XREF'
//COBOL.SYSIN  DD DISP=SHR,DSN=RPATEL.CLAIMS.COBOL(CLMB0410)
//COBOL.SYSLIB DD DISP=SHR,DSN=RPATEL.CLAIMS.COBOL
//LKED.SYSLMOD DD DISP=SHR,DSN=RPATEL.CLAIMS.LOADLIB(CLMB0410)
`

// systemLibraries are the IODF and the SYS1 libraries known by name only.
func systemLibraries(boot time.Time, sysprog map[string]access) []*dataset {
	// The IODF the LOADPARM names, on the IPL volume with SYS1.IPLPARM.
	libs := []*dataset{{
		name: "SYS1.IODF99", kind: "CLUSTER", dsorg: "VS", vol: resVolume,
		created: boot.AddDate(0, 0, -9), uacc: accRead, permit: sysprog, profile: "SYS1.**",
	}}
	// The rest of the system libraries, by name only.
	for _, l := range []struct {
		name, dsorg, recfm, vol string
		lrecl, blksize          int
	}{
		{"SYS1.BRODCAST", "PS", "F", "Z31CAT", 129, 129},
		{"SYS1.CMDLIB", "PO", "U", resVolume, 0, 32760},
		{"SYS1.CSSLIB", "PO", "U", resVolume, 0, 32760},
		{"SYS1.HELP", "PO", "FB", resVolume, 80, 27920},
		{"SYS1.LPALIB", "PO", "U", resVolume, 0, 32760},
		{"SYS1.MACLIB", "PO", "FB", resVolume, 80, 27920},
		{"SYS1.MIGLIB", "PO", "U", resVolume, 0, 32760},
		{"SYS1.NUCLEUS", "PO", "U", resVolume, 0, 6144},
		{"SYS1.SAMPLIB", "PO", "FB", resVolume, 80, 27920},
		{"SYS1.SIEALNKE", "PO", "U", resVolume, 0, 32760},
		{"SYS1.SVCLIB", "PO", "U", resVolume, 0, 32760},
		{"SYS1.TCPPARMS", "PO", "FB", "Z31SY1", 80, 27920},
		{"SYS1.UADS", "PO", "FB", "Z31CAT", 80, 1680},
		{"SYS1.VTAMLST", "PO", "FB", "Z31SY1", 80, 27920},
	} {
		libs = append(libs, &dataset{
			name: l.name, dsorg: l.dsorg, recfm: l.recfm, lrecl: l.lrecl, blksize: l.blksize, vol: l.vol,
			binary: l.recfm == "U", created: time.Date(2023, 10, 2, 0, 0, 0, 0, time.UTC), uacc: accRead, permit: sysprog,
			profile: "SYS1.**",
		})
	}
	return libs
}
