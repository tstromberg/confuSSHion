package os400

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// object describes an IBM i object as WRKOBJ and DSPLIB list it.
type object struct {
	Lib, Name, Type, Attr, Text string
	Size                        int64
}

// publicExclude are objects shipped or kept *PUBLIC *EXCLUDE: the security
// commands IBM ships that way, the audit journal, and the backup settings.
var publicExclude = map[string]bool{
	"CRTUSRPRF.*CMD": true, "QAUDJRN.*JRN": true, "BKUPCFG.*DTAARA": true,
}

// objectTypes maps an IFS name extension to the object type.
var objectTypes = map[string]string{
	"LIB": "*LIB", "FILE": "*FILE", "PGM": "*PGM", "SRVPGM": "*SRVPGM", "CMD": "*CMD", "MENU": "*MENU",
	"JOBD": "*JOBD", "JOBQ": "*JOBQ", "SBSD": "*SBSD", "MSGQ": "*MSGQ", "DTAARA": "*DTAARA", "OUTQ": "*OUTQ",
	"USRPRF": "*USRPRF", "MODULE": "*MODULE", "JRN": "*JRN", "JRNRCV": "*JRNRCV", "DEVD": "*DEVD",
	"USRSPC": "*USRSPC", "MSGF": "*MSGF", "BNDDIR": "*BNDDIR", "AUTL": "*AUTL",
}

// libraryDefs are the libraries in the system: name, type (SYS or PROD
// for IBM's, USR otherwise), and text.
var libraryDefs = [][3]string{
	{"QSYS", "SYS", "System Library"},
	{"QSYS2", "SYS", "System Library for CPI's"},
	{"QHLPSYS", "SYS", ""},
	{"QUSRSYS", "SYS", "System Library for Users"},
	{"QGPL", "USR", "General Purpose Library"},
	{"QTCP", "PROD", "TCP/IP Library"},
	{"QHTTPSVR", "PROD", "IBM HTTP Server for i"},
	{"QSHELL", "PROD", "Qshell"},
	{"QSYSINC", "PROD", "System Openness Includes"},
	{"QIWS", "PROD", "IBM i Access Library"},
	{"QPFRDATA", "USR", "Default library for performance data"},
	{"QRPLOBJ", "SYS", "Library for replaced objects"},
	{"QRECOVERY", "SYS", "Library for recovery objects"},
	{"QSPL", "SYS", "Spooling library"},
	{"ERPDTA", "USR", "ERP production data"},
	{"ERPOBJ", "USR", "ERP programs and objects"},
	{"ERPSRC", "USR", "ERP source"},
	{"ERPWEB", "USR", "ERP web CGI programs"},
	{"ERPTST", "USR", "ERP test data - refresh from ERPDTA"},
	{"BKUPLIB", "USR", "Backup save files for offsite FTP"},
	{"RPATEL", "USR", "Raj Patel development"},
	{"TSCHMIDT", "USR", "Tom Schmidt development"},
}

// testLibraries were created TYPE(*TEST): the test copy and the
// programmers' own libraries.
var testLibraries = map[string]bool{"ERPTST": true, "RPATEL": true, "TSCHMIDT": true}

// libraryText returns a library's text, if it exists.
func libraryText(name string) (text string, ok bool) {
	for _, l := range libraryDefs {
		if l[0] == name {
			return l[2], true
		}
	}
	return "", false
}

// objectDefs are the objects the persona describes beyond what their names
// tell: attribute, text, and size. Libraries are listed separately.
var objectDefs = []object{
	{"QSYS", "QSYSOPR", "*MSGQ", "", "System operator message queue", 1_310_720},
	{"QSYS", "QHST", "*MSGQ", "", "History log message queue", 409_600},
	{"QSYS", "QAUDJRN", "*JRN", "", "Security audit journal", 8_192},
	{"QSYS", "QCMDEXC", "*PGM", "CLP", "Execute Command", 32_768},
	{"QSYS", "QCMD", "*PGM", "CLP", "Command Entry", 81_920},
	{"QSYS", "WRKACTJOB", "*CMD", "", "Work with Active Jobs", 24_576},
	{"QSYS", "DSPLIBL", "*CMD", "", "Display Library List", 12_288},
	{"QSYS", "CRTUSRPRF", "*CMD", "", "Create User Profile", 61_440},
	{"QSYS", "DSPUSRPRF", "*CMD", "", "Display User Profile", 20_480},
	{"QSYS", "WRKSYSSTS", "*CMD", "", "Work with System Status", 16_384},
	{"QSYS", "DSPSYSVAL", "*CMD", "", "Display System Value", 12_288},
	{"QSYS", "WRKOBJ", "*CMD", "", "Work with Objects", 16_384},
	{"QSYS", "STRQSH", "*CMD", "", "Start QSH", 12_288},
	{"QSYS", "SBMJOB", "*CMD", "", "Submit Job", 69_632},
	{"QSYS", "QCTL", "*SBSD", "", "Controlling Subsystem", 135_168},
	{"QSYS", "QBATCH", "*SBSD", "", "Batch Subsystem", 135_168},
	{"QSYS", "QINTER", "*SBSD", "", "Interactive Subsystem", 167_936},
	{"QSYS", "QUSRWRK", "*SBSD", "", "User Work Subsystem", 135_168},
	{"QSYS", "QSYSWRK", "*SBSD", "", "System Work Subsystem", 135_168},
	{"QSYS", "QSERVER", "*SBSD", "", "File Server Subsystem", 135_168},
	{"QSYS", "QSPL", "*SBSD", "", "Spooling Subsystem", 135_168},
	{"QSYS", "QCPFMSG", "*MSGF", "", "CPF Message File", 10_485_760},
	{"QSYS", "TAP01", "*DEVD", "TAP", "LTO7 tape drive", 20_480},
	{"QHTTPSVR", "QZHBHTTP", "*PGM", "ILE", "HTTP Server", 4_243_456},
	{"QHTTPSVR", "QZHBMAIN", "*PGM", "ILE", "HTTP Server main", 413_696},
	{"QHTTPSVR", "QZHBCONF", "*FILE", "PF", "HTTP Server configurations", 69_632},
	{"QSHELL", "QZSHSH", "*PGM", "ILE", "Qshell interpreter", 2_195_456},
	{"QSHELL", "QZSHQSHC", "*PGM", "ILE", "STRQSH command processing program", 159_744},
	{"QSHELL", "DB2", "*PGM", "ILE", "Qshell db2 utility", 290_816},
	{"QSHELL", "LIBLIST", "*PGM", "ILE", "Qshell liblist utility", 98_304},
	{"QGPL", "QCLSRC", "*FILE", "PF", "Source for CL programs", 61_440},
	{"QGPL", "FTPSRC", "*FILE", "PF", "FTP scripts", 45_056},
	{"QGPL", "QSTRUP", "*PGM", "CLLE", "Startup program - modified DM", 77_824},
	{"QGPL", "STRPGSQL", "*PGM", "CLLE", "Start PostgreSQL 12", 53_248},
	{"QGPL", "QBATCH", "*JOBQ", "", "Batch job queue", 20_480},
	{"QGPL", "QINTER", "*JOBQ", "", "Interactive job queue", 20_480},
	{"QGPL", "QPGMR", "*JOBQ", "", "Programmer job queue", 20_480},
	{"QGPL", "QSPL", "*JOBQ", "", "Spooling job queue", 20_480},
	{"QGPL", "QS36EVOKE", "*JOBQ", "", "S/36 environment evoke job queue", 20_480},
	{"QGPL", "QDFTJOBD", "*JOBD", "", "Default job description", 4_096},
	{"QGPL", "QBATCH", "*JOBD", "", "Batch job description", 4_096},
	{"QGPL", "QPGMR", "*JOBD", "", "Programmer job description", 4_096},
	{"QGPL", "QDFTSVR", "*JOBD", "", "Default server job description", 4_096},
	{"QGPL", "QRPGLESRC", "*FILE", "PF", "Source for ILE RPG programs", 69_632},
	{"QGPL", "QDDSSRC", "*FILE", "PF", "Source for DDS", 45_056},
	{"QGPL", "QTXTSRC", "*FILE", "PF", "Source for text", 32_768},
	{"QGPL", "QCBLSRC", "*FILE", "PF", "Source for COBOL programs", 28_672},
	{"QGPL", "QRPGSRC", "*FILE", "PF", "Source for RPG programs", 28_672},
	{"QGPL", "QSTRUPCL", "*FILE", "PF", "Source for the startup program", 28_672},
	{"QGPL", "QPRINT", "*OUTQ", "", "Default printer output queue", 24_576},
	{"QUSRSYS", "QSECOFR", "*MSGQ", "", "", 212_992},
	{"QUSRSYS", "DMUELLER", "*MSGQ", "", "", 208_896},
	{"QUSRSYS", "RPATEL", "*MSGQ", "", "", 69_632},
	{"QUSRSYS", "JKOWALSKI", "*MSGQ", "", "", 77_824},
	{"ERPDTA", "ORDHDR", "*FILE", "PF", "Order header", 2_449_408},
	{"ERPDTA", "ORDHDRL1", "*FILE", "LF", "Order header by customer", 610_304},
	{"ERPDTA", "ORDDTL", "*FILE", "PF", "Order detail", 7_610_368},
	{"ERPDTA", "CUSMST", "*FILE", "PF", "Customer master", 389_120},
	{"ERPDTA", "ITMMST", "*FILE", "PF", "Item master", 1_196_032},
	{"ERPDTA", "INVBAL", "*FILE", "PF", "Inventory balance by warehouse", 905_216},
	{"ERPOBJ", "ORD100R", "*PGM", "RPGLE", "Order entry", 471_040},
	{"ERPOBJ", "ORD110R", "*PGM", "RPGLE", "Order allocation", 286_720},
	{"ERPOBJ", "ORD900R", "*PGM", "RPGLE", "End of day order close", 233_472},
	{"ERPOBJ", "INV200R", "*PGM", "RPGLE", "Inventory inquiry", 319_488},
	{"ERPOBJ", "INV900R", "*PGM", "RPGLE", "End of day inventory posting", 245_760},
	{"ERPOBJ", "NIGHTBKUP", "*PGM", "CLLE", "Nightly backup to TAP01 and offsite FTP", 81_920},
	{"ERPOBJ", "EODPROC", "*PGM", "CLLE", "End of day processing", 57_344},
	{"ERPOBJ", "ERPSTART", "*PGM", "CLLE", "ERP sign-on initial program", 45_056},
	{"ERPOBJ", "ERPMENU", "*MENU", "UIM", "ERP main menu", 36_864},
	{"ERPOBJ", "ERPJOBD", "*JOBD", "", "ERP job description", 4_096},
	{"ERPOBJ", "ERPJOBQ", "*JOBQ", "", "ERP batch job queue", 20_480},
	{"ERPOBJ", "ERPSBS", "*SBSD", "", "ERP subsystem", 135_168},
	{"ERPOBJ", "BKUPCFG", "*DTAARA", "", "Backup / offsite FTP settings", 8_192},
	{"ERPSRC", "QRPGLESRC", "*FILE", "PF", "RPG IV source", 516_096},
	{"ERPSRC", "QCLSRC", "*FILE", "PF", "CL source", 147_456},
	{"ERPSRC", "QDDSSRC", "*FILE", "PF", "DDS source", 98_304},
	{"ERPWEB", "ORDINQ", "*PGM", "RPGLE", "Web order inquiry CGI", 352_256},
	{"ERPWEB", "CUSLOGIN", "*PGM", "RPGLE", "Web customer sign-in CGI", 241_664},
	{"ERPTST", "ORDHDR", "*FILE", "PF", "Order header", 1_224_704},
	{"ERPTST", "CUSMST", "*FILE", "PF", "Customer master", 204_800},
	{"BKUPLIB", "ERPDTA", "*FILE", "SAVF", "SAVLIB ERPDTA for offsite", 1_917_853_696},
	{"BKUPLIB", "ERPOBJ", "*FILE", "SAVF", "SAVLIB ERPOBJ for offsite", 160_563_200},
	{"RPATEL", "ORD110R", "*PGM", "RPGLE", "Order allocation - backorder fix", 290_816},
	{"RPATEL", "QRPGLESRC", "*FILE", "PF", "RPG IV source", 73_728},
	{"TSCHMIDT", "CUSMST", "*FILE", "PF", "Customer master", 389_120},
}

// objectExt returns the IFS name extension for an object type.
func objectExt(typ string) string {
	for ext, t := range objectTypes {
		if t == typ {
			return ext
		}
	}
	return strings.TrimPrefix(typ, "*")
}

// objectPath returns where lib/name of type typ lives in the IFS.
func objectPath(lib, name, typ string) string {
	if typ == "*LIB" || lib == "QSYS" {
		return "/QSYS.LIB/" + name + "." + objectExt(typ)
	}
	return "/QSYS.LIB/" + lib + ".LIB/" + name + "." + objectExt(typ)
}

// libPath returns a library's directory in the IFS.
func libPath(lib string) string {
	if lib == "QSYS" {
		return "/QSYS.LIB"
	}
	return "/QSYS.LIB/" + lib + ".LIB"
}

// describe returns what WRKOBJ shows for an object found in the IFS.
func describe(lib, name, typ string) object {
	if typ == "*LIB" {
		text, _ := libraryText(name)
		return object{Lib: "QSYS", Name: name, Type: typ, Text: text}
	}
	for _, o := range objectDefs {
		if o.Lib == lib && o.Name == name && o.Type == typ {
			return o
		}
	}
	return object{Lib: lib, Name: name, Type: typ}
}

// seedLibraries adds QSYS.LIB: every library, its objects, and the members
// of the source and data files.
func (e *Env) seedLibraries(nodes map[string]*vfs.Node) {
	now := e.built
	t := tree{nodes: nodes, mtime: time.Date(2022, 9, 18, 9, 3, 0, 0, time.UTC)}
	for _, l := range libraryDefs {
		if l[0] == "QSYS" {
			continue
		}
		owner := "qsys"
		if l[1] == "USR" && strings.HasPrefix(l[0], "ERP") || l[0] == "BKUPLIB" {
			owner = "erpowner"
		}
		if l[0] == "RPATEL" || l[0] == "TSCHMIDT" {
			owner = strings.ToLower(l[0])
		}
		t.dir(libPath(l[0]), owner, "0", 0o755)
	}
	for _, o := range objectDefs {
		p := objectPath(o.Lib, o.Name, o.Type)
		owner := "qsys"
		if strings.HasPrefix(o.Lib, "ERP") || o.Lib == "BKUPLIB" {
			owner = "erpowner"
		}
		if o.Lib == "RPATEL" || o.Lib == "TSCHMIDT" {
			owner = strings.ToLower(o.Lib)
		}
		if o.Type == "*FILE" && (o.Attr == "PF" || o.Attr == "LF") {
			t.dir(p, owner, "0", 0o755)
			continue
		}
		mode := fs.FileMode(0o644)
		if publicExclude[o.Name+"."+o.Type] {
			mode = 0o600
		}
		t.nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: "0", MTime: t.mtime, Source: &env.PaddedReader{Size: o.Size}, Size: o.Size}
	}
	seedProfiles(t, now)

	// Data members, read through the IFS as fixed-length records.
	tables := erpTables(now)
	for _, tb := range tables {
		mbr := objectPath(tb.Schema, tb.Name, "*FILE") + "/" + tb.Name + ".MBR"
		t.file(mbr, "erpowner", "0", 0o666, now.Add(-47*time.Minute), tb.member())
		t.file("/QSYS.LIB/ERPSRC.LIB/QDDSSRC.FILE/"+tb.Name+".MBR", "erpowner", "0", 0o644,
			time.Date(2022, 10, 4, 14, 22, 0, 0, time.UTC), ddsSource(tb, tb.Cols[0].Name))
	}
	src := func(p string, mtime time.Time, body string) {
		t.file(p, "erpowner", "0", 0o644, mtime, body)
	}
	src("/QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE/NIGHTBKUP.MBR", now.AddDate(0, -9, -3), nightBkupSource)
	src("/QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE/EODPROC.MBR", now.AddDate(0, -4, -20), eodprocSource)
	src("/QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE/ERPSTART.MBR", now.AddDate(-2, -1, 0), erpStartSource)
	src("/QSYS.LIB/ERPSRC.LIB/QRPGLESRC.FILE/ORD110R.MBR", now.AddDate(0, 0, -9), ord110rSource)
	src("/QSYS.LIB/RPATEL.LIB/QRPGLESRC.FILE/ORD110R.MBR", now.AddDate(0, 0, -1), ord110rSource)
	src("/QSYS.LIB/QGPL.LIB/QCLSRC.FILE/QSTRUP.MBR", now.AddDate(-1, -2, 0), qstrupSource)
	src("/QSYS.LIB/QGPL.LIB/QCLSRC.FILE/STRPGSQL.MBR", now.AddDate(-1, -5, -11), strPgSQLSource)
	src("/QSYS.LIB/QGPL.LIB/FTPSRC.FILE/OFFSITE.MBR", now.AddDate(-1, -9, -2), offsiteFTPSource)
	// The FTP script holds a password, so FTPSRC is *PUBLIC *EXCLUDE:
	// a lesson learned once.
	ftp := "/QSYS.LIB/QGPL.LIB/FTPSRC.FILE"
	nodes[ftp].Mode, nodes[ftp].Owner = fs.ModeDir|0o750, "dmueller"
	nodes[ftp+"/OFFSITE.MBR"].Mode, nodes[ftp+"/OFFSITE.MBR"].Owner = 0o640, "dmueller"
}

// nightBkupSource is the nightly backup CL program the job scheduler runs.
var nightBkupSource = `             PGM
/* NIGHTBKUP - Nightly backup of the ERP libraries to TAP01, then  */
/*             save files to BKUPLIB and FTP them offsite.          */
/* 2019-06-03 TS  created                                          */
/* 2024-03-11 DM  offsite FTP via QGPL/FTPSRC(OFFSITE), see BKUPCFG */
             DCL        VAR(&DATE) TYPE(*CHAR) LEN(6)
             DCL        VAR(&FTPHOST) TYPE(*CHAR) LEN(32)
             RTVSYSVAL  SYSVAL(QDATE) RTNVAR(&DATE)
             RTVDTAARA  DTAARA(ERPOBJ/BKUPCFG (1 32)) RTNVAR(&FTPHOST)
             SNDPGMMSG  MSG('NIGHTBKUP: ending ERPSBS for backup') +
                          TOMSGQ(QSYSOPR)
             ENDSBS     SBS(ERPSBS) OPTION(*CNTRLD) DELAY(300)
             MONMSG     MSGID(CPF1054)
             DLYJOB     DLY(330)
             SAVLIB     LIB(ERPDTA ERPOBJ ERPSRC ERPWEB) DEV(TAP01) +
                          ENDOPT(*LEAVE) ACCPTH(*YES) +
                          OUTPUT(*PRINT)
             MONMSG     MSGID(CPF3700) EXEC(GOTO CMDLBL(ERROR))
             SAVCHGOBJ  OBJ(*ALL) LIB(QGPL QUSRSYS) DEV(TAP01) +
                          ENDOPT(*UNLOAD)
             MONMSG     MSGID(CPF3778)
             CLRSAVF    FILE(BKUPLIB/ERPDTA)
             SAVLIB     LIB(ERPDTA) DEV(*SAVF) SAVF(BKUPLIB/ERPDTA) +
                          DTACPR(*HIGH)
             CLRSAVF    FILE(BKUPLIB/ERPOBJ)
             SAVLIB     LIB(ERPOBJ) DEV(*SAVF) SAVF(BKUPLIB/ERPOBJ) +
                          DTACPR(*HIGH)
             OVRDBF     FILE(INPUT) TOFILE(QGPL/FTPSRC) MBR(OFFSITE)
             OVRDBF     FILE(OUTPUT) TOFILE(QGPL/FTPSRC) MBR(FTPLOG)
             FTP        RMTSYS(&FTPHOST)
             DLTOVR     FILE(*ALL)
             SNDPGMMSG  MSG('NIGHTBKUP: backup complete') TOMSGQ(QSYSOPR)
             SBMJOB     CMD(CALL PGM(ERPOBJ/EODPROC)) JOB(EODPROC) +
                          JOBD(ERPOBJ/ERPJOBD) JOBQ(ERPOBJ/ERPJOBQ)
             RETURN
 ERROR:      SNDPGMMSG  MSG('NIGHTBKUP: SAVLIB FAILED - check joblog') +
                          TOMSGQ(QSYSOPR)
             STRSBS     SBSD(ERPOBJ/ERPSBS)
             ENDPGM
`

// erpStartSource is the initial program of the ERP's end users.
var erpStartSource = `             PGM
/* ERPSTART - initial program for ERP users (INLPGM)               */
             ADDLIBLE   LIB(ERPDTA)
             MONMSG     MSGID(CPF2103)
             ADDLIBLE   LIB(ERPOBJ)
             MONMSG     MSGID(CPF2103)
             GO         MENU(ERPOBJ/ERPMENU)
             SIGNOFF
             ENDPGM
`

// qstrupSource is the startup program, changed from IBM's shipped QSTRUP
// to start the ERP, the HTTP servers, and SSH.
var qstrupSource = `             PGM
             DCL        VAR(&STRWTRS) TYPE(*CHAR) LEN(1)
             DCL        VAR(&CTLSBSD) TYPE(*CHAR) LEN(20)
             QSYS/STRSBS SBSD(QSERVER)
             MONMSG     MSGID(CPF0000)
             QSYS/STRSBS SBSD(QUSRWRK)
             MONMSG     MSGID(CPF0000)
             QSYS/RLSJOBQ JOBQ(QGPL/QS36MRT)
             MONMSG     MSGID(CPF0000)
             QSYS/RTVSYSVAL SYSVAL(QSTRPRTWTR) RTNVAR(&STRWTRS)
             IF         COND(&STRWTRS = '0') THEN(GOTO CMDLBL(NOWTRS))
             CALL       PGM(QSYS/QWCSWTRS)
             MONMSG     MSGID(CPF0000)
 NOWTRS:
             QSYS/STRSBS SBSD(QINTER)
             MONMSG     MSGID(CPF0000)
             QSYS/STRSBS SBSD(QBATCH)
             MONMSG     MSGID(CPF0000)
             QSYS/STRSBS SBSD(QSPL)
             MONMSG     MSGID(CPF0000)
/* Added 2022-09 DM */
             QSYS/STRTCPSVR SERVER(*SSHD)
             MONMSG     MSGID(CPF0000)
             QSYS/STRTCPSVR SERVER(*HTTP) HTTPSVR(ERPWEB)
             MONMSG     MSGID(CPF0000)
             QSYS/STRSBS SBSD(ERPOBJ/ERPSBS)
             MONMSG     MSGID(CPF0000)
             SBMJOB     CMD(CALL PGM(QGPL/STRPGSQL)) JOB(STRPGSQL) +
                          USER(POSTGRES)
             MONMSG     MSGID(CPF0000)
 DONE:
             RETURN
             CHGVAR     VAR(&CTLSBSD) VALUE(&CTLSBSD)
             ENDPGM
`

// strPgSQLSource starts PostgreSQL from the RPM through QShell, since
// pg_ctl is a PASE program.
var strPgSQLSource = `             PGM
/* STRPGSQL - start PostgreSQL 12 (yum postgresql12-server) as POSTGRES */
             ADDENVVAR  ENVVAR(PGDATA) VALUE('/home/postgres') REPLACE(*YES)
             ADDENVVAR  ENVVAR(PATH) +
                          VALUE('/QOpenSys/pkgs/bin:/QOpenSys/usr/bin') +
                          REPLACE(*YES)
             QSH        CMD('/QOpenSys/pkgs/bin/pg_ctl -D /home/postgres +
                          -l /home/postgres/logfile start')
             ENDPGM
`

// offsiteFTPSource is the FTP client script NIGHTBKUP feeds to FTP: its
// first line signs on to the offsite server.
var offsiteFTPSource = `bkup400 Lk$hore2019
bin
namefmt 1
cd /backups/glisprd
put /QSYS.LIB/BKUPLIB.LIB/ERPDTA.FILE erpdta.savf
put /QSYS.LIB/BKUPLIB.LIB/ERPOBJ.FILE erpobj.savf
quit
`
