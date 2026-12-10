package os400

import (
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// profile is an IBM i user profile (*USRPRF object). Profiles are stored as
// /QSYS.LIB/NAME.USRPRF nodes whose data holds these fields, so that
// CRTUSRPRF, CHGUSRPRF, and DLTUSRPRF persist in a visitor's overlay.
type profile struct {
	PwdChanged time.Time // date password last changed
	Created    time.Time
	PrvSignon  time.Time // previous sign-on; zero if never
	Status     string    // *ENABLED or *DISABLED
	Home       string
	Name       string // upper case
	Password   string // "" for a password, *NONE for none
	CurLib     string
	InlPgm     string
	InlMnu     string
	LmtCpb     string
	JobD       string
	GrpPrf     string   // GRPPRF, or *NONE
	Owner      string   // OWNER: *USRPRF or *GRPPRF
	PwdExpItv  string   // *SYSVAL, *NOMAX, or days
	Class      string   // USRCLS
	Text       string   // TEXT
	SpcAut     []string // SPCAUT
	Invalid    int      // sign-on attempts not valid
	UID        int
	GID        int // only group profiles have one; 0 is *NONE
}

// allSpcAut is what USRCLS(*SECOFR) grants.
var allSpcAut = []string{"*ALLOBJ", "*AUDIT", "*IOSYSCFG", "*JOBCTL", "*SAVSYS", "*SECADM", "*SERVICE", "*SPLCTL"}

// profileDefs returns the partition's user profiles, with dates relative to
// now. pwdAge is how many days ago each password was changed.
func profileDefs(now time.Time) []profile {
	day := func(n int, hh, mm int) time.Time {
		return localDay(now, n, hh, mm)
	}
	shipped := time.Date(2022, 9, 18, 13, 12, 0, 0, time.UTC) // the 7.5 install on the new Power10
	defs := []profile{
		{
			Name: "QSECOFR", Text: "Security Officer", Class: "*SECOFR", SpcAut: allSpcAut,
			GrpPrf: "*NONE", Status: "*ENABLED", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QSECOFR", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped,
			PwdChanged: day(86, 7, 2), PrvSignon: day(2, 22, 47), Invalid: 0, UID: 0,
		},
		{
			Name: "QSYS", Text: "Internal System User", Class: "*SECOFR", SpcAut: allSpcAut,
			GrpPrf: "*NONE", Status: "*DISABLED", Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QSYS", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 1,
		},
		{
			Name: "QPGMR", Text: "Programmer and Batch User", Class: "*PGMR", SpcAut: []string{"*JOBCTL", "*SAVSYS"},
			GrpPrf: "*NONE", Status: "*ENABLED", Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QPGMR", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped,
			PrvSignon: day(0, 2, 0), UID: 110,
		},
		{
			Name: "QSYSOPR", Text: "System Operator", Class: "*SYSOPR", SpcAut: []string{"*JOBCTL", "*SAVSYS"},
			GrpPrf: "*NONE", Status: "*ENABLED", Password: "*NONE", InlMnu: "SYSTEM", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QSYSOPR", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 111,
		},
		{
			Name: "QUSER", Text: "Work Station User", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/QUSER", Owner: "*USRPRF",
			PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 112,
		},
		{
			Name: "QSRV", Text: "Service User", Class: "*PGMR", SpcAut: []string{"*JOBCTL", "*SAVSYS", "*SERVICE"},
			GrpPrf: "*NONE", Status: "*DISABLED", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QSRV", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 113,
		},
		{
			Name: "QTMHHTTP", Text: "IBM HTTP Server", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/QTMHHTTP",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 137,
		},
		{
			Name: "QTMHHTP1", Text: "HTTP CGI User", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/QTMHHTP1",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 138,
		},
		{
			Name: "QLWISVR", Text: "IBM Integrated Web Services Server", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/QLWISVR",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 141,
		},
		{
			Name: "QTCP", Text: "Internal TCP/IP User", Class: "*SYSOPR", SpcAut: []string{"*IOSYSCFG", "*JOBCTL"},
			GrpPrf: "*NONE", Status: "*ENABLED", Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/QTCP", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 121,
		},
		{
			Name: "QSPLJOB", Text: "Internal Spool Job User", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/QSPLJOB",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 118,
		},
		{
			Name: "PGMRGRP", Text: "ERP Programmers group", Class: "*PGMR", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/PGMRGRP",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 3), PwdChanged: shipped, UID: 400, GID: 400,
		},
		{
			Name: "OPSGRP", Text: "Operations group", Class: "*SYSOPR", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/OPSGRP",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 3), PwdChanged: shipped, UID: 401, GID: 401,
		},
		{
			Name: "ERPUSERS", Text: "ERP end users group", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "ERPMENU", LmtCpb: "*YES", JobD: "ERPJOBD", Home: "/home/ERPUSERS",
			Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 3), PwdChanged: shipped, UID: 402, GID: 402,
		},
		{
			Name: "DMUELLER", Text: "Dana Mueller - IBM i Admin", Class: "*SECOFR",
			SpcAut: []string{"*ALLOBJ", "*IOSYSCFG", "*JOBCTL", "*SAVSYS", "*SECADM", "*SPLCTL"},
			GrpPrf: "OPSGRP", Status: "*ENABLED", CurLib: "QGPL", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/DMUELLER", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 1),
			PwdChanged: day(41, 8, 15), PrvSignon: day(0, 8, 2), UID: 512,
		},
		{
			Name: "RPATEL", Text: "Raj Patel - ERP Developer", Class: "*PGMR", SpcAut: []string{"*JOBCTL"},
			GrpPrf: "PGMRGRP", Status: "*ENABLED", CurLib: "RPATEL", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/RPATEL", Owner: "*GRPPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 4),
			PwdChanged: day(63, 9, 31), PrvSignon: day(1, 16, 54), UID: 513,
		},
		{
			Name: "JKOWALSKI", Text: "Jan Kowalski - Night Operator", Class: "*SYSOPR", SpcAut: []string{"*JOBCTL", "*SAVSYS"},
			GrpPrf: "OPSGRP", Status: "*ENABLED", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/JKOWALSKI", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 2, 0),
			PwdChanged: day(77, 23, 5), PrvSignon: day(1, 1, 12), Invalid: 1, UID: 514,
		},
		{
			Name: "LNGUYEN", Text: "Linh Nguyen - Customer Service", Class: "*USER", GrpPrf: "ERPUSERS",
			Status: "*ENABLED", CurLib: "ERPDTA", InlPgm: "ERPOBJ/ERPSTART", InlMnu: "*SIGNOFF", LmtCpb: "*YES", JobD: "ERPJOBD",
			Home: "/home/LNGUYEN", Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(1, 1, 0),
			PwdChanged: day(19, 7, 58), PrvSignon: day(0, 7, 31), UID: 530,
		},
		{
			Name: "TSCHMIDT", Text: "Tom Schmidt - ERP Developer (left 2025)", Class: "*PGMR", SpcAut: []string{"*JOBCTL"},
			GrpPrf: "PGMRGRP", Status: "*DISABLED", CurLib: "TSCHMIDT", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD",
			Home: "/home/TSCHMIDT", Owner: "*GRPPRF", PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 4),
			PwdChanged: day(611, 10, 2), PrvSignon: day(452, 17, 26), Invalid: 3, UID: 515,
		},
		{
			Name: "ERPOWNER", Text: "ERP application object owner", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			Password: "*NONE", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "ERPJOBD", Home: "/home/ERPOWNER", Owner: "*USRPRF",
			PwdExpItv: "*SYSVAL", Created: shipped.AddDate(0, 0, 2), PwdChanged: shipped, UID: 520,
		},
		{
			Name: "ERPBATCH", Text: "ERP batch and job scheduler", Class: "*USER", GrpPrf: "ERPUSERS", Status: "*ENABLED",
			Password: "*NONE", CurLib: "ERPDTA", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "ERPJOBD", Home: "/home/ERPBATCH",
			Owner: "*USRPRF", PwdExpItv: "*NOMAX", Created: shipped.AddDate(0, 0, 2), PwdChanged: shipped,
			PrvSignon: day(0, 1, 0), UID: 521,
		},
		{
			Name: "WEBERP", Text: "ERPWEB CGI programs", Class: "*USER", GrpPrf: "ERPUSERS", Status: "*ENABLED",
			Password: "*NONE", CurLib: "ERPDTA", InlMnu: "MAIN", LmtCpb: "*NO", JobD: "ERPJOBD", Home: "/home/WEBERP",
			Owner: "*USRPRF", PwdExpItv: "*NOMAX", Created: shipped.AddDate(0, 1, 9), PwdChanged: shipped, UID: 522,
		},
		{
			Name: "POSTGRES", Text: "PostgreSQL server", Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED",
			InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/postgres", Owner: "*USRPRF",
			PwdExpItv: "*NOMAX", Created: shipped.AddDate(2, 2, 11), PwdChanged: shipped.AddDate(2, 2, 11),
			PrvSignon: day(38, 6, 50), UID: 540,
		},
	}
	for i, q := range ibmProfiles {
		defs = append(defs, profile{
			Name: q[0], Text: q[1], Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED", Password: "*NONE",
			InlMnu: "MAIN", LmtCpb: "*NO", JobD: "QDFTJOBD", Home: "/home/" + q[0], Owner: "*USRPRF",
			PwdExpItv: "*SYSVAL", Created: shipped, PwdChanged: shipped, UID: 200 + i,
		})
	}
	return defs
}

// ibmProfiles are the other profiles IBM ships with 7.5, all with
// PASSWORD(*NONE): name and text.
var ibmProfiles = [][2]string{
	{"QAUTPROF", "IBM authority profile"},
	{"QCOLSRV", "Collection services server"},
	{"QDBSHR", "Internal Data Base User"},
	{"QDBSHRDO", "Internal Data Base User"},
	{"QDFTOWN", "Default Owner for Objects"},
	{"QDIRSRV", "Directory Services Server"},
	{"QDLFM", "DataLink File Manager User"},
	{"QDOC", "Internal Document User"},
	{"QDSNX", "Internal DSNX User"},
	{"QEJB", "Enterprise Java Beans"},
	{"QFNC", "Internal Finance User"},
	{"QGATE", "Internal VM/MVS Bridge User"},
	{"QIBMHELP", "IBM Help server"},
	{"QLPAUTO", "Licensed Program Auto Install"},
	{"QLPINSTALL", "Licensed Program Install"},
	{"QMGTC", "Management Central"},
	{"QMSF", "Internal Mail Server Framework"},
	{"QNFSANON", "NFS Anonymous User"},
	{"QNTP", "Network Time Protocol"},
	{"QPEX", "Performance Explorer User"},
	{"QPWFSERV", "File Server User"},
	{"QRJE", "Internal RJE User"},
	{"QSNADS", "Internal SNADS User"},
	{"QSRVAGT", "Service Agent"},
	{"QSRVBAS", "Basic Service User"},
	{"QTFTP", "Trivial FTP Server"},
	{"QTSTRQS", "Test Request User"},
	{"QYPSJSVR", "Java Server"},
}

// profiles returns the profiles as PASE sees them.
func profiles() []env.User {
	defs := profileDefs(time.Now().UTC())
	gids := map[string]int{}
	for i := range defs {
		if p := &defs[i]; p.GID != 0 {
			gids[p.Name] = p.GID
		}
	}
	users := make([]env.User, 0, len(defs))
	for i := range defs {
		p := &defs[i]
		grp, gid := "0", 0
		if p.GrpPrf != "*NONE" {
			grp, gid = strings.ToLower(p.GrpPrf), gids[p.GrpPrf]
		}
		users = append(users, env.User{
			Name: strings.ToLower(p.Name), Group: grp, GECOS: p.Text, Home: p.Home,
			Shell: "/QOpenSys/pkgs/bin/bash", UID: p.UID, GID: gid,
			Locked: p.Status == "*DISABLED" || p.Password == "*NONE",
		})
	}
	return users
}

// usrprfPath is where a profile lives in the integrated file system.
func usrprfPath(name string) string { return "/QSYS.LIB/" + strings.ToUpper(name) + ".USRPRF" }

// encode serializes a profile into its node's data.
func (p *profile) encode() []byte {
	ts := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return strconv.FormatInt(t.Unix(), 10)
	}
	kv := [][2]string{
		{"NAME", p.Name},
		{"TEXT", p.Text},
		{"USRCLS", p.Class},
		{"SPCAUT", strings.Join(p.SpcAut, " ")},
		{"GRPPRF", p.GrpPrf},
		{"STATUS", p.Status},
		{"PASSWORD", p.Password},
		{"CURLIB", p.CurLib},
		{"INLPGM", p.InlPgm},
		{"INLMNU", p.InlMnu},
		{"LMTCPB", p.LmtCpb},
		{"JOBD", p.JobD},
		{"HOMEDIR", p.Home},
		{"OWNER", p.Owner},
		{"PWDCHG", ts(p.PwdChanged)},
		{"PRVSIGNON", ts(p.PrvSignon)},
		{"CREATED", ts(p.Created)},
		{"PWDEXPITV", p.PwdExpItv},
		{"INVALID", strconv.Itoa(p.Invalid)},
		{"UID", strconv.Itoa(p.UID)},
		{"GID", strconv.Itoa(p.GID)},
	}
	var b strings.Builder
	for _, f := range kv {
		fmt.Fprintf(&b, "%s=%s\n", f[0], f[1])
	}
	return []byte(b.String())
}

// decodeProfile parses a profile node's data.
func decodeProfile(data []byte) (profile, bool) {
	var p profile
	ts := func(s string) time.Time {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || s == "" {
			return time.Time{}
		}
		return time.Unix(n, 0).UTC()
	}
	for line := range strings.Lines(string(data)) {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\n"), "=")
		if !ok {
			continue
		}
		switch k {
		case "NAME":
			p.Name = v
		case "TEXT":
			p.Text = v
		case "USRCLS":
			p.Class = v
		case "SPCAUT":
			p.SpcAut = strings.Fields(v)
		case "GRPPRF":
			p.GrpPrf = v
		case "STATUS":
			p.Status = v
		case "PASSWORD":
			p.Password = v
		case "CURLIB":
			p.CurLib = v
		case "INLPGM":
			p.InlPgm = v
		case "INLMNU":
			p.InlMnu = v
		case "LMTCPB":
			p.LmtCpb = v
		case "JOBD":
			p.JobD = v
		case "HOMEDIR":
			p.Home = v
		case "OWNER":
			p.Owner = v
		case "PWDCHG":
			p.PwdChanged = ts(v)
		case "PRVSIGNON":
			p.PrvSignon = ts(v)
		case "CREATED":
			p.Created = ts(v)
		case "PWDEXPITV":
			p.PwdExpItv = v
		case "INVALID":
			p.Invalid, _ = strconv.Atoi(v) //nolint:errcheck // a damaged count reads as zero
		case "UID":
			p.UID, _ = strconv.Atoi(v) //nolint:errcheck // a damaged ID reads as zero
		case "GID":
			p.GID, _ = strconv.Atoi(v) //nolint:errcheck // a damaged ID reads as zero
		default:
		}
	}
	return p, p.Name != ""
}

// seedProfiles stores every profile as a *USRPRF object in QSYS.
func seedProfiles(t tree, now time.Time) {
	defs := profileDefs(now)
	for i := range defs {
		p := &defs[i]
		data := p.encode()
		t.nodes[usrprfPath(p.Name)] = &vfs.Node{
			Mode: profileMode, Owner: "qsys", Group: "0", MTime: p.Created, Data: data, Size: int64(len(data)),
		}
	}
}

// sysFS returns a view of fsys with the operating system's own authority,
// for CL commands that maintain objects in QSYS.
func sysFS(fsys *vfs.FS) *vfs.FS {
	return &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: "root", Group: "0", SkipSampleHooks: true}
}

// loadProfile reads the named profile from the visitor's view.
func loadProfile(fsys *vfs.FS, name string) (profile, bool) {
	data, err := sysFS(fsys).ReadFile(usrprfPath(name))
	if err != nil {
		return profile{}, false
	}
	return decodeProfile(data)
}

// storeProfile writes p back to the visitor's overlay.
func storeProfile(fsys *vfs.FS, p *profile) error {
	return sysFS(fsys).WriteFile(usrprfPath(p.Name), p.encode(), profileMode, false)
}

// listProfiles returns every profile in name order.
func listProfiles(fsys *vfs.FS) []profile {
	names, err := sysFS(fsys).ReadDir("/QSYS.LIB")
	if err != nil {
		return nil
	}
	var out []profile
	for _, n := range names {
		if base, ok := strings.CutSuffix(n, ".USRPRF"); ok {
			if p, ok := loadProfile(fsys, base); ok {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b profile) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// profileMode keeps profile objects unreadable to PASE's cat, as the real
// *USRPRF objects are.
const profileMode fs.FileMode = 0o600
