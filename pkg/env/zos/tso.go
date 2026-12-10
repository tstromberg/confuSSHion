package zos

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// tsoEnv is one TSO/E command invocation from the z/OS shell.
type tsoEnv struct {
	e    *Env
	p    *shell.Proc
	v    dsView
	user racfUser
}

// cmdTSO runs a TSO/E command from the shell, as /bin/tso does.
func (e *Env) cmdTSO(_ context.Context, p *shell.Proc) int {
	_, ops := operands(p.Args[1:])
	cmd := strings.TrimSpace(strings.Join(ops, " "))
	if cmd == "" {
		p.Errorf("Usage: tso [-o|-t] command")
		return 1
	}
	return e.runTSO(p, cmd)
}

// cmdTSOCmd runs a TSO/E command, echoing it first as tsocmd does.
func (e *Env) cmdTSOCmd(_ context.Context, p *shell.Proc) int {
	cmd := strings.TrimSpace(strings.Join(p.Args[1:], " "))
	if cmd == "" {
		p.Errorf("Usage: tsocmd command")
		return 1
	}
	p.Errorf("%s", cmd)
	return e.runTSO(p, cmd)
}

func (e *Env) runTSO(p *shell.Proc, cmd string) int {
	t := &tsoEnv{e: e, p: p, v: e.view(p.Sh.FS), user: e.racfLookup(mvsUser(p.Sh.FS))}
	verb, rest, _ := strings.Cut(strings.TrimSpace(cmd), " ")
	verb = strings.ToUpper(verb)
	rest = strings.TrimSpace(rest)
	switch verb {
	case "LISTCAT", "LISTC":
		return t.listcat(rest)
	case "LISTDS", "LISTD":
		return t.listds(rest)
	case "LISTUSER", "LU":
		return t.listuser(rest)
	case "LISTGRP", "LG":
		return t.listgrp(rest)
	case "SEARCH", "SR":
		return t.search(rest)
	case "RLIST", "RL":
		return t.rlist(rest)
	case "STATUS", "ST":
		return t.status()
	case "SUBMIT", "SUB":
		return t.submit(rest)
	case "OPUT", "OGET":
		return t.oputOget(verb, rest)
	case "ALLOCATE", "ALLOC", "ALLOCATED":
		return t.allocate(rest)
	case "DELETE", "DEL":
		return t.del(rest)
	case "FREE", "ATTRIB", "ATTR":
		return 0
	case "TIME":
		now := time.Now()
		t.outf("IKJ56650I TIME-%s CPU-00:00:00 SERVICE-%d SESSION-00:00:01 %s",
			e.localTime(now, "03:04:05 PM"), 1180+now.Second()*13, strings.ToUpper(e.localTime(now, "January 2,2006")))
		return 0
	case "PROFILE", "PROF":
		t.outf("CHAR(0) LINE(0) PROMPT INTERCOM NOPAUSE NOMSGID MODE WTPMSG NORECOVER PREFIX(%s) PLANGUAGE(ENU) SLANGUAGE(ENU)", t.user.name)
		t.outf("DEFAULT LINE/CHARACTER DELETE CHARACTERS IN EFFECT FOR THIS TERMINAL")
		t.outf("NOVARSTORAGE")
		return 0
	case "LISTALC", "LISTA":
		t.outf("SYS1.HELP\nISP.SISPCLIB\n%s.ISPF.ISPPROF\nSYS1.BRODCAST", t.user.name)
		return 0
	case "RECEIVE":
		t.outf("INMR901I No files are available to be received.")
		return 4
	case "SETROPTS", "SETR":
		if strings.Contains(strings.ToUpper(rest), "LIST") && t.user.special {
			t.outf("%s", setroptsList())
			return 0
		}
		return t.racfChange(verb, rest)
	case "ALTUSER", "ALU", "ADDUSER", "AU", "PERMIT", "PE", "CONNECT", "CO", "RALTER", "RALT",
		"RDEFINE", "RDEF", "ADDSD", "AD", "DELUSER", "DU", "PASSWORD", "PW":
		return t.racfChange(verb, rest)
	case "CONSOLE", "OPERATOR", "OPER":
		if !t.consoleAuth() {
			t.p.Printf("%s", ich408(&t.user, "MVS.MCSOPER."+t.user.name, "OPERCMDS", "", "MVS.MCSOPER.*", accRead, accNone))
			t.outf("IKJ55309I CONSOLE COMMAND TERMINATED. YOU ARE NOT AUTHORIZED TO USE THE CONSOLE COMMAND.")
			return 12
		}
		return 0
	case "EXEC", "EX":
		t.outf("IKJ56228I DATA SET %s NOT IN CATALOG OR CATALOG CAN NOT BE ACCESSED", strings.ToUpper(firstOperand(rest)))
		return 12
	default:
		t.outf("IKJ56500I COMMAND %s NOT FOUND", verb)
		return 12
	}
}

func (t *tsoEnv) outf(format string, args ...any) {
	t.p.Printf(format+"\n", args...)
}

// consoleAuth reports whether the user may issue operator commands.
func (t *tsoEnv) consoleAuth() bool {
	return t.user.group == "SYSPROG" || t.user.group == "OPER" || slices.Contains(t.user.groups, "OPER")
}

// ich408 renders RACF's ICH408I access violation message.
func ich408(u *racfUser, resource, class, vol, from string, intent, allowed access) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ICH408I USER(%-8s) GROUP(%-8s) NAME(%-20s)\n", u.name, u.group, u.fullName)
	if vol != "" {
		fmt.Fprintf(&b, "  %s CL(%-8s) VOL(%s)\n", resource, class, vol)
	} else {
		fmt.Fprintf(&b, "  %s CL(%-8s)\n", resource, class)
	}
	b.WriteString("  INSUFFICIENT ACCESS AUTHORITY\n")
	if from != "" {
		fmt.Fprintf(&b, "  FROM %s (G)\n", from)
	}
	fmt.Fprintf(&b, "  ACCESS INTENT(%-7s)  ACCESS ALLOWED(%-7s)\n", intent, allowed)
	return b.String()
}

var tsoKeyword = regexp.MustCompile(`(?i)\b([A-Z]+)\(([^)]*)\)`)

// keywords returns a TSO command's KEYWORD(value) operands, upper case.
func keywords(s string) map[string]string {
	out := map[string]string{}
	for _, m := range tsoKeyword.FindAllStringSubmatch(s, -1) {
		out[strings.ToUpper(m[1])] = strings.TrimSpace(m[2])
	}
	return out
}

func firstOperand(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return strings.Trim(f[0], "'")
}

func (t *tsoEnv) listcat(rest string) int {
	kw := keywords(rest)
	var names []string
	switch {
	case kw["ENTRIES"] != "" || kw["ENT"] != "" || kw["ENTRY"] != "":
		ent := kw["ENTRIES"] + kw["ENT"] + kw["ENTRY"]
		d, err := tsoQuote(ent, t.user.name)
		if err != nil || t.v.lookup(d.name) == nil {
			t.outf("IDC3012I ENTRY %s NOT FOUND\nIDC3009I ** VSAM CATALOG RETURN CODE IS 8 - REASON CODE IS IGG0CLEG-42\n"+
				"IDC1566I ** %s NOT LISTED", strings.ToUpper(strings.Trim(ent, "'")), strings.ToUpper(strings.Trim(ent, "'")))
			return 4
		}
		names = []string{d.name}
	default:
		level := t.user.name
		if l := kw["LEVEL"] + kw["LVL"]; l != "" {
			level = strings.ToUpper(strings.Trim(l, "'"))
		}
		names = t.v.level(level)
		if len(names) == 0 {
			t.outf("IDC3012I ENTRY %s NOT FOUND\nIDC3009I ** VSAM CATALOG RETURN CODE IS 8 - REASON CODE IS IGG0CLEG-42", level)
			return 4
		}
	}
	all := strings.Contains(strings.ToUpper(" "+rest+" "), " ALL ")
	for _, n := range names {
		ds := t.v.lookup(n)
		switch ds.kind {
		case "CLUSTER":
			t.outf("CLUSTER ------- %s\n     IN-CAT --- %s", n, ds.cat)
			t.outf("     DATA ------- %s.DATA\n       IN-CAT --- %s", n, ds.cat)
			if strings.HasPrefix(n, "PROD.") {
				t.outf("     INDEX ------ %s.INDEX\n       IN-CAT --- %s", n, ds.cat)
			}
		case "GDG":
			t.outf("GDG BASE ------ %s\n     IN-CAT --- %s", n, ds.cat)
		default:
			t.outf("NONVSAM ------- %s\n     IN-CAT --- %s", n, ds.cat)
			if all {
				t.outf("     HISTORY\n       DATASET-OWNER-----(NULL)     CREATION--------%s\n"+
					"       RELEASE----------------2     EXPIRATION------0000.000\n"+
					"     SMSDATA\n       STORAGECLASS ----STANDARD     MANAGEMENTCLASS--STANDARD\n"+
					"       DATACLASS --------(NULL)     LBACKUP ---%s\n"+
					"     VOLUMES\n       VOLSER------------%-6s     DEVTYPE------X'3010200F'     FSEQN------------------0",
					ds.created.Format("2006.002"), time.Now().UTC().AddDate(0, 0, -1).Format("2006.002.1504"), ds.vol)
			}
		}
	}
	return 0
}

func (t *tsoEnv) listds(rest string) int {
	ds0 := firstOperand(rest)
	if ds0 == "" {
		t.outf("IKJ56700A ENTER DATA SET NAME -")
		return 12
	}
	op := strings.Fields(rest)[0]
	d, err := tsoQuote(op, t.user.name)
	if err != nil {
		t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(op))
		return 12
	}
	ds := t.v.lookup(d.name)
	if ds == nil || ds.kind == "GDG" {
		t.outf("%s\nIKJ58503I DATA SET '%s' NOT IN CATALOG OR CATALOG CAN NOT BE ACCESSED", d.name, d.name)
		return 8
	}
	t.outf("%s", d.name)
	if ds.dsorg == "VS" {
		t.outf("--RECFM-LRECL-BLKSIZE-DSORG\n  **    **    **      VSAM\n--VOLUMES--\n  %s", ds.vol)
		return 0
	}
	t.outf("--RECFM-LRECL-BLKSIZE-DSORG\n  %-5s %-5d %-7d %s\n--VOLUMES--\n  %s", ds.recfm, ds.lrecl, ds.blksize, ds.dsorg, ds.vol)
	if strings.Contains(strings.ToUpper(rest), "MEM") && ds.dsorg == "PO" {
		t.outf("--MEMBERS--")
		for _, m := range t.v.members(ds) {
			t.outf("  %s", m)
		}
	}
	return 0
}

func (t *tsoEnv) listuser(rest string) int {
	ids := strings.Fields(strings.ToUpper(strings.NewReplacer("(", " ", ")", " ").Replace(rest)))
	ids = slices.DeleteFunc(ids, func(s string) bool { return s == "TSO" || s == "OMVS" || s == "NORACF" })
	if len(ids) == 0 {
		ids = []string{t.user.name}
	}
	status := 0
	for _, id := range ids {
		if id != t.user.name && !t.user.special {
			t.outf("ICH30016I NOT AUTHORIZED TO LIST %s", id)
			status = 8
			continue
		}
		if _, known := t.e.LookupPersonaUser(id); !known && id != t.user.name {
			t.outf("ICH30001I UNABLE TO LOCATE USER    ENTRY %s", id)
			status = 8
			continue
		}
		u := t.e.racfLookup(id)
		t.outf("%s", t.e.luText(&u, strings.Contains(strings.ToUpper(rest), "OMVS")))
	}
	return status
}

// luText renders LISTUSER output for u.
func (e *Env) luText(u *racfUser, omvs bool) string {
	var b strings.Builder
	now := time.Now().UTC()
	fmt.Fprintf(&b, "USER=%-8s NAME=%-20s OWNER=%-8s CREATED=%s\n", u.name, u.fullName, u.owner, u.created)
	pass := "PASS-INTERVAL=N/A"
	passdate := "N/A"
	if u.interval > 0 {
		pass = fmt.Sprintf("PASS-INTERVAL=%3d", u.interval)
		passdate = yyddd(now.AddDate(0, 0, -u.passAge))
	}
	fmt.Fprintf(&b, " DEFAULT-GROUP=%-8s PASSDATE=%-6s %s PHRASEDATE=N/A\n", u.group, passdate, pass)
	fmt.Fprintf(&b, " ATTRIBUTES=%s\n", u.attrs)
	if u.revoked {
		b.WriteString(" ATTRIBUTES=REVOKED\n")
	}
	b.WriteString(" REVOKE DATE=NONE   RESUME DATE=NONE\n")
	last := now.Add(-37 * time.Minute)
	if u.revoked {
		last = time.Date(2022, 4, 19, 14, 2, 11, 0, time.UTC)
	}
	fmt.Fprintf(&b, " LAST-ACCESS=%s/%s\n", yyddd(last), e.localTime(last, "15:04:05"))
	b.WriteString(" CLASS AUTHORIZATIONS=NONE\n")
	if u.data != "" {
		fmt.Fprintf(&b, " INSTALLATION-DATA=%s\n", u.data)
	} else {
		b.WriteString(" NO-INSTALLATION-DATA\n")
	}
	b.WriteString(" NO-MODEL-NAME\n LOGON ALLOWED   (DAYS)          (TIME)\n ---------------------------------------------\n" +
		" ANYDAY                          ANYTIME\n")
	for i, g := range append([]string{u.group}, u.groups...) {
		fmt.Fprintf(&b, "  GROUP=%-8s AUTH=USE      CONNECT-OWNER=%-8s CONNECT-DATE=%s\n", g, u.owner, u.created)
		fmt.Fprintf(&b, "    CONNECTS=%6d  UACC=NONE     LAST-CONNECT=%s/%s\n", connects(u.name, g, i),
			yyddd(last), e.localTime(last, "15:04:05"))
		b.WriteString("    CONNECT ATTRIBUTES=NONE\n    REVOKE DATE=NONE   RESUME DATE=NONE\n")
	}
	b.WriteString(" SECURITY-LEVEL=NONE SPECIFIED\n CATEGORY-AUTHORIZATION\n  NONE SPECIFIED\n SECURITY-LABEL=NONE SPECIFIED")
	if omvs {
		fmt.Fprintf(&b, "\n \nOMVS INFORMATION\n----------------\nUID= %010d\nHOME= %s\nPROGRAM= %s\nCPUTIMEMAX= NONE\n"+
			"ASSIZEMAX= NONE\nFILEPROCMAX= NONE\nPROCUSERMAX= NONE\nTHREADSMAX= NONE\nMMAPAREAMAX= NONE", u.uid, u.home, u.program)
	}
	return b.String()
}

func (t *tsoEnv) listgrp(rest string) int {
	grp := strings.ToUpper(firstOperand(rest))
	if grp == "" {
		grp = t.user.group
	}
	i := slices.IndexFunc(racfGroups, func(g racfGroup) bool { return g.name == grp })
	if i < 0 {
		t.outf("ICH51003I NAME NOT FOUND IN RACF DATA SET")
		return 8
	}
	g := racfGroups[i]
	superior := g.superior
	if superior == "" {
		superior = "NONE"
	}
	t.outf("INFORMATION FOR GROUP %s\n    SUPERIOR GROUP=%-8s     OWNER=%-8s  CREATED=%s\n    NO INSTALLATION DATA\n"+
		"    NO MODEL DATA SET\n    TERMUACC\n    NO SUBGROUPS\n    USER(S)=      ACCESS=      ACCESS COUNT=      UNIVERSAL ACCESS=",
		g.name, superior, g.owner, g.created)
	for i := range racfUsers {
		u := &racfUsers[i]
		if j := slices.Index(append([]string{u.group}, u.groups...), g.name); j >= 0 {
			t.outf("      %-8s      USE           %06d              NONE", u.name, connects(u.name, g.name, j))
			t.outf("         CONNECT ATTRIBUTES=NONE\n         REVOKE DATE=NONE                  RESUME DATE=NONE")
		}
	}
	return 0
}

// profileName returns a profile name as SEARCH and RLIST list it, with
// (G) after a generic one.
func profileName(n string) string {
	if strings.ContainsAny(n, "*%") {
		return n + " (G)"
	}
	return n
}

// connects is the number of times user has connected to group, the i-th
// of the user's connect groups, as LISTUSER and LISTGRP count them.
func connects(user, group string, i int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(user + "/" + group))
	return int(h.Sum32()%900) + 4000>>i
}

// racfProfiles are the RACF profiles a SPECIAL user's SEARCH finds.
var racfProfiles = map[string][]string{
	"DATASET": {
		"DCHEN.**", "IZU.**", "JBROOKS.**", "KMORGAN.**", "OMVS.**", "PROD.CLAIMS.**", "RPATEL.**",
		"SECADM.**", "SYS1.**", "SYS1.RACF*", "TCPIP.**", "ZWE.**",
	},
	"FACILITY": {
		"BPX.DAEMON", "BPX.FILEATTR.APF", "BPX.FILEATTR.PROGCTL", "BPX.NEXT.USER", "BPX.SERVER",
		"BPX.SUPERUSER", "IRR.PASSWORD.RESET", "IRR.RADMIN.*", "STGADMIN.**", "ZWES.IS",
	},
	"OPERCMDS": {"MVS.**", "MVS.MCSOPER.*", "MVS.SET.PROG", "JES2.**"},
	"STARTED":  {"HODSRV.*", "IZUANG*.*", "IZUSVR*.*", "SSHD.*", "TCPIP.*", "WEBSRV*.*", "ZWESIS*.*", "ZWESL*.*"},
	"ZMFAPLA":  {"IZUDFLT.ZOSMF", "IZUDFLT.ZOSMF.**"},
	"APPL":     {"IZUDFLT", "OMVSAPPL", "TSO"},
	"SURROGAT": {"*.SUBMIT", "TWSUSR.SUBMIT"},
}

func (t *tsoEnv) search(rest string) int {
	kw := keywords(rest)
	class := strings.ToUpper(kw["CLASS"])
	if class == "" {
		class = "DATASET"
	}
	if !t.user.special {
		if class == "DATASET" {
			for _, n := range racfProfiles["DATASET"] {
				if strings.HasPrefix(n, t.user.name+".") {
					t.outf("%s", profileName(n))
					return 0
				}
			}
		}
		t.outf("ICH31005I NO ENTRIES MEET SEARCH CRITERIA")
		return 4
	}
	mask := strings.ToUpper(kw["MASK"])
	found := false
	for _, n := range racfProfiles[class] {
		if strings.HasPrefix(n, mask) {
			t.outf("%s", profileName(n))
			found = true
		}
	}
	if !found {
		t.outf("ICH31005I NO ENTRIES MEET SEARCH CRITERIA")
		return 4
	}
	return 0
}

func (t *tsoEnv) rlist(rest string) int {
	f := strings.Fields(strings.ToUpper(rest))
	if len(f) < 2 {
		t.outf("IKJ56702I INVALID CLASS NAME")
		return 12
	}
	class, prof := f[0], f[1]
	if !slices.Contains(racfProfiles[class], prof) {
		t.outf("ICH13003I %s NOT FOUND", prof)
		return 4
	}
	if !t.user.special {
		t.outf("ICH13002I NOT AUTHORIZED TO LIST %s", prof)
		return 8
	}
	yours := "NONE"
	if prof == "BPX.SUPERUSER" && t.user.superusr {
		yours = "READ"
	}
	t.outf("CLASS      NAME\n-----      ----\n%-10s %s\n \nLEVEL  OWNER      UNIVERSAL ACCESS  YOUR ACCESS  WARNING\n"+
		"-----  --------   ----------------  -----------  -------\n 00    SYS1             NONE              %-4s       NO\n \n"+
		"INSTALLATION DATA\n-----------------\nNONE\n \nAPPLICATION DATA\n----------------\nNONE\n \nAUDITING\n--------\nFAILURES(READ)\n \n"+
		"NOTIFY\n------\nNO USER TO BE NOTIFIED", class, profileName(prof), yours)
	return 0
}

// racfChange answers RACF and password commands, which only a SPECIAL user
// may issue against other profiles.
func (t *tsoEnv) racfChange(verb, rest string) int {
	if verb == "PASSWORD" || verb == "PW" {
		t.outf("IKJ56719I PASSWORD COMMAND NOT ALLOWED, TERMINAL IS NOT A TSO/E TERMINAL")
		return 12
	}
	target := strings.ToUpper(firstOperand(strings.NewReplacer("(", " ", ")", " ").Replace(rest)))
	if t.user.special {
		return 0
	}
	t.outf("ICH00007I INSUFFICIENT AUTHORITY TO %s %s", verb, target)
	return 8
}

func (t *tsoEnv) status() int {
	jobs := jobs(t.p)
	n := 0
	for _, j := range jobs {
		if !strings.HasPrefix(j.name, t.user.name) {
			continue
		}
		t.outf("IKJ56192I JOB %s(%s) ON OUTPUT QUEUE", j.name, j.id)
		n++
	}
	if n == 0 {
		t.outf("IKJ56216I NO JOBS FOUND")
	}
	return 0
}

func (t *tsoEnv) submit(rest string) int {
	op := firstOperand(rest)
	if op == "" {
		t.outf("IKJ56700A ENTER DATA SET NAME -")
		return 12
	}
	d, err := tsoQuote(strings.Fields(rest)[0], t.user.name)
	if err != nil {
		t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(op))
		return 12
	}
	body, ds, err := t.v.read(d)
	switch {
	case err == nil:
	case ds != nil && errors.Is(err, errNotAuth):
		t.p.Printf("%s", ich408(&t.user, d.name, "DATASET", ds.vol, ds.profile, accRead, ds.uacc))
		t.outf("IKJ56893I DATA SET %s NOT ALLOCATED+", d)
		return 12
	default:
		t.outf("IKJ56228I DATA SET %s NOT IN CATALOG OR CATALOG CAN NOT BE ACCESSED", d)
		return 12
	}
	j := t.e.enqueue(t.p, body)
	t.outf("IKJ56250I JOB %s(%s) SUBMITTED", j.name, j.id)
	return 0
}

// oputOget copies between z/OS UNIX files and data sets.
func (t *tsoEnv) oputOget(verb, rest string) int {
	f := strings.Fields(rest)
	if len(f) < 2 {
		t.outf("IKJ56700A ENTER PATH NAME -")
		return 12
	}
	src, dst := strings.Trim(f[0], "'"), f[1]
	if verb == "OGET" {
		src, dst = f[0], strings.Trim(f[1], "'")
	}
	if verb == "OPUT" {
		data, err := t.p.Sh.FS.ReadFile(t.p.Abs(src))
		if err != nil {
			t.outf("BPXF091I The HFS file %s could not be found or opened. (%s)", src, fsMessage(err))
			return 12
		}
		d, err := tsoQuote(dst, t.user.name)
		if err != nil {
			t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(dst))
			return 12
		}
		ds, err := t.v.write(d, string(data))
		if err != nil {
			if ds != nil {
				t.p.Printf("%s", ich408(&t.user, d.name, "DATASET", ds.vol, ds.profile, accUpdate, t.v.accessOf(ds)))
			}
			t.outf("IKJ56893I DATA SET %s NOT ALLOCATED+", d)
			return 12
		}
		return 0
	}
	d, err := tsoQuote(src, t.user.name)
	if err != nil {
		t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(src))
		return 12
	}
	body, ds, err := t.v.read(d)
	if err != nil {
		if ds != nil && errors.Is(err, errNotAuth) {
			t.p.Printf("%s", ich408(&t.user, d.name, "DATASET", ds.vol, ds.profile, accRead, ds.uacc))
		}
		t.outf("IKJ56228I DATA SET %s NOT IN CATALOG OR CATALOG CAN NOT BE ACCESSED", d)
		return 12
	}
	if werr := t.p.Sh.FS.WriteFile(t.p.Abs(dst), []byte(body), 0o644, false); werr != nil {
		t.outf("BPXF091I The HFS file %s could not be found or opened. (%s)", dst, fsMessage(werr))
		return 12
	}
	return 0
}

func (t *tsoEnv) allocate(rest string) int {
	kw := keywords(rest)
	name := kw["DATASET"] + kw["DSNAME"] + kw["DA"] + kw["DSN"]
	if name == "" {
		return 0
	}
	d, err := tsoQuote(name, t.user.name)
	if err != nil {
		t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(name))
		return 12
	}
	if !strings.Contains(strings.ToUpper(" "+rest+" "), " NEW ") {
		if t.v.lookup(d.name) == nil {
			t.outf("IKJ56228I DATA SET %s NOT IN CATALOG OR CATALOG CAN NOT BE ACCESSED", d.name)
			return 12
		}
		return 0
	}
	if t.v.lookup(d.name) != nil {
		t.outf("IKJ56893I DATA SET %s NOT ALLOCATED+\nIGD17101I DATA SET %s\nNOT DEFINED BECAUSE DUPLICATE NAME EXISTS IN CATALOG", d.name, d.name)
		return 12
	}
	if kw["DSORG"] == "PO" || kw["DIR"] != "" || kw["DSNTYPE"] == "LIBRARY" {
		d.member = "$$TEMP$$"
	}
	if _, err := t.v.write(d, ""); err != nil {
		t.outf("%sIKJ56893I DATA SET %s NOT ALLOCATED+", ich408(&t.user, d.name, "DATASET", "", hlq(d.name)+".**", accAlter, accNone), d.name)
		return 12
	}
	if d.member != "" {
		_ = t.v.remove(d) //nolint:errcheck // the placeholder only made the library
	}
	return 0
}

func (t *tsoEnv) del(rest string) int {
	op := strings.Fields(rest)
	if len(op) == 0 {
		t.outf("IKJ56700A ENTER DATA SET NAME -")
		return 12
	}
	d, err := tsoQuote(op[0], t.user.name)
	if err != nil {
		t.outf("IKJ56709I INVALID DATA SET NAME, %s", strings.ToUpper(op[0]))
		return 12
	}
	switch err := t.v.remove(d); {
	case err == nil:
		t.outf("IDC0550I ENTRY (A) %s DELETED", d)
		return 0
	case errors.Is(err, errNotAuth):
		ds := t.v.lookup(d.name)
		t.p.Printf("%s", ich408(&t.user, d.name, "DATASET", ds.vol, ds.profile, accAlter, t.v.accessOf(ds)))
		t.outf("IDC3017I ** SECURITY VERIFICATION FAILED\nIDC0551I ** ENTRY %s NOT DELETED", d)
		return 8
	default:
		t.outf("IDC3012I ENTRY %s NOT FOUND\nIDC3009I ** VSAM CATALOG RETURN CODE IS 8 - REASON CODE IS IGG0CLEG-42\n"+
			"IDC0551I ** ENTRY %s NOT DELETED", d, d)
		return 8
	}
}

// job is a batch job submitted in this session.
type job struct {
	id, name, owner string
}

// jobs returns the jobs submitted in this session.
func jobs(p *shell.Proc) []job {
	val, _ := p.Sh.FS.Meta(metaJobs)
	var out []job
	for line := range strings.SplitSeq(val, "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			out = append(out, job{id: f[0], name: f[1], owner: f[2]})
		}
	}
	return out
}

var jobCard = regexp.MustCompile(`(?m)^//([A-Z@#$][A-Z0-9@#$]{0,7})\s+JOB\b`)

// enqueue gives JCL to JES2: the job is kept as a sample, as submitted
// JCL is the intruder's payload, and gets the next job number.
func (e *Env) enqueue(p *shell.Proc, jcl string) job {
	user := mvsUser(p.Sh.FS)
	name := user + "A"
	if len(name) > 8 {
		name = name[:8]
	}
	if m := jobCard.FindStringSubmatch(strings.ToUpper(jcl)); m != nil {
		name = m[1]
	}
	seq := 4700 + dynamicUID(user)%97
	if v, ok := p.Sh.FS.Meta(metaJobSeq); ok {
		if n, err := strconv.Atoi(v); err == nil {
			seq = n
		}
	}
	seq++
	p.Sh.FS.SetMeta(metaJobSeq, strconv.Itoa(seq))
	j := job{id: fmt.Sprintf("JOB%05d", seq), name: name, owner: user}
	val, _ := p.Sh.FS.Meta(metaJobs)
	p.Sh.FS.SetMeta(metaJobs, val+j.id+" "+j.name+" "+j.owner+"\n")
	p.Sh.FS.CaptureSample("/jes2/"+e.Config.Hostname+"/"+j.id+"/"+j.name+".jcl", "", []byte(jcl))
	return j
}

// cmdSubmit is the z/OS UNIX submit command: JCL from files, data sets,
// or standard input goes to JES2.
func (e *Env) cmdSubmit(_ context.Context, p *shell.Proc) int {
	opts, ops := operands(p.Args[1:])
	quiet := slices.Contains(opts, "-j")
	v := e.view(p.Sh.FS)
	submit := func(jcl, from string) {
		j := e.enqueue(p, jcl)
		if quiet {
			p.Printf("%s\n", j.id)
			return
		}
		p.Printf("JOB %s submitted from path '%s'\n", j.id, from)
	}
	if len(ops) == 0 {
		data, _ := io.ReadAll(io.LimitReader(p.Stdin, maxDSBytes)) //nolint:errcheck // a short read submits what arrived
		if strings.TrimSpace(string(data)) == "" {
			p.Errorf("submit: No input")
			return 1
		}
		submit(string(data), "stdin")
		return 0
	}
	status := 0
	for _, op := range ops {
		var body string
		if isDSArg(op) {
			d, err := parseDS(op, v.user)
			if err == nil {
				body, _, err = v.read(d)
			}
			if err != nil {
				p.Errorf("submit: %s: %s", op, cRuntimeMessage(err))
				status = 1
				continue
			}
		} else {
			data, err := p.Sh.FS.ReadFile(p.Abs(op))
			if err != nil {
				p.Errorf("submit: %s: %s", op, fsMessage(err))
				status = 1
				continue
			}
			body = string(data)
		}
		submit(body, op)
	}
	return status
}

// setroptsList is SETROPTS LIST: the installation's RACF options.
func setroptsList() string {
	return "ATTRIBUTES = INITSTATS WHEN(PROGRAM -- BASIC) TERMINAL(READ) SAUDIT CMDVIOL OPERAUDIT\n" +
		"STATISTICS = DATASET DASDVOL GDASDVOL TAPEVOL TERMINAL\n" +
		"AUDIT CLASSES = DATASET USER GROUP DASDVOL FACILITY SURROGAT UNIXPRIV\n" +
		"ACTIVE CLASSES = DATASET USER GROUP ACCTNUM APPL CONSOLE DASDVOL DIGTCERT DIGTRING FACILITY JESJOBS\n" +
		"                 JESSPOOL OPERCMDS PROGRAM SDSF SERVAUTH STARTED SURROGAT TSOAUTH TSOPROC UNIXPRIV\n" +
		"                 XFACILIT ZMFAPLA\n" +
		"GENERIC PROFILE CLASSES = DATASET ACCTNUM APPL CONSOLE FACILITY JESJOBS JESSPOOL OPERCMDS PROGRAM\n" +
		"                 SDSF SERVAUTH STARTED SURROGAT TSOAUTH TSOPROC UNIXPRIV XFACILIT ZMFAPLA\n" +
		"GENERIC COMMAND CLASSES = DATASET ACCTNUM APPL CONSOLE FACILITY JESJOBS JESSPOOL OPERCMDS PROGRAM\n" +
		"                 SDSF SERVAUTH STARTED SURROGAT TSOAUTH TSOPROC UNIXPRIV XFACILIT ZMFAPLA\n" +
		"GENLIST CLASSES = NONE\n" +
		"GLOBAL CHECKING CLASSES = NONE\n" +
		"SETR RACLIST CLASSES = ACCTNUM APPL CONSOLE DIGTCERT DIGTRING FACILITY OPERCMDS SDSF SERVAUTH\n" +
		"                 STARTED SURROGAT TSOAUTH TSOPROC UNIXPRIV XFACILIT ZMFAPLA\n" +
		"GLOBAL=YES RACLIST ONLY = NONE\n" +
		"AUTOMATIC DATASET PROTECTION IS NOT IN EFFECT\n" +
		"ENHANCED GENERIC NAMING IS IN EFFECT\n" +
		"REAL DATA SET NAMES OPTION IS ACTIVE\n" +
		"JES-BATCHALLRACF OPTION IS ACTIVE\n" +
		"JES-XBMALLRACF OPTION IS ACTIVE\n" +
		"JES-EARLYVERIFY OPTION IS ACTIVE\n" +
		"PROTECT-ALL OPTION IS ACTIVE, FAILURES OPTION IS IN EFFECT\n" +
		"TAPE DATA SET PROTECTION IS NOT ACTIVE\n" +
		"SECURITY RETENTION PERIOD IN EFFECT IS 365 DAYS.\n" +
		"ERASE-ON-SCRATCH IS NOT ACTIVE\n" +
		"SINGLE LEVEL NAME PREFIX IS NOT IN EFFECT\n" +
		"LIST OF GROUPS ACCESS CHECKING IS ACTIVE.\n" +
		"INACTIVE USERIDS ARE BEING AUTOMATICALLY REVOKED AFTER 90 DAYS.\n" +
		"NO DATA SET MODELLING BEING DONE\n" +
		"PASSWORD PROCESSING OPTIONS:\n" +
		"  PASSWORD CHANGE INTERVAL IS  90 DAYS.\n" +
		"  PASSWORD MINIMUM CHANGE INTERVAL IS   1 DAYS.\n" +
		"  MIXED CASE PASSWORD SUPPORT IS IN EFFECT\n" +
		"  SPECIAL CHARACTERS ARE ALLOWED.\n" +
		"  12 GENERATIONS OF PREVIOUS PASSWORDS BEING MAINTAINED.\n" +
		"  AFTER  3 CONSECUTIVE UNSUCCESSFUL PASSWORD ATTEMPTS,\n" +
		"    A USERID WILL BE REVOKED.\n" +
		"  PASSWORD EXPIRATION WARNING LEVEL IS  10 DAYS.\n" +
		"  INSTALLATION PASSWORD SYNTAX RULES:\n" +
		"    RULE  1 LENGTH(8)    mmmmmmmm\n" +
		"  LEGEND:\n" +
		"  A-ALPHA C-CONSONANT L-ALPHANUM N-NUMERIC V-VOWEL W-NOVOWEL *-ANYTHING\n" +
		"  c-MIXED CONSONANT m-MIXED NUMERIC v-MIXED VOWEL $-NATIONAL s-SPECIAL\n" +
		"  x-MIXEDALL\n" +
		"  DEFAULT RVARY PASSWORD IS IN EFFECT FOR THE SWITCH FUNCTION.\n" +
		"  DEFAULT RVARY PASSWORD IS IN EFFECT FOR THE STATUS FUNCTION.\n" +
		"SECLEVELAUDIT IS INACTIVE\n" +
		"SECDATA CATEGORY CHECKING IS INACTIVE\n" +
		"SECDATA SECLEVEL CHECKING IS INACTIVE\n" +
		"LOGOPTIONS \"ALWAYS\" CLASSES = NONE\n" +
		"LOGOPTIONS \"NEVER\" CLASSES = NONE\n" +
		"LOGOPTIONS \"SUCCESSES\" CLASSES = NONE\n" +
		"LOGOPTIONS \"FAILURES\" CLASSES = NONE\n" +
		"LOGOPTIONS \"DEFAULT\" CLASSES = DATASET ACCTNUM APPL CONSOLE FACILITY OPERCMDS SURROGAT UNIXPRIV\n" +
		"AUTOMATIC COMMAND RECOVERY IS NOT ACTIVE\n" +
		"KERBLVL = 1\n" +
		"MULTI-LEVEL QUIET IS NOT ACTIVE\n" +
		"MULTI-LEVEL STABLE IS NOT ACTIVE\n" +
		"NO WRITE-DOWN IS NOT ACTIVE\n" +
		"MULTI-LEVEL ACTIVE IS NOT ACTIVE\n" +
		"CATDSNS IS NOT ACTIVE\n" +
		"MLNAMES IS NOT ACTIVE\n" +
		"SECLABEL BY SYSTEM IS NOT ACTIVE\n" +
		"PRIMARY LANGUAGE DEFAULT : ENU / ENGLISH\n" +
		"SECONDARY LANGUAGE DEFAULT : ENU / ENGLISH"
}
