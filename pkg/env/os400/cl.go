package os400

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// clCommand is a parsed CL command: its name and parameters, keyword ones
// upper-cased by CL's rules unless quoted.
type clCommand struct {
	Kw     map[string]string // keyword parameters, values as written
	Lib    string
	Name   string
	Source string
	Pos    []string // positional parameters
}

// clMsg is an IBM i message a command sends: escape (exception) messages
// make PASE's system utility write to standard error and exit 255.
type clMsg struct {
	ID     string
	Text   string
	Escape bool
}

// clResult is what a CL command produced.
type clResult struct {
	Spool string // printed (spooled) output
	Msgs  []clMsg
}

func completion(id, format string, args ...any) clResult {
	return clResult{Msgs: []clMsg{{ID: id, Text: fmt.Sprintf(format, args...)}}}
}

func escape(id, format string, args ...any) clResult {
	return clResult{Msgs: []clMsg{{ID: id, Text: fmt.Sprintf(format, args...), Escape: true}}}
}

// analyzerError is how the command analyzer rejects a command: a diagnostic
// followed by CPF0006.
func analyzerError(id, format string, args ...any) clResult {
	return clResult{Msgs: []clMsg{
		{ID: id, Text: fmt.Sprintf(format, args...), Escape: true},
		{ID: "CPF0006", Text: "Errors occurred in command.", Escape: true},
	}}
}

// parseCL splits a CL command string into its name and parameters.
func parseCL(s string) (clCommand, error) {
	toks, err := clTokens(s)
	if err != nil {
		return clCommand{}, err
	}
	if len(toks) == 0 {
		return clCommand{}, nil
	}
	c := clCommand{Kw: map[string]string{}, Source: strings.TrimSpace(s)}
	name := strings.ToUpper(toks[0])
	if lib, n, ok := strings.Cut(name, "/"); ok {
		c.Lib, name = lib, n
	}
	c.Name = name
	for _, t := range toks[1:] {
		if i := strings.IndexByte(t, '('); i > 0 && strings.HasSuffix(t, ")") && isCLName(t[:i]) {
			c.Kw[strings.ToUpper(t[:i])] = strings.TrimSpace(t[i+1 : len(t)-1])
			continue
		}
		c.Pos = append(c.Pos, t)
	}
	return c, nil
}

func isCLName(s string) bool {
	for i, r := range s {
		ok := unicode.IsLetter(r) || r == '#' || r == '@' || r == '$' || i > 0 && (unicode.IsDigit(r) || r == '_')
		if !ok {
			return false
		}
	}
	return s != ""
}

// clTokens splits on blanks outside quotes and parentheses.
func clTokens(s string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	depth, quoted := 0, false
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quoted:
			cur.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					cur.WriteByte('\'')
					i++
				} else {
					quoted = false
				}
			}
		case ch == '\'':
			quoted = true
			cur.WriteByte(ch)
		case ch == '(':
			depth++
			cur.WriteByte(ch)
		case ch == ')':
			depth--
			cur.WriteByte(ch)
		case (ch == ' ' || ch == '\t' || ch == '\n') && depth == 0:
			flush()
		case ch == '+' && depth == 0 && strings.TrimSpace(s[i+1:]) == "":
			// continuation character at the end of the command
		default:
			cur.WriteByte(ch)
		}
	}
	if quoted {
		return nil, errors.New("unpaired quote")
	}
	if depth != 0 {
		return nil, errors.New("unbalanced parentheses")
	}
	flush()
	return toks, nil
}

// clValue returns a parameter value: unquoted values upper-cased, quoted
// ones with their quotes removed.
func clValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'")
	}
	return strings.ToUpper(v)
}

// clPositional names each command's positional parameters, in order.
var clPositional = map[string][]string{
	"DSPUSRPRF": {"USRPRF", "TYPE"}, "CRTUSRPRF": {"USRPRF", "PASSWORD", "SPCAUT"}, "CHGUSRPRF": {"USRPRF", "PASSWORD"},
	"DLTUSRPRF": {"USRPRF"}, "WRKOBJ": {"OBJ", "OBJTYPE"}, "DSPOBJD": {"OBJ", "OBJTYPE"}, "DSPSYSVAL": {"SYSVAL"},
	"CHGSYSVAL": {"SYSVAL", "VALUE"}, "SBMJOB": {"CMD", "JOB", "JOBD"}, "CALL": {"PGM", "PARM"}, "QSH": {"CMD"},
	"STRQSH": {"CMD"}, "DSPMSG": {"MSGQ"}, "DSPLIB": {"LIB"}, "DSPDTAARA": {"DTAARA"}, "ADDLIBLE": {"LIB"},
	"RMVLIBLE": {"LIB"}, "NETSTAT": {"OPTION"}, "SNDMSG": {"MSG", "TOUSR"}, "CRTLIB": {"LIB"}, "DLTLIB": {"LIB"},
	"WRKACTJOB": {"OUTPUT"}, "STRTCPSVR": {"SERVER"}, "ENDTCPSVR": {"SERVER"}, "STRSBS": {"SBSD"}, "ENDSBS": {"SBS"},
	"DLTF": {"FILE"}, "CHGCURLIB": {"CURLIB"}, "DSPAUTUSR": {"SEQ"}, "WRKUSRPRF": {"USRPRF"}, "CHGPWD": {},
	"DSPFD": {"FILE"}, "DSPHDWRSC": {"TYPE", "OUTPUT"}, "DSPLOG": {"LOG", "PERIOD", "OUTPUT"},
	"RUNSQL": {"SQL"}, "DLTPGM": {"PGM"}, "DSPPGM": {"PGM"}, "ENDJOB": {"JOB"},
}

// get returns parameter kw, falling back to its positional slot.
func (c *clCommand) get(kw string) string {
	if v, ok := c.Kw[kw]; ok {
		return clValue(v)
	}
	for i, name := range clPositional[c.Name] {
		if name == kw && i < len(c.Pos) {
			return clValue(c.Pos[i])
		}
	}
	return ""
}

// raw returns parameter kw unprocessed, as CMD() parameters need.
func (c *clCommand) raw(kw string) string {
	if v, ok := c.Kw[kw]; ok {
		return v
	}
	for i, name := range clPositional[c.Name] {
		if name == kw && i < len(c.Pos) {
			return c.Pos[i]
		}
	}
	return ""
}

// qualified splits LIB/OBJ, defaulting the library.
func qualified(v, dflt string) (lib, obj string) {
	if l, o, ok := strings.Cut(v, "/"); ok {
		return l, o
	}
	return dflt, v
}

// clJob is the job a CL command runs in and what it can see.
type clJob struct {
	now    time.Time
	env    *Env
	p      *shell.Proc
	user   string   // upper case
	log    []string // request messages for DSPJOBLOG
	number int
	// interactive is set for a 5250 sign-on job, which may run commands
	// limited to *INTERACT; PASE's system runs them in a batch setting.
	interactive bool
}

func (e *Env) newJob(p *shell.Proc) *clJob {
	return &clJob{
		env: e, p: p, user: strings.ToUpper(p.Sh.FS.User),
		number: jobNumber(p.PID), now: time.Now().In(shopZone),
	}
}

// jobNumber is the number of the job PASE process pid runs in: each fork
// starts a job, numbered in order after those started since the IPL.
func jobNumber(pid int) int { return 410_000 + pid%500_000 }

// run executes one CL command.
func (j *clJob) run(ctx context.Context, src string) clResult {
	c, err := parseCL(src)
	if err != nil {
		return analyzerError("CPD0013", "A matching quotation mark or parenthesis was not found.")
	}
	if c.Name == "" {
		return clResult{}
	}
	j.log = append(j.log, c.Source)
	if c.Lib != "" && c.Lib != "QSYS" && c.Lib != "*LIBL" && c.Lib != "QSYS2" {
		if _, ok := libraryText(c.Lib); !ok {
			return analyzerError("CPD0030", "Command %s in library %s not found.", c.Name, c.Lib)
		}
	}
	switch c.Name {
	case "QSH", "STRQSH":
		return j.qsh(ctx, &c)
	case "SBMJOB":
		return j.sbmjob(ctx, &c)
	case "CALL":
		return j.call(ctx, &c)
	default:
	}
	if clInteractive[c.Name] && !j.interactive || clProgramOnly[c.Name] {
		return analyzerError("CPD0031", "Command %s not allowed in this setting.", c.Name)
	}
	if fn, ok := clHandlers[c.Name]; ok {
		return fn(j, &c)
	}
	if clSilent[c.Name] {
		return clResult{}
	}
	lib := c.Lib
	if lib == "" {
		lib = "*LIBL"
	}
	return analyzerError("CPD0030", "Command %s in library %s not found.", c.Name, lib)
}

// clSilent are commands that complete without sending a message.
var clSilent = map[string]bool{
	"CHGJOB": true, "CHGSYSVAL": true, "STRTCPSVR": true, "ENDTCPSVR": true, "SNDMSG": true, "SNDBRKMSG": true,
	"OVRDBF": true, "DLTOVR": true, "DLYJOB": true, "CHGCURLIB": true, "ADDENVVAR": true, "CHGENVVAR": true,
	"CPYF": true, "CPYTOSTMF": true, "CPYFRMSTMF": true, "CRTSAVF": true, "CLRSAVF": true, "SAVLIB": true,
	"SAVOBJ": true, "RSTOBJ": true, "RSTLIB": true, "GRTOBJAUT": true, "RVKOBJAUT": true, "CHGOBJOWN": true,
	"STRJRNPF": true, "CHGAUD": true, "CHGOBJAUD": true, "HLDJOB": true, "RLSJOB": true,
	"CHGPRF": true, "RUNSQLSTM": true, "SAVSYS": true, "CPYSPLF": true, "DLTSPLF": true, "STRHOSTSVR": true,
	"ENDHOSTSVR": true, "CHGTCPSVR": true, "ADDTCPPORT": true, "CHGFTPA": true, "CHGSSHA": true, "CRTDTAARA": true,
	"CHGDTAARA": true, "RUNSQL": true, "ENDSBS": true, "PWRDWNSYS": true,
}

// clInteractive are commands that need a 5250 display.
var clInteractive = map[string]bool{
	"STRSQL": true, "GO": true, "WRKUSRPRF": true, "WRKSPLF": true, "WRKOUTQ": true, "WRKJOBQ": true,
	"WRKSYSVAL": true, "STRSEU": true, "STRPDM": true, "WRKMBRPDM": true, "WRKOBJPDM": true, "SIGNOFF": true,
	"CHGPWD": true, "WRKCFGSTS": true, "WRKTCPSTS": true, "CFGTCP": true, "WRKLNK": true, "EDTF": true,
	"WRKJOBSCDE": true, "WRKWTR": true, "WRKDSKSTS": true, "WRKSRVTBLE": true, "STRITF": true,
	"NETSTAT": true, "WRKOBJ": true, "WRKLIB": true, "WRKMSGQ": true, "WRKSBS": true, "WRKOBJLCK": true,
	"WRKPRB": true, "STRSST": true, "STRDFU": true, "STRQRY": true, "WRKQRY": true,
}

// clProgramOnly are commands allowed only inside a CL program: from a
// command line or system they are refused.
var clProgramOnly = map[string]bool{
	"RTVUSRPRF": true, "RTVSYSVAL": true, "RTVJOBA": true, "RTVDTAARA": true, "RTVNETA": true, "RTVOBJD": true,
	"RTVMBRD": true, "CHGVAR": true, "DCL": true, "DCLF": true, "MONMSG": true, "GOTO": true, "IF": true,
	"ELSE": true, "DO": true, "ENDDO": true, "PGM": true, "ENDPGM": true, "RCVF": true, "SNDPGMMSG": true,
	"RCVMSG": true, "RETURN": true,
}

// clHandlers implement the commands the persona simulates.
var clHandlers = map[string]func(*clJob, *clCommand) clResult{
	"DSPLIBL":   (*clJob).dsplibl,
	"ENDJOB":    (*clJob).endWorkloadJob,
	"WRKACTJOB": (*clJob).wrkactjob,
	"WRKSYSSTS": (*clJob).wrksyssts,
	"DSPSYSSTS": (*clJob).wrksyssts,
	"DSPUSRPRF": (*clJob).dspusrprf,
	"CRTUSRPRF": (*clJob).crtusrprf,
	"CHGUSRPRF": (*clJob).chgusrprf,
	"DLTUSRPRF": (*clJob).dltusrprf,
	"DSPAUTUSR": (*clJob).dspautusr,
	"WRKOBJ":    (*clJob).wrkobj,
	"DSPOBJD":   (*clJob).dspobjd,
	"DSPLIB":    (*clJob).dsplib,
	"DSPLOG":    (*clJob).dsplog,
	"DSPHDWRSC": (*clJob).dsphdwrsc,
	"DSPSYSVAL": (*clJob).dspsysval,
	"DSPJOBLOG": (*clJob).dspjoblog,
	"DSPMSG":    (*clJob).dspmsg,
	"DSPNETA":   (*clJob).dspneta,
	"NETSTAT":   (*clJob).netstat,
	"DSPSFWRSC": (*clJob).dspsfwrsc,
	"DSPPTF":    (*clJob).dspptf,
	"DSPDTAARA": (*clJob).dspdtaara,
	"ADDLIBLE":  (*clJob).addlible,
	"RMVLIBLE":  (*clJob).rmvlible,
	"CRTLIB":    (*clJob).crtlib,
	"DLTF":      (*clJob).dltf,
	"DLTPGM":    (*clJob).dltpgm,
	"STRSBS":    (*clJob).strsbs,
	"RTVSYSVAL": func(_ *clJob, c *clCommand) clResult {
		return analyzerError("CPD0031", "Command %s not allowed in this setting.", c.Name)
	},
	"CRTUSRSPC": func(_ *clJob, c *clCommand) clResult {
		return analyzerError("CPD0030", "Command %s in library *LIBL not found.", c.Name)
	},
}

// profile returns the job user's profile.
func (j *clJob) profile() profile {
	p, _ := loadProfile(j.p.Sh.FS, j.user)
	return p
}

func (j *clJob) hasSpcAut(auts ...string) bool {
	have := j.profile().SpcAut
	for _, a := range auts {
		found := false
		for _, h := range have {
			found = found || h == a
		}
		if !found {
			return false
		}
	}
	return true
}

func (j *clJob) dspdtaara(c *clCommand) clResult {
	lib, name := qualified(c.get("DTAARA"), "*LIBL")
	if name == "*LDA" || name == "*GDA" {
		return clResult{Spool: j.header("Display Data Area") + "\n Data area . . . . . . . :   " + name +
			"\n Type  . . . . . . . . . :   *CHAR\n Length  . . . . . . . . :   1024\n Text  . . . . . . . . . :   *LDA\n\n" +
			"            Value\n Offset      *...+....1....+....2....+....3....+....4....+....5\n" +
			"     0      '                                                  '\n" + endOfListing}
	}
	if name != "BKUPCFG" || (lib != "ERPOBJ" && lib != "*LIBL") {
		return escape("CPF1015", "Data area %s in %s not found.", name, lib)
	}
	if !j.hasSpcAut("*ALLOBJ") && j.user != "ERPOWNER" && j.user != "ERPBATCH" {
		return escape("CPF9802", "Not authorized to object %s in %s.", name, "ERPOBJ")
	}
	val := fmt.Sprintf("%-32s%-10s%-10s%-8s", "backup.lakeside-dr.net", "bkup400", "*FTPSRC", "TAP01")
	return clResult{Spool: j.header("Display Data Area") + "\n" +
		" Data area . . . . . . . :   BKUPCFG\n   Library . . . . . . . :     ERPOBJ\n" +
		" Type  . . . . . . . . . :   *CHAR\n Length  . . . . . . . . :   128\n" +
		" Text  . . . . . . . . . :   Backup / offsite FTP settings\n\n" +
		"            Value\n Offset      *...+....1....+....2....+....3....+....4....+....5\n" +
		fmt.Sprintf("     0      '%-50s'\n    50      '%-50s'\n   100      '%-28s'\n", val[:50], val[50:], "") + endOfListing}
}

func (j *clJob) call(ctx context.Context, c *clCommand) clResult {
	lib, pgm := qualified(c.get("PGM"), "*LIBL")
	if pgm == "" {
		return analyzerError("CPD0071", "Parameter PGM required.")
	}
	found := ""
	for _, l := range append([]string{lib}, j.libl()...) {
		if l == "*LIBL" {
			continue
		}
		if _, err := j.p.Sh.FS.Stat(objectPath(l, pgm, "*PGM")); err == nil {
			found = l
			break
		}
		if lib != "*LIBL" {
			break
		}
	}
	if found == "" {
		return escape("CPF9811", "Program %s in library %s not found.", pgm, lib)
	}
	switch pgm {
	case "NIGHTBKUP", "EODPROC", "PWRDWNSYS":
		if !j.hasSpcAut("*SAVSYS") && !j.hasSpcAut("*JOBCTL") {
			return escape("CPF9802", "Not authorized to object %s in %s.", pgm, found)
		}
		return escape("CPF1054", "No subsystem ERPSBS active.")
	case "QCMDEXC":
		return j.run(ctx, clValue(firstParm(c.raw("PARM"))))
	default:
	}
	return clResult{}
}

// firstParm returns the first value in a PARM list.
func firstParm(parm string) string {
	toks, err := clTokens(parm)
	if err != nil || len(toks) == 0 {
		return ""
	}
	return toks[0]
}

func (j *clJob) sbmjob(ctx context.Context, c *clCommand) clResult {
	cmd := strings.TrimSpace(c.raw("CMD"))
	if cmd == "" {
		return analyzerError("CPD0071", "Parameter CMD required.")
	}
	inner, err := parseCL(cmd)
	if err != nil || inner.Name == "" {
		return analyzerError("CPD0013", "A matching quotation mark or parenthesis was not found.")
	}
	name := c.get("JOB")
	if name == "" || name == "*JOBD" {
		name = inner.Name
		if inner.Name == "CALL" {
			_, name = qualified(inner.get("PGM"), "")
		}
	}
	name = name[:min(len(name), 10)]
	user := j.user
	if u := c.get("USER"); u != "" && u != "*CURRENT" && u != "*JOBD" {
		if _, ok := loadProfile(j.p.Sh.FS, u); !ok {
			return escape("CPF2204", "User profile %s not found.", u)
		}
		if !j.hasSpcAut("*ALLOBJ") {
			return escape("CPF1338", "Errors on SBMJOB command.")
		}
		user = u
	}
	jobq := "QBATCH"
	jobqLib := "QGPL"
	if q := c.get("JOBQ"); q != "" && q != "*JOBD" {
		jobqLib, jobq = qualified(q, "*LIBL")
	}
	num := j.number + 17
	// The submitted job runs in the background: its spooled output and
	// messages go to its own job log, not to this one.
	sub := *j
	sub.user = user
	sub.run(ctx, cmd)
	return completion("CPC1221", "Job %06d/%s/%s submitted to job queue %s in library %s.", num, user, name, jobq, jobqLib)
}

func (j *clJob) qsh(ctx context.Context, c *clCommand) clResult {
	cmd := c.get("CMD")
	if cmd == "" || cmd == "*NONE" {
		return analyzerError("CPD0031", "Command %s not allowed in this setting.", c.Name)
	}
	var out strings.Builder
	sub := *j.p
	sub.Stdout, sub.Stderr = &out, &out
	code := j.env.runQsh(ctx, &sub, cmd)
	res := clResult{Spool: out.String()}
	res.Msgs = append(res.Msgs, clMsg{ID: "QSH0005", Text: fmt.Sprintf("Command ended normally with exit status %d.", code)})
	return res
}

func (j *clJob) addlible(c *clCommand) clResult {
	lib := c.get("LIB")
	if _, ok := libraryText(lib); !ok {
		if _, err := j.p.Sh.FS.Stat(libPath(lib)); err != nil {
			return escape("CPF2110", "Library %s not found.", lib)
		}
	}
	if slices.Contains(j.libl(), lib) {
		return escape("CPF2103", "Library %s already exists in library list.", lib)
	}
	return completion("CPC2196", "Library %s added to library list.", lib)
}

func (j *clJob) rmvlible(c *clCommand) clResult {
	lib := c.get("LIB")
	if slices.Contains(j.libl(), lib) {
		return completion("CPC2197", "Library %s removed from library list.", lib)
	}
	return escape("CPF2104", "Library %s not removed from the library list.", lib)
}

func (j *clJob) crtlib(c *clCommand) clResult {
	lib := c.get("LIB")
	if lib == "" {
		return analyzerError("CPD0071", "Parameter LIB required.")
	}
	if _, err := j.p.Sh.FS.Stat(libPath(lib)); err == nil {
		return escape("CPF2111", "Library %s already exists.", lib)
	}
	fsys := sysFS(j.p.Sh.FS)
	if err := fsys.Mkdir(libPath(lib), 0o755); err != nil {
		return escape("CPF2113", "Cannot allocate library %s.", lib)
	}
	_ = fsys.Chown(libPath(lib), strings.ToLower(j.user), "0") //nolint:errcheck // ownership is cosmetic here
	return completion("CPC2102", "Library %s created.", lib)
}

func (j *clJob) dltf(c *clCommand) clResult {
	lib, file := qualified(c.get("FILE"), "*LIBL")
	if lib == "*LIBL" {
		lib = j.find(file, "*FILE")
	}
	p := objectPath(lib, file, "*FILE")
	if _, err := j.p.Sh.FS.Stat(p); err != nil || lib == "" {
		return escape("CPF2105", "Object %s in %s type *FILE not found.", file, orLibl(lib))
	}
	if !j.hasSpcAut("*ALLOBJ") {
		return escape("CPF2189", "Not authorized to object %s in %s type *FILE.", file, lib)
	}
	_ = sysFS(j.p.Sh.FS).Remove(p) //nolint:errcheck // a member still inside leaves the file listed
	return completion("CPC2191", "Object %s in %s type *FILE deleted.", file, lib)
}

func (j *clJob) dltpgm(c *clCommand) clResult {
	lib, pgm := qualified(c.get("PGM"), "*LIBL")
	if lib == "*LIBL" {
		lib = j.find(pgm, "*PGM")
	}
	p := objectPath(lib, pgm, "*PGM")
	if _, err := j.p.Sh.FS.Stat(p); err != nil || lib == "" {
		return escape("CPF2105", "Object %s in %s type *PGM not found.", pgm, orLibl(lib))
	}
	if !j.hasSpcAut("*ALLOBJ") {
		return escape("CPF2189", "Not authorized to object %s in %s type *PGM.", pgm, lib)
	}
	_ = sysFS(j.p.Sh.FS).Remove(p) //nolint:errcheck // already checked it exists
	return completion("CPC2191", "Object %s in %s type *PGM deleted.", pgm, lib)
}

func orLibl(lib string) string {
	if lib == "" {
		return "*LIBL"
	}
	return lib
}

// find returns the first library in the library list holding obj.
func (j *clJob) find(obj, typ string) string {
	for _, l := range j.libl() {
		if _, err := j.p.Sh.FS.Stat(objectPath(l, obj, typ)); err == nil {
			return l
		}
	}
	return ""
}

func (*clJob) strsbs(c *clCommand) clResult {
	_, sbs := qualified(c.get("SBSD"), "*LIBL")
	if slices.Contains(subsystems, sbs) {
		return escape("CPF1010", "Subsystem %s active.", sbs)
	}
	return escape("CPF1012", "Subsystem description %s not found.", sbs)
}

func (j *clJob) endWorkloadJob(c *clCommand) clResult {
	job := strings.ToUpper(c.get("JOB"))
	workers, _, _ := j.p.Sh.FS.Workload().Snapshot()
	for _, w := range workers {
		if job != fmt.Sprintf("%06d/%s/%s", jobNumber(w.PID), w.User, w.Cmd) {
			continue
		}
		found, failure := j.p.Sh.FS.Workload().Signal(w.PID, "TERM", j.user, j.p.Sh.FS.Superuser())
		if failure != "" {
			return escape("CPF1336", "Not authorized to job %s.", job)
		}
		if found {
			return completion("CPC1125", "Job %s ended.", job)
		}
	}
	return clResult{}
}
