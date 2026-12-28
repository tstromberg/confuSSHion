package os400

import (
	"context"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// copyright is the line IBM i 7.5 puts at the foot of the sign-on display
// and the first menu.
const copyright = "(C) COPYRIGHT IBM CORP. 1980, 2022."

// telnetConfig offers Telnet. The sign-on display is the persona's own, so
// Banner only identifies it in the records; QMAXSIGN limits the attempts.
func (e *Env) telnetConfig() *env.TelnetConfig {
	n, err := strconv.Atoi(sysvals(e.built)["QMAXSIGN"][1])
	if err != nil {
		n = 3
	}
	return &env.TelnetConfig{
		Banner:      "Sign On  System . . . : " + e.systemName() + "  Subsystem . . . : QINTER",
		MaxAttempts: n,
	}
}

// displayDevice names the virtual display the Telnet server creates for a
// connection, as QAUTOVRT allows: QPADEVnnnn.
func displayDevice() string {
	return fmt.Sprintf("QPADEV%04d", 7+time.Now().UnixNano()%37)
}

// TelnetSignOn implements env.TelnetSignOn with the IBM i sign-on display.
//
// A 5250 emulator needs the 5250 data stream over BINARY and EOR, which the
// sensor does not negotiate; without them the IBM i server has no 5250
// device to create, so every client gets the VT100 rendering.
//
// The display is lenient where bots are concerned: Enter in the User field
// moves to Password while Password is empty, so "user CR LF password CR LF"
// signs on as a person pressing Tab would.
func (e *Env) TelnetSignOn(ctx context.Context, t env.TelnetTerminal, check func(user, password string) bool) (user, password string, ok bool) {
	v := newVT(t)
	device, msg := displayDevice(), ""
	maxSign := e.telnetConfig().MaxAttempts
	failures, blanks := 0, 0
	for ctx.Err() == nil {
		fields := []*inField{
			{row: 6, col: 54, width: 10, max: 10, upper: true},
			{row: 7, col: 54, width: 10, max: 128, secret: true},
			{row: 8, col: 54, width: 10, max: 10, upper: true},
			{row: 9, col: 54, width: 10, max: 10, upper: true},
			{row: 10, col: 54, width: 10, max: 10, upper: true},
		}
		if err := v.show(e.signOnScreen(device, msg, fields)); err != nil {
			return "", "", false
		}
		cur := 0
		for {
			k, err := v.edit(fields, &cur)
			if err != nil {
				return "", "", false
			}
			if k != keyEnter {
				continue
			}
			if cur == 0 && len(fields[0].val) > 0 && len(fields[1].val) == 0 {
				cur = 1
				if err := v.write(at(fields[1].row, fields[1].col)); err != nil {
					return "", "", false
				}
				continue
			}
			break
		}
		name := strings.TrimSpace(fields[0].String())
		if name == "" {
			blanks++
			if blanks >= 10 {
				return "", "", false
			}
			msg = ""
			continue
		}
		pw := fields[1].String()
		if check(strings.ToLower(name), pw) {
			return strings.ToLower(name), pw, true
		}
		failures++
		if failures >= maxSign {
			// QMAXSGNACN 3: the profile is disabled and the device varied
			// off, which ends the Telnet session.
			_ = v.write("\x1b[0m\x1b[H\x1b[2J") //nolint:errcheck // the session ends either way
			return "", "", false
		}
		msg = e.signOnRefusal(name)
		if failures == maxSign-1 {
			msg = "Next not valid sign-on disables user profile."
		}
	}
	return "", "", false
}

// signOnRefusal is the message line after a refused sign-on.
func (e *Env) signOnRefusal(name string) string {
	defs := profileDefs(e.built)
	for i := range defs {
		if defs[i].Name != name {
			continue
		}
		if defs[i].Status == "*DISABLED" {
			return "User profile " + name + " cannot sign on."
		}
		return "Password not correct for user profile."
	}
	return "User " + name + " does not exist."
}

// leader is the label of an input field, dotted out to width as IBM i
// displays prompt for input, the dots in every other column so that they
// line up: "User  . . . . . .", "Program/procedure . . .".
func leader(label string, width int) string {
	lead := []byte(strings.Repeat(" ", max(width-len(label), 2)))
	for i := 1; i < len(lead); i++ {
		if (len(label)+i)%2 == 0 {
			lead[i] = '.'
		}
	}
	return label + string(lead)
}

func (e *Env) signOnScreen(device, msg string, fields []*inField) *screen {
	s := newScreen()
	s.text(1, 37, "Sign On")
	s.text(2, 49, "System  . . . . . :   "+e.systemName())
	s.text(3, 49, "Subsystem . . . . :   QINTER")
	s.text(4, 49, "Display . . . . . :   "+device)
	for i, label := range []string{"User", "Password", "Program/procedure", "Menu", "Current library"} {
		s.text(6+i, 18, leader(label, 35))
	}
	for _, f := range fields {
		s.input(f)
	}
	if msg != "" {
		s.text(msgRow, 2, msg)
	} else {
		s.text(msgRow, 41, copyright)
	}
	return s
}

// telnetJob is an interactive job: a signed-on display and the CL job its
// commands run in.
type telnetJob struct {
	e    *Env
	s    env.TelnetSession
	v    *vt
	job  *clJob
	user string // upper case
}

// RunTelnet implements env.TelnetProgram: the sign-on information display,
// then the IBM i Main Menu until the user signs off.
func (e *Env) RunTelnet(ctx context.Context, s env.TelnetSession) int {
	if s.OnStart == nil {
		s.OnStart = func(string) {}
	}
	if s.OnCmd == nil {
		s.OnCmd = func(string, string, int) {}
	}
	pid := 1400 + int(time.Now().UnixNano()%600)
	sh := shell.New(s.FS, pid, s.Home, e.InitialEnv(s.FS.User))
	sh.Cmds = e.Commands()
	proc := &shell.Proc{
		Sh: sh, Env: e.InitialEnv(s.FS.User), Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard,
		Path: "/QSYS.LIB/QCMD.PGM", Args: []string{"QCMD"}, PID: pid,
	}
	tj := &telnetJob{e: e, s: s, v: newVT(s.Term), job: e.newJob(proc), user: strings.ToUpper(s.FS.User)}
	tj.job.interactive = true
	if !tj.signOnInfo() {
		return 0
	}
	msg := ""
	for ctx.Err() == nil {
		cmd := &inField{row: 20, col: 7, width: 73, max: 153}
		if err := tj.v.show(tj.mainMenu(msg, cmd)); err != nil {
			return 1
		}
		cur := 0
		k, err := tj.v.edit([]*inField{cmd}, &cur)
		if err != nil {
			return 1
		}
		line := strings.TrimSpace(cmd.String())
		switch {
		case k == keyF3:
			s.OnStart("F3=Exit")
			s.OnCmd("F3=Exit", "", 0)
			return 0
		case k == keyF12 || line == "":
			msg = ""
			continue
		default:
		}
		var done bool
		msg, done = tj.command(ctx, line)
		if done {
			_ = tj.v.write("\x1b[0m\x1b[H\x1b[2J") //nolint:errcheck // the session ends either way
			return 0
		}
	}
	return 1
}

// signOnInfo shows the Sign-on Information display QDSPSGNINF asks for, and
// records this sign-on in the profile. It reports false if the user left
// with F3.
func (tj *telnetJob) signOnInfo() bool {
	fsys := tj.s.FS
	p, ok := loadProfile(fsys, tj.user)
	if !ok {
		return true
	}
	now := time.Now().UTC()
	prev := p.PrvSignon
	p.PrvSignon = now
	if err := storeProfile(fsys, &p); err != nil {
		return true
	}
	s := newScreen()
	s.text(1, 1, titleLine("Sign-on Information", tj.e.systemName()))
	if !prev.IsZero() {
		s.text(4, 1, field(1, "Previous sign-on", 44, prev.In(shopZone).Format("01/02/06  15:04:05")))
	}
	if p.Password != "*NONE" && p.PwdExpItv != "*NOMAX" {
		left := int(math.Ceil(time.Until(p.PwdChanged.AddDate(0, 0, 90)).Hours() / 24))
		if left <= 7 {
			s.text(8, 1, field(1, "Days until password expires", 44, strconv.Itoa(left)))
		}
	}
	s.text(22, 2, "Press Enter to continue.")
	s.text(23, 2, "F3=Exit   F12=Cancel")
	if tj.v.show(s) != nil {
		return false
	}
	for {
		k, _, err := tj.v.readKey()
		if err != nil || k == keyF3 {
			return false
		}
		if k == keyEnter || k == keyF12 {
			return true
		}
	}
}

func (tj *telnetJob) mainMenu(msg string, cmd *inField) *screen {
	s := newScreen()
	s.text(1, 2, "MAIN")
	s.text(1, 32, "IBM i Main Menu")
	s.text(2, 62, "System:   "+tj.e.systemName())
	s.text(3, 2, "Select one of the following:")
	for i, o := range mainOptions {
		s.text(5+i, 6, fmt.Sprintf("%2d. %s", i+1, o))
	}
	s.text(17, 6, "90. Sign off")
	s.text(19, 2, "Selection or command")
	s.text(20, 2, "===>")
	s.input(cmd)
	s.text(22, 2, "F3=Exit   F4=Prompt   F9=Retrieve   F12=Cancel   F13=Information Assistant")
	s.text(23, 2, "F23=Set initial menu")
	if msg != "" {
		s.text(msgRow, 2, msg)
	} else {
		s.text(msgRow, 2, copyright)
	}
	return s
}

var mainOptions = []string{
	"User tasks", "Office tasks", "General system tasks", "Files, libraries, and folders", "Programming",
	"Communications", "Define or change the system", "Problem handling", "Display a menu",
	"Information Assistant options", "IBM i Access tasks",
}

// command runs what was typed at "Selection or command ===>" and returns the
// message for the message line, and whether the user signed off.
func (tj *telnetJob) command(ctx context.Context, line string) (string, bool) {
	tj.s.OnStart(line)
	c, err := parseCL(line)
	if err != nil {
		msg := "A matching quotation mark or parenthesis was not found."
		tj.s.OnCmd(line, msg, 1)
		return msg, false
	}
	if _, err := strconv.Atoi(line); err == nil && line != "90" {
		msg := "Selection or command not valid."
		tj.s.OnCmd(line, msg, 1)
		return msg, false
	}
	switch {
	case line == "90" || c.Name == "SIGNOFF":
		tj.s.OnCmd(line, "", 0)
		return "", true
	case c.Name == "CALL" && isQP2TERM(c.get("PGM")):
		if err := tj.v.write("\x1b[0m\x1b[H\x1b[2J"); err != nil {
			return "", true
		}
		code := tj.s.Shell(ctx)
		tj.v.lastCR = true
		tj.s.OnCmd(line, "", code)
		return "", false
	case (c.Name == "QSH" || c.Name == "STRQSH") && c.get("CMD") == "":
		tj.qsh(ctx)
		tj.s.OnCmd(line, "", 0)
		return "", false
	case c.Name == "GO" && strings.TrimPrefix(c.get("MENU"), "QSYS/") == "MAIN":
		tj.s.OnCmd(line, "", 0)
		return "", false
	case c.Name == "CHGPWD":
		msg := tj.chgpwd()
		tj.s.OnCmd(line, msg, 0)
		return msg, false
	case c.Name == "WRKUSRPRF":
		tj.wrkusrprf()
		tj.s.OnCmd(line, "", 0)
		return "", false
	case clInteractive[c.Name] && clHandlers[c.Name] == nil:
		msg := "Error found on " + c.Name + " command."
		tj.s.OnCmd(line, msg, 1)
		return msg, false
	default:
	}
	if c.Name == "WRKACTJOB" {
		tj.wrkactjob(c.get("SBS"))
		tj.s.OnCmd(line, "", 0)
		return "", false
	}
	res := tj.job.run(ctx, line)
	if res.Spool != "" {
		heading, lines := tj.display(res.Spool)
		if err := tj.v.pager(heading, lines, []string{" Press Enter to continue.", " F3=Exit   F12=Cancel"}); err != nil {
			return "", true
		}
	}
	msg, code := "", 0
	var out strings.Builder
	out.WriteString(res.Spool)
	for _, m := range res.Msgs {
		fmt.Fprintf(&out, "%s: %s\n", m.ID, m.Text)
		if m.Escape && code == 0 {
			msg, code = m.Text, 1
		}
	}
	if code == 0 && len(res.Msgs) > 0 {
		msg = res.Msgs[len(res.Msgs)-1].Text
	}
	tj.s.OnCmd(line, out.String(), code)
	return msg, false
}

// display turns a spooled listing into the display the same command shows
// interactively: the title centred with the system name, no page heading
// or end-of-listing line, 80 columns wide.
func (tj *telnetJob) display(spool string) (heading, lines []string) {
	sys := tj.e.systemName()
	for l := range strings.Lines(strings.TrimRight(spool, "\n")) {
		l = strings.TrimRight(l, "\n")
		switch {
		case strings.HasPrefix(l, " 5770SS1 "):
			title := strings.TrimSpace(l[len(" 5770SS1 "+vrm+"  "+sfBuild):])
			title = strings.TrimSpace(title[:max(0, strings.Index(title, sys))])
			heading = append(heading, titleLine(title, sys))
		case strings.Contains(l, "E N D  O F  L I S T I N G"):
		default:
			lines = append(lines, l[:min(len(l), 79)])
		}
	}
	return heading, lines
}

// titleLine is the first line of a display: its title centred, and the
// system name at the right.
func titleLine(title, sys string) string {
	pad := max(0, (80-len(title))/2)
	return fmt.Sprintf("%*s%-*s%s", pad, "", 61-pad, title, "System:   "+sys)
}

// wrkactjob is the interactive Work with Active Jobs display.
func (tj *telnetJob) wrkactjob(sbs string) {
	jobs := tj.job.activeJobs()
	_, _, busy := tj.job.p.Sh.FS.Workload().Snapshot()
	now := time.Now().In(shopZone)
	heading := []string{
		titleLine("Work with Active Jobs", tj.e.systemName()),
		fmt.Sprintf("%79s", now.Format("01/02/06  15:04:05")),
		fmt.Sprintf(" CPU %%:   %5.1f     Elapsed time:   00:00:00     Active jobs:   %d", min(3.8+busy*100, 100), len(jobs)),
		"",
		" Type options, press Enter.",
		"   2=Change   3=Hold   4=End   5=Work with   6=Release   7=Display message",
		"   8=Work with spooled files   13=Disconnect ...",
		"",
		" Opt  Subsystem/Job  User        Type  CPU %  Function        Status",
	}
	var lines []string
	for i := range jobs {
		jb := &jobs[i]
		if sbs != "" && sbs != "*ALL" && jb.Sbs != sbs {
			continue
		}
		name := "  " + jb.Name
		if jb.Type == "SBS" {
			name = jb.Name
		}
		lines = append(lines, fmt.Sprintf("  _   %-14s %-10s  %-4s %6.1f  %-15s %s", name, jb.User, jb.Type, jb.cpuPercent(), jb.Fn, jb.Status))
	}
	footer := []string{" Parameters or command", " F3=Exit   F5=Refresh   F7=Find   F10=Restart statistics   F12=Cancel"}
	_ = tj.v.pager(heading, lines, footer) //nolint:errcheck // a lost connection ends the menu loop too
}

func isQP2TERM(pgm string) bool {
	_, name := qualified(pgm, "*LIBL")
	return name == "QP2TERM"
}

// qsh is the QSH Command Entry display: Qshell in line mode, its output
// scrolling above the command line.
func (tj *telnetJob) qsh(ctx context.Context) {
	const rows = 17
	scroll := []string{"  $"}
	for ctx.Err() == nil {
		s := newScreen()
		s.text(1, 33, "QSH Command Entry")
		for i, l := range scroll[max(0, len(scroll)-rows):] {
			s.text(3+i, 1, l)
		}
		cmd := &inField{row: 20, col: 7, width: 73, max: 256}
		s.text(20, 2, "===>")
		s.input(cmd)
		s.text(22, 2, "F3=Exit   F6=Print   F9=Retrieve   F12=Disconnect")
		s.text(23, 2, "F13=Clear   F17=Top   F18=Bottom   F21=CL command entry")
		if tj.v.show(s) != nil {
			return
		}
		cur := 0
		k, err := tj.v.edit([]*inField{cmd}, &cur)
		if err != nil || k == keyF3 || k == keyF12 {
			return
		}
		line := strings.TrimSpace(cmd.String())
		if line == "" {
			continue
		}
		tj.s.OnStart(line)
		if line == "exit" {
			tj.s.OnCmd(line, "", 0)
			return
		}
		var out strings.Builder
		p := *tj.job.p
		p.Stdout, p.Stderr = &out, &out
		code := tj.e.runQsh(ctx, &p, line)
		tj.s.OnCmd(line, out.String(), code)
		scroll = append(scroll, "  > "+line)
		for l := range strings.Lines(out.String()) {
			scroll = append(scroll, "  "+strings.TrimRight(l, "\n"))
		}
		scroll = append(scroll, "  $")
	}
}

// chgpwd is the Change Password display. The new password reaches the
// sensor's password tracking.
func (tj *telnetJob) chgpwd() string {
	fsys := tj.s.FS
	p, ok := loadProfile(fsys, tj.user)
	if !ok {
		return "User profile " + tj.user + " not found."
	}
	fields := []*inField{
		{row: 8, col: 48, width: 10, max: 128, secret: true},
		{row: 9, col: 48, width: 10, max: 128, secret: true},
		{row: 10, col: 48, width: 10, max: 128, secret: true},
	}
	s := newScreen()
	s.text(1, 33, "Change Password")
	s.text(3, 1, field(1, "Password last changed", 42, p.PwdChanged.In(shopZone).Format("01/02/06")))
	s.text(6, 2, "Type choices, press Enter.")
	for i, label := range []string{"Current password", "New password", "New password (to verify)"} {
		s.text(8+i, 1, "   "+leader(label, 41))
	}
	for _, f := range fields {
		s.input(f)
	}
	s.text(23, 2, "F3=Exit   F12=Cancel")
	if tj.v.show(s) != nil {
		return ""
	}
	cur := 0
	for {
		k, err := tj.v.edit(fields, &cur)
		if err != nil || k == keyF3 || k == keyF12 {
			return ""
		}
		if k == keyEnter {
			break
		}
	}
	current, next, verify := fields[0].String(), fields[1].String(), fields[2].String()
	if match, known := fsys.CheckPassword(strings.ToLower(tj.user), current); known && !match {
		return "Password not correct."
	}
	switch {
	case next != verify:
		return "New password and verification password do not match."
	case len(next) < 8:
		return "Password too short."
	case next == current:
		return "New password same as current password."
	default:
	}
	p.PwdChanged = time.Now().UTC()
	if err := storeProfile(fsys, &p); err != nil {
		return "Password not changed."
	}
	fsys.NotifyPasswordChange(strings.ToLower(tj.user), next)
	return "Password changed successfully."
}

// wrkusrprf is the Work with User Profiles list.
func (tj *telnetJob) wrkusrprf() {
	heading := []string{
		titleLine("Work with User Profiles", tj.e.systemName()),
		"",
		" Type options, press Enter.",
		"   1=Create   2=Change   3=Copy   4=Delete   5=Display",
		"   12=Work with objects by owner",
		"",
		"      User",
		" Opt  Profile     Text",
	}
	profs := listProfiles(tj.s.FS)
	lines := make([]string, 0, len(profs))
	for i := range profs {
		lines = append(lines, fmt.Sprintf("  _   %-10s  %s", profs[i].Name, profs[i].Text))
	}
	footer := []string{" Parameters for options 1, 2, 3, 4, 5 and 12 or command", " F3=Exit   F5=Refresh   F12=Cancel"}
	_ = tj.v.pager(heading, lines, footer) //nolint:errcheck // a lost connection ends the menu loop too
}
