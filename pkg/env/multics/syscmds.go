package multics

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// unknownStatus is the status a command line ends with when it names a
// real MR12.8 command this persona does not implement: the shell's
// status for a command it cannot run, which the caller may hand to a
// fallback, rather than a "Segment not found." the real system would
// never print for it.
const unknownStatus = 127

// realCommands are MR12.8 commands and short names, all present in
// >ldd>crossref>total.crossref, that the persona does not implement.
var realCommands = func() map[string]bool {
	m := map[string]bool{}
	for n := range strings.FieldsSeq(`abbrev ab add_search_paths asp answer archive ac area_status
		assign_resource ar bind bd calc calendar cancel_daemon_request cdr cancel_output_request cor
		canonicalize canon change_default_wdir cdwd change_error_mode cem close_file cf compare cmp
		compare_ascii cpa copy_dir cpd copy_file cpf copy_names date_compiled dtc debug db decode encode
		delete_search_paths dsp dprint dp dpunch dpn edm file_output fo revert_output ro syn_output
		terminal_output fortran ft history_comment hcom indent ind initiate in terminate tm
		terminate_refname tmr terminate_segno tms list_dir_info list_resource_types lrt list_resources lr
		lisp memo merge move_dir mvd move_quota mq new_proc page_trace pgt print_auth_names pan
		print_default_wdir pdwd print_link_info pli print_request_types prt probe pb program_interrupt pi
		release rl start sr hold repeat_query rq runoff rf set_bit_count sbc set_max_length sml
		set_ring_brackets srb sort_seg ss teco trace trace_stack ts truncate tc value_get vg value_set vs
		value_list vls value_delete vdl walk_subtree ws where_search_paths wsp apl basic cobol alm do if
		check_info_segs cis resolve_linkage_error rle print_terminal_types ptt ted
		enter_retrieval_request err line_length ll print_search_paths psp discard_output dco
		console_output co display_timers progress pg system_type get_mode set_quota sq
		get_system_search_rules gssr display_pl1io_error dpe list_temp_segments cumulative_page_trace
		cpt sort_file manage_volume_pool mvp copy_acl list_accessible lac attach_lv alv detach_lv dlv
		set_dir_ring_brackets sdrb list_vols lv set_cc reprint_error re dp1 dp2 dpn1 dpn2 mbx_create mbcr
		mbx_delete mbdl mbx_add_name mbx_delete_name mbx_rename mbx_safety_switch_on mbx_safety_switch_off
		mbx_set_max_length`) {
		m[n] = true
	}
	return m
}()

// unimplemented marks the line as ending in a real command the persona
// has no output for: nothing is printed and the rest of the line is not
// run.
func (s *session) unimplemented() {
	s.unknown, s.abort = true, true
}

// boundPath finds the library object carrying a command name, the way
// the linker's search would: ">system_library_standard>bound_fscom1_".
func boundPath(name string) (string, bool) {
	for _, b := range boundSegments {
		if slices.Contains(b.names, name) {
			return ">" + b.lib + ">" + b.name, true
		}
	}
	return "", false
}

// cmdWhere is where (where.pl1): the first segment the search rules find
// for each name, or with -all every one, with -long their modes.
func (s *session) cmdWhere(_ context.Context, args []string) {
	var names []string
	all, long, brief, ihe := false, false, false, false
	for _, a := range args {
		switch a {
		case "-all", "-a":
			all = true
		case "-long", "-lg":
			long, brief = true, false
		case "-brief", "-bf":
			brief, long = true, false
		case "-inhibit_error", "-ihe":
			ihe = true
		case "-no_inhibit_error", "-nihe":
			ihe = false
		case "-entry_point", "-ep", "-file", "-segment", "-sm":
		default:
			if strings.HasPrefix(a, "-") {
				s.comErr("where", errBadOpt, a)
				return
			}
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		s.comErr("where", "", "Usage:  where refnames {-control_args}")
		return
	}
	if all && !brief {
		long = true
	}
	s.charge(0.01, 0.05, 2, 8)
	for i, name := range names {
		if realCommands[name] {
			s.unimplemented()
			return
		}
		if i > 0 && all {
			wprint(s.out, "\n")
		}
		found := s.whereFind(name, all)
		if len(found) == 0 {
			if !ihe {
				s.comErr("where", "", "Segment not found. "+name)
			}
			continue
		}
		for _, f := range found {
			if long {
				wprintf(s.out, "%s (%s) Search rule \"%s\"\n", f.path, f.mode, f.rule)
			} else {
				wprintf(s.out, "%s\n", f.path)
			}
		}
	}
}

// whereHit is one segment where found.
type whereHit struct{ path, mode, rule string }

// whereFind looks a reference name up in the search rules' directories,
// giving the primary pathname of the segment found in each.
func (s *session) whereFind(name string, all bool) []whereHit {
	var hits []whereHit
	for _, r := range s.searchRules {
		dir := r
		switch {
		case r == "working_dir":
			dir = s.wdir
		case !strings.HasPrefix(r, ">"):
			continue
		default:
		}
		vp := toVFS(joinPath(dir, name))
		n, err := s.fsys.Lstat(vp)
		if err != nil {
			continue
		}
		if isAddName(n) {
			vp = path.Join(path.Dir(vp), n.Target)
			if n, err = s.fsys.Lstat(vp); err != nil {
				continue
			}
		}
		if n.Mode.IsDir() || isLink(n) {
			continue
		}
		p := toMultics(vp)
		if slices.ContainsFunc(hits, func(h whereHit) bool { return h.path == p }) {
			continue
		}
		hits = append(hits, whereHit{p, s.statusMode(n, false, false), r})
		if !all {
			break
		}
	}
	return hits
}

// afWhere is [where name]: the pathname of the segment found, or "".
func afWhere(s *session, args []string) (val, msg string) {
	if len(args) != 1 {
		return "", "Usage:  [where refname {-control_arg}]"
	}
	if realCommands[args[0]] {
		s.unimplemented()
		return "", errReported
	}
	if hits := s.whereFind(args[0], false); len(hits) > 0 {
		return hits[0].path, ""
	}
	return "", "Segment not found. " + args[0]
}

// systemKeywords are the keywords of system, in its order, which "all"
// prints them in (system.pl1).
var systemKeywords = []string{
	"ARPANET_host_number", "company", "date_time_last_down", "date_time_last_up", "date_time_next_down",
	"date_time_next_up", "date_time_shift_change", "date_up", "default_absentee_queue", "department",
	"down_until_date", "down_until_time", "ds_company", "ds_department", "installation_id", "last_down_date",
	"last_down_reason", "last_down_time", "max_rate_structure_number", "max_units", "max_users", "n_units",
	"n_users", "next_down_date", "next_down_time", "next_shift", "rate_structure_name",
	"rate_structure_number", "reason_down", "shift", "shift_change_date", "shift_change_time", "sysid",
	"time_up", "version_id", "session_type", "trusted_path_login",
}

// doubleSpaced is a title as the I/O daemon's banner pages print it.
func doubleSpaced(title string) string {
	words := strings.Fields(strings.ToUpper(title))
	for i, w := range words {
		words[i] = strings.Join(strings.Split(w, ""), " ")
	}
	return strings.Join(words, "   ")
}

// shiftAt is the shift in effect at t and when it next changes: shift 1
// is weekdays 0800 to 1800, 2 weekday nights, 3 the weekend.
func (e *Env) shiftAt(t time.Time) (shift, next int, change time.Time) {
	l := t.In(e.zone)
	day := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, e.zone)
	weekend := func(d time.Time) bool { return d.Weekday() == time.Saturday || d.Weekday() == time.Sunday }
	switch {
	case weekend(day):
		change = day.AddDate(0, 0, 1)
		for weekend(change) {
			change = change.AddDate(0, 0, 1)
		}
		return 3, 2, change
	case l.Hour() < 8:
		return 2, 1, day.Add(8 * time.Hour)
	case l.Hour() < 18:
		return 1, 2, day.Add(18 * time.Hour)
	default:
		change = day.AddDate(0, 0, 1)
		if weekend(change) {
			return 2, 3, change
		}
		return 2, 1, change.Add(8 * time.Hour)
	}
}

// systemValue is one keyword's value; ok is false for an unknown one.
func (s *session) systemValue(key string, args []string) (val, msg string, ok bool) {
	e := s.env
	now := time.Now()
	date := func(t time.Time) string { return t.In(e.zone).Format("01/02/06") }
	clock := func(t time.Time) string { return t.In(e.zone).Format("15:04") }
	shift, next, change := e.shiftAt(now)
	users, _, _ := whoCounts(s.sessionWho())
	switch key {
	case "ARPANET_host_number":
		return "-1", "", true
	case "company", "installation_id":
		return e.Config.Installation, "", true
	case "department":
		return "Systems Administration", "", true
	case "ds_company":
		return doubleSpaced(e.Config.Installation), "", true
	case "ds_department":
		return doubleSpaced("Systems Administration"), "", true
	case "sysid", "version_id":
		return sysid, "", true
	case "session_type":
		return "normal", "", true
	case "trusted_path_login":
		return "false", "", true
	case "max_users":
		return "120", "", true
	case "n_users":
		return strconv.Itoa(users), "", true
	case "max_units":
		return fmt.Sprintf("%.1f", maxUnits), "", true
	case "n_units":
		return fmt.Sprintf("%.1f", float64(users)), "", true
	case "date_time_last_up":
		return e.dateTime(e.BootTime), "", true
	case "date_up":
		return date(e.BootTime), "", true
	case "time_up":
		return clock(e.BootTime), "", true
	case "date_time_last_down":
		return e.dateTime(e.lastShutdown()), "", true
	case "last_down_date":
		return date(e.lastShutdown()), "", true
	case "last_down_time":
		return clock(e.lastShutdown()), "", true
	case "last_down_reason":
		// whotab.erfno is blank after a shutdown rather than a crash.
		return "", "", true
	case "date_time_next_down", "date_time_next_up", "down_until_date", "down_until_time", "next_down_date",
		"next_down_time", "reason_down":
		return "none", "", true
	case "shift":
		return strconv.Itoa(shift), "", true
	case "next_shift":
		return strconv.Itoa(next), "", true
	case "date_time_shift_change":
		return e.dateTime(change), "", true
	case "shift_change_date":
		return date(change), "", true
	case "shift_change_time":
		return clock(change), "", true
	case "default_absentee_queue":
		return "3", "", true
	case "max_rate_structure_number":
		return "0", "", true
	case "rate_structure_name":
		if len(args) > 0 && args[0] != "0" {
			return "", errBadArg + " Rate structure number " + args[0] + ".", true
		}
		return "default", "", true
	case "rate_structure_number":
		switch {
		case len(args) == 0:
			return "", errNoArg, true
		case args[0] != "default":
			return "", "Rate structure name \"" + args[0] + "\".", true
		}
		return "0", "", true
	}
	return "", "", false
}

// cmdSystem is system as a command: one keyword's value, or with "all"
// every keyword that has one.
func (s *session) cmdSystem(_ context.Context, args []string) {
	if len(args) == 0 {
		s.comErr("system", errNoArg, "")
		return
	}
	s.charge(0.002, 0.01, 0, 2)
	if args[0] == "all" {
		for _, k := range systemKeywords {
			if v, msg, _ := s.systemValue(k, nil); msg == "" && v != "" {
				wprintf(s.out, "%-27s%s\n", k+":", v)
			}
		}
		return
	}
	v, msg, ok := s.systemValue(args[0], args[1:])
	switch {
	case !ok:
		s.comErr("system", errBadOpt, "\""+args[0]+"\"")
	case msg != "":
		s.comErr("system", msg, "")
	default:
		wprintf(s.out, "%s\n", v)
	}
}

// afSystem is [system keyword].
func afSystem(s *session, args []string) (val, msg string) {
	if len(args) == 0 {
		return "", errNoArg
	}
	if args[0] == "all" {
		return "", errBadArg + " all"
	}
	val, msg, ok := s.systemValue(args[0], args[1:])
	if !ok {
		return "", errBadOpt + " \"" + args[0] + "\""
	}
	return val, msg
}

// cmdPrintProcAuth is print_proc_auth (print_proc_auth.pl1). The site
// names no sensitivity levels, so system_low converts to an empty name.
func (s *session) cmdPrintProcAuth(_ context.Context, args []string) {
	maxAuth := false
	for _, a := range args {
		switch {
		case !strings.HasPrefix(a, "-"):
			s.comErr("print_proc_auth", "", "Usage:  ppa {-control_args}")
			return
		case a == "-long" || a == "-lg":
		case a == "-all" || a == "-a":
			maxAuth = true
		default:
			s.comErr("print_proc_auth", errBadOpt, a)
			return
		}
	}
	s.charge(0.003, 0.01, 0, 2)
	wprint(s.out, "\nCurrent authorization is un-named.\n")
	if maxAuth {
		wprint(s.out, "Maximum authorization is un-named.\n")
	}
	wprint(s.out, "\n")
}

// readyCommand is ready, ready_on or ready_off (ready.pl1).
func readyCommand(name string) cmdFunc {
	return func(s *session, _ context.Context, args []string) {
		if len(args) > 0 {
			wprintf(s.errw, "Usage:  %s\n", name)
			return
		}
		switch name {
		case "ready":
			s.ready()
		case "ready_on":
			s.readyOff = false
		default:
			s.readyOff = true
		}
	}
}

// ioSwitches are the process's attached I/O switches in creation order,
// with their attach and open descriptions.
var ioSwitches = [][3]string{
	{"user_i/o", "tty_ -login_channel", "stream_input_output"},
	{"user_input", "syn_ user_i/o", ""},
	{"user_output", "syn_ user_i/o", ""},
	{"error_output", "syn_ user_i/o", ""},
}

// cmdPrintAttachTable is print_attach_table (print_attach_table.pl1).
func (s *session) cmdPrintAttachTable(_ context.Context, args []string) {
	brief := false
	var names []string
	for _, a := range args {
		switch a {
		case "-brief", "-bf":
			brief = true
		case "-all", "-a", "-attached", "-att", "-open":
		default:
			if strings.HasPrefix(a, "-") {
				s.comErr("print_attach_table", errBadOpt, a)
				return
			}
			names = append(names, a)
		}
	}
	all := len(names) == 0
	if all {
		names = []string{"**"}
	}
	s.charge(0.003, 0.012, 0, 2)
	matched := make([]bool, len(names))
	for _, sw := range ioSwitches {
		hit := false
		for i, n := range names {
			star := isStarName(n)
			// -brief leaves out the four standard switches, which are
			// all the process has, when they are matched by a star.
			if (star && (brief || !starMatch(n, sw[0]))) || (!star && n != sw[0]) {
				continue
			}
			hit, matched[i] = true, true
		}
		if hit {
			wprint(s.out, attachLine(sw[0], sw[1], sw[2]))
		}
	}
	for i, n := range names {
		switch {
		case matched[i]:
		case all:
			s.comErr("print_attach_table", "", "No non-standard I/O switches found.")
		case isStarName(n):
			s.comErr("print_attach_table", "", "No I/O switches matching the star name "+n+".")
		default:
			s.comErr("print_attach_table", "", "No I/O switch matching the name "+n+".")
		}
	}
}

// attachLine lays out one switch as process_iocb does: the attach
// description beside the name, the open description at column 41 or on
// a line of its own.
func attachLine(name, attach, open string) string {
	var b strings.Builder
	col := 20
	if len(name) < 19 && len(attach) < 59 {
		b.WriteString(name + strings.Repeat(" ", 20-len(name)))
	} else {
		b.WriteString(name + "\n     ")
		col = 5
	}
	b.WriteString(attach)
	if open != "" {
		if col+len(attach) > 38 {
			b.WriteString("\n" + strings.Repeat(" ", 10))
		} else {
			b.WriteString(strings.Repeat(" ", 40-col-len(attach)))
		}
		b.WriteString(open)
	}
	return b.String() + "\n"
}

// afPrintAttachTable is [pat]: the attached switches' names.
func afPrintAttachTable(*session, []string) (val, msg string) {
	names := make([]string, 0, len(ioSwitches))
	for _, sw := range ioSwitches {
		names = append(names, sw[0])
	}
	return strings.Join(names, " "), ""
}

// cmdUser is user as a command: the "all" keyword prints every item, the
// rest print the active function's value.
func (s *session) cmdUser(_ context.Context, args []string) {
	if len(args) == 0 || args[0] != "all" {
		if v, msg := s.callAF("user", args); msg == "" {
			wprintf(s.out, "%s\n", v)
		}
		return
	}
	s.charge(0.003, 0.012, 0, 2)
	for _, k := range userAllOrder {
		if v, msg := afUser(s, []string{k}); msg == "" && v != "" {
			if k == "absout_truncation" {
				// process_one_item falls from absout_truncation into
				// min_ring, so "all" prints the minimum ring under it.
				v, _ = afUser(s, []string{"min_ring"})
			}
			wprintf(s.out, "%-23s%s\n", k+":", v)
		}
	}
}

// userAllOrder is the order "user all" prints in (ITEM_ALPHA_ORDER in
// user.pl1, which skips auth, auth_range, login_word's neighbour
// max_auth and min_auth in favour of their long forms).
var userAllOrder = []string{
	"256k_switch", "abs_queue", "absentee", "absentee_request_id", "absentee_restarted", "absin", "absout",
	"account", "absout_truncation", "anonymous", "auth_long", "brief_bit", "auth_range_long", "min_ring",
	"max_ring", "ring_range", "charge_type", "cpu_secs", "device_channel", "group", "initial_term_id",
	"initial_term_type", "limit_type", "line_type", "log_time", "login_date", "login_time", "login_word",
	"max_auth_long", "min_auth_long", "monthly_spending", "n_processes", "name", "outer_module",
	"preemption_time", "process_id", "process_overseer", "process_type", "project", "protected",
	"rate_structure_name", "rate_structure_number", "secondary", "service_type", "shift_spending",
	"spending", "term_id", "term_type", "weight",
}

// cmdPrintMail is print_mail (print_mail.pl1): the count, then each
// message with a query whether to delete it.
func (s *session) cmdPrintMail(_ context.Context, args []string) {
	brief := false
	for _, a := range args {
		switch a {
		case "-brief", "-bf":
			brief = true
		case "-long", "-lg", "-list", "-ls", "-no_list", "-nls", "-reverse", "-rv", "-no_reverse", "-nrv",
			"-count", "-ct", "-no_count", "-nct", "-header", "-he", "-long_header", "-lghe", "-brief_header",
			"-bfhe", "-no_header", "-nhe", "-acknowledge", "-ack", "-no_acknowledge", "-nack", "-mail", "-ml",
			"-interactive_messages", "-im", "-no_interactive_messages", "-nim", "-all", "-a", "-own", "-not_own":
		default:
			s.comErr("print_mail", errBadOpt, a)
			return
		}
	}
	s.charge(0.04, 0.12, 8, 30)
	box := mailboxPath(s.person, s.project)
	msgs := s.readMailbox(box)
	switch {
	case len(msgs) == 0 && brief:
		wprint(s.out, "No mail.\n")
	case len(msgs) == 0:
		wprint(s.out, "You have no mail.\n")
	case len(msgs) == 1 && brief:
		wprint(s.out, "One message.\n")
	case len(msgs) == 1:
		wprint(s.out, "You have one message.\n")
	case brief:
		wprintf(s.out, "%d messages.\n", len(msgs))
	default:
		wprintf(s.out, "You have %d messages.\n", len(msgs))
	}
	marked := make([]bool, len(msgs))
	defer func() {
		// Leaving print_mail deletes the messages marked for deletion.
		var b strings.Builder
		for i, m := range msgs {
			if !marked[i] {
				fmt.Fprintf(&b, "\x1eFrom: %s\nDate: %s\nSubject: %s\nTo: %s\n\n%s\n", m.from, m.date, m.subject, m.to, m.body)
			}
		}
		if slices.Contains(marked, true) {
			_ = s.fsys.WriteFile(box, []byte(b.String()), 0o600, false) //nolint:errcheck // a failed delete leaves the mail
		}
	}()
	for i := range msgs {
		s.mailPrint(msgs, i+1)
		for {
			wprintf(s.out, "Delete #%d?  ", i+1)
			if s.tty == nil {
				wprint(s.out, "\n")
				return
			}
			ans, err := s.tty.ReadLine()
			if err != nil {
				return
			}
			switch strings.TrimSpace(ans) {
			case "yes", "y":
				marked[i] = true
			case "no", "n":
				marked[i] = false
			case "reprint", "print", "pr", "p":
				s.mailPrint(msgs, i+1)
				continue
			case "quit", "q":
				return
			case "abort":
				clear(marked)
				return
			case "?":
				wprint(s.out, "Acceptable answers and meanings:\n"+
					"   yes        Mark this message for deletion.\n"+
					"   no         Leave this message untouched.\n"+
					"   reprint    Re-print the most recent message.\n"+
					"   quit       Exit print_mail and delete all message marked for deletion.\n"+
					"   abort      Exit print_mail without deleting any messages.\n"+
					"   ?          Print this list.\n"+
					"Use the program_interrupt command after interrupting the printing of a message.\n")
				continue
			default:
				wprint(s.out, "Please answer \"yes\", \"no\", \"reprint\", \"quit\", \"abort\" or \"?\".\n")
				continue
			}
			break
		}
	}
}

// cmdListRefNames is list_ref_names with no arguments: every segment the
// process has initiated outside ring 0, with its reference names
// (list_ref_names.pl1). The process knows its PIT, the command loop and
// processor, the date routines, and each library object it has run.
func (s *session) cmdListRefNames(_ context.Context, args []string) {
	brief := false
	for _, a := range args {
		if a != "-brief" && a != "-bf" {
			s.comErr("list_ref_names", errBadOpt, a)
			return
		}
		brief = true
	}
	s.charge(0.01, 0.03, 1, 4)
	type known struct {
		path string
		refs []string
	}
	segs := []*known{
		{">process_dir_dir>" + processDirs[len(processDirs)-1] + ">pit", []string{"pit_"}},
		{">system_library_standard>bound_command_loop_", []string{"listen_"}},
		{">system_library_standard>bound_full_cp_", []string{"command_processor_"}},
		{">system_library_1>bound_date_time_", []string{"date_time_"}},
	}
	for _, r := range s.refs {
		p, ok := boundPath(r)
		if !ok {
			continue
		}
		i := slices.IndexFunc(segs, func(k *known) bool { return k.path == p })
		if i < 0 {
			segs = append(segs, &known{path: p})
			i = len(segs) - 1
		}
		if !slices.Contains(segs[i].refs, r) {
			segs[i].refs = append(segs[i].refs, r)
		}
	}
	for i, k := range segs {
		wprintf(s.out, "\n   %o %s\n", 0o230+i, k.path)
		if !brief {
			wprintf(s.out, "%s", strings.Join(append(k.refs, ""), "\n"))
		}
	}
}
