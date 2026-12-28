package multics

import (
	"context"
	"fmt"
	"hash/fnv"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// whoEntry is one process in whotab.
type whoEntry struct {
	person, project string
	on              time.Time
	tty             string
	channel         string // the HSLA line an interactive user holds
	daemon          bool
}

// whoTable returns the processes logged in at now, by login time. The
// caller's own process, if any, is added by the session.
func (e *Env) whoTable(now time.Time, _ bool) []whoEntry {
	b := e.BootTime
	t := []whoEntry{
		{"Utility", "SysDaemon", b.Add(40 * time.Second), "cord", "", true},
		{"IO", "SysDaemon", b.Add(41 * time.Second), "prta", "", true},
		{"Backup", "SysDaemon", b.Add(45 * time.Second), "bk", "", true},
		{"Volume_Dumper", "Daemon", b.Add(50 * time.Second), "vcom", "", true},
		{"Lindqvist", "Multics", now.Add(-(2*time.Hour + 13*time.Minute)).Truncate(time.Minute), "none", "a.h003", false},
		{"Varga", "History", now.Add(-41 * time.Minute).Truncate(time.Minute), "none", "a.h011", false},
	}
	return t
}

// sessionWho is whotab as seen from inside a session, including itself.
func (s *session) sessionWho() []whoEntry {
	t := s.env.whoTable(time.Now(), true)
	workers, _, _ := s.fsys.Workload().Snapshot()
	for _, w := range workers {
		for i := range t {
			if t[i].person == w.User && t[i].daemon {
				t[i].on = w.Started
			}
		}
	}
	return append(t, whoEntry{s.person, s.project, s.login, s.termID, s.channel, false})
}

// seededLastLogin gives a registered Person's previous login.
func seededLastLogin(person string, now time.Time) (time.Time, bool) {
	ago := map[string]time.Duration{
		"Repair":     9*24*time.Hour + 3*time.Hour,
		"Hollis":     21*time.Hour + 17*time.Minute,
		"Pellegrini": 2*24*time.Hour + 5*time.Hour,
		"Okafor":     3*24*time.Hour + 11*time.Hour,
		"Lindqvist":  19 * time.Hour,
		"Brandt":     6*24*time.Hour + 2*time.Hour,
		"Varga":      26 * time.Hour,
		"Guest":      4 * time.Hour,
	}
	d, ok := ago[person]
	if !ok {
		return time.Time{}, false
	}
	return now.Add(-d), true
}

func whoCounts(t []whoEntry) (users, interactive, daemons int) {
	for _, w := range t {
		if w.daemon {
			daemons++
		} else {
			interactive++
		}
	}
	return len(t), interactive, daemons
}

func (s *session) cmdWho(_ context.Context, args []string) { s.who("who", args) }

func (s *session) cmdHowManyUsers(_ context.Context, args []string) { s.who("how_many_users", args) }

// who serves who and how_many_users (who.pl1): the header unless -brief
// or users are selected (how_many_users always has one), then the users,
// or for how_many_users a count for each selector.
func (s *session) who(caller string, args []string) {
	hmu := caller == "how_many_users"
	long, dmn, ia, abs, brief := false, false, false, false, false
	sortBy := 0
	var sel []string
	for _, a := range args {
		switch a {
		case "-long", "-lg":
			long = true
		case "-brief", "-bf":
			brief = true
		case "-daemon", "-dmn":
			dmn = true
		case "-interactive", "-ia":
			ia = true
		case "-absentee", "-as":
			abs = true
		case "-all", "-a":
			dmn, ia, abs = true, true, true
		case "-name", "-nm", "-project", "-pj":
			if hmu {
				s.badOpt(caller, a)
				return
			}
			sortBy = map[bool]int{true: 1, false: 2}[a == "-name" || a == "-nm"]
		default:
			if strings.HasPrefix(a, "-") {
				s.badOpt(caller, a)
				return
			}
			sel = append(sel, a)
		}
	}
	if !dmn && !ia && !abs {
		ia, abs = true, true
		dmn = len(sel) > 0
	}
	onlyAbs := abs && !ia && !dmn
	s.charge(0.01, 0.04, 1, 6)
	t := s.sessionWho()
	if !brief && (hmu || len(sel) == 0) {
		s.whoHeader(t, long, abs, onlyAbs, hmu)
	}
	if hmu {
		// Absentee processes count after the "+"; there are none.
		for _, sel := range sel {
			n := 0
			for _, w := range t {
				if userMatch(sel, w) {
					n++
				}
			}
			wprintf(s.out, "%s = %d + 0*\n", sel, n)
		}
		return
	}
	switch sortBy {
	case 1:
		slices.SortStableFunc(t, func(a, b whoEntry) int { return strings.Compare(a.person, b.person) })
	case 2:
		slices.SortStableFunc(t, func(a, b whoEntry) int {
			if c := strings.Compare(a.project, b.project); c != 0 {
				return c
			}
			return strings.Compare(a.person, b.person)
		})
	default:
	}
	printed := 0
	lastDate := ""
	for _, w := range t {
		if (w.daemon && !dmn) || (!w.daemon && !ia) {
			continue
		}
		if len(sel) > 0 && !slices.ContainsFunc(sel, func(u string) bool { return userMatch(u, w) }) {
			continue
		}
		printed++
		// The flags after the name mark disconnected (D) and suspended
		// (S) processes; none of these are.
		if !long {
			wprintf(s.out, "%s.%s \n", w.person, w.project)
			continue
		}
		l := w.on.In(s.env.zone)
		date := l.Format("01/02/06")
		if date == lastDate {
			date = "        "
		} else {
			lastDate = date
		}
		wprintf(s.out, "%s  %s  %-4s %4.1f   %s.%s \n", date, l.Format("15:04"), w.tty, 1.0, w.person, w.project)
	}
	if printed == 0 && !brief {
		if len(sel) == 1 && !strings.HasPrefix(sel[0], ".") {
			wprint(s.out, "User not logged in.\n")
		} else {
			wprint(s.out, "Users not logged in.\n")
		}
	}
	wprint(s.out, "\n")
}

// whoHeader prints who's heading: the short or long load summary, or only
// the absentee line when absentee users alone were asked for.
func (s *session) whoHeader(t []whoEntry, long, abs, onlyAbs, hmu bool) {
	users, inter, daemons := whoCounts(t)
	switch {
	case onlyAbs && long:
		wprintf(s.out, "\nAbsentee users = 0 background; Max background absentee users = %d\n\n", maxAbsUsers)
	case onlyAbs:
		wprintf(s.out, "\nAbsentee users 0/%d\n\n", maxAbsUsers)
	case long:
		wprintf(s.out, "\nMultics %s; %s\n", sysid, s.env.Config.Installation)
		wprintf(s.out, "Load = %.1f out of %.1f units; users = %d, %d interactive, %d daemons.\n",
			float64(users), maxUnits, users, inter, daemons)
		wprintf(s.out, "Absentee users = 0 background; Max background absentee users = %d\n", maxAbsUsers)
		wprintf(s.out, "System up since %s\n", s.env.dateTime(s.env.BootTime))
		wprintf(s.out, "Last shutdown was at %s\n\n", s.env.dateTime(s.env.lastShutdown()))
		if !hmu {
			wprint(s.out, "    Login at      TTY  Load   User ID\n\n")
		}
	default:
		wprintf(s.out, "\nMultics %s, load %.1f/%.1f; %d users, %d interactive, %d daemons.\n",
			sysid, float64(users), maxUnits, users, inter, daemons)
		wprintf(s.out, "Absentee users 0/%d\n", maxAbsUsers)
		if !abs {
			wprint(s.out, "\n")
		}
	}
}

// userMatch reports whether a who selector (Person, Person.Project or
// .Project) names an entry.
func userMatch(sel string, w whoEntry) bool {
	p, proj, hasProj := strings.Cut(sel, ".")
	switch {
	case p == "":
		return proj == w.project
	case hasProj:
		return p == w.person && proj == w.project
	default:
		return p == w.person
	}
}

// infoPath finds the info segment for a help topic.
func (s *session) infoPath(topic string) (string, bool) {
	topic = strings.TrimSuffix(topic, ".info")
	for _, cand := range []string{topic + ".info", topic + ".gi.info"} {
		vp := "/documentation/info_segments/" + encodeName(cand)
		if n, err := s.fsys.Stat(vp); err == nil && !n.Mode.IsDir() {
			return vp, true
		}
	}
	return "", false
}

func (s *session) cmdHelp(_ context.Context, args []string) {
	topic := "help_system.gi"
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if a == "-brief" || a == "-bf" || a == "-all" || a == "-a" {
				continue
			}
			s.badOpt("help", a)
			return
		}
		topic = a
	}
	s.charge(0.03, 0.12, 4, 22)
	vp, ok := s.infoPath(topic)
	if !ok {
		s.comErr("help", errNoEntry, topic+".info")
		return
	}
	data, err := s.fsys.ReadFile(vp)
	if err != nil {
		s.comErr("help", errMode, toMultics(vp))
		return
	}
	text := strings.TrimRight(string(data), "\n")
	paras := strings.Split(text, "\n\n\n")
	// help_responses_ heads the block with its pathname and line counts,
	// then its heading line, each set off by a blank line.
	heading, first, _ := strings.Cut(paras[0], "\n")
	paras[0] = strings.TrimLeft(first, "\n")
	total := strings.Count(text, "\n") + 1
	counts := fmt.Sprintf("%d line%s in info", total, plural(total))
	if len(paras) > 1 {
		// The first section's lines, its heading and the blank after it.
		follow := strings.Count(paras[0], "\n") + 3
		counts = fmt.Sprintf("%d lines follow; %s", follow, counts)
	}
	head := toMultics(vp)
	if len(head)+6+len(counts) > 79 {
		head += "\n"
	}
	wprintf(s.out, "\n%s   (%s)\n\n%s\n\n", head, counts, heading)
	for i, p := range paras {
		wprintf(s.out, "%s\n", p)
		if i == len(paras)-1 {
			break
		}
		if s.tty == nil {
			wprint(s.out, "\n\n")
			continue
		}
		if !s.yes(fmt.Sprintf("\n%d paragraph%s unseen.  More help?  ", len(paras)-i-1, plural(len(paras)-i-1))) {
			return
		}
		wprint(s.out, "\n")
	}
	wprint(s.out, "\n")
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func (s *session) cmdListHelp(_ context.Context, args []string) {
	var topics []string
	all, brief, absp, sorted := false, false, false, false
	for _, a := range args {
		switch a {
		case "-long", "-lg":
			brief = false
		case "-brief", "-bf":
			brief = true
		case "-all", "-a":
			all = true
		case "-absolute_pathname", "-absp":
			absp = true
		case "-sort":
			sorted = true
		case "-no_sort":
			sorted = false
		default:
			if strings.HasPrefix(a, "-") {
				s.comErr("list_help", errBadOpt, "\""+a+"\"")
				return
			}
			topics = append(topics, strings.ToLower(a))
		}
	}
	switch {
	case len(topics) > 0 && all:
		s.comErr("list_help", errInconsistent, "\nTopics cannot be specified with -all.")
		return
	case len(topics) == 0 && !all:
		s.comErr("list_help", errWrongArgs, "\nYou must specify topics or use the -all control_arg.  For details, type,\n\n     help lh")
		return
	}
	s.charge(0.02, 0.06, 2, 9)
	const dir = "/documentation/info_segments"
	entries := s.readEntries(dir)
	// hcs_$star_ returns entries in the order they were made.
	slices.SortStableFunc(entries, func(a, b *listEntry) int {
		return s.env.dtem(a.vpath, a.node).Compare(s.env.dtem(b.vpath, b.node))
	})
	var lines []string
	for _, le := range entries {
		if le.node.Mode.IsDir() || isLink(le.node) {
			continue
		}
		found := all
		var names []string
		for _, n := range le.names {
			base, ok := strings.CutSuffix(n, ".info")
			if !ok {
				// list_help gives up on a segment with any name that
				// is not an info segment's.
				names = nil
				break
			}
			found = found || slices.ContainsFunc(topics, func(t string) bool { return strings.Contains(strings.ToLower(base), t) })
			names = append(names, base)
		}
		if !found || len(names) == 0 {
			continue
		}
		line := names[0]
		if absp {
			line = toMultics(dir) + ">" + line + ".info"
		}
		if !brief && len(names) > 1 {
			line += " (" + strings.Join(names[1:], ", ") + ")"
		}
		lines = append(lines, line)
	}
	if sorted {
		slices.Sort(lines)
	}
	if len(lines) == 0 {
		wprint(s.out, "No files found.\n")
		return
	}
	wprint(s.out, strings.Join(lines, "\n")+"\n")
}

func (s *session) cmdLogout(ctx context.Context, args []string) {
	hold, brief := false, false
	for _, a := range args {
		switch a {
		case "-hold", "-hd":
			hold = true
		case "-brief", "-bf":
			brief = true
		default:
			s.comErr("logout", errBadOpt, a)
			return
		}
	}
	now := time.Now()
	s.charge(0.02, 0.05, 1, 4)
	if !brief {
		cpu := int(s.vcpu + 1.5)
		mem := s.vcpu*0.4 + float64(s.pages)/400
		cost := 0.12 + s.vcpu*0.05 + now.Sub(s.login).Minutes()*0.02
		wprintf(s.out, "%s.%s logged out %s\n", s.person, s.project, s.env.dateTime(now))
		if cpu >= 60 {
			wprintf(s.out, "CPU usage %d min %d sec, memory usage %.1f units, cost $%.2f.\n", cpu/60, cpu%60, mem, cost)
		} else {
			wprintf(s.out, "CPU usage %d sec, memory usage %.1f units, cost $%.2f.\n", cpu, mem, cost)
		}
	}
	if hold && s.tty != nil {
		if s.relogin(ctx) {
			s.loginMessages()
			s.startUp(ctx)
		}
		return
	}
	wprint(s.out, "hangup\n")
	s.exited = true
}

// relogin serves "logout -hold": the channel stays dialed, and the
// answering service greets it again and takes a new login request. The
// password is checked against the session's credentials; this process can
// only be taken over by the same Person.
func (s *session) relogin(ctx context.Context) bool {
	check := func(person, pw string) bool {
		if person != s.person {
			return false
		}
		match, known := s.fsys.CheckPassword(person, pw)
		return match || !known
	}
	a := s.env.newAnswering(ttyTerm{t: s.tty, w: s.out}, s.channel, check)
	a.termType, a.termID = s.termType, s.termID
	so, _, ok := a.dialog(ctx)
	if !ok {
		s.exited = true
		return false
	}
	s.login, s.vcpu, s.pages = time.Now(), 0, 0
	s.wdir = s.home
	s.apply(so)
	return true
}

func (s *session) cmdPrintMotd(_ context.Context, _ []string) {
	s.charge(0.005, 0.02, 1, 3)
	key := "multics:motd_seen:" + s.person
	if _, seen := s.fsys.Meta(key); seen {
		return
	}
	data, err := s.fsys.ReadFile("/system_control_1/message_of_the_day")
	if err != nil || len(data) == 0 {
		return
	}
	s.fsys.SetMeta(key, "1")
	wprintf(s.out, "New messages in message_of_the_day:\n\n%s\n", strings.TrimRight(string(data), "\n")+"\n")
}

// stableAmount derives a dollar figure that stays the same for a Person.
func stableAmount(seed string, lo, hi float64) float64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(seed))
	return lo + float64(h.Sum32()%10000)/10000*(hi-lo)
}

func (s *session) cmdResourceUsage(_ context.Context, args []string) {
	for _, a := range args {
		if a != "-brief" && a != "-bf" && a != "-long" && a != "-lg" {
			s.comErr("resource_usage", errBadOpt, "\""+a+"\"")
			return
		}
	}
	s.charge(0.01, 0.04, 2, 6)
	now := time.Now().In(s.env.zone)
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, s.env.zone)
	user := s.person + "." + s.project
	inter := stableAmount(user+"i", 0.5, 40) + s.vcpu*0.05
	abs := stableAmount(user+"a", 0, 6)
	logins := 1 + int(stableAmount(user+"l", 0, 30))
	wprintf(s.out, "\n%s  Report from %s to %s\n", user, s.env.dateTime(month), s.env.dateTime(s.login))
	wprintf(s.out, "Month-To-Date: $%9.2f;  Limit: $%9s;\n", inter+abs, "open")
	wprintf(s.out, "\nInteractive Usage: $%8.2f;  %2d %-8s%2d %-7s\n", inter, logins, "logins,", 0, "crashes.")
	wprint(s.out, "    shift  $charge    $limit\n")
	wprintf(s.out, "     1    %8.2f %9s\n", inter, "open")
	if abs < 0.5 {
		wprint(s.out, "\nAbsentee Usage:    none;\n")
	} else {
		wprintf(s.out, "\nAbsentee Usage:    $%8.2f;\n", abs)
		wprint(s.out, "    queue  $charge      jobs\n")
		wprintf(s.out, "     3    %8.2f      %4d\n", abs, 1+int(abs))
	}
	wprint(s.out, "\nIO Daemon Usage:   none;\n\n")
}

func (s *session) cmdSetSearchRules(_ context.Context, args []string) {
	if len(args) == 0 {
		s.usage("set_search_rules", "set_search_rules {path} {-control_args}")
		return
	}
	if args[0] == "-default" || args[0] == "-df" {
		s.searchRules = defaultSearchRules
		return
	}
	mx, ok := s.resolve("set_search_rules", args[0])
	if !ok {
		return
	}
	data, err := s.fsys.ReadFile(toVFS(mx))
	if err != nil {
		s.comErr("set_search_rules", statusReason(s.fsys, mx, err), mx)
		return
	}
	var rules []string
	for line := range strings.Lines(string(data)) {
		if r := strings.TrimSpace(line); r != "" {
			rules = append(rules, r)
		}
	}
	s.searchRules = rules
}

func (s *session) cmdPrintSearchRules(_ context.Context, args []string) {
	if len(args) > 0 {
		s.badOpt("print_search_rules", args[0])
		return
	}
	s.charge(0.002, 0.01, 0, 1)
	for _, r := range s.searchRules {
		wprintf(s.out, "%s\n", r)
	}
}

func (s *session) cmdEnterAbsRequest(_ context.Context, args []string) {
	queue := 3
	var target string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-queue" || a == "-q":
			if i+1 >= len(args) {
				s.comErr("enter_abs_request", errNoArg, a)
				return
			}
			i++
			q, err := strconv.Atoi(args[i])
			if err != nil || q < 1 || q > 4 {
				s.comErr("enter_abs_request", "", "Illegal queue number "+args[i])
				return
			}
			queue = q
		case a == "-brief" || a == "-bf" || a == "-notify" || a == "-nt" || a == "-restart" || a == "-rt":
		case a == "-limit" || a == "-li" || a == "-output_file" || a == "-of" || a == "-time" || a == "-tm":
			i++
		case a == "-arguments" || a == "-ag":
			i = len(args)
		case strings.HasPrefix(a, "-"):
			s.comErr("enter_abs_request", errBadOpt, a)
			return
		case target == "":
			target = a
		default:
		}
	}
	if target == "" {
		s.usage("enter_abs_request", "enter_abs_request path {-control_args}")
		return
	}
	if !strings.HasSuffix(target, ".absin") {
		target += ".absin"
	}
	mx, ok := s.resolve("enter_abs_request", target)
	if !ok {
		return
	}
	if n, err := s.fsys.Stat(toVFS(mx)); err != nil || n.Mode.IsDir() {
		reason := errDirSeg
		if err != nil {
			reason = statusReason(s.fsys, mx, err)
		}
		s.comErr("enter_abs_request", reason, mx)
		return
	}
	s.charge(0.02, 0.06, 3, 10)
	now := time.Now().In(s.env.zone)
	id := fmt.Sprintf("%s.%d", now.Format("150405"), now.Nanosecond()/100000000)
	prior := 0
	for _, r := range s.absQueue {
		if r.queue == queue {
			prior++
		}
	}
	s.absQueue = append(s.absQueue, absRequest{id: id, path: mx, queue: queue, when: now})
	wprintf(s.out, "ID: %s; %d already requested.\n", id, prior)
	wprintf(s.out, "%s in queue %d\n", mx, queue)
}

func (s *session) cmdListAbsRequests(_ context.Context, args []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !slices.Contains([]string{"-all", "-a", "-long", "-lg", "-total", "-tt", "-queue", "-q"}, a) {
			s.comErr("list_abs_requests", errBadOpt, a)
			return
		}
	}
	s.charge(0.01, 0.03, 1, 4)
	if len(s.absQueue) == 0 {
		wprint(s.out, "You have no requests in any absentee queue.\n")
		return
	}
	byQueue := map[int][]absRequest{}
	for _, r := range s.absQueue {
		byQueue[r.queue] = append(byQueue[r.queue], r)
	}
	for q := 1; q <= 4; q++ {
		rs := byQueue[q]
		if len(rs) == 0 {
			continue
		}
		wprintf(s.out, "\nAbsentee queue %d:  %d request%s.  %d total request%s.\n\n", q, len(rs), plural(len(rs)),
			len(rs), plural(len(rs)))
		for _, r := range rs {
			_, e := splitPath(r.path)
			wprintf(s.out, "%s\n", e)
		}
	}
	wprint(s.out, "\n")
}

func (s *session) cmdCancelAbsRequest(_ context.Context, args []string) {
	if len(args) == 0 {
		s.usage("cancel_abs_request", "cancel_abs_request {path} {-control_args}")
		return
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-id" && i+1 < len(args) {
			i++
			a = args[i]
		}
		idx := slices.IndexFunc(s.absQueue, func(r absRequest) bool {
			_, e := splitPath(r.path)
			return r.id == a || strings.HasPrefix(r.id, a) || e == a || e == a+".absin"
		})
		if idx < 0 {
			s.comErr("cancel_abs_request", "", "Request "+a+" not found.")
			continue
		}
		s.absQueue = slices.Delete(s.absQueue, idx, idx+1)
	}
}

// activeFunction returns the procedure for an active function.
func activeFunction(name string) func(*session, []string) (string, string) {
	switch name {
	case "date":
		return func(s *session, _ []string) (string, string) {
			return time.Now().In(s.env.zone).Format("01/02/06"), ""
		}
	case "time":
		return func(s *session, _ []string) (string, string) {
			return time.Now().In(s.env.zone).Format("15:04"), ""
		}
	case "date_time":
		return func(s *session, _ []string) (string, string) { return s.env.dateTime(time.Now()), "" }
	case "clock":
		return afClock
	case "user":
		return afUser
	case "system":
		return afSystem
	case "where", "wh":
		return afWhere
	case "print_attach_table", "pat":
		return afPrintAttachTable
	case "working_dir", "wd":
		return func(s *session, _ []string) (string, string) { return s.wdir, "" }
	case "home_dir", "hd", "default_wdir", "dwd":
		return func(s *session, _ []string) (string, string) { return s.home, "" }
	case "process_dir", "pd":
		return func(_ *session, _ []string) (string, string) {
			return ">process_dir_dir>" + processDirs[len(processDirs)-1], ""
		}
	case "string":
		return func(_ *session, args []string) (string, string) { return strings.Join(args, " "), "" }
	case "equal":
		return func(_ *session, args []string) (string, string) {
			if len(args) != 2 {
				return "", "Usage:  [equal A B]"
			}
			return strconv.FormatBool(args[0] == args[1]), ""
		}
	case "not":
		return func(_ *session, args []string) (string, string) {
			if len(args) != 1 {
				return "", "Usage:  [not true|false]"
			}
			return strconv.FormatBool(args[0] != "true"), ""
		}
	case "exists":
		return afExists
	case "path", "pathname":
		return func(s *session, args []string) (string, string) {
			if len(args) != 1 {
				return "", "Usage:  [path path]"
			}
			mx, msg := absolutePath(s.wdir, args[0])
			return mx, msg
		}
	}
	return nil
}

func afClock(s *session, args []string) (val, msg string) {
	now := time.Now().In(s.env.zone)
	if len(args) == 0 {
		return "", errNoArg + " \nUsage:\tclock format_string {convert_date_to_binary_args} {-control_args}"
	}
	switch args[0] {
	case "year":
		return now.Format("2006"), ""
	case "month":
		return strconv.Itoa(int(now.Month())), ""
	case "day":
		return strconv.Itoa(now.Day()), ""
	case "hour":
		return strconv.Itoa(now.Hour()), ""
	case "minute":
		return strconv.Itoa(now.Minute()), ""
	}
	return "", "Invalid keyword: " + args[0]
}

func afUser(s *session, args []string) (val, msg string) {
	if len(args) == 0 {
		return "", errNoArg
	}
	if v, ok := userFixed[args[0]]; ok {
		return v, ""
	}
	user := s.person + "." + s.project
	monthly := stableAmount(user+"i", 0.5, 40) + s.vcpu*0.05 + stableAmount(user+"a", 0, 6)
	preempt := s.login.Add(5 * time.Minute)
	switch args[0] {
	case "all":
		return "", errBadOpt + " The \"all\" keyword is invalid in an active function invocation."
	case "name":
		return s.person, ""
	case "project":
		return s.project, ""
	case "login_date":
		return s.login.In(s.env.zone).Format("01/02/06"), ""
	case "login_time":
		return s.login.In(s.env.zone).Format("15:04"), ""
	case "preemption_time":
		return preempt.In(s.env.zone).Format("15:04"), ""
	case "protected":
		return strconv.FormatBool(time.Now().Before(preempt)), ""
	case "brief_bit":
		return strconv.FormatBool(s.brief), ""
	case "terminal_type", "term_type", "initial_term_type":
		return s.termType, ""
	case "term_id", "terminal_id", "initial_term_id":
		return s.termID, ""
	case "device_channel":
		return s.channel, ""
	case "cpu_secs":
		return fmt.Sprintf("%.1f", s.vcpu), ""
	case "process_id":
		// A 36-bit word in octal: the APT entry's offset, then a unique number.
		h := stableHash(user + s.login.String())
		return fmt.Sprintf("%06o%06o", 0o4400+0o100*(h>>20&0o77), h&0o777777), ""
	case "log_time":
		return fmt.Sprintf("%.1f", time.Since(s.login).Minutes()), ""
	case "monthly_spending", "shift_spending":
		return fmt.Sprintf("%.2f", monthly), ""
	case "spending":
		return fmt.Sprintf("%.2f", monthly+stableAmount(user+"t", 50, 400)), ""
	case "home_dir":
		return s.home, ""
	default:
		return "", "Invalid keyword: " + args[0]
	}
}

// userFixed are the user keywords whose values are the same for every
// interactive process on the site.
var userFixed = map[string]string{
	"anonymous": "false", "absentee": "false", "preemption": "false", "secondary": "false",
	"256k_switch": "false", "256k": "false", "256K": "false", "absentee_restarted": "false",
	"absout_truncation": "false", "absin": "", "absout": "", "account": "",
	"abs_queue": "interactive", "absentee_request_id": "0", "abs_rqid": "0",
	"line_type": "ASCII", "charge_type": "none", "process_type": "interactive",
	"process_overseer": "process_overseer_", "outer_module": "tty_", "service_type": "login",
	"login_word": "login", "group": "Other", "weight": "1.0", "n_processes": "1",
	"limit_type": "absolute", "rate_structure_name": "default", "rate_structure_number": "0",
	"auth": "system_low", "auth_long": "system_low", "min_auth": "system_low", "min_auth_long": "system_low",
	"max_auth": "system_low", "max_auth_long": "system_low", "auth_range": "system_low",
	"auth_range_long": "system_low", "min_ring": "4", "max_ring": "5", "ring_range": "4:5",
}

func afExists(s *session, args []string) (val, msg string) {
	if len(args) != 2 {
		return "", "Usage:  [exists entry|segment|directory|link path]"
	}
	mx, msg := absolutePath(s.wdir, args[1])
	if msg != "" {
		return "", msg
	}
	n, err := s.fsys.Lstat(toVFS(mx))
	if err != nil {
		return "false", ""
	}
	switch args[0] {
	case "entry":
		return "true", ""
	case "segment", "file":
		return strconv.FormatBool(!n.Mode.IsDir() && !isLink(n)), ""
	case "directory", "dir":
		return strconv.FormatBool(n.Mode.IsDir()), ""
	case "link":
		return strconv.FormatBool(isLink(n)), ""
	}
	return "", "Invalid keyword: " + args[0]
}

// execCom runs an exec_com (version 2) segment: control statements begin
// with "&", other lines are command lines, &1..&9 are arguments.
func (s *session) execCom(ctx context.Context, mx string, args []string) {
	data, err := s.fsys.ReadFile(toVFS(mx))
	if err != nil {
		s.comErr("exec_com", statusReason(s.fsys, mx, err), mx)
		return
	}
	if s.depth > 8 {
		s.comErr("exec_com", "", "Too many levels of exec_com nesting. "+mx)
		return
	}
	s.depth++
	defer func() { s.depth-- }()
	lines := strings.Split(string(data), "\n")
	labels := map[string]int{}
	for i, l := range lines {
		if lab, ok := strings.CutPrefix(strings.TrimSpace(l), "&label "); ok {
			labels[strings.TrimSpace(lab)] = i
		}
	}
	for i := 0; i < len(lines) && !s.exited && ctx.Err() == nil; i++ {
		line := ecSubstitute(strings.TrimRight(lines[i], " \t"), args)
		trim := strings.TrimSpace(line)
		switch {
		case trim == "" || strings.HasPrefix(trim, "&-") || strings.HasPrefix(trim, "&version") ||
			strings.HasPrefix(trim, "&label") || strings.HasPrefix(trim, "&trace") ||
			strings.HasPrefix(trim, "&attach") || strings.HasPrefix(trim, "&detach") ||
			strings.HasPrefix(trim, "&ready"):
			continue
		case trim == "&quit" || trim == "&return" || strings.HasPrefix(trim, "&quit ") || strings.HasPrefix(trim, "&return "):
			return
		case strings.HasPrefix(trim, "&print"):
			wprintf(s.out, "%s\n", strings.TrimSpace(strings.TrimPrefix(trim, "&print")))
		case strings.HasPrefix(trim, "&goto "):
			if j, ok := labels[strings.TrimSpace(strings.TrimPrefix(trim, "&goto "))]; ok {
				i = j
				continue
			}
			s.comErr("exec_com", "", "Label not found: "+strings.TrimPrefix(trim, "&goto ")+". "+mx)
			return
		case strings.HasPrefix(trim, "&if "):
			cond, rest, ok := strings.Cut(strings.TrimPrefix(trim, "&if "), "&then")
			if !ok {
				continue
			}
			thenPart, elsePart, _ := strings.Cut(rest, "&else")
			val, msg := s.evalActiveString(strings.Trim(strings.TrimSpace(cond), "[]"))
			if msg != "" {
				continue
			}
			part := elsePart
			if val == "true" {
				part = thenPart
			}
			if p := strings.TrimSpace(part); p != "" {
				if p == "&quit" || p == "&return" {
					return
				}
				s.execLine(ctx, p)
			}
		case strings.HasPrefix(trim, "&"):
			s.comErr("exec_com", "", "Unknown control statement: "+strings.Fields(trim)[0]+". "+mx)
			return
		default:
			s.execLine(ctx, trim)
		}
	}
}

// ecSubstitute replaces &1..&9, &n and &f1 in an exec_com line.
func ecSubstitute(line string, args []string) string {
	if !strings.Contains(line, "&") {
		return line
	}
	line = strings.ReplaceAll(line, "&n", strconv.Itoa(len(args)))
	line = strings.ReplaceAll(line, "&f1", strings.Join(args, " "))
	for i := 9; i >= 1; i-- {
		v := ""
		if i <= len(args) {
			v = args[i-1]
		}
		line = strings.ReplaceAll(line, "&r"+strconv.Itoa(i), "\""+strings.ReplaceAll(v, "\"", "\"\"")+"\"")
		line = strings.ReplaceAll(line, "&"+strconv.Itoa(i), v)
	}
	return line
}

func (s *session) cmdExecCom(ctx context.Context, args []string) {
	if len(args) == 0 {
		s.usage("exec_com", "exec_com path {optional_args}")
		return
	}
	p := args[0]
	if !strings.HasSuffix(p, ".ec") {
		p += ".ec"
	}
	mx, ok := s.resolve("exec_com", p)
	if !ok {
		return
	}
	s.charge(0.01, 0.04, 2, 8)
	s.execCom(ctx, mx, args[1:])
}

// mailMessage is one message in a mailbox.
type mailMessage struct {
	from, date, subject, to, body string
}

// mailboxPath is the VFS path of a Person's default mailbox.
func mailboxPath(person, project string) string {
	return homeOf(person, project) + "/" + encodeName(person) + ".mbx"
}

// readMailbox parses a mailbox segment. Messages are separated by record
// separators and begin with header lines.
func (s *session) readMailbox(vp string) []mailMessage {
	data, err := s.fsys.ReadFile(vp)
	if err != nil {
		return nil
	}
	var out []mailMessage
	for rec := range strings.SplitSeq(string(data), "\x1e") {
		rec = strings.TrimLeft(rec, "\n")
		if strings.TrimSpace(rec) == "" {
			continue
		}
		head, body, _ := strings.Cut(rec, "\n\n")
		var m mailMessage
		for line := range strings.Lines(head) {
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			v = strings.TrimSpace(v)
			switch k {
			case "From":
				m.from = v
			case "Date":
				m.date = v
			case "Subject":
				m.subject = v
			case "To":
				m.to = v
			default:
			}
		}
		m.body = strings.TrimRight(body, "\n")
		out = append(out, m)
	}
	return out
}

func (s *session) cmdMail(ctx context.Context, args []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		s.cmdSendMail(ctx, args)
		return
	}
	s.charge(0.02, 0.07, 3, 12)
	msgs := s.readMailbox(mailboxPath(s.person, s.project))
	switch len(msgs) {
	case 0:
		wprint(s.out, "No mail.\n")
		return
	case 1:
		wprint(s.out, "1 message.\n")
	default:
		wprintf(s.out, "%d messages.\n", len(msgs))
	}
	for i, m := range msgs {
		n := strings.Count(m.body, "\n") + 1
		wprintf(s.out, "\n%d) From: %s  %s (%d line%s)\n%s\n", i+1, m.from, m.date, n, plural(n), m.body)
	}
	wprint(s.out, "\n")
}

func (s *session) cmdReadMail(_ context.Context, args []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !slices.Contains([]string{"-list", "-ls", "-brief", "-bf", "-print", "-pr", "-quit", "-q"}, a) {
			s.badOpt("read_mail", a)
			return
		}
	}
	s.charge(0.04, 0.12, 8, 30)
	msgs := s.readMailbox(mailboxPath(s.person, s.project))
	list := slices.Contains(args, "-list") || slices.Contains(args, "-ls")
	quit := slices.Contains(args, "-quit") || slices.Contains(args, "-q")
	switch len(msgs) {
	case 0:
		wprint(s.out, "You have no mail.\n")
		return
	case 1:
		wprint(s.out, "You have one message.\n")
	default:
		wprintf(s.out, "You have %d messages.\n", len(msgs))
	}
	if list || s.tty == nil {
		s.mailList(msgs)
	}
	if quit || s.tty == nil {
		return
	}
	cur := 1
	for !s.exited {
		wprintf(s.out, "\nread_mail (%d):  ", cur)
		req, err := s.tty.ReadLine()
		if err != nil {
			return
		}
		f := strings.Fields(req)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "quit", "q":
			return
		case "list", "ls":
			s.mailList(msgs)
		case "print", "pr", "p":
			which := cur
			if len(f) > 1 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					which = n
				} else if f[1] == "all" || f[1] == "a" {
					for i := range msgs {
						s.mailPrint(msgs, i+1)
					}
					continue
				}
			}
			if which < 1 || which > len(msgs) {
				wprintf(s.out, "read_mail (print): Message #%d not found.\n", which)
				continue
			}
			s.mailPrint(msgs, which)
			cur = which
		case "next", "nx":
			if cur >= len(msgs) {
				wprint(s.out, "read_mail (next): No more messages.\n")
				continue
			}
			cur++
			s.mailPrint(msgs, cur)
		case "delete", "dl":
			wprint(s.out, "read_mail (delete): Insufficient access to delete messages from the mailbox.\n")
		case "?", "help", "list_requests", "lr":
			wprint(s.out, "\nSummary of read_mail requests:\n\n"+
				"  list, ls       print a summary of messages\n"+
				"  print, pr      print messages\n"+
				"  next, nx       print the next message\n"+
				"  delete, dl     delete messages\n"+
				"  quit, q        leave read_mail\n")
		default:
			wprintf(s.out, "read_mail: Unknown request \"%s\".  Type \"?\" for a list of requests.\n", f[0])
		}
	}
}

func (s *session) mailList(msgs []mailMessage) {
	wprint(s.out, "\n #  Lines  Date      From                       Subject\n\n")
	for i, m := range msgs {
		date, _, _ := strings.Cut(m.date, " ")
		wprintf(s.out, "%2d  %5d  %-8s  %-25s  %s\n", i+1, strings.Count(m.body, "\n")+1, date, m.from, m.subject)
	}
}

func (s *session) mailPrint(msgs []mailMessage, n int) {
	m := msgs[n-1]
	lines := strings.Count(m.body, "\n") + 1
	wprintf(s.out, "\n #%d (%d line%s in body):\n", n, lines, plural(lines))
	wprintf(s.out, "Date:  %s\nFrom:  %s\nSubject:  %s\nTo:  %s\n\n%s\n ---(%d)---\n", m.date, m.from, m.subject, m.to, m.body, n)
}

// lookupRecipient finds the mailbox of Person.Project or Person.
func lookupRecipient(addr string) (string, bool) {
	person, project, _ := strings.Cut(addr, ".")
	for _, a := range accounts {
		if a.person == person && (project == "" || project == a.project) {
			return mailboxPath(a.person, a.project), true
		}
	}
	if project == "" {
		project = guestProject
	}
	return mailboxPath(person, project), false
}

func (s *session) cmdSendMail(_ context.Context, args []string) {
	var to []string
	subject := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-subject" || a == "-sj":
			if i+1 < len(args) {
				i++
				subject = args[i]
			}
		case strings.HasPrefix(a, "-"):
			s.badOpt("send_mail", a)
			return
		default:
			to = append(to, a)
		}
	}
	if len(to) == 0 {
		s.usage("send_mail", "send_mail {addresses} {-control_args}")
		return
	}
	var boxes []string
	for _, addr := range to {
		box, ok := lookupRecipient(addr)
		if _, err := s.fsys.Stat(box); !ok && err != nil {
			s.comErr("send_mail", errNoEntry, toMultics(box))
			return
		}
		boxes = append(boxes, box)
	}
	var body []string
	if s.tty != nil {
		if subject == "" {
			wprint(s.out, "Subject: ")
			line, err := s.tty.ReadLine()
			if err != nil {
				return
			}
			subject = line
		}
		wprint(s.out, "Message:\n")
		for {
			line, err := s.tty.ReadLine()
			if err != nil || line == "." {
				break
			}
			body = append(body, line)
		}
	}
	s.charge(0.05, 0.15, 6, 20)
	msg := fmt.Sprintf("\x1eFrom: %s.%s\nDate: %s\nSubject: %s\nTo: %s\n\n%s\n",
		s.person, s.project, s.env.dateTime(time.Now()), subject, strings.Join(to, ", "), strings.Join(body, "\n"))
	for i, box := range boxes {
		_ = s.fsys.WriteFile(box, []byte(msg), 0o600, true) //nolint:errcheck // delivery is best effort
		wprintf(s.out, "Mail delivered to %s.\n", to[i])
	}
}

func (s *session) cmdSendMessage(_ context.Context, args []string) {
	if len(args) == 0 {
		s.usage("send_message", "send_message {-control_args} {destination} {message}")
		return
	}
	dest := args[0]
	if strings.HasPrefix(dest, "-") {
		s.badOpt("send_message", dest)
		return
	}
	box, known := lookupRecipient(dest)
	if _, err := s.fsys.Stat(box); !known && err != nil {
		s.comErr("send_message", errNoEntry, toMultics(box))
		return
	}
	s.charge(0.01, 0.04, 1, 5)
	if len(args) > 1 {
		return
	}
	if s.tty == nil {
		return
	}
	wprintf(s.out, "Input to %s:\n", dest)
	for {
		line, err := s.tty.ReadLine()
		if err != nil || line == "." {
			return
		}
	}
}

func (s *session) cmdAcceptMessages(_ context.Context, args []string) {
	for _, a := range args {
		if !slices.Contains([]string{"-brief", "-bf", "-print", "-pr", "-short", "-sh", "-long", "-lg", "-hold", "-hd"}, a) {
			s.badOpt("accept_messages", a)
			return
		}
	}
	s.charge(0.003, 0.01, 0, 2)
}

func (s *session) cmdPrintMessages(_ context.Context, _ []string) {
	s.charge(0.003, 0.01, 0, 2)
	wprintf(s.out, "You have no messages in %s.\n", toMultics(mailboxPath(s.person, s.project)))
}

// cmdQedx is a minimal qedx: append mode, print, read, write and quit.
func (s *session) cmdQedx(_ context.Context, args []string) {
	if s.tty == nil {
		return
	}
	var buf []string
	if len(args) > 0 {
		if mx, ok := s.resolve("qedx", args[0]); ok {
			if data, err := s.fsys.ReadFile(toVFS(mx)); err == nil {
				buf = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
			}
		}
	}
	for {
		req, err := s.tty.ReadLine()
		if err != nil {
			return
		}
		req = strings.TrimSpace(req)
		switch {
		case req == "q" || req == "Q":
			return
		case req == "a":
			for {
				line, err := s.tty.ReadLine()
				if err != nil {
					return
				}
				if before, ok := strings.CutSuffix(line, `\f`); ok {
					if before != "" {
						buf = append(buf, before)
					}
					break
				}
				buf = append(buf, line)
			}
		case req == "1,$p" || req == "p" || req == ",p":
			for _, l := range buf {
				wprintf(s.out, "%s\n", l)
			}
		case strings.HasPrefix(req, "r "):
			mx, ok := s.resolve("qedx", strings.TrimSpace(req[2:]))
			if !ok {
				continue
			}
			data, err := s.fsys.ReadFile(toVFS(mx))
			if err != nil {
				wprintf(s.out, "qedx: %s %s\n", statusReason(s.fsys, mx, err), mx)
				continue
			}
			buf = append(buf, strings.Split(strings.TrimRight(string(data), "\n"), "\n")...)
		case strings.HasPrefix(req, "w "):
			mx, ok := s.resolve("qedx", strings.TrimSpace(req[2:]))
			if !ok {
				continue
			}
			text := strings.Join(buf, "\n") + "\n"
			if err := s.fsys.WriteFile(toVFS(mx), []byte(text), 0o600, false); err != nil {
				wprintf(s.out, "qedx: %s %s\n", statusReason(s.fsys, mx, err), mx)
			}
		default:
			wprint(s.out, "qedx: Syntax error in request.\n")
		}
	}
}

func (s *session) cmdEmacs(_ context.Context, _ []string) {
	s.charge(0.4, 0.9, 40, 120)
	s.comErr("emacs", "", "Your terminal type, \"ASCII\", is not supported by Emacs.  Use \"set_tty -ttp\" to set your terminal type.")
}

func (s *session) cmdPL1(_ context.Context, args []string) {
	var src string
	for _, a := range args {
		switch {
		case slices.Contains([]string{"-list", "-ls", "-map", "-table", "-tb", "-optimize", "-ot", "-check", "-ck"}, a):
		case strings.HasPrefix(a, "-"):
			s.comErr("pl1", errBadOpt, a)
			return
		case src == "":
			src = a
		default:
		}
	}
	if src == "" {
		s.usage("pl1", "pl1 path {-control_args}")
		return
	}
	wprint(s.out, "PL/1 33f\n")
	p := src
	if !strings.HasSuffix(p, ".pl1") {
		p += ".pl1"
	}
	mx, msg := absolutePath(s.wdir, p)
	if msg != "" {
		s.comErr("pl1", msg, src)
		return
	}
	data, err := s.fsys.ReadFile(toVFS(mx))
	if err != nil {
		s.comErr("pl1", statusReason(s.fsys, mx, err), src)
		return
	}
	if len(data) == 0 {
		s.comErr("pl1", errZeroLength, src)
		return
	}
	s.charge(1.2, 4.5, 180, 600)
	dir, entry := splitPath(mx)
	obj := toVFS(joinPath(dir, strings.TrimSuffix(entry, ".pl1")))
	size := int64(len(data))*3 + 2048
	_ = s.fsys.WriteFile(obj, make([]byte, size), 0o755, false) //nolint:errcheck // object segment
	_ = s.fsys.SetOrigin(obj, "pl1")                            //nolint:errcheck // runnable program
}

func (s *session) cmdIOCall(_ context.Context, args []string) {
	if len(args) < 2 {
		s.usage("io_call", "io_call opname {switchname} {args}")
		return
	}
	s.charge(0.005, 0.02, 0, 3)
	op, sw := args[0], args[1]
	switch op {
	case "attach", "detach", "open", "close", "detach_iocb", "destroy_iocb", "modes", "position":
	case "put_chars", "write_record":
		if sw == "user_output" || sw == "error_output" {
			wprintf(s.out, "%s\n", strings.Join(args[2:], " "))
		} else {
			s.comErr("io_call", "", "The I/O switch is not attached. "+sw)
		}
	case "control":
		s.comErr("io_call", "Undefined order request.", sw)
	case "print_iocb", "pi":
		wprintf(s.out, "%s: attached by ...\n", sw)
	default:
		s.comErr("io_call", errBadOp, op)
	}
}

// cmdIOA calls ioa_ from command level, formatting ^a, ^d, ^/ and ^-.
func (s *session) cmdIOA(_ context.Context, args []string) {
	if len(args) == 0 {
		wprint(s.out, "\n")
		return
	}
	ctl, rest := args[0], args[1:]
	var b strings.Builder
	for i := 0; i < len(ctl); i++ {
		if ctl[i] != '^' || i+1 >= len(ctl) {
			b.WriteByte(ctl[i])
			continue
		}
		i++
		switch ctl[i] {
		case 'a', 'd', 'i', 'f', 'o':
			if len(rest) > 0 {
				b.WriteString(rest[0])
				rest = rest[1:]
			}
		case '/':
			b.WriteByte('\n')
		case '-':
			b.WriteByte('\t')
		case 'x':
			b.WriteByte(' ')
		case '^':
			b.WriteByte('^')
		default:
			b.WriteByte('^')
			b.WriteByte(ctl[i])
		}
	}
	wprintf(s.out, "%s\n", tabExpand(b.String()))
}

func (s *session) cmdSetTTY(_ context.Context, args []string) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-print", "-pr":
			wprint(s.out, "Type: ASCII\nModes: ^8bit,^ctl_char,^edited,erkl,esc,^hndlquit,ll79,pl23,^polite,red,^tabs,^vertsp\n")
		case "-terminal_type", "-ttp", "-modes", "-md":
			i++
		case "-reset", "-rs", "-brief", "-bf":
		default:
			s.badOpt("set_tty", args[i])
			return
		}
	}
	s.charge(0.003, 0.01, 0, 2)
}

func (s *session) cmdForum(_ context.Context, args []string) {
	if len(args) == 0 {
		s.usage("forum", "forum {meeting_name} {-control_args}")
		return
	}
	name := strings.TrimSuffix(args[0], ".forum")
	vp := "/site/forum_dir/" + encodeName(name) + ".forum"
	if _, err := s.fsys.Stat(vp); err != nil {
		s.comErr("forum", "", "The meeting \""+name+"\" was not found in the forum search list.")
		return
	}
	s.charge(0.1, 0.3, 10, 40)
	entries, _ := s.fsys.ReadDir(vp) //nolint:errcheck // an unreadable meeting has no transactions
	n := 0
	for _, e := range entries {
		if v, ok := strings.CutPrefix(e, "trans."); ok {
			if k, err := strconv.Atoi(v); err == nil {
				n = max(n, k)
			}
		}
	}
	wprintf(s.out, "%s meeting (%s): %d transactions, no new transactions.\n", name, toMultics(path.Dir(vp)), n)
}
