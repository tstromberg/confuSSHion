package web

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"k8s.io/klog/v2"
)

// Thumbnail limits: enough to recognize a bot at a glance, small enough that
// a gallery of twelve stays light. thumbLines must match the thumbnail screen
// height in static/style.css (.term-screen: 7 rows of 18px).
const (
	thumbCommands    = 6
	thumbLines       = 7
	thumbOutputLines = 2
)

// osTermFamilies groups each skin by the window manager or terminal emulator
// whose decorations it borrows; static/style.css draws one chrome per family
// and colors it per skin.
var osTermFamilies = map[string]string{
	"solaris": "cde", "aix": "cde", "hpux": "cde", "unixware": "cde", "openbsd": "cde", "ultrix": "cde",
	"irix":    "sgi",
	"freebsd": "twm", "netbsd": "twm",
	"dragonflybsd": "xterm", "hurd": "xterm",
	"inferno": "inferno",
	"plan9":   "rio",
	"vms":     "crt", "unicos": "crt", "zos": "crt", "os400": "crt", "multics": "crt",
	"haiku": "tab", "beos": "tab",
	"windows": "wt",
	"winxp":   "win32",
	"winnt":   "win32",
	"win9x":   "win32",
	"os2":     "os2",
	"openwrt": "putty", "hisilicon": "putty",
	"netlink":  "wt",
	"astra":    "fly",
	"nextstep": "next",
	"rhapsody": "platinum",
	"macos":    "mac",
	"gentoo":   "i3",
	"opensuse": "kde",
}

// termLine is one rendered row of a terminal window.
type termLine struct {
	Kind   string // cmd, out, err, sep, note
	Prompt string
	Text   string
	Title  string
}

// termView is everything the "term" template needs to draw one window.
type termView struct {
	Skin      string
	Family    string
	Title     string
	Label     string
	Menu      string
	MenuRight string
	Foot      string
	Prompt    string
	Lines     []termLine
	Full      bool
	Cursor    bool
}

// sessionCard pairs a session with its thumbnail window for gallery grids.
type sessionCard struct {
	*store.Session

	Term    termView
	Dropped int // distinct files the session wrote
}

// botCard pairs a bot personality with its representative terminal thumbnail
// for gallery grids on /bots.
type botCard struct {
	*store.Personality

	Term termView
}

func osTermFamily(skin string) string {
	if f, ok := osTermFamilies[skin]; ok {
		return f
	}
	return "gnome"
}

// shortPrompt reduces a full prompt to its sigil so thumbnails spend their
// width on the command rather than on user@host.
func shortPrompt(p string) string {
	switch {
	case strings.HasPrefix(p, "PS "):
		return "PS> "
	case strings.HasPrefix(p, `C:\`):
		return `C:\>`
	}
	t := strings.TrimRight(p, " ")
	if t == "" {
		return p
	}
	switch t[len(t)-1] {
	case '$', '#', '>', '%':
		return t[len(t)-1:] + " "
	default:
		return p
	}
}

// newTerm returns an empty window dressed for the honeypot's OS.
func newTerm(env, osName, user, host string, full bool) termView {
	meta := osTermMetaFor(env, osName)
	skin := osTermTheme(env, osName)
	tv := termView{
		Skin:   skin,
		Family: osTermFamily(skin),
		Title:  osTermTitle(env, osName, user, host),
		Label:  meta.label,
		Prompt: osPromptFor(env, osName, user, host),
		Full:   full,
	}
	if tv.Family == "crt" {
		tv.Foot = meta.menuLeft
	} else {
		tv.Menu, tv.MenuRight = meta.menuLeft, meta.menuRight
	}
	if !full {
		tv.Prompt = shortPrompt(tv.Prompt)
	}
	return tv
}

func outputLines(s string) []string {
	s = strings.TrimRight(sanitizeTerminal(s), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// transcriptConnectionLabels labels transitions in the complete chronology so
// that a login keeps its number even when other connections interleave.
func transcriptConnectionLabels(sess *store.Session) []string {
	numbers := make(map[string]int, len(sess.Logins))
	newConnection := "reconnect"
	unit := "connection"
	proto := store.SessionProto(sess.AuthMethod)
	switch proto {
	case "http", "https", "docker":
		unit, newConnection = "request", "request"
	case "redis", "telnet":
		newConnection = "connection"
	}
	var latestEnd time.Time
	for _, login := range sess.Logins {
		if login.SID != "" && numbers[login.SID] == 0 {
			numbers[login.SID] = len(numbers) + 1
		}
		if !login.StartTime.IsZero() && login.StartTime.Before(latestEnd) {
			newConnection = unit
		}
		if login.EndTime.After(latestEnd) {
			latestEnd = login.EndTime
		}
	}
	labels := make([]string, len(sess.Events))
	seen := make(map[string]bool, len(numbers))
	var previous string
	for i, e := range sess.Events {
		sid := e.LoginSID
		if sid == "" || sid == previous || (proto == "redis" && e.Kind == "exec") {
			continue
		}
		if numbers[sid] == 0 {
			numbers[sid] = len(numbers) + 1
		}
		if seen[sid] {
			labels[i] = fmt.Sprintf("%s #%d continued", unit, numbers[sid])
		} else if previous != "" || (newConnection == unit && len(sess.Logins) > 1) {
			labels[i] = fmt.Sprintf("%s #%d", newConnection, numbers[sid])
		}
		seen[sid], previous = true, sid
	}
	return labels
}

// transcriptTerm renders a block of the session at its original positions.
func transcriptTerm(sess *store.Session, events []ingest.Event, labels []string) *termView {
	tv := newTerm(sess.Env, sess.OS, sess.User, sess.Hostname, true)
	isRedis := store.SessionProto(sess.AuthMethod) == "redis"
	hasXfer := slices.ContainsFunc(events, func(e ingest.Event) bool { return e.Kind == "xfer" })
	for i := range events {
		ev := &events[i]
		if isRedis && ev.Kind == "exec" {
			continue
		}
		if labels != nil && labels[i] != "" {
			ts := ev.TS.UTC().Format("15:04:05 UTC")
			tv.Lines = append(tv.Lines, termLine{
				Kind:  "sep",
				Text:  fmt.Sprintf("── %s · %s ──", labels[i], ts),
				Title: fmt.Sprintf("%s, %s", labels[i], ts),
			})
		}
		if ev.Kind == "xfer" {
			if note := formatXferNote(ev.Output); note != "" {
				tv.Lines = append(tv.Lines, termLine{
					Kind:  "note",
					Text:  "[" + note + "]",
					Title: ev.TS.UTC().Format("15:04:05 UTC"),
				})
			}
			continue
		}
		if sqlLines, ok := formatSQLTermLines(sess, ev, true); ok {
			tv.Lines = append(tv.Lines, sqlLines...)
			continue
		}
		if lines, ok := formatRedisTermLines(ev, true); ok {
			tv.Lines = append(tv.Lines, lines...)
			continue
		}
		if ev.Kind != "login" && ev.Input != "" {
			tv.Lines = append(tv.Lines, termLine{
				Kind:   "cmd",
				Prompt: tv.Prompt,
				Text:   sanitizeTerminal(ev.Input),
				Title:  ev.TS.UTC().Format("15:04:05 UTC"),
			})
		}
		kind := "out"
		if ev.ExitCode != 0 {
			kind = "err"
		}
		for _, l := range outputLines(ev.Output) {
			tv.Lines = append(tv.Lines, termLine{Kind: kind, Text: l})
		}
		if ev.ExitCode != 0 {
			tv.Lines = append(tv.Lines, termLine{Kind: "err", Text: fmt.Sprintf("[exit %d]", ev.ExitCode)})
		}
		if !hasXfer && (ev.Kind == "scp" || ev.Kind == "sftp") && (sess.RXBytes > 0 || sess.TXBytes > 0) {
			tv.Lines = append(tv.Lines, termLine{
				Kind:  "note",
				Text:  fmt.Sprintf("[%s — %s]", ev.Kind, formatXferCount(sess.RXBytes, sess.TXBytes)),
				Title: ev.TS.UTC().Format("15:04:05 UTC"),
			})
		}
	}
	if len(tv.Lines) == 0 {
		tv.Lines = []termLine{{Kind: "note", Text: "<logged in, stared into the abyss, left>"}}
		if isRedis {
			tv.Lines[0].Text = "[No Redis exchanges recorded]"
		}
	}
	return &tv
}

// thumbTerm renders the latest commands of a session in execution order. Runs of the same
// command collapse into one line plus a count, so a bot that retried 600
// times still shows what it tried.
func thumbTerm(sess *store.Session, events []ingest.Event) termView {
	tv := newTerm(sess.Env, sess.OS, sess.User, sess.Hostname, false)
	isRedis := store.SessionProto(sess.AuthMethod) == "redis"
	repeats := 0
	flush := func() {
		if repeats > 0 {
			tv.Lines = append(tv.Lines, termLine{Kind: "note", Text: fmt.Sprintf("… and %d more times", repeats)})
			repeats = 0
		}
	}
	prev := ""
	for i := range events {
		ev := &events[i]
		if isRedis && ev.Kind == "exec" {
			continue
		}
		if lines, ok := formatRedisTermLines(ev, false); ok {
			flush()
			prev = ""
			tv.Lines = append(tv.Lines, lines...)
			continue
		}
		if ev.Kind == "sql" {
			entries := parseSQLTranscript(ev)
			primary, _ := psqlPrompt(false)
			for _, e := range entries {
				stmt := sanitizeOneLine(strings.Join(e.stmtLines, " "), 0)
				if stmt == "" {
					continue
				}
				if stmt == prev {
					repeats++
					continue
				}
				flush()
				prev = stmt
				tv.Lines = append(tv.Lines, termLine{Kind: "cmd", Prompt: primary, Text: stmt})
				for _, out := range e.outcomeLines[:min(len(e.outcomeLines), thumbOutputLines)] {
					kind := "out"
					if e.isErr {
						kind = "err"
					}
					tv.Lines = append(tv.Lines, termLine{Kind: kind, Text: out})
				}
			}
			continue
		}
		prompt := tv.Prompt
		in := sanitizeOneLine(ev.Input, 0)
		req, isRequest := summarizeHTTPEndpoint(sess, ev)
		if isRequest {
			prompt = "HTTP "
			in = req.Method + " " + req.Path
			if req.CVE != "" {
				in += " · " + req.CVE
			}
		}
		if in == "" {
			continue
		}
		if in == prev {
			repeats++
			continue
		}
		flush()
		prev = in
		tv.Lines = append(tv.Lines, termLine{Kind: "cmd", Prompt: prompt, Text: in})
		if isRequest {
			continue
		}
		kind := "out"
		if ev.ExitCode != 0 {
			kind = "err"
		}
		out := outputLines(ev.Output)
		for _, l := range out[:min(len(out), thumbOutputLines)] {
			tv.Lines = append(tv.Lines, termLine{Kind: kind, Text: l})
		}
	}
	flush()
	// Keep complete command/output groups from the end, so output from an
	// older command cannot push the most recent command out of the thumbnail.
	start, commands := len(tv.Lines), 0
	for i, line := range slices.Backward(tv.Lines) {
		if line.Kind != "cmd" {
			continue
		}
		if commands >= thumbCommands || len(tv.Lines)-i > thumbLines {
			break
		}
		start = i
		commands++
	}
	if isRedis && commands == 0 {
		start = max(0, len(tv.Lines)-thumbLines)
	}
	tv.Lines = tv.Lines[start:]
	if len(events) == 0 {
		tv.Cursor = true
	}
	return tv
}

// bannerTerm renders an idle window showing a honeypot's login banner and a
// waiting prompt.
func bannerTerm(env, osName, host, banner string) termView {
	user := "root"
	switch osTermTheme(env, osName) {
	case "windows", "winxp", "winnt":
		user = "Administrator"
	case "win9x":
		user = "user"
	default:
	}
	tv := newTerm(env, osName, user, host, false)
	// Like a real screen, keep the bottom of a long banner above the prompt.
	lines := outputLines(banner)
	for _, l := range lines[max(0, len(lines)-(thumbLines-1)):] {
		tv.Lines = append(tv.Lines, termLine{Kind: "out", Text: l})
	}
	tv.Cursor = true
	return tv
}

// cards loads thumbnail previews for sessions in one query. A failed lookup
// degrades to empty windows rather than failing the page.
func (s *Server) cards(ctx context.Context, sessions []*store.Session) []sessionCard {
	ids := make([]string, 0, len(sessions))
	for _, sess := range sessions {
		ids = append(ids, sess.ID)
	}
	previews, err := s.store.SessionPreviews(ctx, ids, thumbCommands*4)
	if err != nil {
		klog.Warningf("session previews for %d sessions: %v", len(ids), err)
	}
	dropped, err := s.store.DroppedFileCounts(ctx, ids)
	if err != nil {
		klog.Warningf("dropped file counts for %d sessions: %v", len(ids), err)
	}
	out := make([]sessionCard, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, sessionCard{Session: sess, Term: thumbTerm(sess, previews[sess.ID]), Dropped: dropped[sess.ID]})
	}
	return out
}

// botCards builds terminal window gallery tiles for a page of bot species by
// loading one representative session and its preview commands in two batches.
func (s *Server) botCards(ctx context.Context, bots []*store.Personality, proto string, botsOnly bool) []botCard {
	repSessions, err := s.store.LoadPersonalitySessions(ctx, bots, proto, botsOnly)
	if err != nil {
		klog.Warningf("load representative sessions for %d bots: %v", len(bots), err)
	}
	ids := make([]string, 0, len(repSessions))
	for _, bot := range bots {
		if sess := repSessions[bot.Hash]; sess != nil {
			ids = append(ids, sess.ID)
		}
	}
	previews, err := s.store.SessionPreviews(ctx, ids, thumbCommands*4)
	if err != nil {
		klog.Warningf("bot session previews for %d sessions: %v", len(ids), err)
	}
	out := make([]botCard, 0, len(bots))
	for _, bot := range bots {
		var tv termView
		if sess := repSessions[bot.Hash]; sess != nil {
			tv = thumbTerm(sess, previews[sess.ID])
		} else {
			tv = fallbackBotTerm(bot)
		}
		out = append(out, botCard{Personality: bot, Term: tv})
	}
	return out
}

func fallbackBotTerm(bot *store.Personality) termView {
	tv := newTerm("", "", "root", "honeypot", false)
	for _, cmd := range bot.DistinctiveCommands {
		if len(tv.Lines) >= thumbLines {
			break
		}
		if line := sanitizeOneLine(cmd, 0); line != "" {
			tv.Lines = append(tv.Lines, termLine{Kind: "cmd", Prompt: tv.Prompt, Text: line})
		}
	}
	if len(tv.Lines) == 0 {
		tv.Cursor = true
	}
	return tv
}

// ago renders a compact age such as "38s", "7m", "2h" or "3d".
func ago(t, now time.Time) string {
	d := max(now.Sub(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// agoClass buckets an age for styling: under an hour, under a day, older.
func agoClass(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Hour:
		return "age-new"
	case d < 24*time.Hour:
		return "age-hours"
	default:
		return "age-days"
	}
}

// dignityParts splits an LLM dignity line like "3/10 — mildly embarrassing"
// into its score and its gag. Lines without a score return the whole line as
// the gag.
func dignityParts(s string) (score, quip string) {
	s = strings.TrimSpace(s)
	for _, sep := range []string{" — ", " – ", " - ", "—", ":"} {
		if head, tail, ok := strings.Cut(s, sep); ok && strings.Contains(head, "/10") {
			return strings.TrimSpace(head), strings.TrimSpace(tail)
		}
	}
	if strings.HasSuffix(s, "/10") {
		return s, ""
	}
	return "", s
}
