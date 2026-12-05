package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type basePage struct {
	SiteTitle   string
	Title       string
	Nav         string
	SearchQuery string
	OGTitle     string
	OGDesc      string
	OGImage     string
	OGURL       string
}

func (s *Server) base(title, nav, query string) basePage {
	return basePage{
		SiteTitle:   s.siteTitle,
		Title:       title,
		Nav:         nav,
		SearchQuery: query,
	}
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderNotFound(w, r)
		return
	}
	if wantsPlainText(r) {
		s.handleStatsText(w, r)
		return
	}

	view := r.URL.Query().Get("view")
	if view == "" {
		view = "interesting"
	}
	proto := store.NormalizeProto(r.URL.Query().Get("proto"))
	filter := &store.SessionFilter{Proto: proto, Limit: 50}
	switch view {
	case "all":
	case "unique":
		filter.UniqueSpecies = true
		filter.InterestingOnly = true
		filter.Sort = "score"
	case "funny":
		filter.InterestingOnly = true
		filter.Sort = "funny"
	case "longest":
		filter.InterestingOnly = true
		filter.Sort = "duration"
	default:
		view = "interesting"
		filter.InterestingOnly = true
	}

	sessions, err := s.store.ListSessions(r.Context(), filter)
	if err != nil {
		http.Error(w, "error loading sessions", http.StatusInternalServerError)
		return
	}
	stats, _ := s.store.GetStats(r.Context()) //nolint:errcheck // best-effort ticker

	var featured *store.Session
	topFilter := &store.SessionFilter{Proto: proto, InterestingOnly: true, Sort: "funny", Limit: 1}
	if top, topErr := s.store.ListSessions(r.Context(), topFilter); topErr == nil && len(top) > 0 {
		featured = top[0]
	}

	bp := s.base("Bot Blotter", "home", "")
	bp.OGTitle = s.siteTitle + " — Museum of Unsolicited Bad Decisions"
	bp.OGDesc = "Raw SSH honeypot terminal dumps showcasing dumb things bots do on Solaris SPARC, Haiku, RISC-V, OpenBSD, and FreeBSD."

	s.render(w, http.StatusOK, "index.html", struct {
		basePage

		Stats    *store.StatsSummary
		Featured *store.Session
		View     string
		Proto    string
		Sessions []*store.Session
	}{
		basePage: bp,
		Stats:    stats,
		Featured: featured,
		View:     view,
		Proto:    proto,
		Sessions: sessions,
	})
}

func (s *Server) handleSessionRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/s/")
	if rest == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	switch {
	case strings.HasSuffix(rest, "/card.svg"):
		id := strings.TrimSuffix(rest, "/card.svg")
		s.handleSessionCardSVG(w, r, id)
	case strings.HasSuffix(rest, ".txt"):
		id := strings.TrimSuffix(rest, ".txt")
		s.handleSessionText(w, r, id)
	case strings.HasSuffix(rest, ".cast"):
		id := strings.TrimSuffix(rest, ".cast")
		s.handleSessionCast(w, r, id)
	case strings.HasSuffix(rest, ".json"):
		id := strings.TrimSuffix(rest, ".json")
		s.handleSessionJSON(w, r, id)
	default:
		if wantsJSON(r) {
			s.handleSessionJSON(w, r, rest)
			return
		}
		if wantsPlainText(r) {
			s.handleSessionText(w, r, rest)
			return
		}
		s.handleSessionHTML(w, r, rest)
	}
}

type sessionEventView struct {
	ingest.Event

	LoginNum  int
	Reconnect bool
}

type httpHeaderView struct {
	TS    time.Time
	Name  string
	Value string
}

func splitSessionRequests(reqs []ingest.SSHRequest) (headers []httpHeaderView, sshReqs []ingest.SSHRequest) {
	for i := range reqs {
		req := reqs[i]
		if req.Type == "http-header" {
			name, val, _ := strings.Cut(req.Value, ": ")
			headers = append(headers, httpHeaderView{
				TS:    req.TS,
				Name:  name,
				Value: val,
			})
			continue
		}
		sshReqs = append(sshReqs, req)
	}
	return headers, sshReqs
}

func buildSessionEventViews(events []ingest.Event) []sessionEventView {
	out := make([]sessionEventView, 0, len(events))
	var prevSID string
	loginNum := 0
	for i := range events {
		ev := events[i]
		reconn := false
		if ev.LoginSID != "" && ev.LoginSID != prevSID {
			loginNum++
			if prevSID != "" {
				reconn = true
			}
			prevSID = ev.LoginSID
		}
		out = append(out, sessionEventView{
			Event:     ev,
			LoginNum:  loginNum,
			Reconnect: reconn,
		})
	}
	return out
}

func (s *Server) handleSessionHTML(w http.ResponseWriter, r *http.Request, id string) {
	sess, err := s.store.GetSession(r.Context(), id)
	if err != nil {
		s.renderNotFound(w, r)
		return
	}
	if sess.ID != id {
		http.Redirect(w, r, "/s/"+url.PathEscape(sess.ID), http.StatusMovedPermanently)
		return
	}
	rejectedAuth := 0
	for i := range sess.AuthAttempts {
		if !sess.AuthAttempts[i].Accepted {
			rejectedAuth++
		}
	}

	pageTitle := fmt.Sprintf("%s @ %s (%s)", sess.User, sess.Hostname, sess.ID)
	ogTitle := fmt.Sprintf("%q — %s:%s @ %s (%s)",
		sess.PersonalityName, sanitizeOneLine(sess.User, 20), sanitizeOneLine(sess.Password, 20), sess.Hostname, sess.OS)
	if sess.SessionTitle != "" {
		pageTitle = sess.SessionTitle
		ogTitle = sess.SessionTitle
	}
	bp := s.base(pageTitle, "home", "")
	bp.OGTitle = ogTitle
	bp.OGDesc = sanitizeOneLine(sess.PersonalityRoast, 200)
	bp.OGImage = s.publicURL + "/s/" + url.PathEscape(sess.ID) + "/card.svg"
	bp.OGURL = s.publicURL + "/s/" + url.PathEscape(sess.ID)

	httpHeaders, sshReqs := splitSessionRequests(sess.SSHRequests)

	var otherSightings []*store.Session
	if sess.PersonalityHash != "" {
		sibFilter := &store.SessionFilter{PersonalityHash: sess.PersonalityHash, Limit: 13}
		if siblings, sibErr := s.store.ListSessions(r.Context(), sibFilter); sibErr == nil {
			for _, sib := range siblings {
				if sib.ID == sess.ID {
					continue
				}
				otherSightings = append(otherSightings, sib)
				if len(otherSightings) >= 12 {
					break
				}
			}
		}
	}

	type sessionPage struct {
		basePage

		Session        *store.Session
		Events         []sessionEventView
		HTTPHeaders    []httpHeaderView
		SSHRequests    []ingest.SSHRequest
		OtherSightings []*store.Session
		RejectedAuth   int
	}
	s.render(w, http.StatusOK, "session.html", sessionPage{
		basePage:       bp,
		Session:        sess,
		Events:         buildSessionEventViews(sess.Events),
		HTTPHeaders:    httpHeaders,
		SSHRequests:    sshReqs,
		OtherSightings: otherSightings,
		RejectedAuth:   rejectedAuth,
	})
}

func (s *Server) handleSessionText(w http.ResponseWriter, r *http.Request, id string) {
	sess, err := s.store.GetSession(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(formatRawDump(sess))) //nolint:errcheck // best-effort response write
}

func (s *Server) handleSessionCast(w http.ResponseWriter, r *http.Request, id string) {
	sess, err := s.store.GetSession(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-asciicast; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s.cast"`, sess.ID))

	type castHeader struct {
		Title     string `json:"title"`
		Timestamp int64  `json:"timestamp"`
		Version   int    `json:"version"`
		Width     int    `json:"width"`
		Height    int    `json:"height"`
	}
	header, marshalErr := json.Marshal(castHeader{
		Version:   2,
		Width:     100,
		Height:    32,
		Timestamp: sess.StartTime.Unix(),
		Title:     fmt.Sprintf("%s — %s@%s (%s)", sess.PersonalityName, sess.User, sess.Hostname, sess.OS),
	})
	if marshalErr != nil {
		return
	}
	_, _ = w.Write(header)       //nolint:errcheck // best-effort
	_, _ = w.Write([]byte("\n")) //nolint:errcheck // best-effort

	banner := fmt.Sprintf("# %s (%s) | %s:%s -> %s (%s/%s) | %s\r\n",
		sess.PersonalityName, sess.PersonalityHash,
		sanitizeOneLine(sess.User, 32), sanitizeOneLine(sess.Password, 32),
		sess.Hostname, sess.OS, sess.Arch, sess.RemoteIP)
	writeCastFrame(w, 0.0, banner)

	prompt := osPromptFor(sess.Env, sess.OS, sess.User, sess.Hostname)
	var lastSec float64
	for i := range sess.Events {
		ev := sess.Events[i]
		sec := max(ev.TS.Sub(sess.StartTime).Seconds(), lastSec+0.05)
		lastSec = sec
		if ev.Kind == "login" {
			writeCastFrame(w, sec, strings.ReplaceAll(sanitizeTerminal(ev.Output), "\n", "\r\n"))
			continue
		}
		if ev.Input != "" {
			writeCastFrame(w, sec, prompt+sanitizeTerminal(ev.Input)+"\r\n")
		}
		if ev.Output != "" {
			out := strings.ReplaceAll(sanitizeTerminal(ev.Output), "\n", "\r\n")
			if !strings.HasSuffix(out, "\r\n") {
				out += "\r\n"
			}
			writeCastFrame(w, sec+0.08, out)
		}
	}
}

func writeCastFrame(w http.ResponseWriter, sec float64, text string) {
	line, err := json.Marshal([]any{sec, "o", text})
	if err != nil {
		return
	}
	_, _ = w.Write(line)         //nolint:errcheck // best-effort
	_, _ = w.Write([]byte("\n")) //nolint:errcheck // best-effort
}

func (s *Server) handleSessionCardSVG(w http.ResponseWriter, r *http.Request, id string) {
	sess, err := s.store.GetSession(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	firstCmd := "<no commands sent>"
	for i := range sess.Events {
		if sess.Events[i].Kind != "login" && strings.TrimSpace(sess.Events[i].Input) != "" {
			firstCmd = sanitizeOneLine(sess.Events[i].Input, 76)
			break
		}
	}
	pal := osTermMetaFor(sess.Env, sess.OS).card
	svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="900" height="420" viewBox="0 0 900 420">
  <rect width="900" height="420" fill="%s"/>
  <rect x="18" y="18" width="864" height="384" rx="6" fill="%s" stroke="%s" stroke-width="2"/>
  <text x="42" y="60" fill="%s" font-family="monospace" font-size="18" font-weight="bold">ATOMDRIFT BOT BLOTTER :: INCIDENT #%s</text>
  <text x="42" y="108" fill="%s" font-family="monospace" font-size="28" font-weight="bold">%s</text>
  <text x="42" y="138" fill="%s" font-family="monospace" font-size="16" font-style="italic">%s  |  %s</text>
  <line x1="42" y1="158" x2="858" y2="158" stroke="%s" stroke-width="1"/>
  <text x="42" y="192" fill="%s" font-family="monospace" font-size="16">SUSPECT : %s  (%s:%s)</text>
  <text x="42" y="222" fill="%s" font-family="monospace" font-size="16">VICTIM  : %s  [%s / %s]</text>
  <text x="42" y="252" fill="%s" font-family="monospace" font-size="16">DAMAGE  : %d cmd(s), %d error(s), score %d</text>
  <rect x="42" y="276" width="816" height="54" rx="4" fill="%s" stroke="%s"/>
  <text x="58" y="309" fill="%s" font-family="monospace" font-size="16">%s%s</text>
  <text x="42" y="368" fill="%s" font-family="monospace" font-size="15">%s</text>
</svg>`,
		pal.bg, pal.panel, pal.border,
		pal.accent, html.EscapeString(sess.ID),
		pal.fg, html.EscapeString(sanitizeOneLine(sess.PersonalityName, 44)),
		pal.muted, html.EscapeString(sanitizeOneLine(sess.PersonalityLatin, 36)),
		html.EscapeString(sanitizeOneLine(sess.PersonalityDignity, 42)),
		pal.border,
		pal.muted, html.EscapeString(sess.RemoteIP),
		html.EscapeString(sanitizeOneLine(sess.User, 20)),
		html.EscapeString(sanitizeOneLine(sess.Password, 20)),
		pal.muted, html.EscapeString(sess.Hostname),
		html.EscapeString(sess.OS),
		html.EscapeString(sess.Arch),
		pal.muted, sess.CommandCount, sess.ErrorCount, sess.ComedyScore,
		pal.cmdBG, pal.border,
		pal.cmd, html.EscapeString(osPromptFor(sess.Env, sess.OS, sess.User, sess.Hostname)), html.EscapeString(firstCmd),
		pal.roast, html.EscapeString(sanitizeOneLine(sess.PersonalityRoast, 92)),
	)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write([]byte(svg)) //nolint:errcheck,gosec // every interpolated field is HTML/XML escaped
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))  //nolint:errcheck // defaults to 0
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to 50
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 50
	}
	filter := store.SessionFilter{
		Proto:           store.NormalizeProto(q.Get("proto")),
		IP:              strings.TrimSpace(q.Get("ip")),
		User:            q.Get("user"),
		Password:        q.Get("password"),
		Cred:            q.Get("cred"),
		Hostname:        strings.TrimSpace(q.Get("host")),
		OS:              strings.TrimSpace(q.Get("os")),
		Client:          strings.TrimSpace(q.Get("client")),
		Badge:           strings.TrimSpace(q.Get("badge")),
		PersonalityHash: strings.TrimSpace(q.Get("bot")),
		Query:           strings.TrimSpace(q.Get("q")),
		Sort:            strings.TrimSpace(q.Get("sort")),
		InterestingOnly: q.Get("interesting") == "1",
		Limit:           pageSize + 1, // fetch 1 extra row to know accurately if a next page exists
		Offset:          max(offset, 0),
	}

	sessions, err := s.store.ListSessions(r.Context(), &filter)
	if err != nil {
		http.Error(w, "error querying sessions", http.StatusInternalServerError)
		return
	}

	hasMore := len(sessions) > pageSize
	if hasMore {
		sessions = sessions[:pageSize]
	}

	var prevURL, nextURL string
	if filter.Offset > 0 {
		prevQ := cloneQueryWithOffset(q, max(filter.Offset-pageSize, 0))
		prevURL = "/sessions?" + prevQ.Encode()
	}
	if hasMore {
		nextQ := cloneQueryWithOffset(q, filter.Offset+pageSize)
		nextURL = "/sessions?" + nextQ.Encode()
	}

	type sessionsPage struct {
		basePage

		Sessions []*store.Session
		PrevURL  string
		NextURL  string
		Filter   store.SessionFilter
		PageNum  int
	}
	s.render(w, http.StatusOK, "sessions.html", sessionsPage{
		basePage: s.base("Browse Sessions", "sessions", filter.Query),
		Filter:   filter,
		Sessions: sessions,
		PrevURL:  prevURL,
		NextURL:  nextURL,
		PageNum:  (filter.Offset / pageSize) + 1,
	})
}

func cloneQueryWithOffset(orig url.Values, offset int) url.Values {
	cp := make(url.Values, len(orig)+1)
	for k, vals := range orig {
		cp[k] = append([]string(nil), vals...)
	}
	if offset <= 0 {
		cp.Del("offset")
	} else {
		cp.Set("offset", strconv.Itoa(offset))
	}
	return cp
}

func (s *Server) handleBots(w http.ResponseWriter, r *http.Request) {
	sortBy := r.URL.Query().Get("sort")
	if sortBy == "" {
		sortBy = "sightings"
	}
	bots, err := s.store.ListPersonalities(r.Context(), sortBy, 100)
	if err != nil {
		http.Error(w, "error loading field guide", http.StatusInternalServerError)
		return
	}
	s.render(w, http.StatusOK, "bots.html", struct {
		basePage

		Sort string
		Bots []*store.Personality
	}{
		basePage: s.base("Field Guide to Internet Pestilence", "bots", ""),
		Sort:     sortBy,
		Bots:     bots,
	})
}

func (s *Server) handleBotDetail(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimPrefix(r.URL.Path, "/bot/")
	if hash == "" {
		http.Redirect(w, r, "/bots", http.StatusSeeOther)
		return
	}
	bot, err := s.store.GetPersonality(r.Context(), hash)
	if err != nil {
		s.renderNotFound(w, r)
		return
	}
	sessions, _ := s.store.ListSessions(r.Context(), &store.SessionFilter{PersonalityHash: hash, Limit: 40}) //nolint:errcheck // best-effort
	s.render(w, http.StatusOK, "bot.html", struct {
		basePage

		Bot      *store.Personality
		Sessions []*store.Session
	}{
		basePage: s.base(bot.Name, "bots", ""),
		Bot:      bot,
		Sessions: sessions,
	})
}

func (s *Server) handleSuspect(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimPrefix(r.URL.Path, "/ip/")
	if ip == "" {
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
		return
	}
	suspect, err := s.store.GetSuspect(r.Context(), ip)
	if err != nil {
		http.Error(w, "error loading suspect", http.StatusInternalServerError)
		return
	}
	sessions, _ := s.store.ListSessions(r.Context(), &store.SessionFilter{IP: ip, Limit: 50}) //nolint:errcheck // best-effort
	s.render(w, http.StatusOK, "suspect.html", struct {
		basePage

		Suspect  *store.SuspectSummary
		Sessions []*store.Session
	}{
		basePage: s.base("Suspect "+ip, "sessions", ""),
		Suspect:  suspect,
		Sessions: sessions,
	})
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	honeypots, err := s.store.ListHoneypots(r.Context())
	if err != nil {
		http.Error(w, "error loading honeypots", http.StatusInternalServerError)
		return
	}
	s.render(w, http.StatusOK, "hosts.html", struct {
		basePage

		Honeypots []store.StatsSummary
	}{
		basePage:  s.base("Honeypots", "hosts", ""),
		Honeypots: honeypots,
	})
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/host/"), "/")
	if rest == "" {
		http.Redirect(w, r, "/hosts", http.StatusSeeOther)
		return
	}
	parts := strings.Split(rest, "/")
	var sensor, host, env string
	switch len(parts) {
	case 1:
		host = parts[0]
	case 2:
		host, env = parts[0], parts[1]
	case 3:
		sensor, host, env = parts[0], parts[1], parts[2]
	default:
		s.renderNotFound(w, r)
		return
	}

	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))  //nolint:errcheck // defaults to 0
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to 50
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 50
	}

	filter := store.SessionFilter{
		Sensor:          sensor,
		Hostname:        host,
		OS:              env,
		InterestingOnly: q.Get("interesting") == "1",
		Sort:            strings.TrimSpace(q.Get("sort")),
		Limit:           pageSize + 1,
		Offset:          max(offset, 0),
	}
	sessions, err := s.store.ListSessions(r.Context(), &filter)
	if err != nil {
		http.Error(w, "error loading host sessions", http.StatusInternalServerError)
		return
	}
	hasMore := len(sessions) > pageSize
	if hasMore {
		sessions = sessions[:pageSize]
	}

	dossier, err := s.store.GetHoneypotStats(r.Context(), sensor, host, env)
	if err != nil {
		http.Error(w, "error loading honeypot stats", http.StatusInternalServerError)
		return
	}

	basePath := r.URL.Path
	var prevURL, nextURL string
	if filter.Offset > 0 {
		prevURL = basePath + "?" + cloneQueryWithOffset(q, max(filter.Offset-pageSize, 0)).Encode()
	}
	if hasMore {
		nextURL = basePath + "?" + cloneQueryWithOffset(q, filter.Offset+pageSize).Encode()
	}

	title := "Honeypot " + host
	if dossier.OS != "" {
		title += " (" + dossier.OS + ")"
	}
	type hostPage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
		basePage

		Dossier  *store.StatsSummary
		Sessions []*store.Session
		PrevURL  string
		NextURL  string
		PageNum  int
	}
	s.render(w, http.StatusOK, "host.html", hostPage{
		basePage: s.base(title, "hosts", ""),
		Dossier:  dossier,
		Sessions: sessions,
		PrevURL:  prevURL,
		NextURL:  nextURL,
		PageNum:  (filter.Offset / pageSize) + 1,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if wantsPlainText(r) {
		s.handleStatsText(w, r)
		return
	}
	stats, err := s.store.GetStats(r.Context())
	if err != nil {
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	type statsPage struct { //nolint:govet // embeddedstructfieldcheck requires basePage before Stats
		basePage

		Stats *store.StatsSummary
	}
	s.render(w, http.StatusOK, "stats.html", statsPage{
		basePage: s.base("Cute Stats & Hall of Optimism", "stats", ""),
		Stats:    stats,
	})
}

func (s *Server) handleStatsText(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetStats(r.Context())
	if err != nil {
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== %s :: BOT SHAME TELEMETRY ===\n", s.siteTitle)
	fmt.Fprintf(&sb, "Sessions: %d | Auth Attempts: %d | Commands: %d | Errors: %d | Species: %d | Unique IPs: %d | Bot Time Wasted: %ds\n\n",
		stats.TotalSessions, stats.TotalAuthAttempts, stats.TotalCommands, stats.TotalErrors,
		stats.TotalSpecies, stats.UniqueIPs, stats.TotalWastedSec)

	sb.WriteString("--- MOST OPTIMISTIC CREDENTIALS (user:password) ---\n")
	for _, row := range stats.TopCreds {
		fmt.Fprintf(&sb, "%-26s  %s  %6d  (%4.1f%%)\n",
			sanitizeOneLine(row.Label, 26), asciiBar(row.Percent, 20), row.Count, row.Percent)
	}
	sb.WriteString("\n--- COMMANDS THEY WISHED EXISTED (command not found) ---\n")
	for _, row := range stats.TopMissingCmds {
		fmt.Fprintf(&sb, "%-18s  %-22s  %s  %6d\n",
			sanitizeOneLine(row.Label, 18), sanitizeOneLine(row.Sublabel, 22), asciiBar(row.Percent, 16), row.Count)
	}
	sb.WriteString("\n--- VICTIM EFFECTIVENESS ---\n")
	for _, row := range stats.VictimLeaderboard {
		fmt.Fprintf(&sb, "%-16s  %-26s  %6d sessions (%s)\n", row.Label, row.Sublabel, row.Count, row.Extra)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(sb.String())) //nolint:errcheck // best-effort
}

func (s *Server) handleAwards(w http.ResponseWriter, r *http.Request) {
	awards, err := s.store.GetAwards(r.Context())
	if err != nil {
		http.Error(w, "error loading awards", http.StatusInternalServerError)
		return
	}
	s.render(w, http.StatusOK, "awards.html", struct {
		basePage

		Awards []store.Award
	}{
		basePage: s.base("Hall of Shame Awards", "awards", ""),
		Awards:   awards,
	})
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	botHash := strings.TrimSpace(r.URL.Query().Get("bot"))
	left, right, err := s.store.FindDiffPair(r.Context(), botHash)
	if err != nil {
		http.Error(w, "error loading culture shock diff", http.StatusInternalServerError)
		return
	}
	s.render(w, http.StatusOK, "diff.html", struct {
		basePage

		Left    *store.Session
		Right   *store.Session
		BotHash string
	}{
		basePage: s.base("Culture Shock Diff", "diff", ""),
		BotHash:  botHash,
		Left:     left,
		Right:    right,
	})
}

func (s *Server) handleSamples(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	verdict := strings.TrimSpace(q.Get("verdict"))
	search := strings.TrimSpace(q.Get("q"))
	offset, _ := strconv.Atoi(q.Get("offset"))  //nolint:errcheck // defaults to 0
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to 50
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 50
	}

	samples, err := s.store.ListSamplesFiltered(r.Context(), verdict, search, pageSize+1, max(offset, 0))
	if err != nil {
		http.Error(w, "error loading samples", http.StatusInternalServerError)
		return
	}
	hasMore := len(samples) > pageSize
	if hasMore {
		samples = samples[:pageSize]
	}

	var prevURL, nextURL string
	if offset > 0 {
		prevURL = "/samples?" + cloneQueryWithOffset(q, max(offset-pageSize, 0)).Encode()
	}
	if hasMore {
		nextURL = "/samples?" + cloneQueryWithOffset(q, offset+pageSize).Encode()
	}

	type samplesPage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
		basePage

		Samples []store.SampleView
		Verdict string
		Query   string
		PrevURL string
		NextURL string
		PageNum int
	}
	s.render(w, http.StatusOK, "samples.html", samplesPage{
		basePage: s.base("Confiscated Loot", "samples", search),
		Samples:  samples,
		Verdict:  verdict,
		Query:    search,
		PrevURL:  prevURL,
		NextURL:  nextURL,
		PageNum:  (max(offset, 0) / pageSize) + 1,
	})
}

func (s *Server) handleSampleDetail(w http.ResponseWriter, r *http.Request) {
	sha := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sample/"), "/")
	if sha == "" {
		http.Redirect(w, r, "/samples", http.StatusSeeOther)
		return
	}
	sv, err := s.store.GetSample(r.Context(), sha)
	if err != nil {
		s.renderNotFound(w, r)
		return
	}
	type samplePage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
		basePage

		Sample *store.SampleView
	}
	s.render(w, http.StatusOK, "sample.html", samplePage{
		basePage: s.base("Sample "+sha[:min(12, len(sha))], "samples", ""),
		Sample:   sv,
	})
}

func (s *Server) handleLive(w http.ResponseWriter, _ *http.Request) {
	s.render(w, http.StatusOK, "live.html", s.base("Live Police Scanner", "live", ""))
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, ok := s.hub.subscribe()
	if !ok {
		http.Error(w, "scanner busy", http.StatusServiceUnavailable)
		return
	}
	defer s.hub.unsubscribe(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	hello := fmt.Sprintf("data: %s  TUNED IN to %s police scanner — waiting for bad decisions...\n\n",
		time.Now().UTC().Format(time.RFC3339), s.siteTitle)
	_, _ = w.Write([]byte(hello)) //nolint:errcheck // best-effort initial SSE banner
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = w.Write([]byte(": ping\n\n")) //nolint:errcheck // best-effort keepalive
			flusher.Flush()
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", sanitizeOneLine(msg, 240)) //nolint:errcheck // best-effort
			flusher.Flush()
		}
	}
}

func (*Server) handleRobots(w http.ResponseWriter, _ *http.Request) {
	const body = "# Welcome, scraper bot. Yes, this site is about your cousins.\n" +
		"User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /events\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(body)) //nolint:errcheck // best-effort
}

func (s *Server) renderNotFound(w http.ResponseWriter, r *http.Request) {
	if wantsPlainText(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		msg := fmt.Sprintf("-bash: %s: No such file or directory [exit 127]\n", sanitizeOneLine(r.URL.Path, 80))
		_, _ = w.Write([]byte(msg)) //nolint:errcheck,gosec // plain-text 404 response with nosniff header
		return
	}
	s.render(w, http.StatusNotFound, "notfound.html", struct {
		basePage

		Path string
	}{
		basePage: s.base("404 — command not found", "", ""),
		Path:     r.URL.Path,
	})
}

func wantsPlainText(r *http.Request) bool {
	if r.URL.Query().Get("raw") == "1" {
		return true
	}
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/plain") && !strings.Contains(accept, "text/html") {
		return true
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	return (strings.HasPrefix(ua, "curl/") || strings.HasPrefix(ua, "wget/")) && !strings.Contains(accept, "text/html")
}

func formatRawDump(sess *store.Session) string {
	var sb strings.Builder
	hr := "+" + strings.Repeat("-", 78) + "+\n"
	sb.WriteString(hr)
	fmt.Fprintf(&sb, "| ATOMDRIFT BOT BLOTTER :: INCIDENT #%-41s |\n", sess.ID)
	sb.WriteString(hr)
	fmt.Fprintf(&sb, "| SPECIES    %s (#%s) [%d sightings]\n", sess.PersonalityName, sess.PersonalityHash, sess.PersonalityCount)
	if sess.SessionTitle != "" {
		fmt.Fprintf(&sb, "| ENCOUNTER  %s\n", sanitizeOneLine(sess.SessionTitle, 110))
	}
	if sess.PersonalityLatin != "" || sess.PersonalityDignity != "" {
		fmt.Fprintf(&sb, "| TAXONOMY   %s | Dignity: %s\n", sess.PersonalityLatin, sess.PersonalityDignity)
	}
	fmt.Fprintf(&sb, "| SUSPECT    %s\n", sess.RemoteAddr)
	fmt.Fprintf(&sb, "| CREDENTIAL %s : %s (%s)\n", sanitizeOneLine(sess.User, 40), sanitizeOneLine(sess.Password, 40), sess.AuthMethod)
	fmt.Fprintf(&sb, "| VICTIM     %s [%s / %s] node #%s\n", sess.Hostname, sess.OS, sess.Arch, sess.Sensor[:min(12, len(sess.Sensor))])
	if sess.ClientVersion != "" {
		fmt.Fprintf(&sb, "| CLIENT     %s\n", sanitizeOneLine(sess.ClientVersion, 60))
	}
	dur := (time.Duration(sess.DurationMS) * time.Millisecond).Round(100 * time.Millisecond)
	loginsPart := ""
	if sess.LoginCount > 1 {
		loginsPart = fmt.Sprintf(" | %d logins", sess.LoginCount)
	}
	fmt.Fprintf(&sb, "| SESSION    %s UTC | %s%s | %d cmds | %d errs | %d LLM\n",
		sess.StartTime.Format("2006-01-02 15:04:05"), dur, loginsPart, sess.CommandCount, sess.ErrorCount, sess.LLMCalls)
	if len(sess.Badges) > 0 {
		fmt.Fprintf(&sb, "| BADGES     [%s]\n", strings.Join(sess.Badges, "] ["))
	}
	for i := range sess.Samples {
		sm := sess.Samples[i]
		outcome := "pending"
		if v := atomdrift.ParseVerdict(sm.Verdict); v != nil {
			outcome = v.Outcome()
		}
		fmt.Fprintf(&sb, "| LOOT       %s (%s %s) -> %s https://sha256.is/%s\n",
			sm.SHA256[:min(12, len(sm.SHA256))], sm.Op, sm.Path, outcome, sm.SHA256)
	}
	if sess.PersonalityRoast != "" {
		fmt.Fprintf(&sb, "| ROAST      %s\n", sanitizeOneLine(sess.PersonalityRoast, 240))
	}
	sb.WriteString(hr)

	prompt := osPromptFor(sess.Env, sess.OS, sess.User, sess.Hostname)
	var prevSID string
	loginNum := 0
	for i := range sess.Events {
		ev := sess.Events[i]
		if ev.LoginSID != "" && ev.LoginSID != prevSID {
			loginNum++
			if prevSID != "" {
				fmt.Fprintf(&sb, "--- reconnect #%d (%s UTC) ---\n", loginNum, ev.TS.Format("15:04:05"))
			}
			prevSID = ev.LoginSID
		}
		if ev.Kind == "login" {
			sb.WriteString(sanitizeTerminal(ev.Output))
			if !strings.HasSuffix(ev.Output, "\n") {
				sb.WriteByte('\n')
			}
			continue
		}
		if ev.Input != "" {
			fmt.Fprintf(&sb, "%s%s\n", prompt, sanitizeTerminal(ev.Input))
		}
		if ev.Output != "" {
			out := sanitizeTerminal(ev.Output)
			sb.WriteString(out)
			if !strings.HasSuffix(out, "\n") {
				sb.WriteByte('\n')
			}
		}
		if ev.ExitCode != 0 {
			fmt.Fprintf(&sb, "[exit %d]\n", ev.ExitCode)
		}
	}
	return sb.String()
}
