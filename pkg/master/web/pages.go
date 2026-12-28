package web

import (
	"encoding/json"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"html"
	"k8s.io/klog/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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

	q := r.URL.Query()
	view := q.Get("view")
	proto := store.NormalizeProto(q.Get("proto"))
	offset, _ := strconv.Atoi(q.Get("offset"))  //nolint:errcheck // defaults to 0
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to frontPageCards
	if pageSize <= 0 || pageSize > 100 {
		pageSize = frontPageCards
	}
	filter := &store.SessionFilter{
		Proto:           proto,
		InterestingOnly: true,
		Dedupe:          true,
		Limit:           pageSize + 1,
		Offset:          max(offset, 0),
	}
	switch view {
	case "funny":
		filter.Sort = "funny"
	case "longest":
		filter.Sort = "duration"
	default:
		view = "latest"
	}

	sessions, err := s.store.ListSessions(r.Context(), filter)
	if err != nil {
		klog.Errorf("front page sessions (view=%s proto=%s): %v", view, proto, err)
		http.Error(w, "error loading sessions", http.StatusInternalServerError)
		return
	}
	hasMore := len(sessions) > pageSize
	if hasMore {
		sessions = sessions[:pageSize]
	}

	stats, err := s.store.GetFrontPageStats(r.Context())
	if err != nil {
		klog.Warningf("front page stats: %v", err)
	}

	var prevURL, nextURL string
	if filter.Offset > 0 {
		prevQ := cloneQueryWithOffset(q, max(filter.Offset-pageSize, 0))
		if enc := prevQ.Encode(); enc != "" {
			prevURL = "/?" + enc
		} else {
			prevURL = "/"
		}
	}
	if hasMore {
		nextQ := cloneQueryWithOffset(q, filter.Offset+pageSize)
		nextURL = "/?" + nextQ.Encode()
	}

	bp := s.base("Bots Behaving Badly", "home", "")
	bp.OGTitle = s.siteTitle
	bp.OGDesc = "Terminal transcripts of bots attacking Solaris, Haiku, ULTRIX, RISC-V and other honeypots."

	s.render(w, http.StatusOK, "index.html", struct {
		basePage

		Stats   *store.StatsSummary
		View    string
		Proto   string
		PrevURL string
		NextURL string
		Protos  []string
		Cards   []sessionCard
		PageNum int
	}{
		basePage: bp,
		Stats:    stats,
		View:     view,
		Proto:    proto,
		PrevURL:  prevURL,
		NextURL:  nextURL,
		Protos:   []string{"ssh", "telnet", "http", "postgres", "docker"},
		Cards:    s.cards(r.Context(), sessions),
		PageNum:  (filter.Offset / pageSize) + 1,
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

type httpHeaderView struct {
	TS    time.Time
	Name  string
	Value string
}

func splitSessionRequests(reqs []ingest.SSHRequest) (headers []httpHeaderView, sshReqs []ingest.SSHRequest) {
	for i := range reqs {
		req := reqs[i]
		if req.Type == "http-header" {
			name, val, _ := strings.Cut(req.Value, ":")
			headers = append(headers, httpHeaderView{
				TS:    req.TS,
				Name:  name,
				Value: strings.TrimSpace(val),
			})
			continue
		}
		sshReqs = append(sshReqs, req)
	}
	return headers, sshReqs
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

	var others []*store.Session
	if sess.PersonalityHash != "" {
		sibFilter := &store.SessionFilter{PersonalityHash: sess.PersonalityHash, Dedupe: true, Limit: 40}
		siblings, sibErr := s.store.ListSessions(r.Context(), sibFilter)
		if sibErr != nil {
			klog.Warningf("session %s siblings: %v", sess.ID, sibErr)
		}
		others = pickAcrossOSes(siblings, sess, 3)
	}

	type sessionPage struct {
		basePage

		Session      *store.Session
		Source       sessionSourceView
		HTTPHeaders  []httpHeaderView
		SSHRequests  []ingest.SSHRequest
		SSHTotal     int // SSHRequests before trimming to maxSessionRows
		LoginTotal   int // Session.Logins before trimming to maxSessionRows
		Others       []sessionCard
		Transcript   []transcriptBlock
		RejectedAuth int
	}
	loginTotal, sshTotal := len(sess.Logins), len(sshReqs)
	// Keep the entire web shell in one browser window, even when the only
	// command falls in the middle of a long sequence of HTTP requests.
	var transcript []transcriptBlock
	if sess.IsHTTP() && slices.ContainsFunc(sess.Events, func(ev ingest.Event) bool { return ev.Kind == "cmd" }) {
		transcript = transcriptBlocks(sess)
	} else {
		transcript = abridgedTranscript(sess)
	}
	sess.Logins = sess.Logins[:min(loginTotal, maxSessionRows)]
	s.render(w, http.StatusOK, "session.html", sessionPage{
		basePage:     bp,
		Session:      sess,
		Source:       sessionSource(sess, httpHeaders),
		Transcript:   transcript,
		HTTPHeaders:  httpHeaders,
		SSHRequests:  sshReqs[:min(sshTotal, maxSessionRows)],
		SSHTotal:     sshTotal,
		LoginTotal:   loginTotal,
		Others:       s.cards(r.Context(), others),
		RejectedAuth: rejectedAuth,
	})
}

func httpSessionEventCounts(events []ingest.Event) (shellCommands, shellFailures, serverErrors int) {
	for _, ev := range events {
		switch ev.Kind {
		case "cmd":
			shellCommands++
			if ev.ExitCode != 0 {
				shellFailures++
			}
		case "http-response":
			if status := httpResponseStatus(ev.Output); status >= 500 && status < 600 {
				serverErrors++
			}
		}
	}
	return shellCommands, shellFailures, serverErrors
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
	labels := transcriptConnectionLabels(sess)
	var lastSec float64
	for i := range sess.Events {
		ev := sess.Events[i]
		if sess.Redis != nil && ev.Kind == "exec" {
			continue
		}
		sec := max(ev.TS.Sub(sess.StartTime).Seconds(), lastSec+0.05)
		lastSec = sec
		if labels[i] != "" {
			writeCastFrame(w, sec, fmt.Sprintf("\r\n--- %s (%s UTC) ---\r\n", labels[i], ev.TS.UTC().Format("15:04:05")))
			sec += 0.02
			lastSec = sec
		}
		if ev.Kind == "login" {
			writeCastFrame(w, sec, strings.ReplaceAll(sanitizeTerminal(ev.Output), "\n", "\r\n"))
			continue
		}
		if ev.Kind == "xfer" {
			if note := formatXferNote(ev.Output); note != "" {
				writeCastFrame(w, sec, "["+note+"]\r\n")
			}
			continue
		}
		if cPrompt, curlCmd, ok := formatHTTPCurl(sess, &ev, true); ok {
			writeCastFrame(w, sec, cPrompt+strings.ReplaceAll(curlCmd, "\n", "\r\n")+"\r\n")
			if ev.ExitCode != 0 {
				writeCastFrame(w, sec, fmt.Sprintf("[exit %d]\r\n", ev.ExitCode))
			}
			continue
		}
		if sqlLines, ok := formatSQLTermLines(sess, &ev, true); ok {
			for _, l := range sqlLines {
				writeCastFrame(w, sec, l.Prompt+l.Text+"\r\n")
				sec += 0.04
				lastSec = sec
			}
			continue
		}
		if lines, ok := formatRedisTermLines(&ev, true); ok {
			for _, l := range lines {
				writeCastFrame(w, sec, l.Prompt+l.Text+"\r\n")
				sec += 0.04
				lastSec = sec
			}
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
	firstPrompt := osPromptFor(sess.Env, sess.OS, sess.User, sess.Hostname)
	firstCmd := "<no commands sent>"
	for i := range sess.Events {
		ev := &sess.Events[i]
		if req, ok := summarizeHTTPEndpoint(sess, ev); ok {
			firstPrompt = "HTTP "
			firstCmd = sanitizeOneLine(req.Method+" "+req.Path, 76)
			break
		}
		if ev.Kind == "sql" {
			if entries := parseSQLTranscript(ev); len(entries) > 0 {
				firstPrompt, _ = psqlPrompt(true)
				firstCmd = sanitizeOneLine(strings.Join(entries[0].stmtLines, " "), 76)
				break
			}
		}
		if ev.Kind == "redis" {
			for _, exchange := range ingest.RedisExchanges(ev.Output) {
				if exchange.IsCommand {
					firstPrompt = redisPrompt
					firstCmd = sanitizeOneLine(exchange.Input, 76)
					break
				}
			}
			if firstPrompt == redisPrompt {
				break
			}
			continue
		}
		if ev.Kind == "redis-payload" || (sess.Redis != nil && ev.Kind == "exec") {
			continue
		}
		if ev.Kind != "login" && strings.TrimSpace(ev.Input) != "" {
			firstCmd = sanitizeOneLine(ev.Input, 76)
			break
		}
	}
	activity := fmt.Sprintf("%d cmd(s), %d error(s)", sess.CommandCount, sess.ErrorCount)
	if sess.IsHTTP() {
		commands, _, serverErrors := httpSessionEventCounts(sess.Events)
		activity = fmt.Sprintf("%d request(s), %d shell cmd(s), %d HTTP 5xx", sess.LoginCount, commands, serverErrors)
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
  <text x="42" y="252" fill="%s" font-family="monospace" font-size="16">DAMAGE  : %s, score %d</text>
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
		pal.muted, activity, sess.ComedyScore,
		pal.cmdBG, pal.border,
		pal.cmd, html.EscapeString(firstPrompt), html.EscapeString(firstCmd),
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
		Dedupe:          q.Get("repeats") != "1",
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
		Protos   []string
		Filter   store.SessionFilter
		PageNum  int
	}
	s.render(w, http.StatusOK, "sessions.html", sessionsPage{
		basePage: s.base("Search", "home", filter.Query),
		Filter:   filter,
		Protos:   protocols,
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
