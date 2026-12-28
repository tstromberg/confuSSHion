package web

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"k8s.io/klog/v2"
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
	isHTTP := sess.IsHTTP()
	var shellCommands, shellFailures, serverErrors int
	if isHTTP || sess.Redis != nil {
		shellCommands, shellFailures, serverErrors = httpSessionEventCounts(sess.Events)
	}
	var fallbackErrors int
	if isHTTP && sess.LLMCalls > 0 {
		var countErr error
		fallbackErrors, countErr = s.store.CountSessionLLMFallbackErrors(r.Context(), sess.ID)
		if countErr != nil {
			klog.Warningf("session %s fallback errors: %v", sess.ID, countErr)
		}
	}
	assessment, progressErr := s.store.GetSessionProgress(r.Context(), sess.ID)
	if progressErr != nil {
		klog.Warningf("session %s progress: %v", sess.ID, progressErr)
	}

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

		Session        *store.Session
		HTTPHeaders    []httpHeaderView
		SSHRequests    []ingest.SSHRequest
		SSHTotal       int // SSHRequests before trimming to maxSessionRows
		LoginTotal     int // Session.Logins before trimming to maxSessionRows
		Others         []sessionCard
		Transcript     []transcriptBlock
		RejectedAuth   int
		Progress       *progressView
		IsHTTP         bool
		ShellCommands  int
		ShellFailures  int
		ServerErrors   int
		FallbackErrors int
		ElapsedMS      int64
	}
	progressEvents := makeProgressView(assessment, sess)
	loginTotal, sshTotal := len(sess.Logins), len(sshReqs)
	// Keep the entire web shell in one browser window, even when the only
	// command falls in the middle of a long sequence of HTTP requests.
	var transcript []transcriptBlock
	if isHTTP && shellCommands > 0 {
		transcript = transcriptBlocks(sess)
	} else {
		transcript = abridgedTranscript(sess)
	}
	sess.Logins = sess.Logins[:min(loginTotal, maxSessionRows)]
	s.render(w, http.StatusOK, "session.html", sessionPage{
		basePage:       bp,
		Session:        sess,
		Transcript:     transcript,
		HTTPHeaders:    httpHeaders,
		SSHRequests:    sshReqs[:min(sshTotal, maxSessionRows)],
		SSHTotal:       sshTotal,
		LoginTotal:     loginTotal,
		Others:         s.cards(r.Context(), others),
		RejectedAuth:   rejectedAuth,
		Progress:       progressEvents,
		IsHTTP:         isHTTP,
		ShellCommands:  shellCommands,
		ShellFailures:  shellFailures,
		ServerErrors:   serverErrors,
		FallbackErrors: fallbackErrors,
		ElapsedMS:      sess.EndTime.Sub(sess.StartTime).Milliseconds(),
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

func (s *Server) handleBots(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sortBy := q.Get("sort")
	switch sortBy {
	case "recent", "sightings":
	default:
		sortBy = "newest"
	}
	proto := store.NormalizeProto(q.Get("proto"))
	offset, _ := strconv.Atoi(q.Get("offset")) //nolint:errcheck // defaults to zero
	offset = max(offset, 0)
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to frontPageCards
	if pageSize <= 0 || pageSize > 100 {
		pageSize = frontPageCards
	}
	bots, err := s.store.ListPersonalitiesFiltered(r.Context(), &store.PersonalityFilter{
		Proto:    proto,
		Sort:     sortBy,
		BotsOnly: true,
		Limit:    pageSize + 1,
		Offset:   offset,
	})
	if err != nil {
		http.Error(w, "error loading field guide", http.StatusInternalServerError)
		return
	}
	hasMore := len(bots) > pageSize
	if hasMore {
		bots = bots[:pageSize]
	}
	var prevURL, nextURL string
	if offset > 0 {
		if enc := cloneQueryWithOffset(q, max(offset-pageSize, 0)).Encode(); enc != "" {
			prevURL = "/bots?" + enc
		} else {
			prevURL = "/bots"
		}
	}
	if hasMore {
		nextURL = "/bots?" + cloneQueryWithOffset(q, offset+pageSize).Encode()
	}
	s.render(w, http.StatusOK, "bots.html", struct {
		basePage

		Sort    string
		Proto   string
		Protos  []string
		Bots    []botCard
		PrevURL string
		NextURL string
		PageNum int
	}{
		basePage: s.base("Bots", "bots", ""),
		Sort:     sortBy,
		Proto:    proto,
		Protos:   []string{"ssh", "telnet", "http", "postgres", "docker"},
		Bots:     s.botCards(r.Context(), bots, proto, true),
		PrevURL:  prevURL,
		NextURL:  nextURL,
		PageNum:  offset/pageSize + 1,
	})
}

func (s *Server) handleHumans(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	sortBy := query.Get("sort")
	var storeSort string
	switch sortBy {
	case "human":
		storeSort = "human"
	case "longest":
		storeSort = "duration"
	default:
		sortBy = "newest"
	}
	proto := store.NormalizeProto(query.Get("proto"))
	offset, _ := strconv.Atoi(query.Get("offset")) //nolint:errcheck // defaults to zero
	offset = max(offset, 0)
	pageSize, _ := strconv.Atoi(query.Get("limit")) //nolint:errcheck // defaults to frontPageCards
	if pageSize <= 0 || pageSize > 100 {
		pageSize = frontPageCards
	}

	sessions, err := s.store.ListSessions(r.Context(), &store.SessionFilter{
		Proto:        proto,
		HumanoidOnly: true,
		DedupeInputs: true,
		Sort:         storeSort,
		Limit:        pageSize + 1,
		Offset:       offset,
	})
	if err != nil {
		http.Error(w, "error loading humans", http.StatusInternalServerError)
		return
	}
	hasMore := len(sessions) > pageSize
	if hasMore {
		sessions = sessions[:pageSize]
	}

	ids := make([]string, 0, len(sessions))
	for _, sess := range sessions {
		ids = append(ids, sess.ID)
	}
	droppedFiles, dErr := s.store.SessionDroppedFilesBatch(r.Context(), ids)
	if dErr != nil {
		klog.Warningf("human session dropped files: %v", dErr)
	}

	type humanCard struct { //nolint:govet // embeddedstructfieldcheck requires sessionCard first
		sessionCard

		DroppedFiles []store.PersonalityFile
	}
	baseCards := s.cards(r.Context(), sessions)
	cards := make([]humanCard, 0, len(baseCards))
	for i := range baseCards {
		cards = append(cards, humanCard{
			sessionCard:  baseCards[i],
			DroppedFiles: droppedFiles[baseCards[i].ID],
		})
	}

	var prevURL, nextURL string
	if offset > 0 {
		if enc := cloneQueryWithOffset(query, max(offset-pageSize, 0)).Encode(); enc != "" {
			prevURL = "/humans?" + enc
		} else {
			prevURL = "/humans"
		}
	}
	if hasMore {
		nextURL = "/humans?" + cloneQueryWithOffset(query, offset+pageSize).Encode()
	}

	s.render(w, http.StatusOK, "humans.html", struct {
		basePage

		Sort    string
		Proto   string
		Protos  []string
		PrevURL string
		NextURL string
		Humans  []humanCard
		PageNum int
	}{
		basePage: s.base("Humans", "humans", ""),
		Sort:     sortBy,
		Proto:    proto,
		Protos:   []string{"ssh", "telnet"},
		Humans:   cards,
		PrevURL:  prevURL,
		NextURL:  nextURL,
		PageNum:  offset/pageSize + 1,
	})
}

type playbookView struct {
	Preview   string
	Lines     []string
	ByteCount int64
	Fold      bool
}

type alterEgoView struct {
	Hash     string
	Name     string
	OSNote   string
	Reason   string
	Evidence string
}

func buildPlaybookView(canonical string, hasPerOS bool) playbookView {
	cleaned := strings.TrimSpace(sanitizeTerminal(canonical))
	if cleaned == "" {
		return playbookView{}
	}
	rawLines := strings.Split(cleaned, "\n")
	lines := make([]string, 0, len(rawLines))
	maxLine := 0
	for _, raw := range rawLines {
		line := pgsql.RedactRolePasswords(strings.TrimRight(raw, " \t"))
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(line) > maxLine {
			maxLine = len(line)
		}
	}
	if len(lines) == 0 {
		return playbookView{}
	}
	return playbookView{
		Preview:   sanitizeOneLine(lines[0], 110),
		Lines:     lines,
		ByteCount: int64(len(cleaned)),
		Fold:      hasPerOS && (len(cleaned) > 360 || len(lines) > 8 || maxLine > 140),
	}
}

func formatAlterEgoReason(reason string) string {
	switch reason {
	case "same_ip_client_cross_os":
		return "same IP & client"
	case "same_opening_cross_os":
		return "same opening"
	case "shared_c2":
		return "shared C2"
	case "shared_sample":
		return "shared file"
	case "shared_pubkey":
		return "shared SSH key"
	default:
		return strings.ReplaceAll(reason, "_", " ")
	}
}

func formatAlterEgoOSes(oses []string) string {
	switch len(oses) {
	case 0:
		return ""
	case 1:
		return oses[0]
	default:
		return fmt.Sprintf("%d OSes", len(oses))
	}
}

func buildAlterEgoViews(links []store.PersonalityLink) (primary, more []alterEgoView) {
	seen := make(map[string]struct{}, len(links))
	all := make([]alterEgoView, 0, len(links))
	for i := range links {
		ae := &links[i]
		if _, dup := seen[ae.OtherHash]; dup {
			continue
		}
		seen[ae.OtherHash] = struct{}{}
		all = append(all, alterEgoView{
			Hash:     ae.OtherHash,
			Name:     ae.OtherName,
			OSNote:   formatAlterEgoOSes(ae.OtherOSes),
			Reason:   formatAlterEgoReason(ae.Reason),
			Evidence: ae.Evidence,
		})
	}
	const maxVisible = 4
	if len(all) <= maxVisible {
		return all, nil
	}
	return all[:maxVisible], all[maxVisible:]
}

func botDescription(bot *store.Personality) string {
	if s := strings.TrimSpace(bot.SignatureMove); s != "" {
		return s
	}
	return strings.TrimSpace(bot.Roast)
}

func (s *Server) handleBotDetail(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimPrefix(r.URL.Path, "/bot/")
	if hash == "" {
		http.Redirect(w, r, "/bots", http.StatusSeeOther)
		return
	}
	bot, err := s.store.GetPersonality(r.Context(), hash)
	if err != nil {
		if current, aliasErr := s.store.ResolvePersonalityAlias(r.Context(), hash); aliasErr == nil {
			http.Redirect(w, r, "/bot/"+current, http.StatusMovedPermanently)
			return
		}
		s.renderNotFound(w, r)
		return
	}
	if err := s.store.PopulatePersonalityProgress(r.Context(), bot); err != nil {
		klog.Warningf("bot %s progress: %v", hash, err)
	}
	sessions, err := s.store.ListSessions(r.Context(), &store.SessionFilter{PersonalityHash: hash, Dedupe: true, Limit: 40})
	if err != nil {
		klog.Warningf("bot %s sightings: %v", hash, err)
	}
	perOS := s.cards(r.Context(), pickAcrossOSes(sessions, nil, 6))
	shown := sessions[:min(len(sessions), 12)]
	desc := botDescription(bot)
	alterEgos, moreAlterEgos := buildAlterEgoViews(bot.AlterEgos)

	bp := s.base(bot.Name, "bots", "")
	bp.OGTitle = bot.Name
	if desc != "" {
		bp.OGDesc = sanitizeOneLine(desc, 200)
	}

	s.render(w, http.StatusOK, "bot.html", struct {
		basePage

		Bot              *store.Personality
		Description      string
		PerOS            []sessionCard
		Sessions         []*store.Session
		AlterEgos        []alterEgoView
		MoreAlterEgos    []alterEgoView
		Playbook         playbookView
		TotalOSes        int
		HasMoreSightings bool
	}{
		basePage:         bp,
		Bot:              bot,
		Description:      desc,
		PerOS:            perOS,
		Sessions:         shown,
		AlterEgos:        alterEgos,
		MoreAlterEgos:    moreAlterEgos,
		Playbook:         buildPlaybookView(bot.CanonicalText, len(perOS) > 0),
		TotalOSes:        len(bot.Targets),
		HasMoreSightings: bot.Sightings > len(shown) || len(sessions) > len(shown),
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
	sessions, err := s.store.ListSessions(r.Context(), &store.SessionFilter{IP: ip, InterestingOnly: true, Dedupe: true, Limit: frontPageCards})
	if err != nil {
		klog.Warningf("suspect %s sessions: %v", ip, err)
	}
	s.render(w, http.StatusOK, "suspect.html", struct {
		basePage

		Suspect *store.SuspectSummary
		Cards   []sessionCard
	}{
		basePage: s.base(ip, "home", ""),
		Suspect:  suspect,
		Cards:    s.cards(r.Context(), sessions),
	})
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	honeypots, err := s.store.ListHoneypots(r.Context())
	if err != nil {
		klog.Errorf("list honeypots: %v", err)
		http.Error(w, "error loading honeypots", http.StatusInternalServerError)
		return
	}
	onlineOnly := r.URL.Query().Get("online") == "1"
	type hostTile struct { //nolint:govet // embeddedstructfieldcheck requires StatsSummary first
		store.StatsSummary

		Connect   *store.LiveEndpoint
		Term      termView
		ExtraLive int
	}
	onlineCount := 0
	tiles := make([]hostTile, 0, len(honeypots))
	for i := range honeypots {
		hp := honeypots[i]
		if hp.Online {
			onlineCount++
		}
		if onlineOnly && !hp.Online {
			continue
		}
		banner, bErr := s.store.HoneypotBanner(r.Context(), hp.Hostname, hp.Env)
		if bErr != nil {
			klog.Warningf("honeypot banner %s/%s: %v", hp.Hostname, hp.Env, bErr)
		}
		var primary *store.LiveEndpoint
		reachable := 0
		for j := range hp.Live {
			ep := &hp.Live[j]
			if sanitizePublicHost(ep.PublicHost) != "" && (ep.SSHPort > 0 || ep.TelnetPort > 0) {
				if primary == nil {
					cp := *ep
					primary = &cp
				}
				reachable++
			}
		}
		extra := max(reachable-1, 0)
		term := bannerTerm(hp.Env, hp.OS, hp.Hostname, banner)
		term.Cursor = hp.Online
		tiles = append(tiles, hostTile{
			StatsSummary: hp,
			Connect:      primary,
			Term:         term,
			ExtraLive:    extra,
		})
	}
	s.render(w, http.StatusOK, "hosts.html", struct {
		basePage

		Hosts       []hostTile
		TotalCount  int
		OnlineCount int
		OnlineOnly  bool
	}{
		basePage:    s.base("Honeypots", "hosts", ""),
		Hosts:       tiles,
		TotalCount:  len(honeypots),
		OnlineCount: onlineCount,
		OnlineOnly:  onlineOnly,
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
	pageSize, _ := strconv.Atoi(q.Get("limit")) //nolint:errcheck // defaults to frontPageCards
	if pageSize <= 0 || pageSize > 100 {
		pageSize = frontPageCards
	}

	filter := store.SessionFilter{
		Sensor:          sensor,
		Hostname:        host,
		OS:              env,
		InterestingOnly: q.Get("all") != "1",
		Dedupe:          q.Get("repeats") != "1",
		Sort:            strings.TrimSpace(q.Get("sort")),
		Limit:           pageSize + 1,
		Offset:          max(offset, 0),
	}
	sessions, err := s.store.ListSessions(r.Context(), &filter)
	if err != nil {
		klog.Errorf("host %s/%s sessions: %v", host, env, err)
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

	banner, err := s.store.HoneypotBanner(r.Context(), dossier.Hostname, dossier.Env)
	if err != nil {
		klog.Warningf("honeypot banner %s/%s: %v", dossier.Hostname, dossier.Env, err)
	}
	var connect []store.LiveEndpoint
	for i := range dossier.Live {
		ep := dossier.Live[i]
		if sanitizePublicHost(ep.PublicHost) != "" && (ep.SSHPort > 0 || ep.TelnetPort > 0) {
			connect = append(connect, ep)
		}
	}
	type hostPage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
		basePage

		Dossier *store.StatsSummary
		Term    termView
		Cards   []sessionCard
		Connect []store.LiveEndpoint
		PrevURL string
		NextURL string
		PageNum int
	}
	s.render(w, http.StatusOK, "host.html", hostPage{
		basePage: s.base(host, "hosts", ""),
		Dossier:  dossier,
		Term:     bannerTerm(dossier.Env, dossier.OS, dossier.Hostname, banner),
		Cards:    s.cards(r.Context(), sessions),
		Connect:  connect,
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
	stats, awards, err := s.stats.load(r.Context(), s.store)
	if err != nil {
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	window := windowNamed(r.URL.Query().Get("window"))
	intel, err := s.intel.load(r.Context(), s.store, window)
	if err != nil {
		klog.Errorf("stats page: %v", err)
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	type statsPage struct {
		basePage

		Stats   *store.StatsSummary
		Window  string
		Windows []statsWindow
		Boards  []statsBoard
		Awards  []store.Award
	}
	s.render(w, http.StatusOK, "stats.html", statsPage{
		basePage: s.base("Stats", "stats", ""),
		Stats:    stats,
		Window:   window.Name,
		Windows:  statsWindows,
		Boards:   statsBoards(intel, stats.TopMissingCmds),
		Awards:   awards,
	})
}

func (s *Server) handleStatsText(w http.ResponseWriter, r *http.Request) {
	stats, _, err := s.stats.load(r.Context(), s.store)
	if err != nil {
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	window := windowNamed(r.URL.Query().Get("window"))
	intel, err := s.intel.load(r.Context(), s.store, window)
	if err != nil {
		klog.Errorf("stats text: %v", err)
		http.Error(w, "error loading stats", http.StatusInternalServerError)
		return
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== %s :: BOT SHAME TELEMETRY ===\n", s.siteTitle)
	fmt.Fprintf(&sb, "Sessions: %d | Auth Attempts: %d | Commands: %d | Errors: %d | Species: %d | Unique IPs: %d | Bot Time Wasted: %ds\n",
		stats.TotalSessions, stats.TotalAuthAttempts, stats.TotalCommands, stats.TotalErrors,
		stats.TotalSpecies, stats.UniqueIPs, stats.TotalWastedSec)
	fmt.Fprintf(&sb, "Boards cover: %s (?window=24h|7d|30d|all)\n", window.Name)
	sb.WriteString(statsText(statsBoards(intel, stats.TopMissingCmds)))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(sb.String())) //nolint:errcheck // best-effort
}

const (
	sampleReportTTL        = 6 * time.Hour      // on the file's own page
	sampleReportRefreshTTL = 7 * 24 * time.Hour // in the background, so that missing reports get most fetches
	sampleReportMissTTL    = 15 * time.Minute
	sampleReportFetchMax   = 3 * time.Second
	sampleReportPollPeriod = 20 * time.Second

	// How long to stop fetching reports once rate limited.
	sampleReportPauseMin = 5 * time.Minute
	sampleReportPauseMax = time.Hour
)

// pauseReports stops report fetches for a while if err is a rate limit, and
// reports whether it was.
func (s *Server) pauseReports(err error) bool {
	var limited *atomdrift.RateLimitError
	if !errors.As(err, &limited) {
		return false
	}
	pause := min(max(limited.RetryAfter, sampleReportPauseMin), sampleReportPauseMax)
	s.reportPausedUntil.Store(time.Now().Add(pause).Unix())
	klog.Warningf("atomdrift reports rate limited; pausing fetches for %s", pause)
	return true
}

func (s *Server) reportsPaused() bool {
	return time.Now().Unix() < s.reportPausedUntil.Load()
}

func (s *Server) triggerReportBackfill() {
	if s == nil || s.reportClient == nil || s.reportWake == nil {
		return
	}
	select {
	case s.reportWake <- struct{}{}:
	default:
	}
}

func (s *Server) runReportBackfill(ctx context.Context) {
	ticker := time.NewTicker(sampleReportPollPeriod)
	defer ticker.Stop()

	s.RefreshPendingReports(ctx, 5)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.reportWake:
			s.RefreshPendingReports(ctx, 5)
		case <-ticker.C:
			s.RefreshPendingReports(ctx, 5)
		}
	}
}

// RefreshPendingReports fetches and caches up to limit missing or stale
// Atomdrift reports from sha256.is.
func (s *Server) RefreshPendingReports(ctx context.Context, limit int) int {
	if s == nil || s.reportClient == nil || s.reportsPaused() {
		return 0
	}
	hashes, err := s.store.ListSamplesNeedingReport(ctx, sampleReportRefreshTTL, sampleReportMissTTL, limit)
	if err != nil {
		klog.Warningf("list samples needing report: %v", err)
		return 0
	}
	fetched := 0
	for _, sha := range hashes {
		if ctx.Err() != nil {
			break
		}
		fetchCtx, cancel := context.WithTimeout(ctx, sampleReportFetchMax)
		report, fetchErr := s.reportClient.FetchReport(fetchCtx, sha)
		cancel()
		if s.pauseReports(fetchErr) {
			break
		}
		if fetchErr != nil {
			klog.Warningf("backfill atomdrift report %s: %v", sha[:min(12, len(sha))], fetchErr)
			if attemptErr := s.store.RecordSampleReportAttempt(ctx, sha, time.Now()); attemptErr != nil {
				klog.Warningf("backfill atomdrift report: %v", attemptErr)
			}
			continue
		}
		if saveErr := s.store.SaveSampleReport(ctx, sha, report, time.Now().UTC()); saveErr != nil {
			klog.Warningf("save backfilled atomdrift report %s: %v", sha[:min(12, len(sha))], saveErr)
			continue
		}
		fetched++
	}
	return fetched
}

func (s *Server) maybeRefreshSampleReport(ctx context.Context, sv *store.SampleView) {
	if s.reportClient == nil || sv == nil || s.reportsPaused() {
		return
	}
	now := time.Now().UTC()
	if !sv.ReportFetchedAt.IsZero() {
		ttl := sampleReportMissTTL
		if sv.Report != nil {
			ttl = sampleReportTTL
		}
		if now.Sub(sv.ReportFetchedAt) < ttl {
			return
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, sampleReportFetchMax)
	defer cancel()
	report, err := s.reportClient.FetchReport(fetchCtx, sv.SHA256)
	if s.pauseReports(err) {
		return
	}
	if err != nil {
		klog.Warningf("fetch atomdrift report %s: %v", sv.SHA256[:min(12, len(sv.SHA256))], err)
		if attemptErr := s.store.RecordSampleReportAttempt(ctx, sv.SHA256, now); attemptErr != nil {
			klog.Warningf("fetch atomdrift report: %v", attemptErr)
		}
		return
	}
	if saveErr := s.store.SaveSampleReport(ctx, sv.SHA256, report, now); saveErr != nil {
		klog.Warningf("cache atomdrift report %s: %v", sv.SHA256[:min(12, len(sv.SHA256))], saveErr)
	}
	sv.Report = report
	sv.ReportFetchedAt = now
	if report != nil && report.LLMReason != "" && sv.Reason == "" {
		sv.Reason = report.LLMReason
	}
}

func (s *Server) handleFileDetail(w http.ResponseWriter, r *http.Request) {
	sha := strings.Trim(strings.TrimPrefix(r.URL.Path, "/file/"), "/")
	if sha == "" {
		http.Redirect(w, r, "/files", http.StatusSeeOther)
		return
	}
	sv, err := s.store.GetSample(r.Context(), sha)
	if err != nil {
		s.renderNotFound(w, r)
		return
	}
	s.maybeRefreshSampleReport(r.Context(), sv)
	type samplePage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
		basePage

		Sample *store.SampleView
	}
	s.render(w, http.StatusOK, "file.html", samplePage{
		basePage: s.base("File "+sha[:min(12, len(sha))], "files", ""),
		Sample:   sv,
	})
}

// handleRenamed permanently redirects retired URLs (/samples, /sample/<sha>,
// /awards) to their replacements, keeping the query string. The target is
// always the fixed local prefix to, followed by the path-escaped remainder.
func handleRenamed(from, to string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := to + url.PathEscape(strings.TrimPrefix(r.URL.Path, from))
		if q := r.URL.Query(); len(q) > 0 {
			target += "?" + q.Encode()
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently) //nolint:gosec // local path with escaped remainder
	}
}

func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	type livePage struct {
		basePage

		OnlineSensors int
	}
	s.render(w, http.StatusOK, "live.html", livePage{
		basePage:      s.base("Live", "live", ""),
		OnlineSensors: s.store.OnlineSensorCount(r.Context()),
	})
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
	w.Header().Set("X-Accel-Buffering", "no")

	// Backfill recent telemetry so opening /live immediately populates the screen.
	if recent, err := s.store.RecentLiveEvents(r.Context(), 80); err == nil {
		for i := range recent {
			if raw, mErr := json.Marshal(recent[i]); mErr == nil {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", raw) //nolint:errcheck // best-effort SSE backfill
			}
		}
	}
	helloEv := store.LiveEvent{
		TS:      time.Now().UTC(),
		Kind:    "sys",
		Proto:   "SYS",
		Summary: fmt.Sprintf("carrier locked — streaming live traffic (%d online sensors)", s.store.OnlineSensorCount(r.Context())),
	}
	if hello, err := json.Marshal(helloEv); err == nil {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", hello) //nolint:errcheck // best-effort SSE banner
	}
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
			clean := strings.ReplaceAll(strings.ReplaceAll(msg, "\r", ""), "\n", " ")
			_, _ = fmt.Fprintf(w, "data: %s\n\n", clean) //nolint:errcheck // best-effort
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
		basePage: s.base("command not found", "", ""),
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
		if sess.Redis != nil {
			fmt.Fprintf(&sb, "| SERVER     %s\n", sanitizeOneLine(sess.ClientVersion, 60))
		} else {
			fmt.Fprintf(&sb, "| CLIENT     %s\n", sanitizeOneLine(sess.ClientVersion, 60))
		}
	}
	dur := (time.Duration(sess.DurationMS) * time.Millisecond).Round(100 * time.Millisecond)
	if redis := sess.Redis; redis != nil {
		fmt.Fprintf(&sb, "| SESSION    %s UTC | %s | %d connections | %d Redis command attempts | %d replies sent | %d error replies\n",
			sess.StartTime.Format("2006-01-02 15:04:05"), dur, sess.LoginCount, redis.Commands, redis.RepliesSent, redis.ErrorReplies)
	} else if sess.IsHTTP() {
		commands, shellFailures, serverErrors := httpSessionEventCounts(sess.Events)
		fmt.Fprintf(&sb, "| SESSION    %s UTC | %s | %d requests | %d shell cmds | %d nonzero shell exits | %d HTTP 5xx | %d LLM\n",
			sess.StartTime.Format("2006-01-02 15:04:05"), dur, sess.LoginCount, commands, shellFailures, serverErrors, sess.LLMCalls)
	} else {
		loginsPart := ""
		if sess.LoginCount > 1 {
			loginsPart = fmt.Sprintf(" | %d logins", sess.LoginCount)
		}
		fmt.Fprintf(&sb, "| SESSION    %s UTC | %s%s | %d cmds | %d errs | %d LLM\n",
			sess.StartTime.Format("2006-01-02 15:04:05"), dur, loginsPart, sess.CommandCount, sess.ErrorCount, sess.LLMCalls)
	}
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
	labels := transcriptConnectionLabels(sess)
	for i := range sess.Events {
		ev := sess.Events[i]
		if sess.Redis != nil && ev.Kind == "exec" {
			continue
		}
		if labels[i] != "" {
			fmt.Fprintf(&sb, "--- %s (%s UTC) ---\n", labels[i], ev.TS.UTC().Format("15:04:05"))
		}
		if ev.Kind == "login" {
			sb.WriteString(sanitizeTerminal(ev.Output))
			if !strings.HasSuffix(ev.Output, "\n") {
				sb.WriteByte('\n')
			}
			continue
		}
		if ev.Kind == "xfer" {
			if note := formatXferNote(ev.Output); note != "" {
				fmt.Fprintf(&sb, "[%s]\n", note)
			}
			continue
		}
		if cPrompt, curlCmd, ok := formatHTTPCurl(sess, &ev, true); ok {
			fmt.Fprintf(&sb, "%s%s\n", cPrompt, curlCmd)
			if ev.ExitCode != 0 {
				fmt.Fprintf(&sb, "[exit %d]\n", ev.ExitCode)
			}
			continue
		}
		if sqlLines, ok := formatSQLTermLines(sess, &ev, true); ok {
			for _, l := range sqlLines {
				fmt.Fprintf(&sb, "%s%s\n", l.Prompt, l.Text)
			}
			continue
		}
		if lines, ok := formatRedisTermLines(&ev, true); ok {
			for _, l := range lines {
				fmt.Fprintf(&sb, "%s%s\n", l.Prompt, l.Text)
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

// protocols are the honeypot listeners a visitor can filter by.
var protocols = []string{"ssh", "telnet", "http", "https", "postgres", "redis", "docker", "styx"}

// frontPageCards is how many terminal thumbnails a gallery shows per page.
const frontPageCards = 12

// pickAcrossOSes returns up to n sessions from candidates, at most one per
// honeypot persona first, skipping exclude, then fills any remaining slots in
// candidate order. It shows the same bot meeting different machines.
func pickAcrossOSes(candidates []*store.Session, exclude *store.Session, n int) []*store.Session {
	seen := map[string]bool{}
	if exclude != nil {
		seen[exclude.Env] = true
	}
	var picked, rest []*store.Session
	for _, c := range candidates {
		if exclude != nil && c.ID == exclude.ID {
			continue
		}
		if !seen[c.Env] && len(picked) < n {
			seen[c.Env] = true
			picked = append(picked, c)
			continue
		}
		rest = append(rest, c)
	}
	for _, c := range rest {
		if len(picked) >= n {
			break
		}
		picked = append(picked, c)
	}
	return picked
}
