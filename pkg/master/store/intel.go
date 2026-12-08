package store

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Intel is what attackers did in a time window, as leaderboards.
type Intel struct {
	Users       []StatRow // usernames tried
	Programs    []StatRow // commands run, by program
	Invocations []StatRow // commands run, by program and flags
	Creds       []StatRow
	Passwords   []StatRow
	IPs         []StatRow
	Ports       []StatRow
	SSHClients  []StatRow
	UserAgents  []StatRow
	Exploits    []StatRow // web, database, and file service techniques
	Paths       []StatRow // requests that ran commands
	C2          []StatRow // hosts that commands reached out to
}

const intelRows = 15

// Intel gathers the leaderboards for activity since the given time; the zero
// time means everything. It scans every command in the window, so callers
// serving it to the public should cache it.
func (s *Store) Intel(ctx context.Context, since time.Time) (*Intel, error) {
	var from int64
	if !since.IsZero() {
		from = since.Unix()
	}
	in := &Intel{}
	// Sessions that ran commands without logging in, as web exploits do, are
	// recorded as attempts by the account they ran as; those target no one.
	const logins = `(method NOT LIKE 'http%' AND method NOT LIKE 'docker%' AND method NOT LIKE 'styx%' OR method LIKE '%-login')`
	const passwords = ` FROM auth_attempts WHERE ts >= ? AND method IN ('password', 'keyboard-interactive', '') AND secret != ''` //nolint:gosec,revive // a query
	const web = `(auth_method LIKE 'http%' OR auth_method LIKE 'docker%')`
	const request = `CASE WHEN instr(e.input, '?') > 0 THEN substr(e.input, 1, instr(e.input, '?') - 1) ELSE e.input END`
	for _, q := range []struct {
		rows  *[]StatRow
		link  string // prefix of each row's link, completed with its label
		query string
		args  []any
	}{
		{&in.Users, "/sessions?user=", `SELECT user, COUNT(DISTINCT remote_ip) || ' IPs', '', COUNT(*) AS n
			FROM auth_attempts WHERE ts >= ? AND user != '' AND ` + logins + ` GROUP BY user`, []any{from}},
		{&in.Creds, "/sessions?cred=", `SELECT user || ':' || secret, '', '', COUNT(*) AS n` + passwords + ` GROUP BY user, secret`, []any{from}},
		{&in.Passwords, "/sessions?password=", `SELECT secret, '', '', COUNT(*) AS n` + passwords + ` GROUP BY secret`, []any{from}},
		{&in.IPs, "/ip/", `SELECT remote_ip, SUM(s) || ' sessions, ' || SUM(a) || ' logins', '', COUNT(*) AS n FROM (
			SELECT remote_ip, 1 AS s, 0 AS a FROM sessions WHERE start_time >= ?
			UNION ALL SELECT remote_ip, 0, 1 FROM auth_attempts WHERE ts >= ? AND ` + logins + `
			) WHERE remote_ip != '' GROUP BY remote_ip`, []any{from, from}},
		{&in.SSHClients, "/sessions?client=", `SELECT client_version, COUNT(DISTINCT remote_ip) || ' IPs', '', COUNT(*) AS n
			FROM auth_attempts WHERE ts >= ? AND client_version LIKE 'SSH-%' GROUP BY client_version`, []any{from}},
		{&in.UserAgents, "/sessions?client=", `SELECT client_version, COUNT(DISTINCT remote_ip) || ' IPs', '', COUNT(*) AS n
			FROM sessions WHERE start_time >= ? AND client_version != '' AND ` + web + ` GROUP BY client_version`, []any{from}},
		{&in.Exploits, "", `SELECT auth_method, COUNT(DISTINCT remote_ip) || ' IPs', '', COUNT(*) AS n
			FROM sessions WHERE start_time >= ? AND auth_method LIKE '%/%' AND auth_method NOT LIKE '%/visit'
			GROUP BY auth_method`, []any{from}},
		{&in.Paths, "/sessions?q=", `SELECT ` + request + ` AS req, '', '', COUNT(DISTINCT e.session_id) AS n
			FROM events e WHERE e.ts >= ? AND e.kind = 'http' AND e.input != '' GROUP BY req`, []any{from}},
		{&in.C2, "/sessions?q=", `SELECT c.host, COUNT(DISTINCT s.remote_ip) || ' IPs', '', COUNT(*) AS n
			FROM session_c2 c JOIN sessions s ON s.id = c.session_id WHERE s.start_time >= ? GROUP BY c.host`, []any{from}},
	} {
		rows, err := s.queryStatRows(ctx, q.query+` ORDER BY n DESC, 1 LIMIT `+strconv.Itoa(intelRows), q.args...)
		if err != nil {
			return nil, fmt.Errorf("intel since %d: %w", from, err)
		}
		for i := range rows {
			switch {
			case q.link == "/ip/":
				rows[i].Link = q.link + url.PathEscape(rows[i].Label)
			case q.link != "":
				rows[i].Link = q.link + url.QueryEscape(rows[i].Label)
			default:
			}
		}
		fillMaxPercents(rows)
		*q.rows = rows
	}
	var err error
	if in.Ports, err = s.portRows(ctx, from); err != nil {
		return nil, err
	}
	if in.Programs, in.Invocations, err = s.commandRows(ctx, from); err != nil {
		return nil, err
	}
	return in, nil
}

// portRows counts sessions by the port they arrived on.
func (s *Store) portRows(ctx context.Context, from int64) ([]StatRow, error) {
	rows, err := s.rdb.QueryContext(ctx,
		`SELECT local_addr, auth_method, COUNT(*) FROM sessions WHERE start_time >= ? GROUP BY local_addr, auth_method`, from)
	if err != nil {
		return nil, fmt.Errorf("intel ports: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	counts := map[string]int64{}
	for rows.Next() {
		var addr, method string
		var n int64
		if err := rows.Scan(&addr, &method, &n); err != nil {
			return nil, fmt.Errorf("scan intel port: %w", err)
		}
		if _, port, err := net.SplitHostPort(addr); err == nil {
			counts[port+"/"+SessionProto(method)] += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("intel ports: %w", err)
	}
	return topRows(counts, ""), nil
}

// commandRows counts the sessions that ran each program, and each program
// with its flags. Counting sessions keeps one looping bot from filling the
// board.
func (s *Store) commandRows(ctx context.Context, from int64) (programs, invocations []StatRow, err error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT session_id, '', input FROM events WHERE ts >= ? AND kind IN ('cmd', 'exec')
		UNION ALL
		SELECT id, auth_method, login_command FROM sessions WHERE start_time >= ? AND login_command != ''
		ORDER BY 1`, from, from)
	if err != nil {
		return nil, nil, fmt.Errorf("intel commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	progs, invs := map[string]int64{}, map[string]int64{}
	seen := map[string]bool{} // by the current session
	var current string
	for rows.Next() {
		var id, method, line string
		if err := rows.Scan(&id, &method, &line); err != nil {
			return nil, nil, fmt.Errorf("scan intel command: %w", err)
		}
		// A web or database login "command" is its request, not a shell line.
		if p := SessionProto(method); method != "" && p != "ssh" && p != "telnet" {
			continue
		}
		if id != current {
			current = id
			clear(seen)
		}
		for _, c := range commandUses(line) {
			if !seen[c.program] {
				seen[c.program] = true
				progs[c.program]++
			}
			if c.flags != "" && !seen[c.program+" "+c.flags] {
				seen[c.program+" "+c.flags] = true
				invs[c.program+" "+c.flags]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("intel commands: %w", err)
	}
	return topRows(progs, "/sessions?q="), topRows(invs, "/sessions?q="), nil
}

// topRows returns the largest counts as a leaderboard.
func topRows(counts map[string]int64, link string) []StatRow {
	out := make([]StatRow, 0, len(counts))
	for label, n := range counts {
		r := StatRow{Label: label, Count: n}
		if link != "" {
			r.Link = link + url.QueryEscape(label)
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b StatRow) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label)) })
	out = out[:min(len(out), intelRows)]
	fillMaxPercents(out)
	return out
}

// commandUse is one program a command line runs, and the flags it passed.
type commandUse struct {
	program, flags string
}

const maxCommandLine = 8 << 10 // bytes of one command line examined

var (
	programName = regexp.MustCompile(`^[A-Za-z0-9_\[][A-Za-z0-9._+-]{0,31}$`)
	assignment  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// commandUses splits a shell line into the programs it runs. It is a tally,
// not a shell: quoted text stays one word, here-documents end the line, and
// words that cannot name a program are dropped.
func commandUses(line string) []commandUse {
	line = line[:min(len(line), maxCommandLine)]
	line, _, _ = strings.Cut(line, "<<")
	var uses []commandUse
	var words []string
	var word strings.Builder
	var quote rune
	endWord := func() {
		if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	endCommand := func() {
		endWord()
		if u, ok := parseCommand(words); ok {
			uses = append(uses, u)
		}
		words = words[:0]
	}
	prev := ' '
	for _, c := range line {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '&' && (prev == '>' || prev == '<'): // 2>&1
			word.WriteRune(c)
		case strings.ContainsRune(";&|\n()`", c):
			endCommand()
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		default:
			word.WriteRune(c)
		}
		prev = c
	}
	endCommand()
	return uses
}

// prefixes are words that come before the program a command runs.
var prefixes = []string{"sudo", "nohup", "busybox", "setsid", "exec", "command", "if", "then", "else", "elif", "do", "while", "!", "{", "}"}

// parseCommand names the program that the words of one simple command run.
func parseCommand(words []string) (commandUse, bool) {
	for len(words) > 0 {
		switch w := words[0]; {
		case assignment.MatchString(w):
		case slices.Contains(prefixes, path.Base(w)):
		default:
			return namedCommand(w, words[1:])
		}
		words = words[1:]
	}
	return commandUse{}, false
}

func namedCommand(word string, args []string) (commandUse, bool) {
	word = strings.TrimPrefix(word, `\`)
	var u commandUse
	switch {
	case strings.HasPrefix(word, "./") || strings.HasPrefix(word, "/tmp/") || strings.HasPrefix(word, "/dev/shm/"):
		u.program = "./<dropped file>"
	case slices.Contains([]string{"for", "case", "esac", "fi", "done", "in", "["}, word):
		return u, false
	default:
		u.program = path.Base(word)
		if !programName.MatchString(u.program) {
			return u, false
		}
	}
	var flags []string
	for _, a := range args {
		if a == "--" || strings.ContainsAny(a, "<>") {
			break
		}
		if len(a) > 1 && len(a) <= 24 && a[0] == '-' && len(flags) < 6 {
			flags = append(flags, a)
		}
	}
	u.flags = strings.Join(flags, " ")
	return u, true
}
