// Package fingerprint canonicalizes SSH session commands into stable bot
// personality hashes (sort -u after stripping volatile IPs, URLs, temp paths,
// and random echo canaries), plus extracts opening moves and C2 hosts for
// cross-OS alter-ego linking.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
)

const hashHexLen = 12

var (
	urlRe          = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s'"` + "`" + `;|&<>()]+`)
	ipv4Re         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	tmpFileRe      = regexp.MustCompile(`/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9._-]{3,}`)
	chpasswdRe     = regexp.MustCompile(`(?i)((?:echo|printf)\s+(?:-[en]+\s+)?['"]?)[A-Za-z0-9_.-]+:([^'"|\s]+)(['"]?\s*\|\s*(?:sudo\s+)?chpasswd)`)
	passwdInRe     = regexp.MustCompile(`(?i)((?:echo|printf)\s+(?:-[en]+\s+)?['"]?)([^'"|\n]+)(['"]?\s*\|\s*(?:sudo\s+)?passwd)`)
	sshKeyRe       = regexp.MustCompile(`\b(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-(?:nistp256|nistp384|nistp521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+AAA[A-Za-z0-9+/=]{12,}`)
	uuidRe         = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hexEscapeRunRe = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){3,}`)
	spaceRe        = regexp.MustCompile(`\s+`)
)

// Result holds deterministic behavioral fingerprints extracted from a session.
type Result struct {
	PersonalityHash string
	ExactHash       string
	OpeningHash     string
	CanonicalText   string
	StaticName      string
	StaticLatin     string
	StaticArchetype string
	StaticRoast     string
	StaticDignity   string
	RawCommands     []string
	CanonicalLines  []string
	OrderedLines    []string
	C2Hosts         []string
	CommandCount    int
	NeedsLLMRoast   bool
}

// Compute analyzes bundle and produces its canonical personality fingerprint.
func Compute(bundle *ingest.SessionBundle) Result {
	rawCmds, commandCount := collectCommands(bundle)
	if len(rawCmds) == 0 {
		res := zeroCommandResult(bundle)
		res.CommandCount = commandCount
		return res
	}

	c2Set := make(map[string]bool)
	canonSet := make(map[string]bool)
	canonCache := make(map[string]string)
	c2Seen := make(map[string]bool)
	users := sessionUsernames(bundle)
	var orderedCanon []string
	var rawSorted []string

	for _, cmd := range rawCmds {
		trimmed := strings.TrimSpace(cmd)
		if trimmed == "" {
			continue
		}
		rawSorted = append(rawSorted, trimmed)
		if !c2Seen[trimmed] {
			c2Seen[trimmed] = true
			extractC2Hosts(trimmed, c2Set)
		}

		for part := range strings.SplitSeq(trimmed, "\n") {
			norm, ok := canonCache[part]
			if !ok {
				norm = canonicalizeLineForUsers(part, users)
				canonCache[part] = norm
			}
			if norm == "" {
				continue
			}
			orderedCanon = append(orderedCanon, norm)
			canonSet[norm] = true
		}
	}

	if len(canonSet) == 0 {
		return zeroCommandResult(bundle)
	}

	canonLines := make([]string, 0, len(canonSet))
	for line := range canonSet {
		canonLines = append(canonLines, line)
	}
	slices.Sort(canonLines)
	slices.Sort(rawSorted)
	rawSorted = slices.Compact(rawSorted)

	c2Hosts := make([]string, 0, len(c2Set))
	for host := range c2Set {
		c2Hosts = append(c2Hosts, host)
	}
	slices.Sort(c2Hosts)

	canonText := strings.Join(canonLines, "\n")
	rawText := strings.Join(rawSorted, "\n")

	openingCount := min(2, len(orderedCanon))
	openingText := strings.Join(orderedCanon[:openingCount], "\n")

	return Result{
		PersonalityHash: shortHash("p:" + canonText),
		ExactHash:       shortHash("e:" + rawText),
		OpeningHash:     shortHash("o:" + openingText),
		CanonicalText:   canonText,
		RawCommands:     rawCmds,
		CanonicalLines:  canonLines,
		OrderedLines:    orderedCanon,
		C2Hosts:         c2Hosts,
		CommandCount:    commandCount,
		NeedsLLMRoast:   true,
	}
}

// CanonicalizeLine strips volatile literals (URLs, IPs, temp filenames, random
// numeric/hex/password tokens, SSH key bodies, and chpasswd/passwd secrets) so identical bot
// scripts hash identically across rotating C2s, accounts, and sessions.
func CanonicalizeLine(line string) string {
	return canonicalizeLineForUsers(line, nil)
}

func canonicalizeLineForUsers(line string, users []string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = sshKeyRe.ReplaceAllString(s, "${1} <key>")
	s = urlRe.ReplaceAllString(s, "<URL>")
	s = chpasswdRe.ReplaceAllString(s, "${1}<USER>:<PASS>${3}")
	s = passwdInRe.ReplaceAllString(s, "${1}<PASS>${3}")
	s = tmpFileRe.ReplaceAllString(s, "/tmp/<TMPFILE>")
	s = ipv4Re.ReplaceAllString(s, "<IP>")
	s = replaceUUIDs(s)
	s = hexEscapeRunRe.ReplaceAllString(s, "<HEX>")
	s = replaceHexAndNumTokens(s)
	for _, user := range users {
		s = scrubSessionUser(s, user)
	}
	s = spaceRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func sessionUsernames(bundle *ingest.SessionBundle) []string {
	if bundle == nil {
		return nil
	}
	var raw []string
	add := func(val string) {
		val = strings.TrimSpace(val)
		if val == "" || slices.Contains(raw, val) {
			return
		}
		raw = append(raw, val)
	}
	add(bundle.AuthUser)
	add(bundle.User)
	if proto, role, ok := strings.Cut(strings.ToLower(strings.TrimSpace(bundle.AuthMethod)), "/"); ok {
		switch proto {
		case "postgres", "postgresql", "pgsql", "styx":
			_, origRole, _ := strings.Cut(strings.TrimSpace(bundle.AuthMethod), "/")
			if role != "" {
				add(origRole)
			}
		default:
		}
	}
	slices.SortFunc(raw, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return raw
}

func scrubSessionUser(line, user string) string {
	if user == "" || !strings.Contains(line, user) {
		return line
	}
	var sb strings.Builder
	sb.Grow(len(line))
	pos := 0
	for {
		idx := strings.Index(line[pos:], user)
		if idx < 0 {
			sb.WriteString(line[pos:])
			break
		}
		start := pos + idx
		end := start + len(user)
		leftOK := start == 0 || !isWordChar(line[start-1])
		rightOK := end == len(line) || !isWordChar(line[end])
		if leftOK && rightOK {
			sb.WriteString(line[pos:start])
			sb.WriteString("<USER>")
			pos = end
			continue
		}
		sb.WriteString(line[pos:end])
		pos = end
	}
	return sb.String()
}

func isWordChar(ch byte) bool {
	return isAlnum(ch) || ch == '_'
}

func isAlnum(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
}

func replaceUUIDs(s string) string {
	matches := uuidRe.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	pos := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if (start > 0 && isAlnum(s[start-1])) || (end < len(s) && isAlnum(s[end])) {
			continue
		}
		sb.WriteString(s[pos:start])
		sb.WriteString("<TOKEN>")
		pos = end
	}
	if pos == 0 {
		return s
	}
	sb.WriteString(s[pos:])
	return sb.String()
}

// replaceHexAndNumTokens replaces alphanumeric runs (delimited by any
// non-alphanumeric character, including '_', '-', and backslash escapes such as
// \n/\r/\t) that look like random hex tokens/hashes, numeric canaries, or short
// random mixed-alphanumeric passwords (8-20 chars, excluding longer blobs like
// base64 payloads or SSH keys).
func replaceHexAndNumTokens(line string) string {
	skipRandomPass := strings.Contains(strings.ToLower(line), "base64")
	var sb strings.Builder
	pos := 0
	for i := 0; i < len(line); {
		if !isAlnum(line[i]) {
			i++
			continue
		}
		// Treat \n, \r, \t inside quoted shell strings (e.g. "user\nPass123")
		// as delimiters rather than part of the following token.
		if i > 0 && line[i-1] == '\\' && (line[i] == 'n' || line[i] == 'r' || line[i] == 't') && i+1 < len(line) && isAlnum(line[i+1]) {
			i++
			continue
		}
		start := i
		allHex := true
		hasDigit := false
		hasLower := false
		hasUpper := false
		hasHexAlpha := false
		transitions := 0
		prevClass := 0
		for i < len(line) && isAlnum(line[i]) {
			ch := line[i]
			var class int
			switch {
			case ch >= '0' && ch <= '9':
				hasDigit = true
				class = 1
			case ch >= 'a' && ch <= 'z':
				hasLower = true
				if ch <= 'f' {
					hasHexAlpha = true
				} else {
					allHex = false
				}
				class = 2
			default:
				hasUpper = true
				if ch <= 'F' {
					hasHexAlpha = true
				} else {
					allHex = false
				}
				class = 3
			}
			if prevClass != 0 && class != prevClass {
				transitions++
			}
			prevClass = class
			i++
		}
		tokLen := i - start
		var repl string
		switch {
		case allHex && tokLen >= 12:
			repl = "<TOKEN>"
		case allHex && hasDigit && hasHexAlpha && tokLen >= 8:
			repl = "<TOKEN>"
		case allHex && hasDigit && !hasHexAlpha && tokLen >= 6:
			repl = "<NUM>"
		case !skipRandomPass && tokLen >= 8 && tokLen <= 20 && hasLower && hasUpper && hasDigit && transitions >= 5:
			repl = "<TOKEN>"
		default:
		}
		if repl != "" {
			if sb.Len() == 0 {
				sb.Grow(len(line))
			}
			sb.WriteString(line[pos:start])
			sb.WriteString(repl)
			pos = i
		}
	}
	if pos == 0 {
		return line
	}
	sb.WriteString(line[pos:])
	return sb.String()
}

// CountCommands returns the number of recorded commands represented by the
// bundle, including requests and statements in protocol transcript batches.
func CountCommands(bundle *ingest.SessionBundle) int {
	_, count := collectCommands(bundle)
	return count
}

func collectCommands(bundle *ingest.SessionBundle) ([]string, int) {
	if bundle == nil {
		return nil, 0
	}
	method := strings.ToLower(strings.TrimSpace(bundle.AuthMethod))
	if method == "redis" || strings.HasPrefix(method, "redis/") {
		return collectRedisCommands(bundle.Events)
	}
	// PostgreSQL stores the opening statement in its own batch as well as
	// in the database-qualified login command. Merged logins can carry a
	// copy of that login command in an exec event.
	firstSQL := make(map[string]string)
	for _, ev := range bundle.Events {
		if ev.Kind == "sql" && strings.TrimSpace(ev.Input) != "" && firstSQL[ev.LoginSID] == "" {
			firstSQL[ev.LoginSID] = strings.TrimSpace(ev.Input)
		}
	}
	var cmds []string
	var count int
	loginCommand := strings.TrimSpace(bundle.LoginCommand)
	seenLogin := false
	for _, ev := range bundle.Events {
		if ev.Kind == "login" || ev.Kind == "xfer" {
			continue
		}
		in := strings.TrimSpace(ev.Input)
		eventCount := 0
		if in != "" {
			eventCount = 1
			cmds = append(cmds, in)
			seenLogin = seenLogin || in == loginCommand
		}
		switch ev.Kind {
		case "sql":
			transcript := ev.Output
			if transcript == "" {
				transcript = in
			}
			eventCount = max(eventCount, pgsql.AuditStatementCount(transcript))
		case "exec":
			if sameSQLLogin(in, firstSQL[ev.LoginSID]) {
				eventCount = 0
			}
		}
		count += eventCount
	}
	if !seenLogin && loginCommand != "" {
		cmds = append([]string{loginCommand}, cmds...)
		if !sameSQLLogin(loginCommand, firstSQL[bundle.SID]) && !sameSQLLogin(loginCommand, firstSQL[""]) {
			count++
		}
	}
	return cmds, count
}

func collectRedisCommands(events []ingest.Event) ([]string, int) {
	var cmds []string
	var count int
	for _, ev := range events {
		switch ev.Kind {
		case "redis":
			var first string
			for _, exchange := range ingest.RedisExchanges(ev.Output) {
				if exchange.IsCommand {
					count++
					if first == "" {
						first = exchange.Input
					}
				}
			}
			if first != "" {
				cmds = append(cmds, first)
			}
		case "cmd":
			if in := strings.TrimSpace(ev.Input); in != "" {
				cmds = append(cmds, in)
				count++
			}
		}
	}
	return cmds, count
}

func sameSQLLogin(loginCommand, firstSQL string) bool {
	if firstSQL == "" || !strings.HasPrefix(loginCommand, "-- database: ") {
		return false
	}
	_, stmt, ok := strings.Cut(loginCommand, "\n")
	if !ok {
		return false
	}
	stmt = strings.TrimSpace(stmt)
	prefix, truncated := strings.CutSuffix(stmt, "...")
	return stmt == firstSQL || (truncated && prefix != "" && strings.HasPrefix(firstSQL, prefix))
}

func zeroCommandResult(bundle *ingest.SessionBundle) Result {
	banner := "unknown-client"
	if bundle != nil && strings.TrimSpace(bundle.ClientVersion) != "" {
		banner = strings.TrimSpace(bundle.ClientVersion)
	}
	method := "ssh"
	if bundle != nil && bundle.AuthMethod != "" {
		method = bundle.AuthMethod
	}
	key := "empty:" + method + ":" + normalizeBanner(banner)
	name := "The Doorbell Ditcher"
	latin := "Scannerus dingdongus"
	archetype := "Drive-By Auth Checker"
	roast := "Spent precious electricity guessing a password, got handed a root shell, panicked, and hung up without typing a single byte."
	dignity := "0/10 — forgot why it knocked"
	if bundle != nil && strings.EqualFold(bundle.LoginCommand, "sftp") {
		name = "The SFTP Window-Shopper"
		latin = "Transferus indecisivus"
		archetype = "SFTP Browser"
		roast = "Opened an SFTP subsystem, stared into the void of a fake filesystem, and left empty-handed."
		dignity = "1/10 — just browsing"
	}
	return Result{
		PersonalityHash: shortHash(key),
		ExactHash:       shortHash(key),
		OpeningHash:     "",
		CanonicalText:   "<no commands sent>",
		StaticName:      name,
		StaticLatin:     latin,
		StaticArchetype: archetype,
		StaticRoast:     roast,
		StaticDignity:   dignity,
		CommandCount:    0,
		NeedsLLMRoast:   false,
	}
}

func normalizeBanner(banner string) string {
	// Keep the client family prefix (e.g. SSH-2.0-libssh2) so minor patch versions merge.
	clean := strings.TrimSpace(banner)
	if idx := strings.IndexAny(clean, " \t"); idx > 0 {
		clean = clean[:idx]
	}
	if len(clean) > 32 {
		clean = clean[:32]
	}
	return clean
}

func extractC2Hosts(cmd string, out map[string]bool) {
	for _, rawURL := range urlRe.FindAllString(cmd, -1) {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
		if host != "" && host != "localhost" && host != "127.0.0.1" {
			out[host] = true
		}
	}
}

func shortHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:hashHexLen]
}
