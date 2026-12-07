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
)

const hashHexLen = 12

var (
	urlRe       = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s'"` + "`" + `;|&<>()]+`)
	ipv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	tmpFileRe   = regexp.MustCompile(`/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9._-]{3,}`)
	homeDirRe   = regexp.MustCompile(`/(home|Users)/[A-Za-z0-9_.-]+`)
	chpasswdRe  = regexp.MustCompile(`(?i)((?:echo|printf)\s+(?:-[en]+\s+)?['"]?)[A-Za-z0-9_.-]+:([^'"|\s]+)(['"]?\s*\|\s*(?:sudo\s+)?chpasswd)`)
	passwdInRe  = regexp.MustCompile(`(?i)(printf\s+['"]?)([^'"|\n]+)(['"]?\s*\|\s*passwd)`)
	passwdCmdRe = regexp.MustCompile(`((?:^|[;|&(\s])(?:(?:/usr)?/s?bin/)?passwd(?:\s+--?[A-Za-z0-9-]+)*\s+)[A-Za-z_][A-Za-z0-9_.-]*`)
	chownRe     = regexp.MustCompile(`((?:^|[;|&(\s])(?:(?:/usr)?/s?bin/)?chown(?:\s+-[A-Za-z]+)*\s+)[A-Za-z_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_.-]*)?`)
	hexTokenRe  = regexp.MustCompile(`\b[0-9a-fA-F]{12,}\b`)
	numCanaryRe = regexp.MustCompile(`\b\d{6,}\b`)
	spaceRe     = regexp.MustCompile(`\s+`)

	// reservedUserWords are short system path segments, shell keywords, or
	// common utilities that should only be replaced in explicit user contexts
	// (such as ~user, user:pass, user@host, /home/user, passwd, chown) rather
	// than everywhere in a command line.
	reservedUserWords = map[string]bool{
		"all": true, "apt": true, "auto": true, "awk": true, "bash": true, "bin": true,
		"boot": true, "case": true, "cat": true, "cd": true, "chmod": true, "chown": true,
		"chpasswd": true, "cp": true, "curl": true, "dash": true, "dd": true, "default": true,
		"dev": true, "df": true, "dir": true, "dns": true, "do": true, "done": true,
		"du": true, "echo": true, "else": true, "env": true, "esac": true, "etc": true,
		"exec": true, "exit": true, "export": true, "false": true, "fi": true, "find": true,
		"for": true, "ftp": true, "gcc": true, "git": true, "grep": true, "home": true,
		"host": true, "http": true, "https": true, "id": true, "if": true, "in": true,
		"ip": true, "kill": true, "lib": true, "ln": true, "local": true, "localhost": true,
		"log": true, "ls": true, "mail": true, "man": true, "mkdir": true, "mnt": true,
		"mv": true, "nc": true, "none": true, "null": true, "opt": true, "passwd": true,
		"php": true, "proc": true, "ps": true, "pwd": true, "rm": true, "run": true,
		"sbin": true, "scp": true, "sed": true, "set": true, "sh": true, "srv": true,
		"ss": true, "ssh": true, "ssl": true, "stderr": true, "stdin": true, "stdout": true,
		"su": true, "sudo": true, "sys": true, "tar": true, "tcp": true, "tee": true,
		"test": true, "then": true, "tls": true, "tmp": true, "top": true, "touch": true,
		"tr": true, "true": true, "udp": true, "uname": true, "usr": true, "var": true,
		"vi": true, "wc": true, "wget": true, "while": true, "who": true, "whoami": true,
		"yum": true, "zero": true,
	}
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
	C2Hosts         []string
	CommandCount    int
	NeedsLLMRoast   bool
}

// Compute analyzes bundle and produces its canonical personality fingerprint.
func Compute(bundle *ingest.SessionBundle) Result {
	rawCmds := collectCommands(bundle)
	if len(rawCmds) == 0 {
		return zeroCommandResult(bundle)
	}

	c2Set := make(map[string]bool)
	canonSet := make(map[string]bool)
	users := sessionUsernames(bundle)
	var orderedCanon []string
	var rawSorted []string

	for _, cmd := range rawCmds {
		trimmed := strings.TrimSpace(cmd)
		if trimmed == "" {
			continue
		}
		rawSorted = append(rawSorted, trimmed)
		extractC2Hosts(trimmed, c2Set)

		for part := range strings.SplitSeq(trimmed, "\n") {
			norm := canonicalizeLineForUsers(part, users)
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
		C2Hosts:         c2Hosts,
		CommandCount:    len(rawCmds),
		NeedsLLMRoast:   true,
	}
}

// CanonicalizeLine strips volatile literals (URLs, IPs, temp filenames, home
// directory/chpasswd/passwd/chown usernames, random numeric/hex canaries, and
// chpasswd secrets) so identical bot scripts hash identically across rotating
// C2s, accounts, and sessions.
func CanonicalizeLine(line string) string {
	return canonicalizeLineForUsers(line, nil)
}

func canonicalizeLineForUsers(line string, users []string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = urlRe.ReplaceAllString(s, "<URL>")
	s = chpasswdRe.ReplaceAllString(s, "${1}<USER>:<PASS>${3}")
	s = passwdInRe.ReplaceAllString(s, "${1}<PASS>${3}")
	s = passwdCmdRe.ReplaceAllString(s, "${1}<USER>")
	s = chownRe.ReplaceAllString(s, "${1}<USER>")
	s = homeDirRe.ReplaceAllString(s, "/${1}/<USER>")
	s = tmpFileRe.ReplaceAllString(s, "/tmp/<TMPFILE>")
	s = ipv4Re.ReplaceAllString(s, "<IP>")
	s = hexTokenRe.ReplaceAllString(s, "<TOKEN>")
	s = numCanaryRe.ReplaceAllString(s, "<NUM>")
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
	// Standalone "user:secret" line (for example inside a chpasswd heredoc).
	if strings.HasPrefix(line, user+":") && !strings.ContainsAny(line, " \t") && len(line) > len(user)+1 {
		return "<USER>:<PASS>"
	}
	restricted := len(user) < 2 || reservedUserWords[strings.ToLower(user)]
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
		if shouldReplaceUserAt(line, start, end, restricted) {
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

func shouldReplaceUserAt(line string, start, end int, restricted bool) bool {
	if start > 0 && isIdentChar(line[start-1]) {
		return false
	}
	if end < len(line) && isIdentChar(line[end]) {
		return false
	}
	if start > 0 && line[start-1] == '.' {
		return false
	}
	if start > 0 && line[start-1] == '~' {
		return true
	}
	if end < len(line) && (line[end] == ':' || line[end] == '@') && (start == 0 || line[start-1] != '/') {
		return true
	}
	if restricted {
		return false
	}
	if isCommandVerbPos(line, start) {
		return false
	}
	return true
}

func isIdentChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'
}

func isCommandVerbPos(line string, start int) bool {
	prefix := strings.TrimRight(line[:start], " \t")
	if prefix == "" {
		return true
	}
	switch prefix[len(prefix)-1] {
	case ';', '|', '&', '(', '`', '{':
		return true
	default:
		return false
	}
}

func collectCommands(bundle *ingest.SessionBundle) []string {
	if bundle == nil {
		return nil
	}
	var cmds []string
	seenLogin := false
	for i := range bundle.Events {
		ev := bundle.Events[i]
		if ev.Kind == "login" {
			continue
		}
		in := strings.TrimSpace(ev.Input)
		if in == "" {
			continue
		}
		if in == strings.TrimSpace(bundle.LoginCommand) {
			seenLogin = true
		}
		cmds = append(cmds, in)
	}
	if !seenLogin {
		if lc := strings.TrimSpace(bundle.LoginCommand); lc != "" {
			cmds = append([]string{lc}, cmds...)
		}
	}
	return cmds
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
