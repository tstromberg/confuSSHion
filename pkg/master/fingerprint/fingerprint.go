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
	chpasswdRe  = regexp.MustCompile(`(?i)(echo\s+['"]?[A-Za-z0-9_.-]+:)([^'"|\s]+)(['"]?\s*\|\s*chpasswd)`)
	passwdInRe  = regexp.MustCompile(`(?i)(printf\s+['"]?)([^'"|\n]+)(['"]?\s*\|\s*passwd)`)
	hexTokenRe  = regexp.MustCompile(`\b[0-9a-fA-F]{12,}\b`)
	numCanaryRe = regexp.MustCompile(`\b\d{6,}\b`)
	spaceRe     = regexp.MustCompile(`\s+`)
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
			norm := CanonicalizeLine(part)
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

// CanonicalizeLine strips volatile literals (URLs, IPs, temp filenames, random
// numeric/hex canaries, and chpasswd secrets) so identical bot scripts hash
// identically across rotating C2s and sessions.
func CanonicalizeLine(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = urlRe.ReplaceAllString(s, "<URL>")
	s = chpasswdRe.ReplaceAllString(s, "${1}<PASS>${3}")
	s = passwdInRe.ReplaceAllString(s, "${1}<PASS>${3}")
	s = tmpFileRe.ReplaceAllString(s, "/tmp/<TMPFILE>")
	s = ipv4Re.ReplaceAllString(s, "<IP>")
	s = hexTokenRe.ReplaceAllString(s, "<TOKEN>")
	s = numCanaryRe.ReplaceAllString(s, "<NUM>")
	s = spaceRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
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
