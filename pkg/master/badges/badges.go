// Package badges computes deterministic "Shame Badges", missing command lists,
// comedy scores, and instant fallback roasts for ingested honeypot sessions.
package badges

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// Assessment is the deterministic roast & badge analysis for one session.
type Assessment struct {
	FallbackName      string
	FallbackLatin     string
	FallbackArchetype string
	FallbackRoast     string
	FallbackDignity   string
	Badges            []string
	MissingCommands   []string
	ErrorCount        int
	ComedyScore       int
}

var (
	linuxOnlyCmdRe = regexp.MustCompile(`(?i)\b(apt|apt-get|yum|dnf|pacman|systemctl|service|lscpu|lsblk|ip\s+a|dpkg|rpm|apk)\b|/proc/cpuinfo`)
	cryptoRe       = regexp.MustCompile(`(?i)\b(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|nproc|lscpu)\b|stratum\+tcp|/proc/cpuinfo`)
	ciscoRe        = regexp.MustCompile(`(?i)^\s*(enable|system|shell|sh|configure\s+terminal|show\s+version)\s*$`)
	typoRe         = regexp.MustCompile(`(?i)\b(unmae|whami|whoam|cd/|ls-la|cat/etc|GET\s+/|POST\s+/|HTTP/1\.)`)
	notFoundRe     = regexp.MustCompile(`(?m)(?:^|:\s*)([A-Za-z0-9._/+@-]+):\s*(?:command )?not found\b`)
	notFound2Re    = regexp.MustCompile(`(?m)ksh93?:\s*([A-Za-z0-9._/+@-]+):\s*not found\b`)

	awfulPasswords = map[string]bool{
		"123456": true, "12345": true, "1234": true, "12345678": true,
		"123456789": true, "password": true, "admin": true, "root": true,
		"toor": true, "qwerty": true, "ubuntu": true, "test": true,
		"guest": true, "user": true, "pass": true, "123123": true,
		"oracle": true, "postgres": true, "alpine": true, "raspberry": true,
		"changeme": true, "welcome": true, "letmein": true, "000000": true,
	}
)

// Evaluate inspects a session bundle and returns deterministic badges, missing
// command hits, comedy score, and an instant fallback roast.
func Evaluate(bundle *ingest.SessionBundle, cmdCount int) Assessment {
	var res Assessment
	if bundle == nil {
		return res
	}

	badgeSet := make(map[string]bool)
	missingSet := make(map[string]bool)
	addBadge := func(name string) { badgeSet[name] = true }

	nonLinux := isNonLinuxOrExoticArch(bundle.OS, bundle.Arch, bundle.Env)
	allIn, allOut := concatEvents(bundle)
	lowerIn := strings.ToLower(allIn)
	lowerOut := strings.ToLower(allOut)

	if cmdCount == 0 {
		addBadge("DOORBELL-DITCHER")
	}

	if awfulPasswords[strings.ToLower(strings.TrimSpace(bundle.Password))] {
		addBadge("PASSWORD-CRIME")
	}

	rejectedAuth := 0
	for i := range bundle.AuthAttempts {
		if !bundle.AuthAttempts[i].Accepted {
			rejectedAuth++
		}
	}
	if rejectedAuth >= 5 {
		addBadge("PERSISTENT-NUISANCE")
	}

	if bundle.LLMCalls >= 2 {
		addBadge("BOT-VS-LLM")
	}

	for i := range bundle.Events {
		ev := bundle.Events[i]
		if ev.Kind == "login" {
			continue
		}
		if ev.ExitCode != 0 {
			res.ErrorCount++
		}
		for _, m := range notFoundRe.FindAllStringSubmatch(ev.Output, -1) {
			if cmd := cleanMissingCmd(m[1]); cmd != "" {
				missingSet[cmd] = true
			}
		}
		for _, m := range notFound2Re.FindAllStringSubmatch(ev.Output, -1) {
			if cmd := cleanMissingCmd(m[1]); cmd != "" {
				missingSet[cmd] = true
			}
		}
		if strings.Count(ev.Input, ";")+strings.Count(ev.Input, "&&") >= 4 {
			addBadge("BLIND-SCRIPTER")
		}
		if ciscoRe.MatchString(ev.Input) {
			addBadge("CISCO-LOST-IN-UNIX")
		}
	}

	if nonLinux && (linuxOnlyCmdRe.MatchString(allIn) || strings.Contains(lowerIn, "x86_64") || strings.Contains(lowerIn, "amd64")) {
		addBadge("WRONG-ARCH")
	}
	if cryptoRe.MatchString(allIn) {
		addBadge("CRYPTO-BRO")
	}
	if typoRe.MatchString(allIn) {
		addBadge("TYPO-FIEND")
	}
	hasFetchErr := strings.Contains(lowerOut, "404 not found") ||
		strings.Contains(lowerOut, "connection refused") ||
		strings.Contains(lowerOut, "could not resolve")
	if hasFetchErr && strings.Contains(lowerIn, "chmod") {
		addBadge("CHMOD-A-404")
	}

	hostileSamples := 0
	for i := range bundle.Samples {
		v := atomdrift.ParseVerdict(bundle.Samples[i].Verdict)
		if v != nil && v.IsNotable() {
			hostileSamples++
		}
	}
	if hostileSamples > 0 || len(bundle.Samples) > 0 {
		addBadge("LOOT-DONOR")
	}

	res.Badges = sortedKeys(badgeSet)
	res.MissingCommands = sortedKeys(missingSet)

	// Compute Comedy/Embarrassment score (higher = funnier to feature).
	score := cmdCount * 5
	score += res.ErrorCount * 6
	score += len(res.MissingCommands) * 7
	score += bundle.LLMCalls * 12
	score += len(bundle.Samples) * 15
	score += hostileSamples * 20
	score += len(res.Badges) * 8
	if nonLinux && cmdCount > 0 {
		score += 10
	}
	dur := bundle.EndTime.Sub(bundle.StartTime)
	if dur > 0 {
		score += min(int(dur.Seconds()/5), 40)
	}
	if cmdCount == 0 {
		score = 1
	}
	res.ComedyScore = score

	fillFallbackRoast(bundle, &res, cmdCount)
	return res
}

// BadgeLabel returns a short, immediately understandable display label for a badge code.
func BadgeLabel(badge string) string {
	switch badge {
	case "WRONG-ARCH":
		return "Wrong OS"
	case "BLIND-SCRIPTER":
		return "Blind One-Liner"
	case "CHMOD-A-404":
		return "Executed a 404"
	case "CRYPTO-BRO":
		return "Crypto Miner"
	case "BOT-VS-LLM":
		return "Fooled by LLM"
	case "PASSWORD-CRIME":
		return "Default Password"
	case "CISCO-LOST-IN-UNIX":
		return "Router Bot"
	case "PERSISTENT-NUISANCE":
		return "Brute-Forcer"
	case "DOORBELL-DITCHER":
		return "No Commands"
	case "TYPO-FIEND":
		return "Syntax Typo"
	case "LOOT-DONOR":
		return "Dropped File"
	case "WORLD-TOURIST":
		return "3+ OSes Hit"
	case "CHAMELEON":
		return "OS-Adaptive"
	case "OS-SNOB":
		return "Linux-Only"
	default:
		return badge
	}
}

// BadgeDescription returns a short tooltip-friendly explanation of a badge.
func BadgeDescription(badge string) string {
	switch badge {
	case "WRONG-ARCH":
		return "Tried Linux/x86 commands on an exotic OS or architecture"
	case "BLIND-SCRIPTER":
		return "Chained 5+ commands in one line without checking exit codes"
	case "CHMOD-A-404":
		return "Tried to chmod +x and execute a failed download or 404 page"
	case "CRYPTO-BRO":
		return "Went looking for CPU cores or a crypto-miner"
	case "BOT-VS-LLM":
		return "Went off-script and stayed to interact with the LLM fallback"
	case "PASSWORD-CRIME":
		return "Logged in using a cliché default password (like root, admin, or 123456)"
	case "CISCO-LOST-IN-UNIX":
		return "Typed Cisco/router CLI commands into a Unix shell"
	case "PERSISTENT-NUISANCE":
		return "Hammered through 5+ rejected login attempts"
	case "DOORBELL-DITCHER":
		return "Logged in, typed nothing, and immediately disconnected"
	case "TYPO-FIEND":
		return "Botched basic command syntax or sent raw HTTP over SSH"
	case "LOOT-DONOR":
		return "Dropped a file captured for Atomdrift Beamline analysis"
	case "WORLD-TOURIST":
		return "Got fooled by 3+ different honeypot OS personas"
	case "CHAMELEON":
		return "Switched playbooks depending on which OS persona it landed on"
	case "OS-SNOB":
		return "Ran commands on Linux but bailed out on non-Linux OSes"
	default:
		return badge
	}
}

func fillFallbackRoast(bundle *ingest.SessionBundle, res *Assessment, cmdCount int) {
	osLabel := bundle.OS
	if osLabel == "" {
		osLabel = bundle.Env
	}
	has := func(b string) bool { return slices.Contains(res.Badges, b) }

	switch {
	case cmdCount == 0:
		res.FallbackName = "The Doorbell Ditcher"
		res.FallbackLatin = "Scannerus dingdongus"
		res.FallbackArchetype = "Drive-By Checker"
		res.FallbackRoast = fmt.Sprintf("Broke into %s (%s), realized it had no plan, and fled instantly.", bundle.Hostname, osLabel)
		res.FallbackDignity = "0/10 — forgot why it knocked"
	case has("CHMOD-A-404"):
		res.FallbackName = "The 404 Executor"
		res.FallbackLatin = "Botulus optimisticus"
		res.FallbackArchetype = "Blind Dropper"
		res.FallbackRoast = fmt.Sprintf("Tried to download malware onto %s, failed, and boldly attempted to chmod +x the wreckage anyway.", osLabel)
		res.FallbackDignity = "1/10 — defeated by HTTP"
	case has("WRONG-ARCH") && has("CRYPTO-BRO"):
		res.FallbackName = "The Architecture-Blind Crypto Tourist"
		res.FallbackLatin = "Minerus sparc-blindus"
		res.FallbackArchetype = "Crypto-Miner Scout"
		res.FallbackRoast = fmt.Sprintf("Showed up on %s (%s) demanding Linux CPU stats and crypto-miner tools. Zero situational awareness.",
			osLabel, bundle.Arch)
		res.FallbackDignity = "1/10 — never read uname -a"
	case has("WRONG-ARCH"):
		res.FallbackName = "The Linux-Only Time Traveler"
		res.FallbackLatin = "Botulus apt-getus"
		res.FallbackArchetype = "Confused Linux Bot"
		res.FallbackRoast = fmt.Sprintf("Mistook %s (%s) for an Ubuntu box and racked up %d errors refusing to take the hint.",
			osLabel, bundle.Arch, res.ErrorCount)
		res.FallbackDignity = fmt.Sprintf("2/10 — defeated by %s", osLabel)
	case has("CISCO-LOST-IN-UNIX"):
		res.FallbackName = "The Lost Router Goblin"
		res.FallbackLatin = "Telnetus misplacedus"
		res.FallbackArchetype = "Router Bot"
		res.FallbackRoast = fmt.Sprintf("Typed router CLI commands into %s hoping a 2009 Linksys would answer.", osLabel)
		res.FallbackDignity = "1/10 — wrong decade, wrong protocol"
	case has("BOT-VS-LLM"):
		res.FallbackName = "The Hallucination Conversationalist"
		res.FallbackLatin = "Botulus gullibilis"
		res.FallbackArchetype = "Interactive Intruder"
		res.FallbackRoast = fmt.Sprintf("Stayed on %s long enough to trigger %d LLM hallucinations and believed every word.",
			bundle.Hostname, bundle.LLMCalls)
		res.FallbackDignity = "3/10 — argued with a mirage"
	case has("BLIND-SCRIPTER"):
		res.FallbackName = "The Semicolon Firehose"
		res.FallbackLatin = "Pipelinus blindus"
		res.FallbackArchetype = "One-Liner Dropper"
		res.FallbackRoast = fmt.Sprintf("Fired an entire semicolon-chained script into %s without reading a single line of stderr.", osLabel)
		res.FallbackDignity = "2/10 — allergic to exit codes"
	case has("CRYPTO-BRO"):
		res.FallbackName = "The Coin-Hungry Opportunist"
		res.FallbackLatin = "Minerus desperatus"
		res.FallbackArchetype = "Crypto-Miner Scout"
		res.FallbackRoast = fmt.Sprintf("Immediately counted CPUs on %s hoping for free hash rate on a fake machine.", osLabel)
		res.FallbackDignity = "2/10 — mining pure imagination"
	default:
		res.FallbackName = "The Unsolicited Tourist"
		res.FallbackLatin = "Botulus genericus"
		res.FallbackArchetype = "SSH Opportunist"
		res.FallbackRoast = fmt.Sprintf("Dropped %d command(s) onto %s (%s) and left empty-handed with %d error(s).",
			cmdCount, bundle.Hostname, osLabel, res.ErrorCount)
		res.FallbackDignity = "3/10 — mildly embarrassing"
	}
}

func isNonLinuxOrExoticArch(osName, arch, env string) bool {
	combined := strings.ToLower(osName + " " + env)
	for _, token := range []string{
		"solaris", "sunos", "haiku", "beos", "openbsd", "freebsd", "netbsd",
		"aix", "irix", "hpux", "hp-ux", "ultrix", "unicos", "nextstep",
		"plan9", "plan 9", "inferno", "openvms", "vms", "windows", "hurd", "arcaos", "os/2",
	} {
		if strings.Contains(combined, token) {
			return true
		}
	}
	archLower := strings.ToLower(arch)
	for _, token := range []string{"sparc", "riscv", "mips", "ppc", "vax", "alpha"} {
		if strings.Contains(archLower, token) {
			return true
		}
	}
	return false
}

func concatEvents(bundle *ingest.SessionBundle) (inputs, outputs string) {
	var inB, outB strings.Builder
	if bundle.LoginCommand != "" {
		inB.WriteString(bundle.LoginCommand)
		inB.WriteByte('\n')
	}
	for i := range bundle.Events {
		ev := bundle.Events[i]
		if ev.Input != "" {
			inB.WriteString(ev.Input)
			inB.WriteByte('\n')
		}
		if ev.Output != "" {
			outB.WriteString(ev.Output)
			outB.WriteByte('\n')
		}
	}
	return inB.String(), outB.String()
}

func cleanMissingCmd(raw string) string {
	cmd := strings.TrimSpace(raw)
	if idx := strings.LastIndex(cmd, "/"); idx >= 0 && idx < len(cmd)-1 {
		cmd = cmd[idx+1:]
	}
	cmd = strings.Trim(cmd, `"'`)
	switch cmd {
	case "", "bash", "-bash", "sh", "-sh", "ksh", "ksh93", "zsh", "line":
		return ""
	default:
	}
	if len(cmd) > 40 {
		return ""
	}
	return cmd
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
