package humanoid

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// Threshold is the minimum humanoid confidence score (0-100) required to mark
// a session as likely operated by a human rather than an automated bot.
const Threshold = 50

// Result summarizes the multi-signal humanoid classification of a session.
type Result struct {
	Summary       string
	Signals       []string
	Score         int
	WPM           int
	TypoRepairs   int
	OutputFollows int
	IsHumanoid    bool
}

var (
	ptySizeRe = regexp.MustCompile(`width=(\d+)\s+height=(\d+)`)

	botClientTokens = []string{
		"libssh", "paramiko", "asyncssh", "ssh2", "jsch", "ganymed",
		"twisted", "zgrab", "masscan", "pxssh", "fabric", "netmiko",
		"putty_release_0.6", "go-", "ssh-2.0-go",
	}

	humanClientTokens = []string{
		"openssh_8.", "openssh_9.", "openssh_10.", "termius", "tabby",
		"mobaxterm", "securecrt", "blink", "ghostty", "royalts",
		"putty_release_0.7", "putty_release_0.8", "xshell", "iterm",
	}

	genericUnixTokens = map[string]bool{
		"bin": true, "boot": true, "dev": true, "etc": true, "home": true,
		"lib": true, "lib64": true, "media": true, "mnt": true, "opt": true,
		"proc": true, "root": true, "run": true, "sbin": true, "srv": true,
		"sys": true, "tmp": true, "usr": true, "var": true, "local": true,
		"passwd": true, "shadow": true, "group": true, "hosts": true,
		"cpuinfo": true, "meminfo": true, "version": true, "issue": true,
		"profile": true, "bashrc": true, "bash": true, "sh": true, "ksh": true,
		"total": true, "drwx": true, "linux": true, "sunos": true, "unix": true,
		"true": true, "false": true, "null": true, "zero": true, "exit": true,
		"help": true, "info": true, "none": true, "test": true, "user": true,
		"admin": true, "daemon": true, "nobody": true, "wheel": true, "staff": true,
		"syslog": true, "dmesg": true, "cron": true, "sshd": true, "init": true,
		"index": true, "error": true, "found": true, "command": true, "file": true,
		"directory": true, "such": true, "permission": true, "denied": true,
	}
)

// Evaluate classifies whether a session exhibits human terminal idiosyncrasies
// across neuromuscular keystroke telemetry, cross-command typo-repair pairs,
// closed-loop output following, and interactive terminal ergonomics.
func Evaluate(bundle *ingest.SessionBundle) Result {
	if bundle == nil || !isInteractiveProtocol(bundle.AuthMethod) {
		return Result{}
	}

	ks := bundle.Keystrokes
	hasKeystrokeTyping := ks != nil && ks.SingleCharReads >= 5
	if strings.TrimSpace(bundle.LoginCommand) != "" && !hasKeystrokeTyping {
		return Result{}
	}

	var res Result
	var score int
	strongSignal := false

	if ks != nil && ks.TotalReads > 0 {
		ksRes := scoreKeystrokes(ks)
		score += ksRes.score
		res.WPM = ksRes.wpm
		if ksRes.strong {
			strongSignal = true
		}
		res.Signals = append(res.Signals, ksRes.signals...)
	}

	cmds := extractCommandEvents(bundle.Events)

	repairs, firstPair := detectTypoRepairs(cmds)
	res.TypoRepairs = repairs
	if repairs > 0 {
		strongSignal = true
		if repairs == 1 {
			score += 28
			res.Signals = append(res.Signals, "typo repair: "+firstPair)
		} else {
			score += 38
			res.Signals = append(res.Signals, fmt.Sprintf("%d typo repairs", repairs))
		}
	}

	follows := detectOutputFollows(cmds)
	res.OutputFollows = follows
	switch {
	case follows == 1:
		score += 14
		res.Signals = append(res.Signals, "followed output")
	case follows >= 2:
		score += 20
		res.Signals = append(res.Signals, fmt.Sprintf("followed output ×%d", follows))
	default:
	}

	resized, ptyLabel := inspectTerminalErgonomics(bundle.SSHRequests)
	if resized {
		strongSignal = true
		score += 22
		res.Signals = append(res.Signals, "terminal resized")
	}
	if ptyLabel != "" {
		score += 8
		res.Signals = append(res.Signals, ptyLabel)
	}

	if ks == nil && hasExploratoryPacing(cmds) {
		score += 14
		res.Signals = append(res.Signals, "interactive pacing")
	}

	score += scoreClientAndScriptSignals(bundle, cmds, ks)

	if !strongSignal && score >= Threshold {
		score = Threshold - 5
	}
	res.Score = clampInt(score, 0, 100)
	res.IsHumanoid = res.Score >= Threshold
	if res.IsHumanoid {
		res.Summary = FormatSummary(res.Score, res.Signals)
	}
	return res
}

// FormatSummary builds a tooltip-friendly one-line explanation for a humanoid score.
func FormatSummary(score int, signals []string) string {
	if len(signals) == 0 {
		return fmt.Sprintf("Likely human (%d%%)", score)
	}
	return fmt.Sprintf("Likely human (%d%%) — %s", score, strings.Join(signals, ", "))
}

func isInteractiveProtocol(authMethod string) bool {
	m := strings.ToLower(strings.TrimSpace(authMethod))
	switch {
	case m == "", m == "password", m == "publickey", m == "keyboard-interactive",
		m == "ssh", strings.HasPrefix(m, "ssh/"),
		m == "telnet", strings.HasPrefix(m, "telnet/"):
		return true
	default:
		return false
	}
}

type keystrokeScore struct {
	signals []string
	score   int
	wpm     int
	strong  bool
}

func scoreKeystrokes(ks *ingest.KeystrokeStats) keystrokeScore {
	var out keystrokeScore
	singleRatio := float64(ks.SingleCharReads) / float64(ks.TotalReads)

	// Anti-signal: pure multi-byte bursts with zero single-character typing.
	if ks.BurstReads > 0 && ks.SingleCharReads == 0 {
		out.score = -35
		return out
	}
	if ks.TotalReads >= 4 && singleRatio < 0.25 && ks.Backspaces == 0 && ks.ArrowKeys == 0 && ks.TabKeys == 0 {
		out.score -= 20
	}

	// Anti-signal: robotic metronome or superhuman replay speed.
	metronome := ks.IKISamples >= 12 && ks.CVMilli > 0 && ks.CVMilli < 120
	if metronome {
		out.score -= 35
	}
	superhuman := ks.IKISamples >= 8 && ks.MedianIKIMS > 0 && ks.MedianIKIMS < 20
	if superhuman {
		out.score -= 30
	}

	// Human typing speed & single-character delivery.
	if ks.Keystrokes >= 8 && singleRatio >= 0.60 && ks.MedianIKIMS >= 35 && ks.MedianIKIMS <= 750 && !metronome {
		out.wpm = clampInt(12000/ks.MedianIKIMS, 5, 250)
		if ks.Keystrokes >= 18 {
			out.score += 28
		} else {
			out.score += 24
		}
		out.strong = true
		out.signals = append(out.signals, fmt.Sprintf("%d WPM", out.wpm))
	}

	// Natural neuromuscular cadence variance & cognitive burst-pause chunking.
	if ks.IKISamples >= 8 && ks.CVMilli >= 220 && ks.CVMilli <= 2500 {
		out.score += 14
		if ks.BurstPauses >= 2 {
			out.score += 6
		}
		out.strong = true
		out.signals = append(out.signals, "natural cadence")
	}

	// Mid-line typo-fix reflexes (backspace -> retype and realization pause).
	switch {
	case ks.EditResumes >= 2 || (ks.EditResumes >= 1 && ks.BackspaceHesitations >= 1):
		out.score += 28
		out.strong = true
		out.signals = append(out.signals, formatBackspaceSignal(ks.Backspaces, ks.EditResumes))
	case ks.EditResumes >= 1:
		out.score += 22
		out.strong = true
		out.signals = append(out.signals, formatBackspaceSignal(ks.Backspaces, ks.EditResumes))
	case ks.Backspaces >= 3:
		out.score += 18
		out.strong = true
		out.signals = append(out.signals, fmt.Sprintf("%d backspaces", ks.Backspaces))
	case ks.Backspaces >= 1:
		out.score += 14
		out.strong = true
		out.signals = append(out.signals, pluralLabel(ks.Backspaces, "backspace", "backspaces"))
	default:
	}
	if ks.BackspaceHesitations >= 1 {
		out.score += 6
	}

	// Interactive cursor/history navigation and tab completion.
	switch {
	case ks.ArrowKeys > 0 && ks.TabKeys > 0:
		out.score += 16
		out.strong = true
		out.signals = append(out.signals, "arrows & tab")
	case ks.ArrowKeys > 0:
		out.score += 12
		out.strong = true
		out.signals = append(out.signals, pluralLabel(ks.ArrowKeys, "arrow key", "arrow keys"))
	case ks.TabKeys > 0:
		out.score += 10
		out.strong = true
		out.signals = append(out.signals, pluralLabel(ks.TabKeys, "tab key", "tab keys"))
	default:
	}
	if ks.ControlKeys > 0 {
		out.score += 6
		out.signals = append(out.signals, "ctrl keys")
	}

	// Read-think-type turnaround latency after server output.
	switch {
	case ks.ThinkSamples >= 2 && ks.MedianThinkMS >= 400 && ks.MedianThinkMS <= 90_000:
		out.score += 12
		out.signals = append(out.signals, fmt.Sprintf("think %.1fs", float64(ks.MedianThinkMS)/1000.0))
	case ks.ThinkSamples >= 2 && ks.MedianThinkMS < 80 && ks.SingleCharReads == 0:
		out.score -= 15
	default:
	}

	return out
}

func formatBackspaceSignal(backspaces, resumes int) string {
	bsCount := max(backspaces, resumes)
	return fmt.Sprintf("%s (%s)",
		pluralLabel(bsCount, "backspace", "backspaces"),
		pluralLabel(resumes, "typo fix", "typo fixes"))
}

func pluralLabel(count int, singular, plural string) string {
	if count == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", count, plural)
}

func extractCommandEvents(events []ingest.Event) []ingest.Event {
	var cmds []ingest.Event
	for i := range events {
		ev := events[i]
		if ev.Kind == "login" || ev.Kind == "http-response" || ev.Kind == "http-upload" || ev.Kind == "http-submission" {
			continue
		}
		if strings.TrimSpace(ev.Input) == "" {
			continue
		}
		cmds = append(cmds, ev)
	}
	return cmds
}

// detectTypoRepairs finds consecutive command pairs where an errored short
// command is quickly followed by a Damerau-Levenshtein edit-distance 1-2
// correction (e.g. "sl" -> "ls", "whami" -> "whoami", "unmae -a" -> "uname -a").
func detectTypoRepairs(cmds []ingest.Event) (count int, firstPair string) {
	for i := 0; i+1 < len(cmds); i++ {
		prev := cmds[i]
		next := cmds[i+1]
		if !isCommandError(&prev) {
			continue
		}
		if !prev.TS.IsZero() && !next.TS.IsZero() {
			delta := next.TS.Sub(prev.TS)
			if delta < 0 || delta > 45*time.Second {
				continue
			}
		}
		inA := normalizeCmd(prev.Input)
		inB := normalizeCmd(next.Input)
		if !isTypoRepairPair(inA, inB) {
			continue
		}
		count++
		if firstPair == "" {
			firstPair = truncateSignalCmd(inA, 18) + " → " + truncateSignalCmd(inB, 18)
		}
	}
	return count, firstPair
}

func isCommandError(ev *ingest.Event) bool {
	if ev.ExitCode != 0 {
		return true
	}
	out := strings.ToLower(ev.Output)
	return strings.Contains(out, "not found") ||
		strings.Contains(out, "no such file") ||
		strings.Contains(out, "invalid option") ||
		strings.Contains(out, "illegal option") ||
		strings.Contains(out, "syntax error") ||
		strings.Contains(out, "cannot access")
}

func normalizeCmd(src string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(src)), " ")
}

func isTypoRepairPair(prev, next string) bool {
	if prev == "" || next == "" || prev == next {
		return false
	}
	if len(prev) > 80 || len(next) > 80 {
		return false
	}
	if strings.ContainsAny(prev, ";|&\n") || strings.ContainsAny(next, ";|&\n") {
		return false
	}
	// Exact 2-character transposition (sl -> ls, dc -> cd, di -> id).
	if len(prev) == 2 && len(next) == 2 && prev[0] == next[1] && prev[1] == next[0] {
		return true
	}
	dist := damerauLevenshtein(prev, next)
	if dist == 0 || dist > 2 {
		return false
	}
	maxLen := max(len(prev), len(next))
	if maxLen < 3 {
		return false
	}
	// Keep edit ratio tight so unrelated short commands (e.g. "id" -> "ls") do not match.
	return dist*3 <= maxLen
}

// damerauLevenshtein computes optimal string alignment distance including
// single-character insertions, deletions, substitutions, and adjacent transpositions.
func damerauLevenshtein(src, dst string) int {
	ra := []rune(src)
	rb := []rune(dst)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	matrix := make([][]int, la+1)
	for i := range matrix {
		matrix[i] = make([]int, lb+1)
		matrix[i][0] = i
	}
	for j := range lb + 1 {
		matrix[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			best := min(
				matrix[i-1][j]+1,
				matrix[i][j-1]+1,
				matrix[i-1][j-1]+cost,
			)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				best = min(best, matrix[i-2][j-2]+cost)
			}
			matrix[i][j] = best
		}
	}
	return matrix[la][lb]
}

// detectOutputFollows checks whether a later interactive command references a
// distinctive filename or token that appeared in the previous command's output
// (closed-loop reading of the terminal screen).
func detectOutputFollows(cmds []ingest.Event) int {
	if len(cmds) < 2 {
		return 0
	}
	seenInInput := make(map[string]bool)
	for _, tok := range extractTokens(cmds[0].Input) {
		seenInInput[tok] = true
	}

	follows := 0
	for i := 0; i+1 < len(cmds); i++ {
		prev := cmds[i]
		next := cmds[i+1]
		if !prev.TS.IsZero() && !next.TS.IsZero() {
			delta := next.TS.Sub(prev.TS)
			if delta < time.Second || delta > 120*time.Second {
				addInputTokens(seenInInput, next.Input)
				continue
			}
		}
		if len(next.Input) > 100 || strings.Count(next.Input, ";")+strings.Count(next.Input, "&&") >= 2 {
			addInputTokens(seenInInput, next.Input)
			continue
		}
		outTokens := extractDistinctiveOutputTokens(prev.Output)
		if len(outTokens) > 0 {
			for _, tok := range extractTokens(next.Input) {
				if outTokens[tok] && !seenInInput[tok] {
					follows++
					break
				}
			}
		}
		addInputTokens(seenInInput, next.Input)
	}
	return follows
}

func addInputTokens(dst map[string]bool, input string) {
	for _, tok := range extractTokens(input) {
		dst[tok] = true
	}
}

func extractDistinctiveOutputTokens(output string) map[string]bool {
	if output == "" {
		return nil
	}
	if len(output) > 8192 {
		output = output[:8192]
	}
	out := make(map[string]bool)
	for _, tok := range extractTokens(output) {
		if len(tok) < 4 || len(tok) > 48 {
			continue
		}
		if genericUnixTokens[tok] || isNumericToken(tok) {
			continue
		}
		out[tok] = true
	}
	return out
}

func extractTokens(src string) []string {
	fields := strings.FieldsFunc(src, func(rn rune) bool {
		return (rn < 'a' || rn > 'z') &&
			(rn < 'A' || rn > 'Z') &&
			(rn < '0' || rn > '9') &&
			rn != '.' && rn != '_' && rn != '-'
	})
	out := make([]string, 0, len(fields))
	for _, fld := range fields {
		clean := strings.Trim(strings.ToLower(fld), ".-")
		if len(clean) >= 3 {
			out = append(out, clean)
		}
	}
	return out
}

func isNumericToken(tok string) bool {
	for i := range len(tok) {
		c := tok[i]
		if (c < '0' || c > '9') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func inspectTerminalErgonomics(reqs []ingest.SSHRequest) (resized bool, ptyLabel string) {
	for i := range reqs {
		req := reqs[i]
		switch req.Type {
		case "window-change":
			resized = true
		case "pty-req":
			if ptyLabel != "" {
				continue
			}
			m := ptySizeRe.FindStringSubmatch(req.Value)
			if len(m) != 3 {
				continue
			}
			w, errW := strconv.Atoi(m[1])
			h, errH := strconv.Atoi(m[2])
			if errW != nil || errH != nil {
				continue
			}
			if w >= 40 && h >= 10 && !isDefaultPTYSize(w, h) {
				ptyLabel = fmt.Sprintf("%d×%d PTY", w, h)
			}
		default:
		}
	}
	return resized, ptyLabel
}

func isDefaultPTYSize(width, height int) bool {
	return (width == 80 && (height == 24 || height == 25 || height == 40)) ||
		(width == 100 && height == 40)
}

func hasExploratoryPacing(cmds []ingest.Event) bool {
	if len(cmds) < 3 {
		return false
	}
	totalLen := 0
	distinct := make(map[string]bool, len(cmds))
	var pauses []float64
	for i := range cmds {
		in := strings.TrimSpace(cmds[i].Input)
		if strings.Count(in, ";")+strings.Count(in, "&&") >= 3 {
			return false
		}
		totalLen += len(in)
		distinct[in] = true
		if i > 0 && !cmds[i].TS.IsZero() && !cmds[i-1].TS.IsZero() {
			sec := cmds[i].TS.Sub(cmds[i-1].TS).Seconds()
			if sec >= 2 && sec <= 120 {
				pauses = append(pauses, sec)
			}
		}
	}
	if len(distinct) < 3 || totalLen/len(cmds) > 45 || len(pauses) < 2 {
		return false
	}
	// Require non-zero variance so fixed-interval sleep bots do not match.
	var sum float64
	for _, sec := range pauses {
		sum += sec
	}
	mean := sum / float64(len(pauses))
	var sq float64
	for _, sec := range pauses {
		d := sec - mean
		sq += d * d
	}
	std := math.Sqrt(sq / float64(len(pauses)))
	return std >= 0.8
}

func scoreClientAndScriptSignals(bundle *ingest.SessionBundle, cmds []ingest.Event, ks *ingest.KeystrokeStats) int {
	delta := 0
	hasScriptChain := false
	for i := range cmds {
		in := cmds[i].Input
		if strings.Count(in, ";")+strings.Count(in, "&&") >= 4 {
			hasScriptChain = true
			break
		}
	}
	hasHumanEdits := ks != nil && (ks.EditResumes > 0 || ks.Backspaces >= 2)
	if hasScriptChain && !hasHumanEdits {
		delta -= 25
	}

	cv := strings.ToLower(strings.TrimSpace(bundle.ClientVersion))
	if cv != "" {
		for _, tok := range botClientTokens {
			if strings.Contains(cv, tok) {
				delta -= 28
				return delta
			}
		}
		for _, tok := range humanClientTokens {
			if strings.Contains(cv, tok) {
				delta += 4
				break
			}
		}
	}
	return delta
}

func truncateSignalCmd(cmd string, maxLen int) string {
	if len(cmd) <= maxLen {
		return cmd
	}
	return cmd[:maxLen-1] + "…"
}

func clampInt(val, lo, hi int) int {
	if val < lo {
		return lo
	}
	if val > hi {
		return hi
	}
	return val
}
