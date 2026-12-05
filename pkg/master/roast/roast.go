// Package roast asynchronously names and roasts newly discovered bot
// personalities using an OpenAI-compatible LLM (one call per unique species).
package roast

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"github.com/tstromberg/confuSSHion/pkg/notify"
	"k8s.io/klog/v2"
)

const (
	defaultInterval  = 30 * time.Second
	roastTimeout     = 90 * time.Second
	defaultBackoff   = 1 * time.Minute
	maxRoastBackoff  = 6 * time.Hour
	maxRoastAttempts = 8
	systemPrompt     = "Irreverent, deadpan nature-documentary narrator naming bot species caught in honeypots " +
		"(SSH, Telnet, HTTP/HTTPS web exploits, Postgres, Docker).\n" +
		"You are shown ONLY what the bot itself sent (never the victim machine or its replies). " +
		"Focus strictly on the bot's own habits: entry vector, commands, headers/client, and stubborn retries. " +
		"NEVER invent or mention any victim OS, hostname, or login password in any field (name, roast, dignity_score, or signature_move).\n" +
		"Avoid clichés (\"digital predator\", \"hapless intruder\", \"cybercriminal\").\n" +
		"Reply ONLY with one JSON object (no markdown):\n" +
		`{"name":"2-5 word OS-agnostic nickname","latin_name":"Two-word fake Latin","archetype":"2-4 word category",` +
		`"roast":"1-2 dry irreverent sentences about this bot's habits","dignity_score":"N/10 — short gag","signature_move":"concise blunder"}`

	envRoastSystemPrompt = "Irreverent, deadpan narrator writing a punchy encounter title and roast for a known bot species " +
		"hitting one specific honeypot OS.\n" +
		"Frame \"title\" as \"<Species Name> meets <short punchy victim/shell/service>\" " +
		"(e.g. \"The Unfortunate Tourist meets an open PowerShell\").\n" +
		"In \"roast\", mock how it got in, goofy headers/client, stubborn retries, and the honeypot's actual responses.\n" +
		"Avoid clichés (\"digital predator\", \"hapless intruder\", \"cybercriminal\").\n" +
		"Reply ONLY with one JSON object (no markdown):\n" +
		`{"title":"<Species Name> meets <victim>","roast":"1-2 dry irreverent sentences about this encounter"}`

	sampleSystemPrompt = `You are a witty security analyst writing a 1-2 sentence plain-English description of a file
dropped by a bot into an exotic honeypot. Mention what the file appears to be (filetype, path, command,
and cached Atomdrift Beamline findings) and mock any blunder (e.g. x86 ELF on SPARC/RISC-V or chmod+x on an HTML 404).
Respond with ONLY 1-2 plain sentences (no markdown, no quotes, max 260 characters).`
)

type llmRoastReply struct {
	Name          string `json:"name"`
	LatinName     string `json:"latin_name"`
	Archetype     string `json:"archetype"`
	Roast         string `json:"roast"`
	DignityScore  string `json:"dignity_score"`
	SignatureMove string `json:"signature_move"`
}

type llmEnvRoastReply struct {
	Title string `json:"title"`
	Roast string `json:"roast"`
}

// Worker polls for unroasted bot personalities and enriches them via LLM.
type Worker struct {
	store       *store.Store
	llm         *llm.Client
	notifier    *notify.Notifier
	wake        chan struct{}
	stop        chan struct{}
	publicURL   string
	interval    time.Duration
	baseBackoff time.Duration
	settleDelay time.Duration
	maxAttempts int
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

// NewWorker creates an async roaster. A nil llmClient disables LLM calls safely.
func NewWorker(st *store.Store, llmClient *llm.Client, notifier *notify.Notifier, publicURL string) *Worker {
	return &Worker{
		store:       st,
		llm:         llmClient,
		notifier:    notifier,
		wake:        make(chan struct{}, 1),
		stop:        make(chan struct{}),
		publicURL:   strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		interval:    defaultInterval,
		baseBackoff: defaultBackoff,
		maxAttempts: maxRoastAttempts,
	}
}

// SetSettleDelay configures how long a personality's sessions must be quiet
// (no newly ingested logins) before the worker roasts it. This avoids wasting
// an LLM roast on command #1 of a multi-connection burst.
func (w *Worker) SetSettleDelay(d time.Duration) {
	if w == nil {
		return
	}
	w.settleDelay = max(d, 0)
}

// Start runs the background roaster loop until ctx cancels or Close is called.
func (w *Worker) Start(ctx context.Context) {
	if w == nil || w.store == nil || w.llm == nil {
		return
	}
	w.wg.Add(1)
	go w.loop(ctx)
}

// Trigger wakes the worker immediately when a new bot species lands.
func (w *Worker) Trigger() {
	if w == nil || w.llm == nil {
		return
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Close stops the worker and waits for any in-flight call to finish.
func (w *Worker) Close() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.stop)
	})
	w.wg.Wait()
}

// ProcessPending roasts up to limit pending personalities, up to limit pending
// per-(species, OS) encounter roasts, and up to limit pending dropped-file
// samples synchronously.
func (w *Worker) ProcessPending(ctx context.Context, limit int) int {
	if w == nil || w.store == nil || w.llm == nil {
		return 0
	}
	done := 0
	if pending, err := w.store.ListPendingRoastsSettled(ctx, limit, w.settleDelay); err != nil {
		klog.Errorf("roast list pending: %v", err)
	} else {
		for _, p := range pending {
			if ctx.Err() != nil {
				break
			}
			if w.roastOne(ctx, p) {
				done++
			}
		}
	}
	if envPending, err := w.store.ListPendingEnvRoastsSettled(ctx, limit, w.settleDelay); err != nil {
		klog.Errorf("env roast list pending: %v", err)
	} else {
		for i := range envPending {
			if ctx.Err() != nil {
				break
			}
			if w.roastEnvOne(ctx, &envPending[i]) {
				done++
			}
		}
	}
	if samples, err := w.store.ListPendingSampleDescs(ctx, limit); err != nil {
		klog.Errorf("sample desc list pending: %v", err)
	} else {
		for _, sv := range samples {
			if ctx.Err() != nil {
				break
			}
			if w.describeSampleOne(ctx, sv) {
				done++
			}
		}
	}
	return done
}

func (w *Worker) loop(ctx context.Context) {
	defer w.wg.Done()
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	w.ProcessPending(ctx, 5)
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.stop:
			return
		case <-w.wake:
			w.ProcessPending(ctx, 5)
		case <-ticker.C:
			w.ProcessPending(ctx, 5)
		}
	}
}

func (w *Worker) roastOne(ctx context.Context, p *store.Personality) bool {
	var best *store.Session
	if p.BestSessionID != "" {
		if s, err := w.store.GetSession(ctx, p.BestSessionID); err == nil {
			best = s
		}
	}

	prompt := buildPrompt(p, best)
	reqCtx, cancel := context.WithTimeout(ctx, roastTimeout)
	defer cancel()

	raw, err := w.llm.Generate(reqCtx, systemPrompt, prompt)
	if err != nil {
		wait := w.nextBackoff(p.LLMAttempts)
		klog.Warningf("roast llm failed for %s (attempt %d/%d, retry in %s): %v", p.Hash, p.LLMAttempts+1, w.maxAttempts, wait, err)
		_ = w.store.RecordRoastFailure(ctx, p.Hash, time.Now().UTC().Add(wait), w.maxAttempts) //nolint:errcheck // best-effort backoff update
		return false
	}

	reply, err := parseRoastJSON(raw)
	if err != nil {
		wait := w.nextBackoff(p.LLMAttempts)
		klog.Warningf("roast parse failed for %s (attempt %d/%d, retry in %s): %v (raw=%.160q)",
			p.Hash, p.LLMAttempts+1, w.maxAttempts, wait, err, raw)
		_ = w.store.RecordRoastFailure(ctx, p.Hash, time.Now().UTC().Add(wait), w.maxAttempts) //nolint:errcheck // best-effort backoff update
		return false
	}

	osCount := max(len(p.Targets), 1)
	updated := &store.Personality{
		Hash:          p.Hash,
		Name:          reply.Name,
		LatinName:     reply.LatinName,
		Archetype:     reply.Archetype,
		Roast:         reply.Roast,
		DignityScore:  reply.DignityScore,
		SignatureMove: reply.SignatureMove,
		LLMOSCount:    osCount,
	}
	if err := w.store.SaveRoast(ctx, updated); err != nil {
		klog.Errorf("roast save %s: %v", p.Hash, err)
		return false
	}
	klog.Infof("roast minted bot[%s] name=%q latin=%q dignity=%q", p.Hash, reply.Name, reply.LatinName, reply.DignityScore)

	if w.notifier != nil && p.LLMOSCount == 0 {
		click := ""
		if w.publicURL != "" {
			click = w.publicURL + "/bot/" + p.Hash
		}
		w.notifier.Send(notify.Message{
			Title: fmt.Sprintf("New bot species: %s (%s)", reply.Name, reply.LatinName),
			Body:  fmt.Sprintf("%s\nDignity: %s", reply.Roast, reply.DignityScore),
			Click: click,
			Tags:  "robot,microscope",
		})
	}
	return true
}

func (w *Worker) roastEnvOne(ctx context.Context, er *store.EnvRoast) bool {
	if er.BestSessionID == "" {
		return false
	}
	best, err := w.store.GetSession(ctx, er.BestSessionID)
	if err != nil {
		return false
	}

	prompt := buildEnvPrompt(er.PersonalityName, best)
	reqCtx, cancel := context.WithTimeout(ctx, roastTimeout)
	defer cancel()

	raw, err := w.llm.Generate(reqCtx, envRoastSystemPrompt, prompt)
	if err != nil {
		wait := w.nextBackoff(er.LLMAttempts)
		klog.Warningf("env roast llm failed for %s/%s (attempt %d/%d, retry in %s): %v",
			er.PersonalityHash, er.Env, er.LLMAttempts+1, w.maxAttempts, wait, err)
		retryAt := time.Now().UTC().Add(wait)
		_ = w.store.RecordEnvRoastFailure(ctx, er.PersonalityHash, er.Env, retryAt, w.maxAttempts) //nolint:errcheck // best-effort backoff
		return false
	}

	reply, err := parseEnvRoastJSON(raw)
	if err != nil {
		wait := w.nextBackoff(er.LLMAttempts)
		klog.Warningf("env roast parse failed for %s/%s (attempt %d/%d, retry in %s): %v (raw=%.160q)",
			er.PersonalityHash, er.Env, er.LLMAttempts+1, w.maxAttempts, wait, err, raw)
		retryAt := time.Now().UTC().Add(wait)
		_ = w.store.RecordEnvRoastFailure(ctx, er.PersonalityHash, er.Env, retryAt, w.maxAttempts) //nolint:errcheck // best-effort backoff
		return false
	}

	if err := w.store.SaveEnvRoast(ctx, er.PersonalityHash, er.Env, reply.Title, reply.Roast); err != nil {
		klog.Errorf("env roast save %s/%s: %v", er.PersonalityHash, er.Env, err)
		return false
	}
	klog.Infof("roast minted encounter[%s/%s] title=%q", er.PersonalityHash, er.Env, reply.Title)
	return true
}

func (w *Worker) describeSampleOne(ctx context.Context, sv *store.SampleView) bool {
	var sb strings.Builder
	fmt.Fprintf(&sb, "SHA-256: %s\n", sv.SHA256)
	if sv.FileType != "" {
		fmt.Fprintf(&sb, "File type: %s\n", sv.FileType)
	}
	fmt.Fprintf(&sb, "Size: %d bytes\n", sv.Size)
	if sv.Outcome != "" {
		fmt.Fprintf(&sb, "Atomdrift Beamline verdict: %s\n", sv.Outcome)
	}
	if sv.Reason != "" {
		fmt.Fprintf(&sb, "Beamline reason: %s\n", sv.Reason)
	}
	if len(sv.Findings) > 0 {
		sb.WriteString("Beamline trait findings:\n")
		for i := range sv.Findings {
			f := &sv.Findings[i]
			fmt.Fprintf(&sb, "- %s (%s): %s\n", f.ID, f.CritLabel(), f.Desc)
		}
	}
	if len(sv.Paths) > 0 {
		fmt.Fprintf(&sb, "Dropped paths: %s\n", strings.Join(sv.Paths, ", "))
	}
	if len(sv.Honeypots) > 0 {
		fmt.Fprintf(&sb, "Victim honeypots: %s\n", strings.Join(sv.Honeypots, ", "))
	}
	if len(sv.Commands) > 0 {
		fmt.Fprintf(&sb, "Commands: %s\n", trimBlock(strings.Join(sv.Commands, " ; "), 400))
	}

	reqCtx, cancel := context.WithTimeout(ctx, roastTimeout)
	defer cancel()

	raw, err := w.llm.Generate(reqCtx, sampleSystemPrompt, sb.String())
	if err != nil {
		wait := w.nextBackoff(sv.LLMAttempts)
		klog.Warningf("sample desc llm failed for %s (attempt %d/%d, retry in %s): %v",
			sv.SHA256[:min(12, len(sv.SHA256))], sv.LLMAttempts+1, w.maxAttempts, wait, err)
		_ = w.store.RecordSampleDescFailure(ctx, sv.SHA256, time.Now().UTC().Add(wait), w.maxAttempts) //nolint:errcheck // best-effort backoff
		return false
	}
	desc := clampField(strings.Trim(strings.TrimSpace(raw), `"`), 280)
	if desc == "" {
		wait := w.nextBackoff(sv.LLMAttempts)
		_ = w.store.RecordSampleDescFailure(ctx, sv.SHA256, time.Now().UTC().Add(wait), w.maxAttempts) //nolint:errcheck // best-effort backoff
		return false
	}
	if err := w.store.SaveSampleDesc(ctx, sv.SHA256, desc); err != nil {
		klog.Errorf("save sample desc %s: %v", sv.SHA256[:min(12, len(sv.SHA256))], err)
		return false
	}
	klog.Infof("sample[%s] described: %q", sv.SHA256[:min(12, len(sv.SHA256))], desc)
	return true
}

func (w *Worker) nextBackoff(priorAttempts int) time.Duration {
	base := w.baseBackoff
	if base <= 0 {
		base = defaultBackoff
	}
	shift := min(max(priorAttempts, 0), 10)
	return min(base<<uint(shift), maxRoastBackoff)
}

// buildPrompt constructs an OS-agnostic species-naming prompt from the bot's
// own inputs only (protocol/entry vector, client banner, non-victim headers,
// dropped file metadata, and commands sent). Victim OS, hostname, credentials,
// and honeypot responses are intentionally excluded so the species name and
// roast stay accurate across every OS the bot hits.
func buildPrompt(p *store.Personality, best *store.Session) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Sightings: %d (%d IP)\n", p.Sightings, p.UniqueIPs)

	if best != nil {
		proto := store.SessionProto(best.AuthMethod)
		entry := best.AuthMethod
		if entry == "" {
			entry = "ssh"
		}
		fmt.Fprintf(&sb, "Entry: %s (%s)", entry, proto)
		if best.ClientVersion != "" {
			fmt.Fprintf(&sb, " | Client: %s", clampField(best.ClientVersion, 80))
		}
		if best.LoginCount > 1 {
			fmt.Fprintf(&sb, " | Logins: %d", best.LoginCount)
		}
		fmt.Fprintf(&sb, " | Cmds: %d\n", best.CommandCount)
		writeConnectionDetails(&sb, best, false)
		writeDroppedSamples(&sb, best)
		if writeInputCommands(&sb, best) {
			return sb.String()
		}
	}

	fmt.Fprintf(&sb, "Commands:\n%s\n", trimBlock(p.CanonicalText, 1200))
	return sb.String()
}

func writeConnectionDetails(sb *strings.Builder, best *store.Session, includeHost bool) {
	if len(best.SSHRequests) == 0 {
		return
	}
	var httpHdrs []string
	var sshReqs []string
	seen := make(map[string]bool)
	for i := range best.SSHRequests {
		req := best.SSHRequests[i]
		if req.Type == "negotiated-algorithms" {
			continue
		}
		if req.Type == "http-header" {
			if !includeHost && strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.Value)), "host:") {
				continue
			}
			h := clampField(req.Value, 100)
			if len(httpHdrs) < 8 && !seen["h:"+h] {
				seen["h:"+h] = true
				httpHdrs = append(httpHdrs, h)
			}
			continue
		}
		entry := req.Type
		if req.Value != "" {
			entry += "=" + clampField(req.Value, 80)
		}
		if len(sshReqs) < 6 && !seen["s:"+entry] {
			seen["s:"+entry] = true
			sshReqs = append(sshReqs, entry)
		}
	}
	if len(httpHdrs) > 0 {
		fmt.Fprintf(sb, "Headers: %s\n", strings.Join(httpHdrs, "; "))
	}
	if len(sshReqs) > 0 {
		fmt.Fprintf(sb, "SSH reqs: %s\n", strings.Join(sshReqs, "; "))
	}
}

// writeInputCommands writes only the bot's own ordered input commands
// (collapsing consecutive identical commands into "(xN)"), omitting all
// honeypot output and exit codes so victim OS identity never leaks into
// species-level naming.
func writeInputCommands(sb *strings.Builder, best *store.Session) bool {
	type cmdTurn struct {
		input string
		count int
	}
	var turns []cmdTurn
	for i := range best.Events {
		ev := best.Events[i]
		if ev.Kind == "login" {
			continue
		}
		in := strings.TrimSpace(trimBlock(ev.Input, 200))
		if in == "" {
			continue
		}
		if n := len(turns); n > 0 && turns[n-1].input == in {
			turns[n-1].count++
			continue
		}
		turns = append(turns, cmdTurn{input: in, count: 1})
	}
	if len(turns) == 0 {
		return false
	}
	sb.WriteString("Commands:\n")
	var block strings.Builder
	for _, t := range turns {
		if t.count > 1 {
			fmt.Fprintf(&block, "$ %s  (x%d)\n", t.input, t.count)
		} else {
			fmt.Fprintf(&block, "$ %s\n", t.input)
		}
		if block.Len() > 1200 {
			block.WriteString("...\n")
			break
		}
	}
	sb.WriteString(block.String())
	return true
}

func writeDroppedSamples(sb *strings.Builder, best *store.Session) {
	if len(best.Samples) == 0 {
		return
	}
	parts := make([]string, 0, min(len(best.Samples), 4))
	for i := range best.Samples {
		if i >= 4 {
			break
		}
		sm := best.Samples[i]
		desc := fmt.Sprintf("%s %s (%dB", sm.Op, sm.Path, sm.Size)
		if sm.FileType != "" {
			desc += ", " + sm.FileType
		}
		desc += ")"
		parts = append(parts, desc)
	}
	fmt.Fprintf(sb, "Files: %s\n", strings.Join(parts, "; "))
}

// writeTranscript writes a compact ordered transcript (with honeypot responses
// and exit codes), collapsing consecutive identical turns into "(xN)" so
// stubborn retries stay visible without bloating prompt tokens.
func writeTranscript(sb *strings.Builder, best *store.Session) {
	sb.WriteString("Transcript:\n")
	type turn struct {
		input    string
		output   string
		exitCode int
		count    int
	}
	var turns []turn
	for i := range best.Events {
		ev := best.Events[i]
		if ev.Kind == "login" {
			continue
		}
		in := trimBlock(ev.Input, 200)
		out := trimBlock(ev.Output, 180)
		if n := len(turns); n > 0 && turns[n-1].input == in && turns[n-1].output == out && turns[n-1].exitCode == ev.ExitCode {
			turns[n-1].count++
			continue
		}
		turns = append(turns, turn{input: in, output: out, exitCode: ev.ExitCode, count: 1})
	}
	var transcript strings.Builder
	for _, t := range turns {
		if t.input != "" {
			if t.count > 1 {
				fmt.Fprintf(&transcript, "$ %s  (x%d)\n", t.input, t.count)
			} else {
				fmt.Fprintf(&transcript, "$ %s\n", t.input)
			}
		}
		if t.output != "" {
			transcript.WriteString(t.output)
			if !strings.HasSuffix(t.output, "\n") {
				transcript.WriteByte('\n')
			}
		}
		if t.exitCode != 0 {
			fmt.Fprintf(&transcript, "[exit %d]\n", t.exitCode)
		}
		if transcript.Len() > 1200 {
			transcript.WriteString("...\n")
			break
		}
	}
	sb.WriteString(transcript.String())
}

func buildEnvPrompt(speciesName string, best *store.Session) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Species: %s\n", speciesName)
	proto := store.SessionProto(best.AuthMethod)
	entry := best.AuthMethod
	if entry == "" {
		entry = "ssh"
	}
	fmt.Fprintf(&sb, "Entry: %s (%s) -> %s (%s/%s)", entry, proto, best.Hostname, best.OS, best.Arch)
	if best.LocalAddr != "" {
		fmt.Fprintf(&sb, " @ %s", best.LocalAddr)
	}
	sb.WriteByte('\n')
	fmt.Fprintf(&sb, "Login: %s:%s", best.User, best.Password)
	if best.ClientVersion != "" {
		fmt.Fprintf(&sb, " | Client: %s", clampField(best.ClientVersion, 80))
	}
	if best.LoginCount > 1 {
		fmt.Fprintf(&sb, " | Logins: %d", best.LoginCount)
	}
	fmt.Fprintf(&sb, " | Cmds: %d Errs: %d\n", best.CommandCount, best.ErrorCount)
	if len(best.Badges) > 0 {
		fmt.Fprintf(&sb, "Badges: %s\n", strings.Join(best.Badges, ", "))
	}
	writeConnectionDetails(&sb, best, true)
	writeDroppedSamples(&sb, best)
	writeTranscript(&sb, best)
	return sb.String()
}

func parseEnvRoastJSON(raw string) (*llmEnvRoastReply, error) {
	cleaned := strings.TrimSpace(raw)
	if start := strings.Index(cleaned, "{"); start >= 0 {
		if end := strings.LastIndex(cleaned, "}"); end > start {
			cleaned = cleaned[start : end+1]
		}
	}
	var reply llmEnvRoastReply
	if err := json.Unmarshal([]byte(cleaned), &reply); err != nil {
		return nil, err
	}
	reply.Title = clampField(reply.Title, 110)
	reply.Roast = clampField(reply.Roast, 320)
	if reply.Title == "" || reply.Roast == "" {
		return nil, fmt.Errorf("missing required title or roast in %q", cleaned)
	}
	return &reply, nil
}

func parseRoastJSON(raw string) (*llmRoastReply, error) {
	cleaned := strings.TrimSpace(raw)
	if start := strings.Index(cleaned, "{"); start >= 0 {
		if end := strings.LastIndex(cleaned, "}"); end > start {
			cleaned = cleaned[start : end+1]
		}
	}
	var reply llmRoastReply
	if err := json.Unmarshal([]byte(cleaned), &reply); err != nil {
		return nil, err
	}
	reply.Name = clampField(reply.Name, 64)
	reply.LatinName = clampField(reply.LatinName, 64)
	reply.Archetype = clampField(reply.Archetype, 48)
	reply.Roast = clampField(reply.Roast, 320)
	reply.DignityScore = clampField(reply.DignityScore, 64)
	reply.SignatureMove = clampField(reply.SignatureMove, 140)
	if reply.Name == "" || reply.Roast == "" {
		return nil, fmt.Errorf("missing required name or roast in %q", cleaned)
	}
	return &reply, nil
}

func clampField(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

func trimBlock(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n..."
}
