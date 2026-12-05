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
	systemPrompt     = `You are a deadpan nature-documentary narrator writing short, hilarious field-guide entries
mocking dumb SSH bots caught in exotic OS honeypots (Solaris 11.2 SPARC, Haiku OS, Debian RISC-V, OpenBSD arm64, FreeBSD).
Respond with ONLY a single JSON object (no markdown fences) with these exact string fields:
- "name": punchy 2-5 word nickname (e.g. "The apt-get Amnesiac")
- "latin_name": funny fake two-word Latin taxonomy (e.g. "Botulus optimistus")
- "archetype": 2-4 word species category (e.g. "Linux-Only Crypto Scout")
- "roast": 1-2 dry, witty sentences mocking the exact commands and victim OSes
- "dignity_score": short joke rating like "1/10 — defeated by SunOS 5.11"
- "signature_move": one concise phrase describing its trademark blunder`

	sampleSystemPrompt = `You are a witty security analyst writing a 1-2 sentence plain-English description of a file
dropped by an SSH bot into an exotic honeypot. Mention what the file appears to be (filetype, path, command,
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

// ProcessPending roasts up to limit pending personalities and describes up to
// limit pending dropped-file samples synchronously.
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

func buildPrompt(p *store.Personality, best *store.Session) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Personality Hash: %s\n", p.Hash)
	fmt.Fprintf(&sb, "Sightings: %d across %d IP(s)\n", p.Sightings, p.UniqueIPs)
	if len(p.Targets) > 0 {
		fmt.Fprintf(&sb, "Victim OSes hit: %s\n", strings.Join(p.Targets, ", "))
	}
	if len(p.AlterEgos) > 0 {
		sb.WriteString("Known Alter-Egos on other OSes (same bot family):\n")
		for i := range p.AlterEgos {
			ae := &p.AlterEgos[i]
			fmt.Fprintf(&sb, "- %q on [%s] (linked via %s)\n", ae.OtherName, strings.Join(ae.OtherOSes, ", "), ae.Reason)
		}
	}
	fmt.Fprintf(&sb, "\nDeduplicated canonical commands:\n%s\n", trimBlock(p.CanonicalText, 1200))

	if best != nil {
		fmt.Fprintf(&sb, "\nRepresentative session on %s (%s / %s) using %s:%s:\n",
			best.Hostname, best.OS, best.Arch, best.User, best.Password)
		if len(best.Badges) > 0 {
			fmt.Fprintf(&sb, "Shame Badges: %s\n", strings.Join(best.Badges, ", "))
		}
		var transcript strings.Builder
		for i := range best.Events {
			ev := best.Events[i]
			if ev.Kind == "login" {
				continue
			}
			fmt.Fprintf(&transcript, "$ %s\n%s", ev.Input, trimBlock(ev.Output, 300))
			if ev.ExitCode != 0 {
				fmt.Fprintf(&transcript, " [exit %d]", ev.ExitCode)
			}
			transcript.WriteByte('\n')
			if transcript.Len() > 1600 {
				break
			}
		}
		sb.WriteString(transcript.String())
	}
	return sb.String()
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
