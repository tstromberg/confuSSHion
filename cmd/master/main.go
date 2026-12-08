// Command master runs the bots.atomdrift.org showcase website and honeypot
// telemetry collector.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/master/progressworker"
	"github.com/tstromberg/confuSSHion/pkg/master/roast"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"github.com/tstromberg/confuSSHion/pkg/master/web"
	"github.com/tstromberg/confuSSHion/pkg/notify"
)

var (
	listenFlag       = flag.String("listen", "127.0.0.1:8090", "HTTP bind address for the master web UI and ingest API")
	dbPathFlag       = flag.String("db", "", "Path to SQLite database (empty runs in memory)")
	publicURLFlag    = flag.String("public-url", "https://bots.atomdrift.org", "Canonical public base URL for embeds and notifications")
	siteTitleFlag    = flag.String("site-title", "Bots Behaving Badly", "Site title shown in the page header")
	tokensFileFlag   = flag.String("tokens-file", "", "Sensor bearer tokens file (defaults to ~/.tok/bots; one per line: token or sensor=token)")
	allowUnauthFlag  = flag.Bool("allow-unauth-ingest", false, "Allow unauthenticated ingest when no tokens are configured (local dev only)")
	llmURLFlag       = flag.String("llm-url", llm.DefaultURL, "OpenAI-compatible LLM base URL for naming new bot species (empty disables)")
	llmModelFlag     = flag.String("llm-model", llm.DefaultModel, "LLM model name")
	llmKeyFileFlag   = flag.String("llm-key-file", "", "LLM bearer token file (defaults to ~/.tok/llm, LLM_API_KEY, GEMINI_API_KEY)")
	ntfyTopicFlag    = flag.String("ntfy-topic", "", "Optional ntfy.sh topic or URL for Canarytokens webhook alerts")
	ntfyTokenFlag    = flag.String("ntfy-token-file", "", "Optional ntfy bearer token file (falls back to NTFY_TOKEN)")
	canarySecretFlag = flag.String(
		"canary-webhook-secret-file", "",
		"File holding Canarytokens webhook path secret (defaults to ~/.tok/canary or CANARY_WEBHOOK_SECRET)",
	)
	seedDemoFlag = flag.Bool("seed-demo", false, "Seed sample bot incidents into an empty database for local UI preview")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	st, err := store.Open(ctx, *dbPathFlag)
	if err != nil {
		return fmt.Errorf("open master store: %w", err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			log.Printf("close master store: %v", closeErr)
		}
	}()

	if *seedDemoFlag {
		seedDemoData(ctx, st)
	}

	tokens, err := loadTokens(*tokensFileFlag)
	if err != nil {
		return err
	}
	if len(tokens) == 0 && !*allowUnauthFlag {
		log.Print("WARNING: no sensor tokens configured (--tokens-file / MASTER_TOKEN / MASTER_TOKENS); ingest endpoints will return 401")
	}

	notifier, err := buildNotifier(ctx)
	if err != nil {
		return err
	}
	if notifier != nil {
		defer notifier.Close()
	}

	canarySecret, err := loadCanarySecret(*canarySecretFlag)
	if err != nil {
		return err
	}
	if canarySecret != "" {
		log.Printf("Canarytokens webhook enabled -> %s/api/v1/webhooks/canarytokens/<secret>", strings.TrimRight(*publicURLFlag, "/"))
	}

	llmClient, err := buildLLMClient()
	if err != nil {
		return err
	}
	if llmClient != nil {
		species, encounters, queueErr := st.QueueIdentityBackfill(ctx)
		if queueErr != nil {
			return queueErr
		}
		if species+encounters > 0 {
			log.Printf("identity backfill queued %d species and %d existing encounter descriptions", species, encounters)
		}
	}
	roaster := roast.NewWorker(st, llmClient, nil, *publicURLFlag)
	roaster.SetSettleDelay(2 * time.Minute)
	roaster.Start(ctx)
	defer roaster.Close()
	progressWorker := progressworker.New(st, llmClient, 2*time.Minute)
	progressWorker.Start(ctx)
	defer progressWorker.Close()

	srv, err := web.New(web.Config{
		Store:               st,
		Roaster:             roaster,
		Notifier:            notifier,
		ReportClient:        atomdrift.NewReportClient(atomdrift.DefaultReportURL),
		Tokens:              tokens,
		CanaryWebhookSecret: canarySecret,
		ListenAddr:          *listenFlag,
		PublicURL:           *publicURLFlag,
		SiteTitle:           *siteTitleFlag,
		AllowUnauthIngest:   *allowUnauthFlag,
	})
	if err != nil {
		return fmt.Errorf("init master web server: %w", err)
	}

	if err := srv.Start(ctx); err != nil {
		return err
	}
	log.Print("Master server stopped cleanly.")
	return nil
}

func loadTokens(filePath string) (map[string]string, error) {
	tokens := make(map[string]string)
	addEntry := func(raw string) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		if sensor, tok, ok := strings.Cut(line, "="); ok {
			sensor = strings.TrimSpace(sensor)
			tok = strings.TrimSpace(tok)
			if tok != "" {
				tokens[tok] = sensor
			}
			return
		}
		tokens[line] = ""
	}

	if filePath != "" {
		if err := readTokensFile(expandHome(filePath), addEntry); err != nil {
			return nil, err
		}
	} else if defaultPath := expandHome("~/.tok/bots"); defaultPath != "" {
		if err := readTokensFile(defaultPath, addEntry); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}

	if envSingle := strings.TrimSpace(os.Getenv("MASTER_TOKEN")); envSingle != "" {
		addEntry(envSingle)
	}
	if envList := strings.TrimSpace(os.Getenv("MASTER_TOKENS")); envList != "" {
		for entry := range strings.SplitSeq(envList, ",") {
			addEntry(entry)
		}
	}
	return tokens, nil
}

func readTokensFile(path string, addEntry func(string)) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("read tokens file %q: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read-only file
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		addEntry(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("scan tokens file %q: %w", path, err)
	}
	return nil
}

func buildLLMClient() (*llm.Client, error) {
	baseURL := strings.TrimSpace(*llmURLFlag)
	if baseURL == "" {
		log.Print("LLM bot roaster disabled (--llm-url is empty)")
		return nil, nil //nolint:nilnil // empty --llm-url disables LLM roaster
	}
	var key string
	var err error
	if *llmKeyFileFlag != "" {
		key, err = readToken(expandHome(*llmKeyFileFlag), "")
		if err != nil {
			return nil, err
		}
	} else {
		key = readOptionalLLMKey()
	}
	if key == "" && baseURL == llm.DefaultURL {
		log.Print("LLM bot roaster disabled (no key in ~/.tok/llm, LLM_API_KEY, or GEMINI_API_KEY; using deterministic roasts)")
		return nil, nil //nolint:nilnil // no key disables LLM roaster cleanly
	}
	fallbackURL := ""
	if baseURL == llm.DefaultURL {
		fallbackURL = llm.DefaultFallbackURL
	} else if primary, secondary, ok := strings.Cut(baseURL, ","); ok {
		baseURL = strings.TrimSpace(primary)
		fallbackURL = strings.TrimSpace(secondary)
	}
	log.Printf("LLM bot roaster enabled -> %s (model=%s, timeout=%s, stream=true)", baseURL, *llmModelFlag, roast.RequestTimeout)
	return &llm.Client{
		HTTP:        &http.Client{Timeout: roast.RequestTimeout},
		URL:         baseURL,
		FallbackURL: fallbackURL,
		HedgeAfter:  llm.DefaultHedgeAfter,
		Model:       *llmModelFlag,
		Key:         key,
		Stream:      true,
	}, nil
}

func buildNotifier(ctx context.Context) (*notify.Notifier, error) {
	topic := strings.TrimSpace(*ntfyTopicFlag)
	if topic == "" {
		return nil, nil //nolint:nilnil // empty --ntfy-topic disables notifications
	}
	token, err := readToken(*ntfyTokenFlag, "NTFY_TOKEN")
	if err != nil {
		return nil, err
	}
	notifier, err := notify.New(topic, token, 64)
	if err != nil {
		return nil, fmt.Errorf("configure ntfy: %w", err)
	}
	notifier.Start(ctx)
	log.Printf("Canarytokens ntfy notifications enabled -> %s", notifier.URL())
	return notifier, nil
}

func loadCanarySecret(filePath string) (string, error) {
	if filePath != "" {
		return readToken(expandHome(filePath), "")
	}
	if val := strings.TrimSpace(os.Getenv("CANARY_WEBHOOK_SECRET")); val != "" {
		return val, nil
	}
	defaultPath := expandHome("~/.tok/canary")
	if defaultPath == "" {
		return "", nil
	}
	raw, err := os.ReadFile(filepath.Clean(defaultPath))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read canary secret %q: %w", defaultPath, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func readOptionalLLMKey() string {
	for _, envName := range []string{"LLM_API_KEY", "GEMINI_API_KEY"} {
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			return val
		}
	}
	defaultPath := expandHome("~/.tok/llm")
	if defaultPath == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Clean(defaultPath))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readToken(filePath, envVar string) (string, error) {
	if filePath != "" {
		cleaned := filepath.Clean(filePath)
		raw, err := os.ReadFile(cleaned)
		if err != nil {
			return "", fmt.Errorf("read token file %q: %w", cleaned, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(os.Getenv(envVar)), nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}
