package atomdrift

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultReportURL is the public OpenHash / Atomdrift report base URL.
	DefaultReportURL = "https://sha256.is"

	maxReportBytes = 4 << 20
	maxTopTraits   = 15
)

// Trait is one behavior or structural trait detected by Atomdrift on a file.
type Trait struct {
	ID   string  `json:"id"`
	Desc string  `json:"desc,omitempty"`
	ATK  string  `json:"atk,omitempty"`
	MBC  string  `json:"mbc,omitempty"`
	Crit int     `json:"crit"`
	Conf float64 `json:"conf,omitempty"`
}

// CritLabel returns the human-readable criticality level for Crit.
func (t Trait) CritLabel() string {
	switch t.Crit {
	case 5:
		return "hostile"
	case 4:
		return "suspicious"
	case 3:
		return "notable"
	case 2:
		return "inert"
	default:
		return strconv.Itoa(t.Crit)
	}
}

// ReportSummary holds the distilled Atomdrift analysis details fetched from
// https://sha256.is/{sha256}.json for display on file detail pages.
type ReportSummary struct {
	LLMReason   string  `json:"llm_reason,omitempty"`
	LLMGrade    string  `json:"llm_grade,omitempty"`
	LLMModel    string  `json:"llm_model,omitempty"`
	MLVersion   string  `json:"ml_version,omitempty"`
	AnalyzedAt  string  `json:"analyzed_at,omitempty"`
	Molecule    string  `json:"molecule,omitempty"`
	TopTraits   []Trait `json:"top_traits,omitempty"`
	LLMConf     float64 `json:"llm_conf,omitempty"`
	MLProb      float64 `json:"ml_prob,omitempty"`
	Risk        int     `json:"risk,omitempty"`
	TotalTraits int     `json:"total_traits,omitempty"`
	HasML       bool    `json:"has_ml,omitempty"`
}

// RateLimitError reports that the server refused a request because the client
// has sent too many.
type RateLimitError struct {
	RetryAfter time.Duration // zero when the server did not say
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("atomdrift report: rate limited (retry after %s)", e.RetryAfter)
}

// ReportClient fetches public Atomdrift analysis reports from sha256.is.
type ReportClient struct {
	HTTP    *http.Client
	BaseURL string
}

// NewReportClient creates a ReportClient targeting baseURL (defaults to DefaultReportURL).
func NewReportClient(baseURL string) *ReportClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultReportURL
	}
	return &ReportClient{
		HTTP:    &http.Client{Timeout: 5 * time.Second},
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
	}
}

// FetchReport fetches and distills the public Atomdrift JSON report for
// sha256Hex. A 404 response returns (nil, nil).
func (c *ReportClient) FetchReport(ctx context.Context, sha256Hex string) (*ReportSummary, error) {
	if c == nil {
		return nil, nil //nolint:nilnil // nil client disables report fetching
	}
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !isHexSHA256(sha) {
		return nil, fmt.Errorf("invalid sha256 %q", sha256Hex)
	}
	base := c.BaseURL
	if base == "" {
		base = DefaultReportURL
	}
	reqURL := base + "/" + sha + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build report request: %w", err)
	}
	req.Header.Set("User-Agent", "confuSSHion")
	req.Header.Set("Atomdrift-Origin", OriginHeader)
	req.Header.Set("Accept", "application/json")

	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch atomdrift report %s: %w", sha[:12], err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil //nolint:nilnil // 404 means report not available yet
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After")) //nolint:errcheck // zero means unspecified
		return nil, &RateLimitError{RetryAfter: time.Duration(max(secs, 0)) * time.Second}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReportBytes))
	if err != nil {
		return nil, fmt.Errorf("read atomdrift report %s: %w", sha[:12], err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("atomdrift report %s: HTTP %d", sha[:12], resp.StatusCode)
	}
	return ParseFullReport(raw)
}

type rawReportPayload struct {
	LLM *struct {
		Interpretation string  `json:"interpretation"`
		Reason         string  `json:"reason"`
		Grade          string  `json:"grade"`
		Outcome        string  `json:"outcome"`
		Model          string  `json:"model"`
		Error          string  `json:"error"`
		Conf           float64 `json:"conf"`
	} `json:"llm"`
	ML *struct {
		AnalyzedAt string  `json:"analyzed_at"`
		Version    string  `json:"version"`
		Prob       float64 `json:"prob"`
	} `json:"ml"`
	Raw *struct {
		Files []struct {
			Molecule string  `json:"mol"`
			Traits   []Trait `json:"traits"`
			Depth    int     `json:"depth"`
			Risk     int     `json:"risk"`
		} `json:"files"`
	} `json:"raw"`
}

// ParseFullReport parses a full Atomdrift report JSON document (from
// https://sha256.is/{sha256}.json) into a compact ReportSummary.
func ParseFullReport(data []byte) (*ReportSummary, error) {
	var p rawReportPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("decode atomdrift report: %w", err)
	}
	sum := &ReportSummary{}
	if p.LLM != nil && strings.TrimSpace(p.LLM.Error) == "" {
		sum.LLMReason = strings.TrimSpace(p.LLM.Interpretation)
		if sum.LLMReason == "" {
			sum.LLMReason = strings.TrimSpace(p.LLM.Reason)
		}
		sum.LLMGrade = strings.TrimSpace(p.LLM.Grade)
		if sum.LLMGrade == "" {
			sum.LLMGrade = strings.TrimSpace(p.LLM.Outcome)
		}
		sum.LLMModel = strings.TrimSpace(p.LLM.Model)
		sum.LLMConf = p.LLM.Conf
	}
	if p.ML != nil {
		sum.HasML = true
		sum.MLProb = p.ML.Prob
		sum.MLVersion = strings.TrimSpace(p.ML.Version)
		sum.AnalyzedAt = strings.TrimSpace(p.ML.AnalyzedAt)
	}
	if p.Raw != nil && len(p.Raw.Files) > 0 {
		byID := make(map[string]Trait)
		for i := range p.Raw.Files {
			f := &p.Raw.Files[i]
			if f.Depth == 0 && sum.Molecule == "" {
				sum.Molecule = strings.TrimSpace(f.Molecule)
			}
			if f.Risk > sum.Risk {
				sum.Risk = f.Risk
			}
			for _, tr := range f.Traits {
				id := strings.TrimSpace(tr.ID)
				if id == "" {
					continue
				}
				tr.ID = id
				tr.Desc = strings.TrimSpace(tr.Desc)
				tr.ATK = strings.TrimSpace(tr.ATK)
				tr.MBC = strings.TrimSpace(tr.MBC)
				if prev, ok := byID[id]; !ok || compareTraits(tr, prev) < 0 {
					byID[id] = tr
				}
			}
		}
		if sum.Molecule == "" {
			sum.Molecule = strings.TrimSpace(p.Raw.Files[0].Molecule)
		}
		all := make([]Trait, 0, len(byID))
		for _, tr := range byID {
			all = append(all, tr)
		}
		slices.SortFunc(all, compareTraits)
		sum.TotalTraits = len(all)
		if len(all) > maxTopTraits {
			all = all[:maxTopTraits]
		}
		sum.TopTraits = all
	}
	if sum.LLMReason == "" && !sum.HasML && sum.Molecule == "" && sum.Risk == 0 && len(sum.TopTraits) == 0 {
		return nil, nil //nolint:nilnil // empty report carries nothing to display
	}
	return sum, nil
}

// ParseReportSummary decodes a cached ReportSummary JSON string, returning nil
// when rawJSON is empty or malformed.
func ParseReportSummary(rawJSON string) *ReportSummary {
	rawJSON = strings.TrimSpace(rawJSON)
	if rawJSON == "" {
		return nil
	}
	var sum ReportSummary
	if err := json.Unmarshal([]byte(rawJSON), &sum); err != nil {
		return nil
	}
	return &sum
}

// RankTraits deduplicates traits by ID (keeping the highest-ranked entry),
// sorts them by criticality, namespace priority, and confidence, and returns
// at most limit items (all when limit <= 0).
func RankTraits(traits []Trait, limit int) []Trait {
	if len(traits) == 0 {
		return nil
	}
	byID := make(map[string]Trait, len(traits))
	for _, tr := range traits {
		id := strings.TrimSpace(tr.ID)
		if id == "" {
			continue
		}
		tr.ID = id
		tr.Desc = strings.TrimSpace(tr.Desc)
		tr.ATK = strings.TrimSpace(tr.ATK)
		tr.MBC = strings.TrimSpace(tr.MBC)
		if prev, ok := byID[id]; !ok || compareTraits(tr, prev) < 0 {
			byID[id] = tr
		}
	}
	if len(byID) == 0 {
		return nil
	}
	all := make([]Trait, 0, len(byID))
	for _, tr := range byID {
		all = append(all, tr)
	}
	slices.SortFunc(all, compareTraits)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

func compareTraits(a, b Trait) int {
	if c := cmp.Compare(b.Crit, a.Crit); c != 0 {
		return c
	}
	if c := cmp.Compare(traitNamespaceRank(b.ID), traitNamespaceRank(a.ID)); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Conf, a.Conf); c != 0 {
		return c
	}
	return cmp.Compare(a.ID, b.ID)
}

func traitNamespaceRank(id string) int {
	switch {
	case strings.HasPrefix(id, "objectives/"):
		return 4
	case strings.HasPrefix(id, "micro-behaviors/"):
		return 3
	case strings.HasPrefix(id, "well-known/"):
		return 2
	case strings.HasPrefix(id, "metadata/"):
		return 1
	default:
		return 2
	}
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}
