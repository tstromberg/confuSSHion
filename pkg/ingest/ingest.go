// Package ingest defines the wire protocol and durable HTTP shipper used by
// confuSSHion honeypots to upload sessions, independent request records,
// authentication attempts, and sample verdicts to the cmd/master collector.
package ingest //nolint:revive // max-public-structs: a wire protocol exports one type per message

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultURL is the production bots.atomdrift.org master showcase URL.
	DefaultURL = "https://bots.atomdrift.org"

	// MaxEventOutputBytes caps a single event's captured output before upload.
	MaxEventOutputBytes = 64 << 10

	// MaxSessionOutputBytes caps combined output across all events in one bundle.
	MaxSessionOutputBytes = 512 << 10

	// MaxPayloadBytes caps uncompressed JSON bodies accepted by the master server.
	MaxPayloadBytes = 4 << 20

	maxAttempts  = 4
	maxRetryWait = 30 * time.Second
)

// SessionBundle carries a completed honeypot session together with its events,
// connection auth attempts, SSH channel requests, and captured sample metadata.
type SessionBundle struct {
	StartTime     time.Time          `json:"start_time"`
	EndTime       time.Time          `json:"end_time"`
	Keystrokes    *KeystrokeStats    `json:"keystrokes,omitempty"`
	Sensor        string             `json:"sensor"`
	SID           string             `json:"sid"`
	ConnectionID  string             `json:"connection_id,omitempty"`
	Env           string             `json:"env"`
	Hostname      string             `json:"hostname"`
	OS            string             `json:"os"`
	Arch          string             `json:"arch"`
	User          string             `json:"user"`
	AuthUser      string             `json:"auth_user,omitempty"`
	AuthMethod    string             `json:"auth_method,omitempty"`
	Password      string             `json:"password,omitempty"`
	PublicKey     string             `json:"public_key,omitempty"`
	ClientVersion string             `json:"client_version,omitempty"`
	RemoteAddr    string             `json:"remote_addr"`
	RemoteIP      string             `json:"remote_ip"`
	LocalAddr     string             `json:"local_addr"`
	LoginCommand  string             `json:"login_command,omitempty"`
	Events        []Event            `json:"events,omitempty"`
	AuthAttempts  []AuthAttempt      `json:"auth_attempts,omitempty"`
	SSHRequests   []SSHRequest       `json:"ssh_requests,omitempty"`
	Samples       []Sample           `json:"samples,omitempty"`
	LLMFallbacks  []LLMFallback      `json:"llm_fallbacks,omitempty"`
	Unsupported   []ShellUnsupported `json:"unsupported,omitempty"`
	RXBytes       int64              `json:"rx_bytes,omitempty"`
	TXBytes       int64              `json:"tx_bytes,omitempty"`
	LLMCalls      int                `json:"llm_calls,omitempty"`
}

// KeystrokeStats summarizes anonymized keystroke biometrics and line-editing
// idiosyncrasies captured on interactive SSH and Telnet sessions. Raw typed
// bytes are never included; only aggregate timing, chunking, and editing counts.
type KeystrokeStats struct {
	TotalReads           int `json:"total_reads,omitempty"`
	SingleCharReads      int `json:"single_char_reads,omitempty"`
	BurstReads           int `json:"burst_reads,omitempty"`
	Keystrokes           int `json:"keystrokes,omitempty"`
	Backspaces           int `json:"backspaces,omitempty"`
	EditResumes          int `json:"edit_resumes,omitempty"`
	BackspaceHesitations int `json:"backspace_hesitations,omitempty"`
	ArrowKeys            int `json:"arrow_keys,omitempty"`
	TabKeys              int `json:"tab_keys,omitempty"`
	ControlKeys          int `json:"control_keys,omitempty"`
	IKISamples           int `json:"iki_samples,omitempty"`
	MedianIKIMS          int `json:"median_iki_ms,omitempty"`
	MeanIKIMS            int `json:"mean_iki_ms,omitempty"`
	StddevIKIMS          int `json:"stddev_iki_ms,omitempty"`
	CVMilli              int `json:"cv_milli,omitempty"`
	BurstPauses          int `json:"burst_pauses,omitempty"`
	ThinkSamples         int `json:"think_samples,omitempty"`
	MedianThinkMS        int `json:"median_think_ms,omitempty"`
	PastedLines          int `json:"pasted_lines,omitempty"`
}

// MergeKeystrokeStats combines two KeystrokeStats snapshots (e.g., when
// multiple logins are merged into a supersession). Returns nil if both are nil.
func MergeKeystrokeStats(a, b *KeystrokeStats) *KeystrokeStats {
	if a == nil && b == nil {
		return nil
	}
	if a == nil {
		cp := *b
		return &cp
	}
	if b == nil {
		cp := *a
		return &cp
	}
	out := &KeystrokeStats{
		TotalReads:           a.TotalReads + b.TotalReads,
		SingleCharReads:      a.SingleCharReads + b.SingleCharReads,
		BurstReads:           a.BurstReads + b.BurstReads,
		Keystrokes:           a.Keystrokes + b.Keystrokes,
		Backspaces:           a.Backspaces + b.Backspaces,
		EditResumes:          a.EditResumes + b.EditResumes,
		BackspaceHesitations: a.BackspaceHesitations + b.BackspaceHesitations,
		ArrowKeys:            a.ArrowKeys + b.ArrowKeys,
		TabKeys:              a.TabKeys + b.TabKeys,
		ControlKeys:          a.ControlKeys + b.ControlKeys,
		IKISamples:           a.IKISamples + b.IKISamples,
		BurstPauses:          a.BurstPauses + b.BurstPauses,
		ThinkSamples:         a.ThinkSamples + b.ThinkSamples,
		PastedLines:          a.PastedLines + b.PastedLines,
	}
	if out.IKISamples > 0 {
		out.MeanIKIMS = (a.MeanIKIMS*a.IKISamples + b.MeanIKIMS*b.IKISamples) / out.IKISamples
		out.MedianIKIMS = (a.MedianIKIMS*a.IKISamples + b.MedianIKIMS*b.IKISamples) / out.IKISamples
		out.StddevIKIMS = (a.StddevIKIMS*a.IKISamples + b.StddevIKIMS*b.IKISamples) / out.IKISamples
		if out.MeanIKIMS > 0 {
			out.CVMilli = (out.StddevIKIMS * 1000) / out.MeanIKIMS
		}
	}
	if out.ThinkSamples > 0 {
		out.MedianThinkMS = (a.MedianThinkMS*a.ThinkSamples + b.MedianThinkMS*b.ThinkSamples) / out.ThinkSamples
	}
	return out
}

// RequestRecord is one handled HTTP or Docker API request, whether or not it
// created an intrusion session.
type RequestRecord struct {
	TS              time.Time           `json:"ts"`
	Headers         map[string][]string `json:"headers,omitempty"`
	Method          string              `json:"method,omitempty"`
	RemoteAddr      string              `json:"remote_addr,omitempty"`
	Env             string              `json:"env,omitempty"`
	Hostname        string              `json:"hostname,omitempty"`
	OS              string              `json:"os,omitempty"`
	Arch            string              `json:"arch,omitempty"`
	Target          string              `json:"target,omitempty"`
	RemoteIP        string              `json:"remote_ip,omitempty"`
	LocalAddr       string              `json:"local_addr,omitempty"`
	SessionSID      string              `json:"session_sid,omitempty"`
	Protocol        string              `json:"protocol"`
	Disposition     string              `json:"disposition,omitempty"`
	ResponsePreview string              `json:"response_preview,omitempty"`
	UserAgent       string              `json:"user_agent,omitempty"`
	Sensor          string              `json:"sensor"`
	ResponseHeaders string              `json:"response_headers,omitempty"`
	Host            string              `json:"host,omitempty"`
	Body            []byte              `json:"body,omitempty"`
	Status          int                 `json:"status"`
	ResponseBytes   int64               `json:"response_bytes,omitempty"`
	BodyBytes       int64               `json:"body_bytes,omitempty"`
	LocalID         int64               `json:"local_id"`
	Port            int                 `json:"port,omitempty"`
	BodyComplete    bool                `json:"body_complete"`
}

// RequestBatch carries request records from one sensor.
type RequestBatch struct {
	Sensor  string          `json:"sensor"`
	Records []RequestRecord `json:"records"`
}

// Event describes one recorded terminal interaction inside a session.
type Event struct {
	TS       time.Time `json:"ts"`
	Kind     string    `json:"kind"`
	Input    string    `json:"input,omitempty"`
	Output   string    `json:"output,omitempty"`
	LoginSID string    `json:"login_sid,omitempty"`
	ExitCode int       `json:"exit_code,omitempty"`
}

// EventOutputEvidence identifies legacy event kinds that store client evidence
// in Output instead of (or as well as) Input.
type EventOutputEvidence uint8

// Where an event's Output stands relative to the client's evidence.
const (
	OutputReply         EventOutputEvidence = iota // a server reply
	OutputClientRequest                            // the client's request and its capture notes
	OutputMixedExchange                            // client input interleaved with server replies
	OutputCaptureDetail                            // details of a captured upload
)

// OutputEvidence reports what e.Output holds, from e.Kind.
func (e Event) OutputEvidence() EventOutputEvidence {
	switch e.Kind {
	case "http", "http-submission":
		return OutputClientRequest
	case "sql", "styx", "redis":
		return OutputMixedExchange
	case "http-upload", "redis-payload", "xfer":
		return OutputCaptureDetail
	default:
		return OutputReply
	}
}

// AuthAttempt describes a single authentication probe (accepted or rejected).
type AuthAttempt struct {
	TS            time.Time `json:"ts"`
	SID           string    `json:"sid,omitempty"`
	RemoteIP      string    `json:"remote_ip"`
	User          string    `json:"user"`
	Method        string    `json:"method"`
	Secret        string    `json:"secret,omitempty"`
	ClientVersion string    `json:"client_version,omitempty"`
	LocalID       int64     `json:"local_id,omitempty"`
	Accepted      bool      `json:"accepted"`
}

// SSHRequest describes a client-sent SSH channel request or negotiated params.
type SSHRequest struct {
	TS        time.Time `json:"ts"`
	Type      string    `json:"type"`
	Value     string    `json:"value,omitempty"`
	Payload   string    `json:"payload,omitempty"`
	WantReply bool      `json:"want_reply,omitempty"`
}

// Sample describes metadata and optional Beamline verdict for a captured file.
// Raw malware payloads are intentionally never uploaded to the master showcase.
type Sample struct {
	TS       time.Time `json:"ts"`
	SHA256   string    `json:"sha256"`
	Op       string    `json:"op"`
	Path     string    `json:"path"`
	Command  string    `json:"command,omitempty"`
	FileType string    `json:"file_type,omitempty"`
	Verdict  string    `json:"verdict,omitempty"`
	Size     int64     `json:"size,omitempty"`
	LoginSID string    `json:"login_sid,omitempty"`
}

// LLMFallback describes a single command/program execution that fell through to
// the LLM fallback (live call, cache hit, or error), enabling the master to
// rank missing or incomplete native simulations per OS persona.
type LLMFallback struct {
	TS           time.Time `json:"ts"`
	Path         string    `json:"path"`
	Args         string    `json:"args,omitempty"`
	Command      string    `json:"command,omitempty"`
	Stdout       string    `json:"stdout,omitempty"`
	Stderr       string    `json:"stderr,omitempty"`
	Error        string    `json:"error,omitempty"`
	ElapsedMS    int64     `json:"elapsed_ms,omitempty"`
	ExitCode     int       `json:"exit_code,omitempty"`
	IsBaseBinary bool      `json:"is_base_binary,omitempty"`
	Cached       bool      `json:"cached,omitempty"`
}

// ShellUnsupported describes a parsed shell construct not yet implemented by
// the deterministic evaluator, shipped to the master to rank shell gaps.
type ShellUnsupported struct {
	TS      time.Time `json:"ts"`
	Kind    string    `json:"kind"`
	Detail  string    `json:"detail,omitempty"`
	Command string    `json:"command,omitempty"`
}

// AuthBatch uploads a batch of raw authentication attempts from a sensor.
type AuthBatch struct {
	Sensor   string        `json:"sensor"`
	Hostname string        `json:"hostname"`
	OS       string        `json:"os"`
	Arch     string        `json:"arch"`
	Attempts []AuthAttempt `json:"attempts"`
}

// VerdictUpdate retroactively updates a sample's Beamline verdict on the master.
type VerdictUpdate struct {
	Sensor  string `json:"sensor"`
	SHA256  string `json:"sha256"`
	Verdict string `json:"verdict"`
}

// statusError reports a non-2xx reply from the master, or from a proxy in
// front of it.
type statusError struct {
	endpoint string
	status   string
	body     string
	code     int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("post %s: %s: %s", e.endpoint, e.status, e.body)
}

// payloadRejected reports whether err is a refusal of this one payload, which
// says nothing about whether the next payload would be accepted. A 403 counts:
// the master never sends one, but a firewall in front of it does when a
// payload's captured attack traffic matches a rule.
func payloadRejected(err error) bool {
	e, ok := errors.AsType[*statusError](err)
	if !ok {
		return false
	}
	switch e.code {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

// Client sends gzipped JSON payloads to a cmd/master ingest endpoint.
type Client struct {
	HTTP        *http.Client
	BaseURL     string
	Token       string
	BaseBackoff time.Duration
}

// NewClient creates a master ingest client targeting baseURL with bearer auth.
func NewClient(baseURL, token string) *Client {
	return &Client{
		HTTP:        &http.Client{Timeout: 30 * time.Second},
		BaseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:       strings.TrimSpace(token),
		BaseBackoff: time.Second,
	}
}

// SendSession uploads a single completed SessionBundle.
func (c *Client) SendSession(ctx context.Context, bundle *SessionBundle) error {
	return c.postJSON(ctx, "/api/v1/ingest/session", bundle)
}

// SendRequestBatch uploads handled requests independently of attack sessions.
func (c *Client) SendRequestBatch(ctx context.Context, batch *RequestBatch) error {
	return c.postJSON(ctx, "/api/v1/ingest/requests", batch)
}

// SendAuthBatch uploads a batch of authentication attempts.
func (c *Client) SendAuthBatch(ctx context.Context, batch *AuthBatch) error {
	return c.postJSON(ctx, "/api/v1/ingest/auth", batch)
}

// SendVerdict uploads a retroactive Beamline verdict for a sample hash.
func (c *Client) SendVerdict(ctx context.Context, upd *VerdictUpdate) error {
	return c.postJSON(ctx, "/api/v1/ingest/verdict", upd)
}

func (c *Client) postJSON(ctx context.Context, endpoint string, payload any) error {
	if c == nil || c.BaseURL == "" {
		return errors.New("master ingest URL is empty")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode %s: %w", endpoint, err)
	}

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if _, err := gzw.Write(raw); err != nil {
		return fmt.Errorf("gzip %s: %w", endpoint, err)
	}
	if err := gzw.Close(); err != nil {
		return fmt.Errorf("close gzip %s: %w", endpoint, err)
	}
	body := gzBuf.Bytes()

	var lastErr error
	for attempt := range maxAttempts {
		retryable, err := c.postOnce(ctx, endpoint, body)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || attempt == maxAttempts-1 {
			return lastErr
		}
		if err := c.sleepBackoff(ctx, attempt); err != nil {
			return err
		}
	}
	return lastErr
}

func (c *Client) postOnce(ctx context.Context, endpoint string, gzBody []byte) (bool, error) {
	reqURL := c.BaseURL + endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(gzBody))
	if err != nil {
		return false, fmt.Errorf("build request %s: %w", endpoint, err)
	}
	req.ContentLength = int64(len(gzBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return true, fmt.Errorf("post %s: %w", endpoint, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck // drain for keepalive reuse
		return false, nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) //nolint:errcheck // diagnostic error snippet
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return retryable, &statusError{
		endpoint: endpoint,
		status:   resp.Status,
		body:     strings.TrimSpace(string(msg)),
		code:     resp.StatusCode,
	}
}

func (c *Client) sleepBackoff(ctx context.Context, attempt int) error {
	base := c.BaseBackoff
	if base <= 0 {
		base = time.Second
	}
	wait := min(base<<uint(attempt), maxRetryWait)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
