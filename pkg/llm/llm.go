// Package llm generates text with an OpenAI-compatible chat completion API.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

const (
	// DefaultURL is the primary OpenAI-compatible LLM endpoint.
	DefaultURL = "https://router.atomdrift.net/v1"

	// DefaultFallbackURL is the hedged secondary endpoint used if DefaultURL
	// fails or does not respond within DefaultHedgeAfter.
	DefaultFallbackURL = "https://router2.atomdrift.net/v1"

	// DefaultHedgeAfter is how long Generate waits on URL before sending a
	// simultaneous hedged request to FallbackURL.
	DefaultHedgeAfter = 20 * time.Second

	// DefaultModel is the default model served by DefaultURL.
	DefaultModel = "Qwen/Qwen3.8-27B"

	// GeminiURL is Gemini's OpenAI-compatible endpoint.
	GeminiURL = "https://generativelanguage.googleapis.com/v1beta/openai"
)

// maxBody bounds how much of a response is read.
const maxBody = 1 << 20

// Client calls one model on one endpoint, optionally hedging slow or failing
// requests against FallbackURL after HedgeAfter.
type Client struct {
	HTTP        *http.Client
	URL         string // base URL; "/chat/completions" is appended
	FallbackURL string // optional secondary base URL for hedged failover
	Model       string
	Key         string // bearer token
	HedgeAfter  time.Duration
	Stream      bool // request SSE deltas while still returning the complete reply
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type genResult struct {
	err  error
	text string
}

// Generate returns the model's reply to user, guided by system.
// An empty system prompt is omitted. If FallbackURL is set and the primary URL
// fails or does not answer within HedgeAfter (default 20s), a simultaneous
// request is sent to FallbackURL and the first successful reply wins.
func (c *Client) Generate(ctx context.Context, system, user string) (string, error) {
	if c.FallbackURL == "" || c.FallbackURL == c.URL {
		return c.generateAt(ctx, c.URL, system, user)
	}
	hedgeAfter := c.HedgeAfter
	if hedgeAfter <= 0 {
		hedgeAfter = DefaultHedgeAfter
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan genResult, 2)
	go func() {
		text, err := c.generateAt(raceCtx, c.URL, system, user)
		ch <- genResult{text: text, err: err}
	}()

	timer := time.NewTimer(hedgeAfter)
	defer timer.Stop()

	var firstErr error
	pending := 1
	select {
	case res := <-ch:
		pending--
		if res.err == nil {
			return res.text, nil
		}
		firstErr = res.err
		klog.Warningf("llm primary %s failed (%v); failing over to %s", c.URL, firstErr, c.FallbackURL)
	case <-timer.C:
		klog.Infof("llm primary %s still pending after %s; hedging to %s", c.URL, hedgeAfter, c.FallbackURL)
	case <-ctx.Done():
		return "", ctx.Err()
	}

	pending++
	go func() {
		text, err := c.generateAt(raceCtx, c.FallbackURL, system, user)
		ch <- genResult{text: text, err: err}
	}()

	for pending > 0 {
		select {
		case res := <-ch:
			pending--
			if res.err == nil {
				return res.text, nil
			}
			if firstErr == nil {
				firstErr = res.err
			} else {
				firstErr = fmt.Errorf("%w; fallback: %w", firstErr, res.err)
			}
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return "", firstErr
}

func (c *Client) generateAt(ctx context.Context, baseURL, system, user string) (string, error) {
	msgs := []message{{Role: "user", Content: user}}
	if system != "" {
		msgs = []message{{Role: "system", Content: system}, msgs[0]}
	}
	body, err := json.Marshal(struct {
		Model    string    `json:"model"`
		Messages []message `json:"messages"`
		Stream   bool      `json:"stream,omitempty"`
	}{c.Model, msgs, c.Stream})
	if err != nil {
		return "", fmt.Errorf("encode request: %w", err)
	}

	url := strings.TrimRight(baseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Stream {
		req.Header.Set("Accept", "text/event-stream")
	}
	if c.Key != "" {
		req.Header.Set("Authorization", "Bearer "+c.Key)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("post %s: %w", url, err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing useful to do with a close error on a read body
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && mediaType == "text/event-stream" {
		return readChatStream(resp.Body)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("post %s: %s: %.200s", url, resp.Status, raw)
	}

	var reply struct {
		Choices []struct {
			Message message `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	if len(reply.Choices) == 0 {
		return "", errors.New("response has no choices")
	}
	return reply.Choices[0].Message.Content, nil
}

// readChatStream consumes complete SSE events and appends only choice zero's
// public content, not reasoning deltas or provider heartbeats.
func readChatStream(body io.Reader) (string, error) {
	limited := &io.LimitedReader{R: body, N: maxBody + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), maxBody)
	var event, content strings.Builder
	finished := false
	for scanner.Scan() {
		line := scanner.Text()
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			if event.Len() > 0 {
				event.WriteByte('\n')
			}
			data, _ = strings.CutPrefix(data, " ")
			event.WriteString(data)
			continue
		}
		if line != "" || event.Len() == 0 {
			continue
		}
		if strings.TrimSpace(event.String()) == "[DONE]" {
			finished = true
			break
		}
		var chunk struct {
			Error   *struct{ Message string } `json:"error"`
			Choices []struct {
				Delta        message `json:"delta"`
				FinishReason string  `json:"finish_reason"`
				Index        int     `json:"index"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(event.String()), &chunk); err != nil {
			return "", fmt.Errorf("decode chat stream event: %w", err)
		}
		event.Reset()
		if chunk.Error != nil {
			return "", fmt.Errorf("chat stream failed: %.200s", chunk.Error.Message)
		}
		for _, choice := range chunk.Choices {
			if choice.Index != 0 {
				continue
			}
			content.WriteString(choice.Delta.Content)
			if choice.FinishReason != "" {
				if choice.FinishReason != "stop" {
					return "", fmt.Errorf("chat stream ended with finish reason %q", choice.FinishReason)
				}
				finished = true
			}
		}
	}
	if limited.N <= 0 {
		return "", errors.New("chat stream exceeded response limit")
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read chat stream: %w", err)
	}
	if !finished || content.Len() == 0 {
		return "", errors.New("chat stream ended without a complete reply")
	}
	return content.String(), nil
}
