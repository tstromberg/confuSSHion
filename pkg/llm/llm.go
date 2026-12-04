// Package llm generates text with an OpenAI-compatible chat completion API.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// GeminiURL is Gemini's OpenAI-compatible endpoint.
const GeminiURL = "https://generativelanguage.googleapis.com/v1beta/openai"

// maxBody bounds how much of a response is read.
const maxBody = 1 << 20

// Client calls one model on one endpoint.
type Client struct {
	HTTP  *http.Client
	URL   string // base URL; "/chat/completions" is appended
	Model string
	Key   string // bearer token
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Generate returns the model's reply to user, guided by system.
// An empty system prompt is omitted.
func (c *Client) Generate(ctx context.Context, system, user string) (string, error) {
	msgs := []message{{Role: "user", Content: user}}
	if system != "" {
		msgs = []message{{Role: "system", Content: system}, msgs[0]}
	}
	body, err := json.Marshal(struct {
		Model    string    `json:"model"`
		Messages []message `json:"messages"`
	}{c.Model, msgs})
	if err != nil {
		return "", fmt.Errorf("encode request: %w", err)
	}

	url := strings.TrimRight(c.URL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		req.Header.Set("Authorization", "Bearer "+c.Key)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("post %s: %w", url, err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing useful to do with a close error on a read body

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
