// Package notify sends asynchronous real-time notifications to an ntfy.sh
// (or self-hosted ntfy) topic without ever blocking SSH sessions.
package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"k8s.io/klog/v2"
)

const (
	// DefaultBaseURL is the public ntfy.sh server base URL.
	DefaultBaseURL = "https://ntfy.sh"

	// DefaultTopic is the default ntfy topic used by deploy targets.
	DefaultTopic = "confusshion"

	maxMessageBytes  = 3900 // safely under ntfy's 4 KiB message limit
	maxHeaderBytes   = 200
	maxTopicBytes    = 128
	maxResponseBytes = 4096
	requestTimeout   = 10 * time.Second
)

// Message represents one ntfy notification.
type Message struct {
	Title    string
	Body     string
	Click    string
	Priority string
	Tags     string
}

// Notifier posts messages asynchronously to an ntfy topic URL.
type Notifier struct {
	client   *http.Client
	queue    chan Message
	topicURL string
	token    string
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
}

// ResolveTopicURL turns either a bare topic name (e.g. "confusshion") or a
// full http(s) URL (e.g. "https://ntfy.sh/confusshion") into a validated topic
// URL. An empty input returns an empty string and nil error (disabled).
func ResolveTopicURL(topicOrURL string) (string, error) {
	raw := strings.TrimSpace(topicOrURL)
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("parse ntfy url %q: %w", raw, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("unsupported ntfy url scheme %q", u.Scheme)
		}
		if u.Host == "" || strings.Trim(u.Path, "/") == "" {
			return "", fmt.Errorf("ntfy url %q must include host and topic path", raw)
		}
		return u.String(), nil
	}
	if len(raw) > maxTopicBytes {
		return "", fmt.Errorf("ntfy topic too long (%d bytes)", len(raw))
	}
	for i := range len(raw) {
		ch := raw[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !ok {
			return "", fmt.Errorf("invalid character %q in ntfy topic %q", ch, raw)
		}
	}
	return DefaultBaseURL + "/" + raw, nil
}

// New creates an async Notifier targeting topicOrURL with an optional bearer
// token. Returns an error if topicOrURL is non-empty and invalid.
func New(topicOrURL, token string, queueSize int) (*Notifier, error) {
	resolved, err := ResolveTopicURL(topicOrURL)
	if err != nil {
		return nil, err
	}
	if resolved == "" {
		return nil, errors.New("ntfy topic is empty")
	}
	if queueSize <= 0 {
		queueSize = 256
	}
	return &Notifier{
		client:   &http.Client{Timeout: requestTimeout},
		topicURL: resolved,
		token:    strings.TrimSpace(token),
		queue:    make(chan Message, queueSize),
	}, nil
}

// URL returns the resolved ntfy topic URL.
func (n *Notifier) URL() string {
	if n == nil {
		return ""
	}
	return n.topicURL
}

// SetHTTPClient overrides the HTTP client used for deliveries.
func (n *Notifier) SetHTTPClient(c *http.Client) {
	if n != nil && c != nil {
		n.client = c
	}
}

// Start launches the background delivery worker until ctx is cancelled or
// Close is called.
func (n *Notifier) Start(ctx context.Context) {
	if n == nil {
		return
	}
	n.wg.Add(1)
	go n.worker(ctx)
}

// Send enqueues a notification without blocking. Returns false if the notifier
// is nil, closed, empty, or the queue is full.
func (n *Notifier) Send(msg Message) bool {
	if n == nil {
		return false
	}
	msg.Body = sanitizeBody(msg.Body)
	if msg.Body == "" {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false
	}
	select {
	case n.queue <- msg:
		return true
	default:
		klog.Warningf("ntfy queue full; dropping notification %q", sanitizeHeader(msg.Title))
		return false
	}
}

// Close stops accepting new notifications and waits for queued deliveries to
// finish.
func (n *Notifier) Close() {
	if n == nil {
		return
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	close(n.queue)
	n.mu.Unlock()
	n.wg.Wait()
}

func (n *Notifier) worker(ctx context.Context) {
	defer n.wg.Done()
	for msg := range n.queue {
		if ctx.Err() != nil {
			return
		}
		if err := n.post(ctx, msg); err != nil {
			klog.Warningf("ntfy publish to %s failed: %v", n.topicURL, err)
		}
	}
}

func (n *Notifier) post(ctx context.Context, msg Message) error {
	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.topicURL, strings.NewReader(msg.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if n.token != "" {
		req.Header.Set("Authorization", "Bearer "+n.token)
	}
	if title := sanitizeHeader(msg.Title); title != "" {
		req.Header.Set("Title", title)
	}
	if tags := sanitizeHeader(msg.Tags); tags != "" {
		req.Header.Set("Tags", tags)
	}
	if prio := sanitizeHeader(msg.Priority); prio != "" {
		req.Header.Set("Priority", prio)
	}
	if click := sanitizeClickURL(msg.Click); click != "" {
		req.Header.Set("Click", click)
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()                                            //nolint:errcheck // read-only response body
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes)) //nolint:errcheck // diagnostic response body
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy HTTP %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// sanitizeHeader strips control characters (including CR/LF) and truncates to
// prevent HTTP header injection from attacker-controlled inputs.
func sanitizeHeader(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), maxHeaderBytes))
	for i := range len(s) {
		ch := s[i]
		if ch < 0x20 || ch == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(ch)
		}
		if b.Len() >= maxHeaderBytes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeClickURL(raw string) string {
	clean := sanitizeHeader(raw)
	if clean == "" {
		return ""
	}
	u, err := url.Parse(clean)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.String()
}

func sanitizeBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxMessageBytes))
	for i := range len(s) {
		ch := s[i]
		if (ch < 0x20 && ch != '\n' && ch != '\t') || ch == 0x7f {
			continue
		}
		b.WriteByte(ch)
		if b.Len() >= maxMessageBytes {
			b.WriteString("...")
			break
		}
	}
	return strings.TrimSpace(b.String())
}
