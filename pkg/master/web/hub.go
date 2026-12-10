package web

import (
	"encoding/json"
	"sync"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

const (
	maxHubClients   = 128
	clientQueueSize = 256
)

type liveHub struct {
	clients map[chan string]struct{}
	mu      sync.Mutex
}

func newLiveHub() *liveHub {
	return &liveHub{clients: make(map[chan string]struct{})}
}

func (h *liveHub) subscribe() (ch chan string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) >= maxHubClients {
		return nil, false
	}
	ch = make(chan string, clientQueueSize)
	h.clients[ch] = struct{}{}
	return ch, true
}

func (h *liveHub) unsubscribe(ch chan string) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

func (h *liveHub) broadcast(line string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- line:
		default:
		}
	}
}

func (h *liveHub) broadcastEvent(ev store.LiveEvent) {
	if h == nil {
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	h.broadcast(string(raw))
}
