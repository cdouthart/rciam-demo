package trace

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Entry captures a single HTTP exchange for the Glass-Box Wire Inspector.
type Entry struct {
	ID              string            `json:"id"`
	Timestamp       string            `json:"timestamp"`
	Category        string            `json:"category"` // oauth, mcp, introspect, revoke
	Title           string            `json:"title"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	StatusCode      int               `json:"status_code"`
	ReqHeaders      map[string]string `json:"req_headers,omitempty"`
	ReqBody         string            `json:"req_body,omitempty"`
	RespHeaders     map[string]string `json:"resp_headers,omitempty"`
	RespBody        string            `json:"resp_body,omitempty"`
	WWWAuthenticate string            `json:"www_authenticate,omitempty"`
	DurationMs      int64             `json:"duration_ms"`
	Summary         string            `json:"summary"`
}

// Event is an SSE payload broadcast to connected dashboard browsers.
type Event struct {
	Type    string `json:"type"`
	Payload any    `json:"payload"`
}

// Broker stores recent trace entries and fans out real-time SSE events.
type Broker struct {
	mu      sync.RWMutex
	entries []Entry
	maxLen  int
	subs    map[chan Event]struct{}
	seq     atomic.Int64
}

// NewBroker constructs a Broker retaining up to maxLen recent traces.
func NewBroker(maxLen int) *Broker {
	if maxLen <= 0 {
		maxLen = 100
	}
	return &Broker{
		maxLen: maxLen,
		subs:   make(map[chan Event]struct{}),
	}
}

// Record stores a trace entry (masking Basic auth secret values lightly for readability) and broadcasts it.
func (b *Broker) Record(e Entry) Entry {
	id := b.seq.Add(1)
	if e.ID == "" {
		e.ID = fmt.Sprintf("tr-%d", id)
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().Format("15:04:05.000")
	}
	if e.ReqHeaders != nil {
		masked := make(map[string]string, len(e.ReqHeaders))
		for k, v := range e.ReqHeaders {
			if strings.EqualFold(k, "Authorization") && strings.HasPrefix(v, "Basic ") {
				masked[k] = "Basic <client-credentials-redacted>"
			} else if strings.EqualFold(k, "Authorization") && strings.HasPrefix(v, "Bearer ") && len(v) > 36 {
				masked[k] = v[:28] + "…" + v[len(v)-8:]
			} else {
				masked[k] = v
			}
		}
		e.ReqHeaders = masked
	}

	b.mu.Lock()
	b.entries = append([]Entry{e}, b.entries...)
	if len(b.entries) > b.maxLen {
		b.entries = b.entries[:b.maxLen]
	}
	b.mu.Unlock()

	b.Broadcast("trace", e)
	return e
}

// Entries returns a copy of recorded trace entries (newest first).
func (b *Broker) Entries() []Entry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Entry, len(b.entries))
	copy(out, b.entries)
	return out
}

// Clear removes all recorded trace entries.
func (b *Broker) Clear() {
	b.mu.Lock()
	b.entries = nil
	b.mu.Unlock()
}

// Subscribe registers an SSE listener and returns its channel plus an unsubscribe func.
func (b *Broker) Subscribe() (chan Event, func()) {
	ch := make(chan Event, 32)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		close(ch)
		b.mu.Unlock()
	}
}

// Broadcast sends an SSE event to all active subscribers without blocking slow clients.
func (b *Broker) Broadcast(eventType string, payload any) {
	evt := Event{Type: eventType, Payload: payload}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subs {
		select {
		case ch <- evt:
		default:
		}
	}
}
