package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Event types pushed over the local WebSocket API.
const (
	// EventMessage is a freshly decrypted inbound chat message.
	EventMessage = "message"
	// EventDelivered confirms that one of our messages was delivered.
	EventDelivered = "delivered"
	// EventTyping reports that a contact is composing a message.
	EventTyping = "typing"
	// EventRead confirms that a contact read one of our messages.
	EventRead = "read"
	// EventPresence reports a contact going online or offline.
	EventPresence = "presence"
	// EventContact reports a contact list change (added or verified).
	EventContact = "contact"
	// EventGroupMessage is a freshly stored group chat message.
	EventGroupMessage = "group_message"
	// EventGroupUpdated reports a group membership or epoch change.
	EventGroupUpdated = "group_updated"
)

// Event is one JSON object pushed to every connected local client. The
// same shape is used by the interactive CLI and the web UI, so both stay
// in sync.
type Event struct {
	Type   string `json:"type"`
	PeerID string `json:"peer_id,omitempty"`
	Alias  string `json:"alias,omitempty"`
	Body   string `json:"body,omitempty"`
	// MsgID is the hex wire id of a message event; clients deduplicate
	// their optimistic copies against echoes with it.
	MsgID    string `json:"msg_id,omitempty"`
	FromMe   bool   `json:"from_me,omitempty"`
	Online   bool   `json:"online,omitempty"`
	Verified bool   `json:"verified,omitempty"`
	// GroupID is the hex group identifier of group events.
	GroupID string `json:"group_id,omitempty"`
	// Members is the resulting membership list of group membership events.
	Members []string `json:"members,omitempty"`
	Time    string   `json:"time,omitempty"`
}

// hub fans events out to all connected WebSocket clients. Multiple
// concurrent local clients (CLI + browser) each get their own goroutine;
// a slow client is disconnected instead of blocking the others.
type hub struct {
	logger func(string, ...any)

	mu      sync.Mutex
	clients map[*wsClient]struct{}
	closed  bool

	register   chan *wsClient
	unregister chan *wsClient
	bcast      chan Event
	stopCh     chan struct{}
	once       sync.Once
}

type wsClient struct {
	conn *websocket.Conn
	send chan Event
}

func newHub(logger func(string, ...any)) *hub {
	if logger == nil {
		logger = func(string, ...any) {}
	}
	return &hub{
		logger:     logger,
		clients:    map[*wsClient]struct{}{},
		register:   make(chan *wsClient),
		unregister: make(chan *wsClient),
		bcast:      make(chan Event, 64),
		stopCh:     make(chan struct{}),
	}
}

func (h *hub) run() {
	for {
		select {
		case c := <-h.register:
			h.mu.Lock()
			if h.closed {
				h.mu.Unlock()
				_ = c.conn.Close(websocket.StatusGoingAway, "hub closed")
				continue
			}
			h.clients[c] = struct{}{}
			h.mu.Unlock()
		case c := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[c]; ok {
				delete(h.clients, c)
				close(c.send)
			}
			h.mu.Unlock()
		case ev := <-h.bcast:
			h.mu.Lock()
			for c := range h.clients {
				select {
				case c.send <- ev:
				default:
					// Slow client: drop it rather than stall the hub.
					delete(h.clients, c)
					close(c.send)
					go func(c *wsClient) { _ = c.conn.Close(websocket.StatusPolicyViolation, "slow client") }(c)
				}
			}
			h.mu.Unlock()
		case <-h.stopCh:
			h.mu.Lock()
			h.closed = true
			for c := range h.clients {
				close(c.send)
				_ = c.conn.Close(websocket.StatusGoingAway, "daemon stopping")
			}
			h.clients = map[*wsClient]struct{}{}
			h.mu.Unlock()
			return
		}
	}
}

func (h *hub) broadcast(ev Event) {
	select {
	case h.bcast <- ev:
	case <-h.stopCh:
	}
}

func (h *hub) stop() {
	h.once.Do(func() { close(h.stopCh) })
}

// serveWS upgrades an authenticated request and streams events until the
// client disconnects or the hub stops.
func (h *hub) serveWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// The API is loopback-only; same-origin checks add nothing here
		// and would break non-browser local clients.
		InsecureSkipVerify: true,
	})
	if err != nil {
		h.logger("ws accept: %v", err)
		return
	}
	c := &wsClient{conn: conn, send: make(chan Event, 64)}
	// The hub may stop at any moment: every send into it must give up when
	// stopCh closes, otherwise this handler (and its drain goroutine) would
	// block forever once run() has exited.
	select {
	case h.register <- c:
	case <-h.stopCh:
		_ = conn.Close(websocket.StatusGoingAway, "daemon stopping")
		return
	}

	// Drain inbound frames so client closes are detected promptly; the
	// local API is push-only.
	go func() {
		for {
			if _, _, rerr := conn.Read(r.Context()); rerr != nil {
				break
			}
		}
		select {
		case h.unregister <- c:
		case <-h.stopCh:
		}
	}()

	for {
		select {
		case ev, ok := <-c.send:
			if !ok {
				_ = conn.Close(websocket.StatusNormalClosure, "hub closed")
				return
			}
			wctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			data, merr := json.Marshal(ev)
			if merr == nil {
				merr = conn.Write(wctx, websocket.MessageText, data)
			}
			cancel()
			if merr != nil {
				select {
				case h.unregister <- c:
				case <-h.stopCh:
				}
				_ = conn.Close(websocket.StatusInternalError, "write failed")
				return
			}
		case <-h.stopCh:
			_ = conn.Close(websocket.StatusGoingAway, "daemon stopping")
			return
		case <-r.Context().Done():
			select {
			case h.unregister <- c:
			case <-h.stopCh:
			}
			_ = conn.Close(websocket.StatusNormalClosure, "client gone")
			return
		}
	}
}
