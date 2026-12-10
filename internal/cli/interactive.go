package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"p2pchat/internal/config"
	"p2pchat/internal/daemon"

	"github.com/coder/websocket"
)

// RunInteractive runs the interactive CLI client (p2pchat cli). It talks
// to the local daemon's HTTP+WS API on 127.0.0.1, authenticated with the
// node-local token, and never blocks user input on incoming events: WS
// events are printed by a dedicated goroutine.
func RunInteractive(ctx context.Context, opts Options, uiAddr string) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if err := requireInitialized(cfg); err != nil {
		return err
	}
	if uiAddr == "" {
		uiAddr = daemon.DefaultUIAddr
	}
	token := opts.Token
	if token == "" {
		data, rerr := os.ReadFile(cfg.TokenPath())
		if rerr != nil {
			return fmt.Errorf("read daemon token (%s): %w; is the daemon running with this data dir?", cfg.TokenPath(), rerr)
		}
		token = strings.TrimSpace(string(data))
	}

	client := &apiClient{
		base:  "http://" + uiAddr,
		token: token,
		hc:    &http.Client{Timeout: 10 * time.Second},
	}

	// Verify the daemon is alive and the token is valid.
	var who struct {
		PeerID string `json:"peer_id"`
	}
	if err := client.do(ctx, http.MethodGet, "/api/v1/whoami", nil, &who); err != nil {
		return fmt.Errorf("cannot reach daemon at %s: %w", uiAddr, err)
	}

	in := opts.Stdin
	if in == nil {
		in = os.Stdin
	}
	// The event pump stops when the CLI session ends.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	t := &interactive{
		client:  client,
		in:      bufio.NewReader(in),
		out:     opts.Stdout,
		peerID:  who.PeerID,
		aliases: map[string]string{},
	}

	fmt.Fprintf(opts.Stdout, "Connected to daemon at %s (PeerID %s).\n", uiAddr, shortPeer(who.PeerID))
	fmt.Fprint(opts.Stdout, "Commands: /contacts /add <invite> [alias] /chat <peer> /verify [peer] /history [peer] /help /quit\n")

	// Event pump with automatic reconnect; prints never block the input loop.
	go t.eventLoop(runCtx)

	scanner := bufio.NewScanner(t.in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	t.prompt()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			t.prompt()
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		quit, err := t.handleLine(line)
		if err != nil {
			fmt.Fprintf(opts.Stdout, "error: %v\n", err)
		}
		if quit {
			return nil
		}
		t.prompt()
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	fmt.Fprintln(opts.Stdout, "Bye.")
	return nil
}

// interactive holds the state of one CLI session.
type interactive struct {
	client *apiClient
	in     *bufio.Reader
	out    io.Writer
	peerID string

	mu        sync.Mutex // serializes all stdout writes
	aliasMu   sync.Mutex // guards aliases
	chatPeer  string     // resolved PeerID of the active chat, "" when none
	chatAlias string
	// confirmPeer is the peer awaiting a yes/no verification confirmation.
	confirmPeer string

	aliases map[string]string // PeerID -> alias cache for event labels
}

func (t *interactive) prompt() {
	label := "p2pchat"
	if peer := t.chatPeer; peer != "" {
		label = "chat:" + t.labelFor(peer)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.out, "%s> ", label)
}

func (t *interactive) printf(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.out, format+"\n", args...)
}

func (t *interactive) labelFor(peer string) string {
	t.aliasMu.Lock()
	alias, ok := t.aliases[peer]
	t.aliasMu.Unlock()
	if ok && alias != "" {
		return alias
	}
	return shortPeer(peer)
}

// handleLine processes one input line; it reports whether to quit.
func (t *interactive) handleLine(line string) (bool, error) {
	// A pending verification confirmation consumes the next plain line.
	if t.confirmPeer != "" && !strings.HasPrefix(line, "/") {
		peer := t.confirmPeer
		t.confirmPeer = ""
		if strings.EqualFold(line, "yes") || strings.EqualFold(line, "y") {
			if err := t.verifyPeer(peer, true); err != nil {
				return false, err
			}
			t.printf("✓ Safety Number for %s marked as verified.", t.labelFor(peer))
			return false, nil
		}
		t.printf("Verification canceled for %s.", t.labelFor(peer))
		return false, nil
	}

	if !strings.HasPrefix(line, "/") {
		if t.chatPeer == "" {
			return false, errors.New("not in a chat; use /chat <peer> first (or a slash command, see /help)")
		}
		peer := t.chatPeer
		var out struct {
			Status string `json:"status"`
		}
		if err := t.client.do(context.Background(), http.MethodPost, "/api/v1/messages",
			map[string]string{"to": peer, "body": line}, &out); err != nil {
			return false, err
		}
		t.printf("(queued, status: %s) → %s", out.Status, t.labelFor(peer))
		return false, nil
	}

	parts := strings.Fields(line)
	cmd, args := parts[0], parts[1:]
	switch cmd {
	case "/quit", "/exit":
		return true, nil
	case "/help":
		t.printHelp()
	case "/contacts":
		return false, t.cmdContacts()
	case "/add":
		if len(args) == 0 {
			return false, errors.New("usage: /add <invite> [alias]")
		}
		alias := strings.Join(args[1:], " ")
		return false, t.cmdAdd(args[0], alias)
	case "/chat":
		if len(args) == 0 {
			t.mu.Lock()
			t.chatPeer, t.chatAlias = "", ""
			t.mu.Unlock()
			t.printf("Left the chat.")
			return false, nil
		}
		return false, t.cmdChat(args[0])
	case "/verify":
		if len(args) == 0 && t.chatPeer == "" {
			return false, errors.New("usage: /verify [peer] (or enter a chat first)")
		}
		peer := t.chatPeer
		if len(args) > 0 {
			peer = args[0]
		}
		return false, t.cmdVerify(peer)
	case "/history":
		if len(args) == 0 && t.chatPeer == "" {
			return false, errors.New("usage: /history [peer] (or enter a chat first)")
		}
		peer := t.chatPeer
		if len(args) > 0 {
			peer = args[0]
		}
		return false, t.cmdHistory(peer)
	default:
		return false, fmt.Errorf("unknown command %s (see /help)", cmd)
	}
	return false, nil
}

func (t *interactive) printHelp() {
	t.printf(`Commands:
  /contacts             list contacts (online/offline, verified)
  /add <invite> [alias] add a contact from an invite string
  /chat <peer>          enter a chat with a peer (PeerID or unique alias);
                        plain text lines are then sent to that peer
  /chat                 leave the current chat
  /verify [peer]        show the Safety Number and confirm it (saves verified)
  /history [peer]       show the conversation with a peer
  /quit                 exit the CLI`)
}

type apiContact struct {
	PeerID   string `json:"peer_id"`
	Alias    string `json:"alias"`
	Verified bool   `json:"verified"`
	Online   bool   `json:"online"`
}

func (t *interactive) cmdContacts() error {
	var out struct {
		Contacts []apiContact `json:"contacts"`
	}
	if err := t.client.do(context.Background(), http.MethodGet, "/api/v1/contacts", nil, &out); err != nil {
		return err
	}
	t.aliasMu.Lock()
	for _, c := range out.Contacts {
		t.aliases[c.PeerID] = c.Alias
	}
	t.aliasMu.Unlock()

	if len(out.Contacts) == 0 {
		t.printf("No contacts yet. Add one with: /add <invite>")
		return nil
	}
	t.printf("%-20s %-14s %-8s %s", "ALIAS", "PEER", "STATE", "VERIFIED")
	for _, c := range out.Contacts {
		state := "offline"
		if c.Online {
			state = "online"
		}
		ver := "—"
		if c.Verified {
			ver = "✓"
		}
		t.printf("%-20s %-14s %-8s %s", c.Alias, shortPeer(c.PeerID), state, ver)
	}
	return nil
}

func (t *interactive) cmdAdd(inviteStr, alias string) error {
	body := map[string]string{"invite": inviteStr}
	if alias != "" {
		body["alias"] = alias
	}
	var c apiContact
	if err := t.client.do(context.Background(), http.MethodPost, "/api/v1/contacts", body, &c); err != nil {
		return err
	}
	t.aliasMu.Lock()
	t.aliases[c.PeerID] = c.Alias
	t.aliasMu.Unlock()
	t.printf("✓ Contact %s added (%s).", c.Alias, shortPeer(c.PeerID))
	return nil
}

func (t *interactive) cmdChat(peer string) error {
	// Resolve through the contacts list so aliases work.
	var out struct {
		Contacts []apiContact `json:"contacts"`
	}
	if err := t.client.do(context.Background(), http.MethodGet, "/api/v1/contacts", nil, &out); err != nil {
		return err
	}
	resolved := ""
	for _, c := range out.Contacts {
		if c.PeerID == peer || c.Alias == peer {
			resolved = c.PeerID
			t.aliasMu.Lock()
			t.aliases[c.PeerID] = c.Alias
			t.aliasMu.Unlock()
			break
		}
	}
	if resolved == "" {
		return fmt.Errorf("contact %q not found (use /contacts)", peer)
	}
	t.aliasMu.Lock()
	alias := t.aliases[resolved]
	t.aliasMu.Unlock()
	t.mu.Lock()
	t.chatPeer = resolved
	t.chatAlias = alias
	t.mu.Unlock()
	t.printf("Chatting with %s (%s). Plain lines are sent to this peer; /chat leaves.",
		t.labelFor(resolved), shortPeer(resolved))
	return nil
}

func (t *interactive) cmdVerify(peer string) error {
	q := url.Values{"peer": []string{peer}}
	var out struct {
		PeerID       string `json:"peer_id"`
		SafetyNumber string `json:"safety_number"`
		Verified     bool   `json:"verified"`
	}
	if err := t.client.do(context.Background(), http.MethodGet, "/api/v1/safety?"+q.Encode(), nil, &out); err != nil {
		return err
	}
	t.printf("Safety Number with %s:", t.labelFor(out.PeerID))
	t.printf("  %s", out.SafetyNumber)
	if out.Verified {
		t.printf("This conversation is already verified.")
		return nil
	}
	t.printf("Compare these digits with your peer through another channel.")
	t.confirmPeer = out.PeerID
	t.printf("Type 'yes' to mark as verified (anything else cancels): ")
	return nil
}

type apiMessage struct {
	Body      string `json:"body"`
	Status    string `json:"status"`
	FromMe    bool   `json:"from_me"`
	CreatedAt string `json:"created_at"`
}

func (t *interactive) cmdHistory(peer string) error {
	q := url.Values{"peer": []string{peer}}
	var out struct {
		PeerID   string       `json:"peer_id"`
		Messages []apiMessage `json:"messages"`
	}
	if err := t.client.do(context.Background(), http.MethodGet, "/api/v1/history?"+q.Encode(), nil, &out); err != nil {
		return err
	}
	if len(out.Messages) == 0 {
		t.printf("No messages with %s yet.", t.labelFor(out.PeerID))
		return nil
	}
	t.printf("History with %s:", t.labelFor(out.PeerID))
	for _, m := range out.Messages {
		who := t.labelFor(peer)
		if m.FromMe {
			who = "me"
		}
		status := ""
		if m.FromMe {
			status = " [" + m.Status + "]"
		}
		t.printf("  %s: %s%s", who, m.Body, status)
	}
	return nil
}

func (t *interactive) verifyPeer(peer string, verified bool) error {
	return t.client.do(context.Background(), http.MethodPost, "/api/v1/verify",
		map[string]any{"peer": peer, "verified": verified}, nil)
}

// eventLoop keeps a WebSocket subscription to the daemon and prints
// events; it reconnects with backoff while ctx is alive.
func (t *interactive) eventLoop(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := t.streamEvents(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			// Connection lost: retry with backoff (capped at 10s).
			time.Sleep(backoff)
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
			continue
		}
		backoff = time.Second
	}
}

func (t *interactive) streamEvents(ctx context.Context) error {
	u := "ws://" + strings.TrimPrefix(t.client.base, "http://") + "/api/v1/events?token=" + url.QueryEscape(t.client.token)
	conn, _, err := websocket.Dial(ctx, u, nil)
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusNormalClosure, "cli exiting")

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var ev daemon.Event
		if jsonErr := json.Unmarshal(data, &ev); jsonErr != nil {
			continue
		}
		t.printEvent(ev)
	}
}

// printEvent renders one daemon event. The event's own alias (when the
// daemon included it) wins over the local cache, which may lag behind.
func (t *interactive) printEvent(ev daemon.Event) {
	name := ev.Alias
	if name == "" {
		name = t.labelFor(ev.PeerID)
	}
	switch ev.Type {
	case daemon.EventMessage:
		t.printf("\n📨 %s: %s", name, ev.Body)
	case daemon.EventDelivered:
		t.printf("✓ delivered to %s", name)
	case daemon.EventRead:
		t.printf("✓ %s read your message", name)
	case daemon.EventPresence:
		state := "offline"
		if ev.Online {
			state = "online"
		}
		t.printf("\n• %s is %s", name, state)
	case daemon.EventContact:
		note := "added"
		if ev.Verified {
			note = "verified"
		}
		t.printf("\n• contact %s %s", name, note)
	}
}

// apiClient is a thin JSON client for the daemon's local API.
type apiClient struct {
	base  string
	token string
	hc    *http.Client
}

func (c *apiClient) do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBody, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("daemon returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// shortPeer abbreviates a PeerID for display.
func shortPeer(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

// tokenFromDataDir reads the daemon token file; kept separate for tests.
func tokenFromDataDir(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, config.TokenFileName))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
