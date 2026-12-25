// Package browser – WebSocket bridge for extension ↔ agent communication.
//
// The bridge provides a WebSocket server on a free loopback port that the
// embedded Chrome extension connects to. Every browser the engine launches
// gets its own channel on it: a random token that only that launch's copy of
// the extension knows (extractExtension writes it into the copy). A command
// is sent on one channel and only that channel's connection may answer it,
// so with several scans running at once each scan drives and reads only its
// own browser. Commands are dispatched as JSON messages with request IDs for
// correlation, with a configurable timeout (default 15s) per roundtrip.
package browser

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// ── Types ─────────────────────────────────────────────────────────────

// ExtCommand is the JSON payload sent to the extension.
type ExtCommand struct {
	RequestID string      `json:"requestId"`
	Command   string      `json:"command"`
	Args      interface{} `json:"args,omitempty"`
}

// ExtResponse is the JSON payload received from the extension.
type ExtResponse struct {
	RequestID string          `json:"requestId"`
	Result    json.RawMessage `json:"result,omitempty"`
	Type      string          `json:"type,omitempty"` // "ext_hello", "keepalive", etc.
}

// extWriteTimeout bounds one command write to an extension connection.
const extWriteTimeout = 5 * time.Second

// errExtensionNotConnected is returned when the channel has no live
// extension connection (or is not a channel at all).
var errExtensionNotConnected = errors.New("extension not connected")

// pendingCommand is a command waiting for its response. Only a response that
// arrives on the same channel completes it.
type pendingCommand struct {
	channel string
	ch      chan json.RawMessage
}

// WSBridge manages the WebSocket server and the extension connections.
type WSBridge struct {
	mu       sync.Mutex
	server   *http.Server
	listener net.Listener
	addr     string
	// channels maps each registered channel token to its live connection,
	// nil until that browser's extension connects.
	channels map[string]*websocket.Conn
	pending  map[string]pendingCommand
	reqIDSeq atomic.Int64
	running  bool
	// Extension capabilities reported in the latest ext_hello
	extVersion      string
	extCapabilities []string
}

// ── Singleton ─────────────────────────────────────────────────────────

var (
	bridge   *WSBridge
	bridgeMu sync.Mutex
)

func newWSBridge(addr string) *WSBridge {
	return &WSBridge{
		addr:     addr,
		channels: make(map[string]*websocket.Conn),
		pending:  make(map[string]pendingCommand),
	}
}

// GetBridge returns the singleton WSBridge instance.
// It does NOT start the server — call bridge.Start() explicitly.
func GetBridge() *WSBridge {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if bridge == nil {
		// The system picks the port: several Xalgorix processes can run at
		// once, such as one MCP server for each assistant session.
		bridge = newWSBridge("127.0.0.1:0")
	}
	return bridge
}

// ── Server Lifecycle ──────────────────────────────────────────────────

var upgrader = websocket.Upgrader{
	CheckOrigin: checkBridgeOrigin,
}

// checkBridgeOrigin admits the embedded extension (a chrome-extension://
// origin) and non-browser clients, which send no Origin. A web page always
// sends its own origin on a WebSocket handshake and cannot change it, so a
// page — one the scan's browser loaded from a target, or one open in any
// other browser on this machine — cannot take over the extension channel and
// receive the commands (including typed text) meant for the extension. The
// channel token is checked as well (see handleExtWS).
func checkBridgeOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	return origin == "" || strings.HasPrefix(strings.ToLower(origin), "chrome-extension://")
}

// Start starts the WebSocket server if not already running.
func (b *WSBridge) Start() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.running {
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ext", b.handleExtWS)

	// Bind the listener synchronously so that (a) bind errors surface here
	// instead of being swallowed inside a goroutine, and (b) the socket is
	// guaranteed to be closable via b.listener on Stop(). Binding inside the
	// serve goroutine races with Stop()->Close(): if Close() runs before
	// Serve() tracks the listener, the bound socket leaks and the port stays
	// occupied ("address already in use" on the next Start).
	ln, err := net.Listen("tcp", b.addr)
	if err != nil {
		return fmt.Errorf("wsbridge listen on %s: %w", b.addr, err)
	}
	// Resolve the actual bound address (important when addr uses port 0).
	b.addr = ln.Addr().String()
	b.listener = ln

	srv := &http.Server{
		Handler: mux,
		// Bound header-read time to avoid a Slowloris-style hang on this
		// loopback control channel.
		ReadHeaderTimeout: 15 * time.Second,
	}
	b.server = srv
	addr := b.addr

	// Capture srv in a local so a concurrent Stop() (which nils b.server)
	// can't turn this into a nil-pointer dereference.
	go func() {
		log.Printf("[wsbridge] Starting WebSocket server on %s", addr)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[wsbridge] Server error: %v", err)
		}
	}()

	b.running = true
	return nil
}

// Addr returns the address the bridge server is bound to. When the bridge was
// started with a port of 0, this reflects the OS-assigned ephemeral port.
func (b *WSBridge) Addr() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.addr
}

// Stop shuts down the WebSocket server and closes connections. Registered
// channels stay registered, so their extensions can reconnect after a
// later Start on the same address.
func (b *WSBridge) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.running {
		return
	}

	for token, conn := range b.channels {
		if conn != nil {
			conn.Close()
			b.channels[token] = nil
		}
	}

	if b.server != nil {
		_ = b.server.Close()
		b.server = nil
	}

	// Close the listener explicitly in case the serve goroutine hasn't yet
	// started tracking it (server.Close only closes tracked listeners).
	if b.listener != nil {
		_ = b.listener.Close()
		b.listener = nil
	}

	// Cancel all pending requests
	for id, p := range b.pending {
		close(p.ch)
		delete(b.pending, id)
	}

	b.running = false
	log.Printf("[wsbridge] Server stopped")
}

// ── Channels ──────────────────────────────────────────────────────────

// NewChannel registers a channel for one browser launch and returns its
// token (256 random bits, hex). Only a connection that presents the token
// is admitted to the channel.
func (b *WSBridge) NewChannel() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("extension channel token: %w", err)
	}
	token := hex.EncodeToString(raw[:])

	b.mu.Lock()
	defer b.mu.Unlock()
	b.channels[token] = nil
	return token, nil
}

// ChannelURL returns the WebSocket URL the extension of the channel's
// browser dials.
func (b *WSBridge) ChannelURL(token string) string {
	return (&url.URL{
		Scheme:   "ws",
		Host:     b.Addr(),
		Path:     "/ext",
		RawQuery: url.Values{"token": {token}}.Encode(),
	}).String()
}

// CloseChannel unregisters a channel, closes its connection and fails the
// commands still waiting on it. The token is refused from then on.
func (b *WSBridge) CloseChannel(token string) {
	if token == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if conn := b.channels[token]; conn != nil {
		conn.Close()
	}
	delete(b.channels, token)
	b.failPendingLocked(token)
}

// failPendingLocked fails every command waiting on the channel. The caller
// holds b.mu.
func (b *WSBridge) failPendingLocked(token string) {
	for id, p := range b.pending {
		if p.channel == token {
			close(p.ch)
			delete(b.pending, id)
		}
	}
}

// IsConnected reports whether the channel's extension is connected.
func (b *WSBridge) IsConnected(token string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return token != "" && b.channels[token] != nil
}

// ── WebSocket Handler ─────────────────────────────────────────────────

func (b *WSBridge) handleExtWS(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	b.mu.Lock()
	live, registered := b.channels[token]
	b.mu.Unlock()
	if token == "" || !registered {
		http.Error(w, "unknown extension channel", http.StatusForbidden)
		return
	}
	// One live connection per channel: a second client holding the token
	// cannot push the browser's own extension off its channel. When the
	// extension's service worker restarts, its old socket closes first and
	// its retry gets in.
	if live != nil {
		http.Error(w, "extension channel in use", http.StatusConflict)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[wsbridge] Upgrade failed: %v", err)
		return
	}

	b.mu.Lock()
	prev, still := b.channels[token]
	if !still || prev != nil {
		// The browser closed while this handshake was in flight, or
		// another handshake on the channel completed first.
		b.mu.Unlock()
		conn.Close()
		return
	}
	b.channels[token] = conn
	b.mu.Unlock()

	log.Printf("[wsbridge] Extension connected from %s", r.RemoteAddr)

	// Read loop
	for {
		_, msgBytes, err := conn.ReadMessage()
		if err != nil {
			log.Printf("[wsbridge] Read error: %v", err)
			break
		}

		var resp ExtResponse
		if err := json.Unmarshal(msgBytes, &resp); err != nil {
			log.Printf("[wsbridge] Invalid JSON from extension: %s", string(msgBytes))
			continue
		}

		// Handle special messages
		switch resp.Type {
		case "ext_hello":
			log.Printf("[wsbridge] Extension hello: version=%s", resp.Result)
			// Parse capabilities
			var hello struct {
				Version      string   `json:"version"`
				Capabilities []string `json:"capabilities"`
			}
			if err := json.Unmarshal(msgBytes, &hello); err == nil {
				b.mu.Lock()
				b.extVersion = hello.Version
				b.extCapabilities = hello.Capabilities
				b.mu.Unlock()
			}
			continue
		case "keepalive":
			continue
		}

		// Dispatch response to the caller waiting on this channel; a
		// response to another channel's request is ignored.
		if resp.RequestID != "" {
			b.mu.Lock()
			p, ok := b.pending[resp.RequestID]
			if ok && p.channel == token {
				select {
				case p.ch <- resp.Result:
				default:
				}
				delete(b.pending, resp.RequestID)
			}
			b.mu.Unlock()
		}
	}

	// Connection closed
	b.mu.Lock()
	if cur, ok := b.channels[token]; ok && cur == conn {
		b.channels[token] = nil
		b.failPendingLocked(token)
	}
	b.mu.Unlock()
	log.Printf("[wsbridge] Extension disconnected")
}

// ── Command Execution ─────────────────────────────────────────────────

// SendCommand sends a command on the channel and waits for the response.
// Returns the result JSON or an error if the channel's extension is not
// connected or the command times out.
func (b *WSBridge) SendCommand(token, command string, args interface{}) (json.RawMessage, error) {
	return b.SendCommandWithTimeout(token, command, args, 15*time.Second)
}

// SendCommandWithTimeout sends a command on the channel with a custom
// timeout.
func (b *WSBridge) SendCommandWithTimeout(token, command string, args interface{}, timeout time.Duration) (json.RawMessage, error) {
	b.mu.Lock()
	conn := b.channels[token]
	if token == "" || conn == nil {
		b.mu.Unlock()
		return nil, errExtensionNotConnected
	}

	reqID := fmt.Sprintf("req_%d", b.reqIDSeq.Add(1))
	ch := make(chan json.RawMessage, 1)
	b.pending[reqID] = pendingCommand{channel: token, ch: ch}

	cmd := ExtCommand{
		RequestID: reqID,
		Command:   command,
		Args:      args,
	}

	msgBytes, err := json.Marshal(cmd)
	if err != nil {
		delete(b.pending, reqID)
		b.mu.Unlock()
		return nil, fmt.Errorf("marshal command: %w", err)
	}

	// The write happens under b.mu, so bound it: one stuck extension must
	// not stall the bridge for every other browser's channel.
	_ = conn.SetWriteDeadline(time.Now().Add(extWriteTimeout))
	err = conn.WriteMessage(websocket.TextMessage, msgBytes)
	b.mu.Unlock()

	if err != nil {
		// A failed write leaves the connection unusable: drop it so the
		// read loop frees the channel and the extension can reconnect.
		conn.Close()
		b.mu.Lock()
		delete(b.pending, reqID)
		b.mu.Unlock()
		return nil, fmt.Errorf("write command: %w", err)
	}

	// Wait for response
	select {
	case result, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("connection closed while waiting for response")
		}
		return result, nil
	case <-time.After(timeout):
		b.mu.Lock()
		delete(b.pending, reqID)
		b.mu.Unlock()
		return nil, fmt.Errorf("command %q timed out after %s", command, timeout)
	}
}
