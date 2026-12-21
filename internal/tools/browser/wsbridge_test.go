package browser

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// resetBridge clears the singleton bridge for test isolation.
func resetBridge() {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if bridge != nil && bridge.running {
		bridge.Stop()
	}
	// Unit tests must not compete with a locally running Xalgorix process for
	// the production extension port (38401). Let the OS allocate an isolated
	// loopback port for every test bridge instead.
	bridge = newWSBridge("127.0.0.1:0")
}

// startTestBridge starts a fresh bridge and registers one channel on it.
func startTestBridge(t *testing.T) (*WSBridge, string) {
	t.Helper()
	resetBridge()
	b := GetBridge()
	if err := b.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { b.Stop(); resetBridge() })
	token, err := b.NewChannel()
	if err != nil {
		t.Fatalf("NewChannel: %v", err)
	}
	return b, token
}

func TestBridge_Singleton(t *testing.T) {
	resetBridge()
	a := GetBridge()
	b := GetBridge()
	if a != b {
		t.Error("GetBridge should return the same instance")
	}
	resetBridge()
}

func TestBridge_Start(t *testing.T) {
	resetBridge()
	b := GetBridge()
	if err := b.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !b.running {
		t.Error("bridge should be running after Start")
	}
	b.Stop()
	resetBridge()
}

func TestBridge_StartIdempotent(t *testing.T) {
	resetBridge()
	b := GetBridge()
	b.Start()
	err := b.Start() // second call
	if err != nil {
		t.Errorf("second Start should not error: %v", err)
	}
	b.Stop()
	resetBridge()
}

func TestBridge_Stop(t *testing.T) {
	resetBridge()
	b := GetBridge()
	b.Start()
	b.Stop()
	if b.running {
		t.Error("bridge should not be running after Stop")
	}
	resetBridge()
}

func TestBridge_IsConnected_NoClient(t *testing.T) {
	b, token := startTestBridge(t)
	if b.IsConnected(token) {
		t.Error("should not be connected without a client")
	}
	if b.IsConnected("") {
		t.Error("the empty channel must never count as connected")
	}
}

func TestBridge_SendCommand_NotConnected(t *testing.T) {
	b, token := startTestBridge(t)
	for _, ch := range []string{token, "", "not-a-channel"} {
		_, err := b.SendCommand(ch, "test", nil)
		if err == nil {
			t.Fatalf("channel %q: expected error when extension not connected", ch)
		}
		if !strings.Contains(err.Error(), "extension not connected") {
			t.Errorf("channel %q: error = %q, want 'extension not connected'", ch, err.Error())
		}
	}
}

// dialChannel dials the bridge with the given channel token and headers.
func dialChannel(b *WSBridge, token string, header http.Header) (*websocket.Conn, *http.Response, error) {
	url := "ws://" + b.Addr() + "/ext"
	if token != "" {
		url = b.ChannelURL(token)
	}
	return websocket.DefaultDialer.Dial(url, header)
}

// connectMockExtension dials the bridge on the channel and waits until the
// bridge has registered the connection.
func connectMockExtension(t *testing.T, b *WSBridge, token string) *websocket.Conn {
	t.Helper()
	var conn *websocket.Conn
	var err error
	for i := 0; i < 20; i++ {
		conn, _, err = dialChannel(b, token, http.Header{})
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect mock extension: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	for i := 0; i < 40 && !b.IsConnected(token); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if !b.IsConnected(token) {
		t.Fatal("bridge should be connected after mock client connects")
	}
	return conn
}

// answerNext answers the next command on conn with result and returns the
// command it answered.
func answerNext(conn *websocket.Conn, result string) (ExtCommand, error) {
	var cmd ExtCommand
	_, msgBytes, err := conn.ReadMessage()
	if err != nil {
		return cmd, err
	}
	if err := json.Unmarshal(msgBytes, &cmd); err != nil {
		return cmd, err
	}
	respBytes, _ := json.Marshal(ExtResponse{RequestID: cmd.RequestID, Result: json.RawMessage(result)})
	return cmd, conn.WriteMessage(websocket.TextMessage, respBytes)
}

func TestBridge_SendCommand_Roundtrip(t *testing.T) {
	b, token := startTestBridge(t)
	conn := connectMockExtension(t, b, token)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = answerNext(conn, `"pong"`)
	}()

	result, err := b.SendCommandWithTimeout(token, "ping", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("SendCommand failed: %v", err)
	}
	if string(result) != `"pong"` {
		t.Errorf("result = %q, want '\"pong\"'", string(result))
	}
	wg.Wait()
}

func TestBridge_SendCommand_Timeout(t *testing.T) {
	b, token := startTestBridge(t)
	connectMockExtension(t, b, token)

	// Don't respond — should timeout
	_, err := b.SendCommandWithTimeout(token, "slow", nil, 500*time.Millisecond)
	if err == nil {
		t.Error("expected timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error = %q, want 'timed out'", err.Error())
	}
}

// A web page cannot take over the extension channel: its WebSocket handshake
// carries the page's own origin, even when it somehow knows a channel token.
// The extension (chrome-extension://) and non-browser clients (no Origin) are
// still admitted on their channel.
func TestBridge_RejectsWebPageOrigins(t *testing.T) {
	b, token := startTestBridge(t)

	for _, origin := range []string{"http://attacker.example", "https://target.example", "null", "file://"} {
		conn, resp, err := dialChannel(b, token, http.Header{"Origin": {origin}})
		if err == nil {
			conn.Close()
			t.Fatalf("origin %q was admitted to the extension bridge", origin)
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("origin %q: want 403, got resp=%v err=%v", origin, resp, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if b.IsConnected(token) {
		t.Fatal("a refused handshake registered as the extension")
	}

	conn, _, err := dialChannel(b, token, http.Header{"Origin": {"chrome-extension://abcdefghijklmnop"}})
	if err != nil {
		t.Fatalf("extension origin refused: %v", err)
	}
	conn.Close()
}

// Only a connection that presents a registered channel token is admitted:
// no token, a guessed token and the token of a closed browser are refused,
// whatever the Origin.
func TestBridge_RejectsUnknownChannels(t *testing.T) {
	b, token := startTestBridge(t)
	closed, err := b.NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	b.CloseChannel(closed)

	for _, tc := range []struct{ name, token string }{
		{"no token", ""},
		{"guessed token", strings.Repeat("0", len(token))},
		{"closed channel", closed},
	} {
		for _, header := range []http.Header{{}, {"Origin": {"chrome-extension://abcdefghijklmnop"}}} {
			conn, resp, err := dialChannel(b, tc.token, header)
			if err == nil {
				conn.Close()
				t.Fatalf("%s (origin %q) was admitted to the extension bridge", tc.name, header.Get("Origin"))
			}
			if resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: want 403, got resp=%v err=%v", tc.name, resp, err)
			}
		}
	}
	if b.IsConnected(token) || b.IsConnected(closed) {
		t.Fatal("a refused handshake registered as an extension")
	}
}

// Regression: with one shared connection slot, the browser that connected
// last took the slot, so a command meant for one scan's browser was answered
// by another scan's browser (its page content, its typed text). Each channel
// must keep its own connection: a second browser connecting does not
// displace the first, commands reach only their own channel, and an answer
// from another channel is ignored.
func TestBridge_CommandsStayOnTheirChannel(t *testing.T) {
	b, chanA := startTestBridge(t)
	chanB, err := b.NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	connA := connectMockExtension(t, b, chanA)
	connB := connectMockExtension(t, b, chanB)

	if !b.IsConnected(chanA) {
		t.Fatal("a second browser's extension displaced the first one's connection")
	}

	// B listens for anything sent its way; A answers its own command.
	gotB := make(chan ExtCommand, 4)
	go func() {
		for {
			_, msg, err := connB.ReadMessage()
			if err != nil {
				close(gotB)
				return
			}
			var cmd ExtCommand
			_ = json.Unmarshal(msg, &cmd)
			gotB <- cmd
		}
	}()
	answered := make(chan ExtCommand, 1)
	go func() {
		cmd, _ := answerNext(connA, `"from-a"`)
		answered <- cmd
	}()

	result, err := b.SendCommandWithTimeout(chanA, "discover", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("command on channel A: %v", err)
	}
	if string(result) != `"from-a"` {
		t.Fatalf("channel A got %s, want the answer of A's own extension", result)
	}
	if cmd := <-answered; cmd.Command != "discover" {
		t.Fatalf("A's extension received %+v, want the discover command", cmd)
	}
	select {
	case cmd, ok := <-gotB:
		if ok {
			t.Fatalf("channel B's extension received channel A's command %+v", cmd)
		}
	case <-time.After(200 * time.Millisecond):
	}

	// B answering A's in-flight request id is ignored: A's caller times out
	// instead of receiving B's data.
	done := make(chan error, 1)
	go func() {
		_, err := b.SendCommandWithTimeout(chanA, "get_state", nil, 700*time.Millisecond)
		done <- err
	}()
	var reqID string
	for i := 0; i < 40 && reqID == ""; i++ {
		time.Sleep(10 * time.Millisecond)
		b.mu.Lock()
		for id, p := range b.pending {
			if p.channel == chanA {
				reqID = id
			}
		}
		b.mu.Unlock()
	}
	if reqID == "" {
		t.Fatal("A's command never became pending")
	}
	forged, _ := json.Marshal(ExtResponse{RequestID: reqID, Result: json.RawMessage(`"from-b"`)})
	if err := connB.WriteMessage(websocket.TextMessage, forged); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("A's command with only B answering: err = %v, want a timeout", err)
	}
}

// Closing a browser's channel drops its connection, fails its waiting
// commands at once and leaves other channels alone.
func TestBridge_CloseChannel(t *testing.T) {
	b, chanA := startTestBridge(t)
	chanB, err := b.NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	connectMockExtension(t, b, chanA)
	connectMockExtension(t, b, chanB)

	done := make(chan error, 1)
	go func() {
		_, err := b.SendCommandWithTimeout(chanA, "slow", nil, 10*time.Second)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	b.CloseChannel(chanA)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "connection closed") {
		t.Fatalf("waiting command after CloseChannel: err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waiting command was not failed promptly")
	}
	if b.IsConnected(chanA) {
		t.Fatal("closed channel still connected")
	}
	if !b.IsConnected(chanB) {
		t.Fatal("closing one channel disconnected another")
	}
	if _, err := b.SendCommand(chanA, "ping", nil); err == nil {
		t.Fatal("command on a closed channel was sent")
	}
}

// While a channel's connection is live, a second client presenting the same
// token is refused and the live connection keeps the channel. Once it
// closes, the extension can reconnect on the channel.
func TestBridge_ChannelKeepsItsLiveConnection(t *testing.T) {
	b, token := startTestBridge(t)
	first := connectMockExtension(t, b, token)

	conn, resp, err := dialChannel(b, token, http.Header{})
	if err == nil {
		conn.Close()
		t.Fatal("a second client took over a live channel")
	}
	if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("second client: want 409, got resp=%v err=%v", resp, err)
	}

	go func() { _, _ = answerNext(first, `"still-first"`) }()
	result, err := b.SendCommandWithTimeout(token, "ping", nil, 5*time.Second)
	if err != nil || string(result) != `"still-first"` {
		t.Fatalf("live connection lost its channel: result=%s err=%v", result, err)
	}

	first.Close()
	for i := 0; i < 40 && b.IsConnected(token); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if b.IsConnected(token) {
		t.Fatal("closed connection still holds the channel")
	}
	connectMockExtension(t, b, token) // the extension's retry gets back in
}

func TestBridge_ChannelTokensAreUnique(t *testing.T) {
	b, first := startTestBridge(t)
	seen := map[string]bool{first: true}
	for i := 0; i < 50; i++ {
		token, err := b.NewChannel()
		if err != nil {
			t.Fatal(err)
		}
		if len(token) != 64 || seen[token] {
			t.Fatalf("bad or repeated channel token %q", token)
		}
		seen[token] = true
	}
	if u := b.ChannelURL(first); !strings.HasPrefix(u, "ws://127.0.0.1:") || !strings.HasSuffix(u, "/ext?token="+first) {
		t.Fatalf("ChannelURL = %q", u)
	}
}

func TestBridge_ExtHello(t *testing.T) {
	b, token := startTestBridge(t)
	conn := connectMockExtension(t, b, token)

	// Send ext_hello
	hello := map[string]interface{}{
		"type":         "ext_hello",
		"version":      "1.0.0",
		"capabilities": []string{"screenshot", "dom"},
	}
	helloBytes, _ := json.Marshal(hello)
	conn.WriteMessage(websocket.TextMessage, helloBytes)

	time.Sleep(200 * time.Millisecond)

	b.mu.Lock()
	ver := b.extVersion
	b.mu.Unlock()

	if ver == "" {
		t.Error("ext_hello should have set extVersion")
	}
}

func TestBridge_Keepalive(t *testing.T) {
	b, token := startTestBridge(t)
	conn := connectMockExtension(t, b, token)

	// Send keepalive — should not crash
	ka := map[string]interface{}{"type": "keepalive"}
	kaBytes, _ := json.Marshal(ka)
	conn.WriteMessage(websocket.TextMessage, kaBytes)

	time.Sleep(100 * time.Millisecond)
	// No assertion needed — just verifying no panic
}
