package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// connect serves one session over pipes, the way a client that starts the
// program does, and returns the connected client.
func connect(t *testing.T, target string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)

	toServer, clientOut := io.Pipe()
	clientIn, fromServer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, &config.Config{DataDir: t.TempDir(), SkillsDir: t.TempDir(), AllowLocalTargets: true}, Options{
			Version: "v0-test",
			Session: agent.ToolSessionOptions{Targets: []string{target}, Instruction: "Do not test the billing pages."},
			In:      toServer,
			Out:     fromServer,
		})
		_ = fromServer.Close()
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.IOTransport{Reader: clientIn, Writer: clientOut}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run returned %v after the client left, want nil", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("the server kept running after its client left")
		}
	})
	return session
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatal("result has no content")
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("first content is %T, want text", res.Content[0])
	}
	return text.Text
}

func TestServerRoundTrip(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, r.Method+" got "+string(body)+" type "+r.Header.Get("X-Test"))
	}))
	defer target.Close()
	session := connect(t, target.URL)
	ctx := context.Background()

	init := session.InitializeResult()
	if init.ServerInfo.Name != "xalgorix" || init.ServerInfo.Version != "v0-test" {
		t.Errorf("server info = %+v", init.ServerInfo)
	}
	if host := strings.TrimPrefix(target.URL, "http://"); !strings.Contains(init.Instructions, host) {
		t.Errorf("instructions do not name the target %s", host)
	}

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range list.Tools {
		byName[tool.Name] = tool
		if tool.Annotations == nil || tool.Annotations.OpenWorldHint == nil {
			t.Errorf("%s says nothing about reaching outside", tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
	}
	for _, want := range []string{"scan_info", "list_findings", "http_request", "browser_action", "authz_matrix", "report_vulnerability"} {
		if byName[want] == nil {
			t.Errorf("%s is not offered", want)
		}
	}
	for _, never := range []string{"terminal_execute", "python_action", "finish", "web_search", "create_file"} {
		if byName[never] != nil {
			t.Errorf("%s is offered", never)
		}
	}
	if a := byName["http_request"].Annotations; a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Errorf("http_request can change data on the target but is annotated %+v", a)
	}

	// Structured arguments reach the engine as its tools expect them.
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "http_request", Arguments: map[string]any{
		"url": target.URL, "method": "POST", "body": `{"a":1}`, "headers": map[string]any{"X-Test": "yes"}, "timeout": 5, "follow_redirects": false,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, res); res.IsError || !strings.Contains(text, `POST got {"a":1} type yes`) {
		t.Errorf("http_request: error=%v %s", res.IsError, text)
	}

	for name, args := range map[string]any{
		"http_request":   map[string]any{"url": "https://elsewhere.example/"},
		"browser_action": map[string]any{"command": "launch", "url": "https://elsewhere.example/"},
		"verify_sqli":    map[string]any{"url": "https://elsewhere.example/?id=1", "parameter": "id"},
	} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Errorf("%s: a refusal must be a result the assistant can read, got %v", name, err)
			continue
		}
		if text := resultText(t, res); !res.IsError || !strings.Contains(text, "outside this session") {
			t.Errorf("%s: error=%v %s", name, res.IsError, text)
		}
	}

	info, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "scan_info"})
	if err != nil || !strings.Contains(resultText(t, info), "Do not test the billing pages.") {
		t.Errorf("scan_info lacks the person's instructions: %v", err)
	}
	findings, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_findings"})
	if err != nil || !strings.Contains(resultText(t, findings), "No findings") {
		t.Errorf("list_findings: %v", err)
	}
}

func TestInputSchema(t *testing.T) {
	data, err := json.Marshal(inputSchema([]tools.Parameter{{Name: "url", Description: "where", Required: true}, {Name: "body"}}))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"additionalProperties":false,"properties":{"body":{"description":"","type":"string"},"url":{"description":"where","type":"string"}},"required":["url"],"type":"object"}`
	if string(data) != want {
		t.Errorf("schema = %s\nwant     %s", data, want)
	}
}

func TestToolResult(t *testing.T) {
	png := []byte("not really a png")
	res := toolResult(tools.Result{Output: "Screenshot", Metadata: map[string]any{"screenshot": base64.StdEncoding.EncodeToString(png)}})
	if len(res.Content) != 2 {
		t.Fatalf("screenshot result has %d parts, want text and image", len(res.Content))
	}
	if img, ok := res.Content[1].(*mcp.ImageContent); !ok || string(img.Data) != string(png) || img.MIMEType != "image/png" {
		t.Errorf("second part = %#v", res.Content[1])
	}

	big := toolResult(tools.Result{Output: "Screenshot", Metadata: map[string]any{"screenshot": base64.StdEncoding.EncodeToString(make([]byte, maxImageBytes+1))}})
	if len(big.Content) != 1 || !strings.Contains(resultText(t, big), "too large") {
		t.Errorf("an oversized image was not replaced by a note")
	}
	if res := toolResult(tools.Result{Error: "refused", Output: "detail"}); !res.IsError || resultText(t, res) != "refused\n\ndetail" {
		t.Errorf("error result = %+v", res)
	}
	if res := toolResult(tools.Result{Output: "bad \xff byte"}); resultText(t, res) != "bad \uFFFD byte" {
		t.Errorf("invalid UTF-8 was passed on: %q", resultText(t, res))
	}
}
