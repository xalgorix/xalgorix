package llm

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// A provider that is down must be told apart from a request it will never
// accept: the scan waits for the first and ends on the second. The errors come
// from real requests, so the test also covers the text the client puts around
// them. A request that timed out used to count as a permission problem.
func TestOutageIsNotAPermanentError(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	hang := func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the server notices the client leaving only after this
		<-r.Context().Done()
	}
	hangup := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusing := "http://" + closed.Addr().String()
	_ = closed.Close()

	for _, tt := range []struct {
		name    string
		handler http.HandlerFunc
		base    string // used instead of a server with handler
		want    ErrorClass
	}{
		{"500", answer(500, `{"error":{"message":"internal error"}}`), "", ErrorClassUnavailable},
		{"502 page", answer(502, "<html>502 Bad Gateway: upstream not found</html>"), "", ErrorClassUnavailable},
		{"503", answer(503, "Service Unavailable"), "", ErrorClassUnavailable},
		{"504", answer(504, ""), "", ErrorClassUnavailable},
		{"no answer in time", hang, "", ErrorClassUnavailable},
		{"connection closed", hangup, "", ErrorClassUnavailable},
		{"answer cut off", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"choices":`))
		}, "", ErrorClassUnavailable},
		{"connection refused", nil, refusing, ErrorClassUnavailable},
		{"unknown host", nil, "http://provider.invalid", ErrorClassUnavailable},

		{"wrong key", answer(401, `{"error":{"message":"Incorrect API key provided"}}`), "", ErrorClassAuth},
		{"key not allowed", answer(403, `{"error":{"message":"permission denied"}}`), "", ErrorClassAuth},
		{"unknown model", answer(404, `{"error":{"message":"model not found"}}`), "", ErrorClassAuth},
		{"bad request", answer(400, `{"error":{"message":"unsupported value","type":"invalid_request_error"}}`), "", ErrorClassAuth},
		{"wrong key behind a gateway", answer(500, `{"error":{"message":"upstream refused the key","code":"invalid_api_key"}}`), "", ErrorClassAuth},
		{"broken answer", answer(200, `<html>login</html>`), "", ErrorClassGeneric},
		{"overload", answer(503, `{"error":{"message":"the model is overloaded","type":"overloaded_error"}}`), "", ErrorClassOverloaded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := tt.base
			if tt.handler != nil {
				srv := httptest.NewServer(tt.handler)
				defer srv.Close()
				base = srv.URL
			}
			c := NewClient(&config.Config{LLM: "custom/test-model", APIBase: base + "/v1", APIKey: "test-key", LLMTimeoutSeconds: 1})
			_, _, err := c.doChatWithUsage([]Message{{Role: "user", Content: "hi"}}, nil, nil)
			if err == nil {
				t.Fatal("the request succeeded")
			}
			for _, text := range []string{err.Error(), fmt.Sprintf("LLM request failed after 5 retries: %v", err), fmt.Sprintf("LLM request canceled: %v", err)} {
				if got := ClassifyErrorString(text).Class; got != tt.want {
					t.Errorf("class %q, want %q, for: %s", got, tt.want, text)
				}
			}
		})
	}
}

// Stopping the scan cancels its request. That is not an outage to wait for, and
// neither is a provider whose certificate or address is wrong.
func TestCanceledAndUntrustedRequestsAreNotAnOutage(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tt := range map[string]struct {
		ctx  context.Context
		base string
	}{
		"canceled":              {ctx, srv.URL},
		"untrusted certificate": {context.Background(), srv.URL},
		"no scheme":             {context.Background(), "provider.invalid"},
	} {
		c := NewClient(&config.Config{LLM: "custom/test-model", APIBase: tt.base + "/v1", APIKey: "test-key"})
		c.SetContext(tt.ctx)
		_, _, err := c.doChatWithUsage([]Message{{Role: "user", Content: "hi"}}, nil, nil)
		if err == nil {
			t.Fatalf("%s: the request succeeded", name)
		}
		if got := ClassifyErrorString(err.Error()).Class; got == ErrorClassUnavailable {
			t.Errorf("%s: counted as an outage: %v", name, err)
		}
	}
}
