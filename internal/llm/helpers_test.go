package llm

import (
	"context"
	"net/http"
)

// SetPromptCaching controls whether provider-supported non-semantic prompt caching hints are enabled.
func (c *Client) SetPromptCaching(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.promptCaching = enabled
}

// doChat performs a single non-streaming API call.
func (c *Client) doChat(messages []Message) (string, error) {
	resp, _, err := c.doChatWithUsage(messages, nil, nil)
	return resp, err
}

// doResponses performs a single non-streaming Responses API call. The
// request is sent with stream=true (the backend only streams), and the
// SSE deltas are accumulated into the full text before returning, so the
// agent loop sees the same blocking string contract as doChat.
func (c *Client) doResponses(ctx context.Context, ep Endpoint, messages []Message) (string, error) {
	resp, _, err := c.doResponsesWithUsage(ctx, ep, messages)
	return resp, err
}

// WithHTTPClient overrides the *http.Client the LLM client uses for
// outbound chat / stream requests. The default is a 10-minute
// http.Client constructed inside NewClient; tests inject a stub
// transport here to assert the outbound request shape (URL,
// Authorization header, body) without standing up a fake server.
//
// Production callers do not need this — the default client honors
// the configured request timeout and shares connections through the
// global http.DefaultTransport. The option exists primarily so the
// per-scan integration test in internal/web can intercept the agent's
// LLM traffic with a roundtripper.
//
// Validates: B1 (per-scan provider_profile traffic routing test seam).
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) {
		if httpClient != nil {
			c.httpClient = httpClient
		}
	}
}
