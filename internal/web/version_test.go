package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/auth"
	"github.com/xalgord/xalgorix/v4/internal/config"
)

type versionAIResponse struct {
	Version string `json:"version"`
	AI      struct {
		Configured bool   `json:"configured"`
		Provider   string `json:"provider"`
		Model      string `json:"model"`
		Gateway    string `json:"gateway"`
	} `json:"ai"`
}

func getVersionResponse(t *testing.T, s *Server) versionAIResponse {
	t.Helper()
	rr := httptest.NewRecorder()
	s.handleVersion(rr, httptest.NewRequest(http.MethodGet, "/api/version", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/version status = %d body=%s", rr.Code, rr.Body.String())
	}
	var resp versionAIResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/version: %v", err)
	}
	return resp
}

func TestHandleVersion_AIStatus(t *testing.T) {
	t.Run("credential-free local provider with custom api_base is configured and labeled", func(t *testing.T) {
		// Reproduces llama.cpp / local runtime selected under a no-auth catalog
		// provider (ollama, lmstudio, vllm, sglang) with custom host:port and no APIKey.
		s := newTestServer(t, &config.Config{
			LLMProvider: "ollama",
			APIBase:     "http://172.17.0.1:8081/v1",
			LLM:         "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for credential-free local provider")
		}
		if resp.AI.Provider != "Ollama" {
			t.Fatalf("provider = %q, want %q", resp.AI.Provider, "Ollama")
		}
		if resp.AI.Model != "qwen4-redteam" {
			t.Fatalf("model = %q, want %q", resp.AI.Model, "qwen4-redteam")
		}
	})

	t.Run("other credential-free local runtimes (lmstudio, vllm, sglang)", func(t *testing.T) {
		cases := []struct {
			provider string
			want     string
		}{
			{"lmstudio", "LM Studio"},
			{"vllm", "vLLM"},
			{"sglang", "SGLang"},
		}
		for _, tc := range cases {
			s := newTestServer(t, &config.Config{
				LLMProvider: tc.provider,
				APIBase:     "http://172.17.0.1:8080/v1",
				LLM:         "local-model",
			})
			resp := getVersionResponse(t, s)
			if !resp.AI.Configured {
				t.Fatalf("%s: configured = false, want true", tc.provider)
			}
			if resp.AI.Provider != tc.want {
				t.Fatalf("%s: provider = %q, want %q", tc.provider, resp.AI.Provider, tc.want)
			}
		}
	})

	t.Run("legacy prefixed no-auth provider (ollama/model) without APIKey", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLM:     "ollama/qwen4-redteam",
			APIBase: "http://172.17.0.1:8081/v1",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for legacy ollama/model without APIKey")
		}
		if resp.AI.Provider != "Ollama" {
			t.Fatalf("provider = %q, want Ollama", resp.AI.Provider)
		}
	})

	t.Run("credential-free provider without model is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "ollama",
			APIBase:     "http://172.17.0.1:8081/v1",
			LLM:         "",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false when LLM model is empty")
		}
	})

	t.Run("active OAuth profile without legacy APIKey is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "anthropic",
			LLMProfile:  "anthropic:default",
			LLM:         "claude-sonnet-4-5",
		})
		if err := s.profiles.Put(context.Background(), auth.Profile{
			Provider:    "anthropic",
			ProfileID:   "default",
			Type:        auth.OAuth,
			AccessToken: "oauth-token-123",
		}); err != nil {
			t.Fatalf("put oauth profile: %v", err)
		}
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for valid active OAuth profile")
		}
		if resp.AI.Provider != "Anthropic" {
			t.Fatalf("provider = %q, want Anthropic", resp.AI.Provider)
		}
	})

	t.Run("active APIKey profile without legacy APIKey is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "openai",
			LLMProfile:  "openai:work",
			LLM:         "gpt-5.4",
		})
		if err := s.profiles.Put(context.Background(), auth.Profile{
			Provider:  "openai",
			ProfileID: "work",
			Type:      auth.APIKey,
			APIKey:    "sk-profile-secret",
		}); err != nil {
			t.Fatalf("put api_key profile: %v", err)
		}
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for valid active APIKey profile")
		}
		if resp.AI.Provider != "OpenAI" {
			t.Fatalf("provider = %q, want OpenAI", resp.AI.Provider)
		}
	})

	t.Run("dangling LLMProfile pointing to missing profile is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "openai",
			LLMProfile:  "openai:deleted",
			LLM:         "gpt-5.4",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false when active profile does not exist")
		}
	})

	t.Run("OAuth profile requiring reauth is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "anthropic",
			LLMProfile:  "anthropic:default",
			LLM:         "claude-sonnet-4-5",
		})
		if err := s.profiles.Put(context.Background(), auth.Profile{
			Provider:       "anthropic",
			ProfileID:      "default",
			Type:           auth.OAuth,
			AccessToken:    "stale-token",
			RequiresReauth: true,
		}); err != nil {
			t.Fatalf("put reauth profile: %v", err)
		}
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false when OAuth profile requires reauth")
		}
	})

	t.Run("API key pool without primary APIKey is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "openrouter",
			LLM:         "anthropic/claude-sonnet-4-5",
			APIKeys:     []string{"sk-or-key-1", "sk-or-key-2"},
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true when APIKeys pool is populated")
		}
		if resp.AI.Provider != "OpenRouter" {
			t.Fatalf("provider = %q, want OpenRouter", resp.AI.Provider)
		}
	})

	t.Run("custom provider with api_base and no APIKey (e.g. llama.cpp) is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "custom",
			APIBase:     "http://172.17.0.1:8081/v1",
			LLM:         "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for custom provider with APIBase and model")
		}
		if resp.AI.Provider != "Custom Provider" {
			t.Fatalf("provider = %q, want Custom Provider", resp.AI.Provider)
		}
	})

	t.Run("custom provider with invalid/non-URL api_base and no APIKey is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "custom",
			APIBase:     "not-a-url",
			LLM:         "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for non-absolute api_base")
		}
	})

	t.Run("custom provider without api_base and without APIKey is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "custom",
			LLM:         "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for custom provider with no APIBase")
		}
	})

	t.Run("bare model with custom api_base and no provider/key (llama.cpp env config) is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			APIBase: "http://172.17.0.1:8081/v1",
			LLM:     "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for bare model with custom APIBase")
		}
		if resp.AI.Provider != "Custom Provider" {
			t.Fatalf("provider = %q, want Custom Provider (not duplicated model name)", resp.AI.Provider)
		}
		if resp.AI.Model != "qwen4-redteam" {
			t.Fatalf("model = %q, want qwen4-redteam", resp.AI.Model)
		}
	})

	t.Run("hosted cloud APIBase without credentials is not configured even when LLMProvider is unset", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			APIBase: "https://api.openai.com/v1",
			LLM:     "gpt-5.4",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for hosted OpenAI APIBase without APIKey")
		}
		if resp.AI.Provider != "OpenAI" {
			t.Fatalf("provider = %q, want OpenAI", resp.AI.Provider)
		}
	})

	t.Run("ollama APIBase without LLMProvider and without APIKey is configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			APIBase: "http://localhost:11434/v1",
			LLM:     "qwen4-redteam",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for Ollama APIBase without APIKey")
		}
		if resp.AI.Provider != "Ollama" {
			t.Fatalf("provider = %q, want Ollama", resp.AI.Provider)
		}
	})

	t.Run("custom profile with empty APIKey still checks apiBase", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "custom",
			LLMProfile:  "custom:local",
			APIBase:     "http://172.17.0.1:8081/v1",
			LLM:         "qwen4-redteam",
		})
		if err := s.profiles.Put(context.Background(), auth.Profile{
			Provider:        "custom",
			ProfileID:       "local",
			Type:            auth.APIKey,
			APIKey:          "",
			APIBaseOverride: "http://172.17.0.1:8081/v1",
		}); err != nil {
			t.Fatalf("put custom profile: %v", err)
		}
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for custom profile with APIBaseOverride")
		}
	})

	t.Run("nil server config does not panic and reports not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{})
		s.cfg = nil
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for nil config")
		}
		if resp.AI.Provider != "Not configured" {
			t.Fatalf("provider = %q, want Not configured", resp.AI.Provider)
		}
	})

	t.Run("cloud provider without APIKey or profile is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLMProvider: "openai",
			LLM:         "gpt-5.4",
		})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for cloud provider with no credentials")
		}
		if resp.AI.Provider != "OpenAI" {
			t.Fatalf("provider = %q, want OpenAI", resp.AI.Provider)
		}
	})

	t.Run("legacy APIKey + model still configured and gateway preserved", func(t *testing.T) {
		s := newTestServer(t, &config.Config{
			LLM:     "vercel/openai/gpt-5.4",
			APIBase: "https://ai-gateway.vercel.sh/v1",
			APIKey:  "vck-secret",
		})
		resp := getVersionResponse(t, s)
		if !resp.AI.Configured {
			t.Fatalf("configured = false, want true for Vercel AI Gateway")
		}
		if resp.AI.Provider != "Vercel AI Gateway" {
			t.Fatalf("provider = %q, want Vercel AI Gateway", resp.AI.Provider)
		}
		if resp.AI.Gateway != "vercel" {
			t.Fatalf("gateway = %q, want vercel", resp.AI.Gateway)
		}
	})

	t.Run("provider key is uppercased safely on non-ASCII first rune", func(t *testing.T) {
		if got := llmProviderLabel("éclair"); got != "Éclair" {
			t.Fatalf("llmProviderLabel(éclair) = %q, want Éclair", got)
		}
	})

	t.Run("empty config is not configured", func(t *testing.T) {
		s := newTestServer(t, &config.Config{})
		resp := getVersionResponse(t, s)
		if resp.AI.Configured {
			t.Fatalf("configured = true, want false for empty config")
		}
		if resp.AI.Provider != "Not configured" {
			t.Fatalf("provider = %q, want Not configured", resp.AI.Provider)
		}
	})
}
