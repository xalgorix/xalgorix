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

// TestHandleVersion_AIStatusMatchesScanEndpoint covers setups where a scan has
// no usable endpoint or key (so the status must say so), and setups where the
// endpoint in use is not the one XALGORIX_API_BASE names.
func TestHandleVersion_AIStatusMatchesScanEndpoint(t *testing.T) {
	const vercelBase = "https://ai-gateway.vercel.sh/v1"
	apiKeyProfile := func(provider, key, base string) *auth.Profile {
		return &auth.Profile{Provider: provider, ProfileID: "p", Type: auth.APIKey, APIKey: key, APIBaseOverride: base}
	}
	cases := []struct {
		name         string
		cfg          config.Config
		profile      *auth.Profile
		wantOK       bool
		wantProvider string
	}{
		// A key without an address to send it to.
		{"custom profile with a key but no base URL",
			config.Config{LLMProvider: "custom", LLMProfile: "custom:p", LLM: "m"}, apiKeyProfile("custom", "k", ""), false, "Custom Provider"},
		{"custom profile with a key but no base URL or provider",
			config.Config{LLMProfile: "custom:p", LLM: "m"}, apiKeyProfile("custom", "k", ""), false, "M"},
		{"gateway profile with a key but no base URL",
			config.Config{LLMProvider: "vercel", LLMProfile: "vercel:p", LLM: "m"}, apiKeyProfile("vercel", "k", ""), false, "Vercel AI Gateway"},
		{"custom profile with a key and its own base URL",
			config.Config{LLMProfile: "custom:p", LLM: "m"}, apiKeyProfile("custom", "k", "https://llm.example.com/v1"), true, "Custom Provider"},
		{"custom profile with a key and the configured base URL",
			config.Config{LLMProfile: "custom:p", LLM: "m", APIBase: "https://llm.example.com/v1"}, apiKeyProfile("custom", "k", ""), true, "Custom Provider"},
		{"custom provider with a key but no base URL",
			config.Config{LLMProvider: "custom", LLM: "m", APIKey: "k"}, nil, false, "Custom Provider"},
		{"key with a base URL that is not a URL",
			config.Config{LLMProvider: "custom", LLM: "m", APIKey: "k", APIBase: "llm.example.com/v1"}, nil, false, "Custom Provider"},

		// A hosted API without a key.
		{"unknown hosted base URL without a key",
			config.Config{LLM: "meta-llama/llama-3.3-70b", APIBase: "https://openrouter.ai/api/v1"}, nil, false, "Custom Provider"},
		{"custom provider on a public host without a key",
			config.Config{LLMProvider: "custom", LLM: "m", APIBase: "https://api.together.xyz/v1"}, nil, false, "Custom Provider"},
		{"custom profile on a public host without a key",
			config.Config{LLMProfile: "custom:p", LLM: "m"}, apiKeyProfile("custom", "", "https://api.together.xyz/v1"), false, "Custom Provider"},
		{"custom provider on a container host without a key",
			config.Config{LLMProvider: "custom", LLM: "m", APIBase: "http://llamacpp:8081/v1"}, nil, true, "Custom Provider"},

		// Pooled keys are only used when there are at least two of them.
		{"pool of one key without a main key",
			config.Config{LLMProvider: "openai", LLM: "m", APIKeys: []string{"a"}}, nil, false, "OpenAI"},
		{"pool of one repeated key without a main key",
			config.Config{LLMProvider: "openai", LLM: "m", APIKeys: []string{"a", "a"}}, nil, false, "OpenAI"},
		{"pool of two keys without a main key",
			config.Config{LLMProvider: "openai", LLM: "m", APIKeys: []string{"a", "b"}}, nil, true, "OpenAI"},
		{"pool of one key with a main key",
			config.Config{LLMProvider: "openai", LLM: "m", APIKey: "a", APIKeys: []string{"b"}}, nil, true, "OpenAI"},

		// The endpoint in use decides the label, not a leftover base URL.
		{"leftover gateway base URL with a profile for another provider",
			config.Config{LLMProfile: "openai:p", LLM: "m", APIBase: vercelBase}, apiKeyProfile("openai", "k", ""), true, "OpenAI"},
		{"custom profile that points at the gateway",
			config.Config{LLMProfile: "custom:p", LLM: "m"}, apiKeyProfile("custom", "k", vercelBase), true, "Vercel AI Gateway"},

		// A profile that cannot be used falls back to the configured key.
		{"missing profile with a configured key",
			config.Config{LLMProvider: "openai", LLMProfile: "openai:gone", LLM: "m", APIKey: "k"}, nil, true, "OpenAI"},

		// Local runtimes need no key, but they do need a valid address.
		{"local runtime with a base URL that is not a URL",
			config.Config{LLMProvider: "ollama", LLM: "m", APIBase: "not-a-url"}, nil, false, "Ollama"},
		{"local runtime with its default address",
			config.Config{LLMProvider: "ollama", LLM: "m"}, nil, true, "Ollama"},

		// Any provider sends its requests without a key to a local or
		// private address, and such a server usually needs none.
		{"hosted provider pointed at a private address without a key",
			config.Config{LLMProvider: "openai", LLM: "m", APIBase: "http://10.0.0.5:8080/v1"}, nil, true, "OpenAI"},
		{"proxy on its default local address without a key",
			config.Config{LLMProvider: "litellm", LLM: "m"}, nil, true, "LiteLLM"},
		{"model prefix with a private address and no key",
			config.Config{LLM: "openai/m", APIBase: "http://192.168.1.10:8000/v1"}, nil, true, "OpenAI"},
		{"Kubernetes service without a key",
			config.Config{LLMProvider: "custom", LLM: "m", APIBase: "http://vllm.default.svc:8000/v1"}, nil, true, "Custom Provider"},
		{"Tailscale machine without a key",
			config.Config{LLMProvider: "custom", LLM: "m", APIBase: "http://gpu.tail1234.ts.net:8000/v1"}, nil, true, "Custom Provider"},
		{"hosted provider with its own address and no key",
			config.Config{LLMProvider: "litellm", LLM: "m", APIBase: "https://llm.example.com/v1"}, nil, false, "LiteLLM"},

		// The label names the provider the model is routed to.
		{"leftover provider with a model prefix it does not host",
			config.Config{LLMProvider: "openai", LLM: "anthropic/claude-sonnet-4-5", APIKey: "k"}, nil, true, "Anthropic"},
		{"leftover provider with a gateway model prefix",
			config.Config{LLMProvider: "openai", LLM: "vercel/openai/gpt-5", APIKey: "k"}, nil, true, "OpenAI"},
		{"gateway model prefix without a base URL",
			config.Config{LLM: "vercel/openai/gpt-5", APIKey: "k"}, nil, false, "Vercel AI Gateway"},
		{"gateway that hosts the model's vendor",
			config.Config{LLMProvider: "openrouter", LLM: "anthropic/claude-sonnet-4-5", APIKey: "k"}, nil, true, "OpenRouter"},
		{"local runtime serving a vendor's model",
			config.Config{LLMProvider: "ollama", LLM: "openai/gpt-oss"}, nil, true, "Ollama"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, &tc.cfg)
			if tc.profile != nil {
				if err := s.profiles.Put(context.Background(), *tc.profile); err != nil {
					t.Fatalf("put profile: %v", err)
				}
			}
			ai := getVersionResponse(t, s).AI
			if ai.Configured != tc.wantOK || ai.Provider != tc.wantProvider {
				t.Fatalf("configured = %v, provider = %q; want %v, %q", ai.Configured, ai.Provider, tc.wantOK, tc.wantProvider)
			}

			// The status must agree with the client a scan would build.
			client, err := s.buildScanLLMClient(context.Background(), ScanRequest{}, &tc.cfg)
			if err != nil {
				t.Fatalf("build scan client: %v", err)
			}
			ep, err := client.ResolveEndpoint(context.Background())
			if ai.Configured && (err != nil || ep.URL == "" || ep.Model == "") {
				t.Fatalf("status says configured, but a scan has no endpoint: url=%q model=%q err=%v", ep.URL, ep.Model, err)
			}
		})
	}
}

// TestHandleVersion_AIStatusSavedProfileWithoutActive: with no active profile,
// a scan takes a saved profile of the catalog's first provider over the
// configured key, so the status describes that profile.
func TestHandleVersion_AIStatusSavedProfileWithoutActive(t *testing.T) {
	ctx := context.Background()
	cfg := config.Config{LLMProvider: "custom", LLM: "m", APIKey: "k", APIBase: "https://llm.example.com/v1"}
	s := newTestServer(t, &cfg)
	entries, err := s.catalog.List(ctx)
	if err != nil || len(entries) == 0 {
		t.Fatalf("catalog list: %d entries, err=%v", len(entries), err)
	}
	first := entries[0]
	if first.ID == "custom" || first.BaseURL == "" || len(first.Models) > 0 {
		t.Fatalf("precondition: the catalog's first provider %q must be a hosted provider with a default address and no listed models; pick another setup for this test", first.ID)
	}
	if err := s.profiles.Put(ctx, auth.Profile{Provider: first.ID, ProfileID: "saved", Type: auth.APIKey, APIKey: "saved-key"}); err != nil {
		t.Fatalf("put profile: %v", err)
	}

	client, err := s.buildScanLLMClient(ctx, ScanRequest{}, &cfg)
	if err != nil {
		t.Fatalf("build scan client: %v", err)
	}
	ep, err := client.ResolveEndpoint(ctx)
	// The scan builds this endpoint without the configured model and the
	// provider lists none, so the request would carry no model.
	if err != nil || ep.APIKey != "saved-key" || ep.Model != "" {
		t.Fatalf("scan endpoint: key=%q model=%q err=%v; want the saved profile's key and no model", ep.APIKey, ep.Model, err)
	}

	ai := getVersionResponse(t, s).AI
	if want := llmProviderLabel(first.ID); ai.Provider != want {
		t.Fatalf("provider = %q, want %q (the profile the scan uses)", ai.Provider, want)
	}
	if ai.Configured || ai.Model != "" {
		t.Fatalf("configured = %v, model = %q; want false and no model, as the scan sends none", ai.Configured, ai.Model)
	}
}

func TestIsLocalHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "llm.localhost": true, "127.0.0.1": true, "::1": true, "0.0.0.0": true,
		"10.1.2.3": true, "172.17.0.1": true, "192.168.1.20": true, "169.254.10.1": true, "100.100.1.2": true,
		"fd00::1": true, "fe80::1%eth0": true, "::ffff:10.0.0.1": true,
		"llamacpp": true, "LlamaCpp": true, "gpu.local": true, "gpu.local.": true, "gpu.lan": true,
		"host.docker.internal": true, "gpu.home.arpa": true, "vllm.default.svc": true, "gpu.tail1234.ts.net": true,
		"svc.example.com": false, "ts.net.example.com": false,

		"": false, "8.8.8.8": false, "172.32.0.1": false, "100.128.0.1": false,
		"2606:4700::1111": false, "::ffff:8.8.8.8": false,
		"api.example.com": false, "local.example.com": false, "notlocal": true, "example.notlocal": false,
	} {
		if got := isLocalHost(host); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}
