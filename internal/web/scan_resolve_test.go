package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/auth"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/providers"
)

func TestResolveScanCredentialsUsesActiveLLMProfile(t *testing.T) {
	ctx := context.Background()
	cat := providers.NewService()
	prof, err := auth.NewStore(filepath.Join(t.TempDir(), "auth-profiles.json"), cat)
	if err != nil {
		t.Fatalf("auth.NewStore: %v", err)
	}
	if err := prof.Put(ctx, auth.Profile{
		Provider:  "google",
		ProfileID: "default",
		Type:      auth.APIKey,
		APIKey:    "google-key",
	}); err != nil {
		t.Fatalf("prof.Put: %v", err)
	}

	s := &Server{catalog: cat, profiles: prof}
	cfg := &config.Config{
		LLM:        "google/gemini-test-model",
		LLMProfile: "google:default",
	}

	ep, err := s.resolveScanCredentials(ctx, ScanRequest{}, cfg)
	if err != nil {
		t.Fatalf("resolveScanCredentials: %v", err)
	}
	if ep.APIKey != "google-key" {
		t.Fatalf("APIKey = %q, want google-key", ep.APIKey)
	}
	if ep.Model != "gemini-test-model" {
		t.Fatalf("Model = %q, want gemini-test-model", ep.Model)
	}
	wantURL := "https://generativelanguage.googleapis.com/v1beta/models/gemini-test-model:generateContent"
	if ep.URL != wantURL {
		t.Fatalf("URL = %q, want %q", ep.URL, wantURL)
	}
}

func TestResolveScanCredentialsUsesCredentialFreeProviderAndBareModel(t *testing.T) {
	s := &Server{catalog: providers.NewService()}
	cfg := &config.Config{
		LLMProvider: "ollama",
		LLM:         "deepseek-v4-pro:cloud",
		APIBase:     "http://host.docker.internal:11434/v1",
	}
	ep, err := s.resolveScanCredentials(context.Background(), ScanRequest{}, cfg)
	if err != nil {
		t.Fatalf("resolveScanCredentials: %v", err)
	}
	if ep.Model != "deepseek-v4-pro:cloud" {
		t.Fatalf("Model = %q, want deepseek-v4-pro:cloud", ep.Model)
	}
	if ep.URL != "http://host.docker.internal:11434/v1/chat/completions" {
		t.Fatalf("URL = %q", ep.URL)
	}
	if ep.APIKey != "" || ep.AccessToken != "" {
		t.Fatalf("credential-free endpoint contains credentials")
	}
}

// TestResolveScanCredentialsStripsLegacyPrefixForCredentialFreeProvider verifies
// the no-auth branch strips a matching "<provider>/" prefix from a legacy
// XALGORIX_LLM value (while still preserving provider-native slashes, since only
// the matching provider prefix is removed).
func TestResolveScanCredentialsStripsLegacyPrefixForCredentialFreeProvider(t *testing.T) {
	s := &Server{catalog: providers.NewService()}
	cfg := &config.Config{
		LLMProvider: "ollama",
		// Legacy-shaped value that carries the provider prefix; only the matching
		// "ollama/" prefix should be stripped, leaving the native model id intact.
		LLM:     "ollama/deepseek-v4-pro:cloud",
		APIBase: "http://host.docker.internal:11434/v1",
	}
	ep, err := s.resolveScanCredentials(context.Background(), ScanRequest{}, cfg)
	if err != nil {
		t.Fatalf("resolveScanCredentials: %v", err)
	}
	if ep.Model != "deepseek-v4-pro:cloud" {
		t.Fatalf("Model = %q, want deepseek-v4-pro:cloud (legacy prefix should be stripped)", ep.Model)
	}
}

const oldProfileKey = "old-profile-key"

// serverWithOldProfiles returns a server with saved credentials that are not
// selected: one for each of the first two API-key providers the catalog lists,
// and one for openai. (Each save is flushed to disk, so it stays at three.)
func serverWithOldProfiles(t *testing.T) *Server {
	t.Helper()
	ctx := context.Background()
	cat := providers.NewService()
	store, err := auth.NewStore(filepath.Join(t.TempDir(), "auth-profiles.json"), cat)
	if err != nil {
		t.Fatalf("auth.NewStore: %v", err)
	}
	entries, err := cat.List(ctx)
	if err != nil {
		t.Fatalf("catalog list: %v", err)
	}
	var ids []string
	for _, e := range entries {
		if len(ids) < 2 && e.ID != "openai" && slices.Contains(e.AuthMethods, "api_key") {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) != 2 || !slices.Contains(ids, entries[0].ID) {
		t.Fatalf("saved providers %v must include the catalog's first entry %q", ids, entries[0].ID)
	}
	for _, id := range append(ids, "openai") {
		if err := store.Put(ctx, auth.Profile{Provider: id, ProfileID: "default", Type: auth.APIKey, APIKey: oldProfileKey}); err != nil {
			t.Fatalf("save %s profile: %v", id, err)
		}
	}
	return &Server{catalog: cat, profiles: store}
}

// scanEndpoint resolves the endpoint a scan's LLM client would send its
// requests to, with the request's overrides applied as the orchestrator does.
func scanEndpoint(t *testing.T, s *Server, req ScanRequest, cfg config.Config) (llm.Endpoint, error) {
	t.Helper()
	applyScanLLMOverrides(&cfg, req)
	client, err := s.buildScanLLMClient(context.Background(), req, &cfg)
	if err != nil {
		t.Fatalf("buildScanLLMClient: %v", err)
	}
	return client.ResolveEndpoint(context.Background())
}

// A profile saved for a provider the operator has moved away from must not
// decide where a scan goes, and overriding one field of the request must keep
// the rest of the configured endpoint.
func TestScanUsesConfiguredProviderNotSavedProfiles(t *testing.T) {
	const (
		openAIURL   = "https://api.openai.com/v1/chat/completions"
		deepSeekURL = "https://api.deepseek.com/v1/chat/completions"
		localURL    = "http://10.0.0.5:8080/v1/chat/completions"
	)
	setup := config.Config{LLMProvider: "openai", LLM: "model-a", APIKey: "new-key", APIBase: "https://api.openai.com/v1"}
	noBase := config.Config{LLMProvider: "openai", LLM: "model-a", APIKey: "new-key"}
	prefixed := config.Config{LLM: "deepseek/model-a", APIKey: "new-key"}
	bare := config.Config{LLM: "model-a", APIKey: "new-key"}
	local := config.Config{LLMProvider: "custom", LLM: "model-a", APIBase: "http://10.0.0.5:8080/v1"}
	pool := config.Config{LLMProvider: "openai", LLM: "model-a", APIKeys: []string{"new-key", "new-key-2"}}
	missingProfile := config.Config{LLMProvider: "openai", LLM: "model-a", APIKey: "new-key", LLMProfile: "openai:deleted"}
	activeProfile := config.Config{LLMProvider: "openai", LLM: "model-a", APIKey: "new-key", LLMProfile: "openai:default"}

	s := serverWithOldProfiles(t)
	for _, tc := range []struct {
		name              string
		cfg               config.Config
		req               ScanRequest
		url, model, wantK string
	}{
		{"provider, model, key and base", setup, ScanRequest{}, openAIURL, "model-a", "new-key"},
		{"no base", noBase, ScanRequest{}, openAIURL, "model-a", "new-key"},
		{"provider in the model name", prefixed, ScanRequest{}, deepSeekURL, "model-a", "new-key"},
		{"local server without a key", local, ScanRequest{}, localURL, "model-a", ""},
		{"key pool", pool, ScanRequest{}, openAIURL, "model-a", "new-key"},
		{"active profile was deleted", missingProfile, ScanRequest{}, openAIURL, "model-a", "new-key"},
		{"active profile", activeProfile, ScanRequest{}, openAIURL, "model-a", oldProfileKey},

		{"model for one scan", setup, ScanRequest{Model: "model-b"}, openAIURL, "model-b", "new-key"},
		{"model for one scan, no base", noBase, ScanRequest{Model: "model-b"}, openAIURL, "model-b", "new-key"},
		{"model for one scan, provider in the model name", prefixed, ScanRequest{Model: "model-b"}, deepSeekURL, "model-b", "new-key"},
		{"model for one scan, no provider named", bare, ScanRequest{Model: "model-b"}, openAIURL, "model-b", "new-key"},
		{"model for one scan, local server", local, ScanRequest{Model: "model-b"}, localURL, "model-b", ""},
		{"key for one scan", setup, ScanRequest{APIKey: "scan-key"}, openAIURL, "model-a", "scan-key"},
		{"key for one scan, local server", local, ScanRequest{APIKey: "scan-key"}, localURL, "model-a", "scan-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := scanEndpoint(t, s, tc.req, tc.cfg)
			if err != nil {
				t.Fatalf("ResolveEndpoint: %v", err)
			}
			if ep.URL != tc.url || ep.Model != tc.model || ep.APIKey != tc.wantK {
				t.Fatalf("endpoint = %q, model %q, key %q; want %q, %q, %q", ep.URL, ep.Model, ep.APIKey, tc.url, tc.model, tc.wantK)
			}
		})
	}
}

func TestScanWithoutProviderDoesNotUseSavedProfiles(t *testing.T) {
	s := serverWithOldProfiles(t)
	if ep := s.legacyOrCatalogDefaultEndpoint(context.Background(), &config.Config{}); !isZeroEndpoint(ep) {
		t.Fatalf("endpoint = %q with key %q, want none", ep.URL, ep.APIKey)
	}
	if ep := s.legacyOrCatalogDefaultEndpoint(context.Background(), nil); !isZeroEndpoint(ep) {
		t.Fatalf("nil config: endpoint = %q, want none", ep.URL)
	}
}

// The request itself, not only the resolved endpoint: a scan with its own
// model reaches the configured server with the configured key.
func TestScanModelOverrideReachesConfiguredServer(t *testing.T) {
	var path, key, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		path, key, body = r.URL.Path, r.Header.Get("Authorization"), string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer srv.Close()

	s := serverWithOldProfiles(t)
	cfg := config.Config{LLMProvider: "custom", LLM: "model-a", APIKey: "new-key", APIBase: srv.URL + "/v1"}
	req := ScanRequest{Model: "model-b"}
	applyScanLLMOverrides(&cfg, req)
	client, err := s.buildScanLLMClient(context.Background(), req, &cfg)
	if err != nil {
		t.Fatalf("buildScanLLMClient: %v", err)
	}
	reply, err := client.Chat([]llm.Message{{Role: "user", Content: "hi"}})
	if err != nil || reply != "ok" {
		t.Fatalf("Chat = %q, %v; want ok", reply, err)
	}
	if path != "/v1/chat/completions" || key != "Bearer new-key" || !strings.Contains(body, `"model-b"`) {
		t.Fatalf("server got path %q, authorization %q, body %s", path, key, body)
	}
}
