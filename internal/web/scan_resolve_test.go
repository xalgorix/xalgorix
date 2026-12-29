package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
	s.applyScanLLMOverrides(context.Background(), &cfg, req)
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

// A model given for one scan, or by a schedule, without its own api_base must
// not move the stored key: the scan resolves to the same endpoint and key as
// it would without that model, whatever the shape of either model.
func TestScanModelOverrideKeepsSettingsEndpoint(t *testing.T) {
	cases := []struct {
		name  string
		cfg   config.Config
		model string
	}{
		{"provider prefix outside the legacy list, bare model",
			config.Config{LLM: "mistral/mistral-large-latest", APIKey: "stored-key"}, "mistral-small-latest"},
		{"gateway prefix, bare model",
			config.Config{LLM: "openrouter/meta-llama/llama-3", APIKey: "stored-key"}, "qwen-2"},
		{"gateway prefix, model naming another vendor",
			config.Config{LLM: "openrouter/meta-llama/llama-3", APIKey: "stored-key"}, "anthropic/claude-x"},
		{"legacy prefix, model with an organization",
			config.Config{LLM: "groq/llama-3.3-70b-versatile", APIKey: "stored-key"}, "meta-llama/llama-4-scout-17b-16e-instruct"},
		{"legacy prefix, bare model",
			config.Config{LLM: "deepseek/model-a", APIKey: "stored-key"}, "model-b"},
		{"legacy prefix with a base URL, bare model",
			config.Config{LLM: "anthropic/claude-a", APIKey: "stored-key", APIBase: "https://llm-proxy.example.com/v1"}, "claude-b"},
		{"local runtime prefix without a key",
			config.Config{LLM: "ollama/llama3", APIBase: "http://10.0.0.5:11434/v1"}, "qwen3"},
		{"local runtime prefix behind a proxy that needs a key",
			config.Config{LLM: "ollama/llama3", APIBase: "https://llm-proxy.example.com/v1", APIKey: "stored-key"}, "library/qwen3"},
		{"provider prefix with a gateway base, model naming another vendor",
			config.Config{LLM: "openai/gpt-x", APIBase: "https://llm-gateway.example.com/v1", APIKey: "stored-key"}, "anthropic/claude-x"},
		{"single-vendor prefix, model naming another vendor",
			config.Config{LLM: "deepseek/model-a", APIKey: "stored-key"}, "anthropic/claude-x"},
	}
	s := serverWithOldProfiles(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := scanEndpoint(t, s, ScanRequest{}, tc.cfg)
			if err != nil || want.URL == "" {
				t.Fatalf("endpoint without a model override: %q, %v", want.URL, err)
			}
			check := func(t *testing.T, got llm.Endpoint, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("ResolveEndpoint: %v", err)
				}
				if got.URL != want.URL || got.APIKey != want.APIKey || got.Model == "" {
					t.Fatalf("endpoint = %q, key %q, model %q; want %q, key %q and a model", got.URL, got.APIKey, got.Model, want.URL, want.APIKey)
				}
			}

			req := ScanRequest{Model: tc.model}
			t.Run("scan", func(t *testing.T) {
				got, err := scanEndpoint(t, s, req, tc.cfg)
				check(t, got, err)
			})
			// Both scheduler paths, through the code that starts the scan.
			for path, run := range scheduledScanPaths {
				t.Run("schedule "+path, func(t *testing.T) {
					srv := newTestServer(t, &tc.cfg)
					srv.catalog, srv.profiles = s.catalog, s.profiles
					gotReq, gotCfg := run(t, srv, tc.model)
					client, err := srv.buildScanLLMClient(context.Background(), gotReq, gotCfg)
					if err != nil {
						t.Fatalf("buildScanLLMClient: %v", err)
					}
					got, err := client.ResolveEndpoint(context.Background())
					check(t, got, err)
				})
			}
		})
	}
}

// scheduledScanPaths start a scheduled scan with the given model, by the
// timer and by "run now", and return the request and config the scan would
// run with.
var scheduledScanPaths = map[string]func(t *testing.T, s *Server, model string) (ScanRequest, *config.Config){
	"timer": func(t *testing.T, s *Server, model string) (ScanRequest, *config.Config) {
		return captureScheduledScan(t, s, model, func(sch *ScanSchedule) {
			sch.NextRun = time.Now().Add(-time.Minute)
			s.checkAndRunSchedules()
		})
	},
	"run now": func(t *testing.T, s *Server, model string) (ScanRequest, *config.Config) {
		return captureScheduledScan(t, s, model, func(sch *ScanSchedule) {
			rr := httptest.NewRecorder()
			s.handleScheduleDetail(rr, httptest.NewRequest(http.MethodPost, "/api/schedules/"+sch.ID+"/trigger", nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("trigger: status %d body %s", rr.Code, rr.Body.String())
			}
		})
	},
}

func captureScheduledScan(t *testing.T, s *Server, model string, start func(*ScanSchedule)) (ScanRequest, *config.Config) {
	t.Helper()
	var gotReq ScanRequest
	var gotCfg *config.Config
	s.runScheduledScanFn = func(req ScanRequest, cfg *config.Config, _ string) { gotReq, gotCfg = req, cfg }
	sch := &ScanSchedule{ID: "sched-model", Name: "Scheduled", Interval: "daily", Enabled: true, NextRun: time.Now().Add(time.Hour), Targets: []string{"localhost"}, Model: model}
	s.schedulesMu.Lock()
	s.schedules[sch.ID] = sch
	s.schedulesMu.Unlock()
	start(sch)
	if gotCfg == nil {
		t.Fatal("the scheduled scan did not start")
	}
	return gotReq, gotCfg
}

// The active profile decides the endpoint when it resolves, so a model given
// for one scan changes only the model. A profile that no longer resolves does
// not: the scan falls back to the settings, and the model stays on the
// provider they name.
func TestScanModelOverrideWithActiveProfile(t *testing.T) {
	s := serverWithOldProfiles(t)

	active := config.Config{LLMProfile: "openai:default", LLM: "google/gemini-x", APIKey: "stored-key"}
	cfg := active
	s.applyScanLLMOverrides(context.Background(), &cfg, ScanRequest{Model: "model-b"})
	if cfg.LLMProvider != "" || cfg.LLM != "model-b" {
		t.Fatalf("active profile: provider = %q, model = %q; want no provider and model-b", cfg.LLMProvider, cfg.LLM)
	}
	want, _ := scanEndpoint(t, s, ScanRequest{}, active)
	got, err := scanEndpoint(t, s, ScanRequest{Model: "model-b"}, active)
	if err != nil || got.URL != want.URL || got.APIKey != oldProfileKey || got.Model != "model-b" {
		t.Fatalf("active profile: endpoint = %q, key %q, model %q, err %v; want %q with the profile's key and model-b", got.URL, got.APIKey, got.Model, err, want.URL)
	}

	stale := config.Config{LLMProfile: "openai:deleted", LLM: "deepseek/model-a", APIKey: "stored-key"}
	want, err = scanEndpoint(t, s, ScanRequest{}, stale)
	if err != nil || want.URL == "" {
		t.Fatalf("stale profile without an override: %q, %v", want.URL, err)
	}
	got, err = scanEndpoint(t, s, ScanRequest{Model: "model-b"}, stale)
	if err != nil || got.URL != want.URL || got.APIKey != "stored-key" {
		t.Fatalf("stale profile: endpoint = %q, key %q, err %v; want %q with the stored key", got.URL, got.APIKey, err, want.URL)
	}
}

// Nothing configured: the scan's client must fail with a configuration error,
// which stops the scan, instead of sending requests without a model.
func TestScanWithoutProviderFailsWithConfigError(t *testing.T) {
	s := serverWithOldProfiles(t)
	for name, cfg := range map[string]config.Config{
		"empty settings":     {},
		"key without model":  {APIKey: "stored-key"},
		"pool without model": {APIKeys: []string{"a", "b"}},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := s.buildScanLLMClient(context.Background(), ScanRequest{}, &cfg)
			if err != nil {
				t.Fatalf("buildScanLLMClient: %v", err)
			}
			ep, err := client.ResolveEndpoint(context.Background())
			var cfgErr *llm.ConfigError
			if !errors.As(err, &cfgErr) || ep.URL != "" || ep.APIKey != "" {
				t.Fatalf("endpoint = %q, key %q, err = %v; want a *llm.ConfigError and no endpoint", ep.URL, ep.APIKey, err)
			}
		})
	}

	// When the client's own resolver knows what is missing, its message is
	// kept, and it still stops the scan. A model from the request alone,
	// with settings the client cannot route, leaves no URL and fails the
	// same way instead of being sent nowhere and retried.
	for name, tc := range map[string]struct {
		cfg config.Config
		req ScanRequest
	}{
		"custom provider without a base":             {config.Config{LLMProvider: "custom", LLM: "model-a", APIKey: "stored-key"}, ScanRequest{}},
		"custom prefix without a base, scan model":   {config.Config{LLM: "custom/model-a", APIKey: "stored-key"}, ScanRequest{Model: "model-b"}},
		"custom provider without a base, scan model": {config.Config{LLMProvider: "custom", LLM: "model-a", APIKey: "stored-key"}, ScanRequest{Model: "model-b"}},
	} {
		t.Run(name, func(t *testing.T) {
			ep, err := scanEndpoint(t, s, tc.req, tc.cfg)
			var cfgErr *llm.ConfigError
			if !errors.As(err, &cfgErr) || strings.Contains(err.Error(), errNoProviderConfigured) || ep.URL != "" {
				t.Fatalf("endpoint = %q, err = %v; want the client's own error as a *llm.ConfigError", ep.URL, err)
			}
		})
	}

	// A base URL without a model is the operator's own server, which may not
	// need a model name (a local llama.cpp server, for one): not refused.
	local := config.Config{APIBase: "http://10.0.0.5:8080/v1"}
	ep, err := scanEndpoint(t, s, ScanRequest{}, local)
	if err != nil || !strings.HasPrefix(ep.URL, "http://10.0.0.5:8080/v1") {
		t.Fatalf("base URL without a model: endpoint = %q, err = %v; want the configured server", ep.URL, err)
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
	s.applyScanLLMOverrides(context.Background(), &cfg, req)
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
