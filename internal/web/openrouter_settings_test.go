package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// Choosing OpenRouter's Free Models Router ("openrouter/free") in the
// settings saved the model as "free", and scans sent "free", which is not an
// OpenRouter model ID. Scans must send the router's full ID, whether the
// model comes from the settings or from the scan request.
func TestOpenRouterRouterChosenInSettingsIsSentWithItsAuthor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, key := range []string{"XALGORIX_LLM", "XALGORIX_LLM_PROVIDER", "XALGORIX_LLM_PROFILE", "XALGORIX_API_KEY", "XALGORIX_API_BASE"} {
		t.Setenv(key, os.Getenv(key))
	}
	if err := os.WriteFile(filepath.Join(home, ".xalgorix.env"), nil, 0o600); err != nil {
		t.Fatalf("seed env file: %v", err)
	}
	s := newTestServer(t, &config.Config{ReasoningEffort: "high"})
	save := func(model string) {
		t.Helper()
		rr := httptest.NewRecorder()
		body := strings.NewReader(`{"provider":"openrouter","authMethod":"api_key","profileId":"default","apiKey":"or-test-key","model":"` + model + `"}`)
		s.handleLLMSettings(rr, httptest.NewRequest(http.MethodPost, "/api/settings/llm", body))
		if rr.Code != http.StatusOK {
			t.Fatalf("save %q: code %d body %s", model, rr.Code, rr.Body.String())
		}
	}

	const chatURL = "https://openrouter.ai/api/v1/chat/completions"
	check := func(name string, req ScanRequest, want string) {
		t.Helper()
		ep, err := scanEndpoint(t, s, req, *s.cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ep.URL != chatURL || ep.APIKey != "or-test-key" || ep.Model != want {
			t.Fatalf("%s: endpoint = %q, key %q, model %q; want %q, or-test-key, %q", name, ep.URL, ep.APIKey, ep.Model, chatURL, want)
		}
	}

	save("openrouter/free")
	check("router from the settings", ScanRequest{}, "openrouter/free")
	check("router for one scan", ScanRequest{Model: "openrouter/auto"}, "openrouter/auto")
	check("vendor model for one scan", ScanRequest{Model: "mistralai/mistral-large"}, "mistralai/mistral-large")

	save("mistralai/mistral-large")
	check("vendor model from the settings", ScanRequest{}, "mistralai/mistral-large")
}
