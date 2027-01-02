package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/auth"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/providers"
)

const openRouterChatURL = "https://openrouter.ai/api/v1/chat/completions"

// OpenRouter names its own routers "openrouter/auto" and "openrouter/free".
// Removing the "openrouter/" provider prefix left "auto" and "free", which are
// not OpenRouter model IDs, so every request with one of them failed.
func TestOpenRouterRoutersKeepTheirAuthor(t *testing.T) {
	cases := []struct {
		name    string
		cfg     config.Config
		wantURL string
		want    string
	}{
		{"prefixed router", config.Config{LLM: "openrouter/auto", APIKey: "k"}, openRouterChatURL, "openrouter/auto"},
		{"explicit provider, prefixed router", config.Config{LLMProvider: "openrouter", LLM: "openrouter/free", APIKey: "k"}, openRouterChatURL, "openrouter/free"},
		{"explicit provider, router saved without its author", config.Config{LLMProvider: "openrouter", LLM: "free", APIKey: "k"}, openRouterChatURL, "openrouter/free"},
		{"vendor model", config.Config{LLM: "openrouter/mistralai/mistral-large", APIKey: "k"}, openRouterChatURL, "mistralai/mistral-large"},
		{"explicit provider, vendor model", config.Config{LLMProvider: "openrouter", LLM: "mistralai/mistral-large", APIKey: "k"}, openRouterChatURL, "mistralai/mistral-large"},
		{"explicit provider, free variant", config.Config{LLMProvider: "openrouter", LLM: "meta-llama/llama-3.3-70b-instruct:free", APIKey: "k"}, openRouterChatURL, "meta-llama/llama-3.3-70b-instruct:free"},
		{"explicit provider, latest alias", config.Config{LLMProvider: "openrouter", LLM: "~mistralai/mistral-latest", APIKey: "k"}, openRouterChatURL, "~mistralai/mistral-latest"},
		{"custom provider on OpenRouter's API", config.Config{LLMProvider: "custom", LLM: "auto", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}, openRouterChatURL, "openrouter/auto"},
		{"proxy in front of OpenRouter", config.Config{LLMProvider: "openrouter", LLM: "openrouter/free", APIBase: "http://10.0.0.5:4000/v1", APIKey: "k"}, "http://10.0.0.5:4000/v1/chat/completions", "free"},
		// With OpenRouter's base URL and no provider set, an author that is
		// also a provider ID was read as a provider prefix and removed.
		{"OpenRouter base, router", config.Config{LLM: "auto", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}, openRouterChatURL, "openrouter/auto"},
		{"OpenRouter base, author named like a provider", config.Config{LLM: "deepseek/deepseek-chat", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}, openRouterChatURL, "deepseek/deepseek-chat"},
		{"OpenRouter base, author named like a provider with its own protocol", config.Config{LLM: "google/test-model", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}, openRouterChatURL, "google/test-model"},
		{"OpenRouter base, prefixed vendor model", config.Config{LLM: "openrouter/qwen/qwen3-max", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}, openRouterChatURL, "qwen/qwen3-max"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			resolvers := map[string]func() (Endpoint, error){
				"client": func() (Endpoint, error) { return NewClient(&cfg).ResolveEndpoint(context.Background()) },
				"legacy": func() (Endpoint, error) { return (&legacyResolver{cfg: &cfg}).Resolve(context.Background()) },
			}
			for path, resolve := range resolvers {
				ep, err := resolve()
				if err != nil {
					t.Fatalf("%s: Resolve: %v", path, err)
				}
				if ep.URL != tc.wantURL || ep.Model != tc.want {
					t.Fatalf("%s: endpoint = %q model %q; want %q model %q", path, ep.URL, ep.Model, tc.wantURL, tc.want)
				}
			}
		})
	}
}

// OpenRouter's messages-protocol endpoint maps that protocol's model names
// itself. Requests for it are sent exactly as before: the same URL, protocol
// and model.
func TestOpenRouterMessagesEndpointUnchanged(t *testing.T) {
	messagesProvider := ""
	for _, e := range providers.Builtin() {
		if legacyHeaderStyle(e.ID, "") == e.HeaderStyle && e.HeaderStyle != "openai" && e.HeaderStyle != "gemini" {
			messagesProvider = e.ID
			break
		}
	}
	if messagesProvider == "" {
		t.Fatal("no built-in provider speaks the messages protocol")
	}
	const messagesURL = "https://openrouter.ai/api/v1/messages"
	cases := []struct {
		name string
		cfg  config.Config
	}{
		{"OpenRouter base", config.Config{LLM: messagesProvider + "/test-model", APIBase: "https://openrouter.ai/api", APIKey: "k"}},
		{"OpenRouter base with /v1", config.Config{LLM: messagesProvider + "/test-model", APIBase: "https://openrouter.ai/api/v1", APIKey: "k"}},
		{"messages endpoint as the base", config.Config{LLM: messagesProvider + "/test-model", APIBase: messagesURL, APIKey: "k"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			for path, resolve := range map[string]func() (Endpoint, error){
				"client": func() (Endpoint, error) { return NewClient(&cfg).ResolveEndpoint(context.Background()) },
				"legacy": func() (Endpoint, error) { return (&legacyResolver{cfg: &cfg}).Resolve(context.Background()) },
			} {
				ep, err := resolve()
				if err != nil {
					t.Fatalf("%s: Resolve: %v", path, err)
				}
				if ep.URL != messagesURL || ep.Model != "test-model" || ep.HeaderStyle != legacyHeaderStyle(messagesProvider, "") {
					t.Fatalf("%s: endpoint = %q model %q style %q; want %q model test-model style %q", path, ep.URL, ep.Model, ep.HeaderStyle, messagesURL, legacyHeaderStyle(messagesProvider, ""))
				}
			}
		})
	}
	if got := normalizeEndpointModel("", messagesURL, "free"); got != "free" {
		t.Fatalf("normalizeEndpointModel on the messages endpoint = %q, want free unchanged", got)
	}
}

// OpenRouter's base URL selects OpenRouter without claiming that
// XALGORIX_LLM_PROVIDER overrode the model's prefix (that would be logged).
func TestRouteModelInfersOpenRouterFromBaseURL(t *testing.T) {
	provider, model, kept := routeModel("deepseek/deepseek-chat", "", "https://openrouter.ai/api/v1")
	if provider != "openrouter" || model != "deepseek/deepseek-chat" || kept != "" {
		t.Fatalf("routeModel = (%q, %q, %q), want (openrouter, deepseek/deepseek-chat, \"\")", provider, model, kept)
	}
	if got := RoutingProviderID("free", "", "https://openrouter.ai/api/v1"); got != "openrouter" {
		t.Fatalf("RoutingProviderID = %q, want openrouter", got)
	}
	// Elsewhere the prefix still routes as before.
	if provider, model, _ := routeModel("deepseek/deepseek-chat", "", "http://10.0.0.5:4000/v1"); provider != "deepseek" || model != "deepseek-chat" {
		t.Fatalf("proxy base: routeModel = (%q, %q), want (deepseek, deepseek-chat)", provider, model)
	}
}

// The active profile's endpoint takes its model from XALGORIX_LLM after the
// catalog has built it, so only the client's own normalization sees it.
func TestActiveOpenRouterProfileSendsRouterWithItsAuthor(t *testing.T) {
	entry, ok := providers.LookupBuiltin("openrouter")
	if !ok {
		t.Fatal("OpenRouter provider is missing")
	}
	fx := newResolverFixture(t, t.TempDir(), entry, "or-key")
	cfg := &config.Config{LLMProvider: "openrouter", LLM: "free", LLMProfile: fx.profileKey}
	client := NewClient(cfg, WithResolver(NewCompositeResolver(WithCatalog(fx.cat, fx.prof), WithLegacy(cfg))))
	ep, err := client.ResolveEndpoint(context.Background())
	if err != nil {
		t.Fatalf("ResolveEndpoint: %v", err)
	}
	if ep.URL != openRouterChatURL || ep.APIKey != "or-key" || ep.Model != "openrouter/free" {
		t.Fatalf("endpoint = %q key %q model %q; want %q, or-key, openrouter/free", ep.URL, ep.APIKey, ep.Model, openRouterChatURL)
	}
}

// The request body carries the router's full ID.
func TestOpenRouterRouterIsSentWithItsAuthor(t *testing.T) {
	c := NewClient(&config.Config{LLMProvider: "openrouter", LLM: "free", APIKey: "or-key", LLMMaxRetries: 1})
	var sent string
	c.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got := req.URL.String(); got != openRouterChatURL {
			t.Errorf("URL = %q, want %q", got, openRouterChatURL)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatalf("reading request body: %v", err)
		}
		var payload struct {
			Model string `json:"model"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("request body is not JSON: %v", err)
		}
		sent = payload.Model
		return jsonResponse(http.StatusOK, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`), nil
	})}

	got, err := c.doChat([]Message{{Role: "user", Content: "hello"}})
	if err != nil {
		t.Fatalf("doChat: %v", err)
	}
	if got != "ok" {
		t.Fatalf("doChat = %q, want ok", got)
	}
	if sent != "openrouter/free" {
		t.Fatalf("request model = %q, want openrouter/free", sent)
	}
}

func TestBuildCatalogEndpointOpenRouterRouter(t *testing.T) {
	entry, ok := providers.LookupBuiltin("openrouter")
	if !ok {
		t.Fatal("OpenRouter provider is missing")
	}
	prof := auth.Profile{Provider: "openrouter", ProfileID: "default", Type: auth.APIKey, APIKey: "k"}
	for model, want := range map[string]string{
		"free":                    "openrouter/free",
		"openrouter/auto":         "openrouter/auto",
		"mistralai/mistral-large": "mistralai/mistral-large",
		"":                        "",
	} {
		ep, err := BuildCatalogEndpoint(entry, prof, model, "")
		if err != nil {
			t.Fatalf("BuildCatalogEndpoint(%q): %v", model, err)
		}
		if ep.URL != openRouterChatURL || ep.Model != want {
			t.Fatalf("BuildCatalogEndpoint(%q) = %q model %q; want %q model %q", model, ep.URL, ep.Model, openRouterChatURL, want)
		}
	}

	prof.APIBaseOverride = "http://10.0.0.5:4000/v1"
	ep, err := BuildCatalogEndpoint(entry, prof, "free", "")
	if err != nil {
		t.Fatalf("BuildCatalogEndpoint with a proxy: %v", err)
	}
	if ep.Model != "free" {
		t.Fatalf("proxy model = %q, want free unchanged", ep.Model)
	}
}

func TestRouterOpenRouterRouter(t *testing.T) {
	ks, err := NewKeyStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := ks.Set(ctx, ProviderKey{ProviderID: "openrouter", APIKey: "or-key"}); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(providers.NewService(), ks)
	for model, want := range map[string]string{
		"openrouter/auto":                    "openrouter/auto",
		"openrouter/mistralai/mistral-large": "mistralai/mistral-large",
	} {
		res, err := router.TestRoute(model)
		if err != nil {
			t.Fatalf("TestRoute(%q): %v", model, err)
		}
		if res.BareModel != want {
			t.Fatalf("TestRoute(%q) model = %q, want %q", model, res.BareModel, want)
		}
		ep, err := router.Route(ctx, model)
		if err != nil {
			t.Fatalf("Route(%q): %v", model, err)
		}
		if ep.URL != openRouterChatURL || ep.Model != want {
			t.Fatalf("Route(%q) = %q model %q; want %q model %q", model, ep.URL, ep.Model, openRouterChatURL, want)
		}
	}

	// A key whose base URL is a proxy: the test view shows what Route sends.
	if err := ks.Set(ctx, ProviderKey{ProviderID: "openrouter", APIKey: "or-key", BaseURL: "http://10.0.0.5:4000/v1"}); err != nil {
		t.Fatal(err)
	}
	res, err := router.TestRoute("openrouter/free")
	if err != nil {
		t.Fatalf("TestRoute with a proxy key: %v", err)
	}
	ep, err := router.Route(ctx, "openrouter/free")
	if err != nil {
		t.Fatalf("Route with a proxy key: %v", err)
	}
	if res.BareModel != "free" || ep.Model != "free" || res.BaseURL != "http://10.0.0.5:4000/v1" {
		t.Fatalf("proxy key: TestRoute model %q base %q, Route model %q; want free, the proxy, free", res.BareModel, res.BaseURL, ep.Model)
	}
}

func TestIsOpenRouterURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://openrouter.ai/api/v1/chat/completions": true,
		"https://OpenRouter.AI./api/v1":                 true,
		"https://eu.openrouter.ai/api/v1":               true,
		"https://openrouter.ai.example.net/api/v1":      false,
		"https://notopenrouter.ai/api/v1":               false,
		"http://10.0.0.5:4000/v1":                       false,
		"":                                              false,
		"://bad":                                        false,
	} {
		if got := isOpenRouterURL(raw); got != want {
			t.Errorf("isOpenRouterURL(%q) = %v, want %v", raw, got, want)
		}
	}
}
