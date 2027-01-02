package llm

import (
	"net/url"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/providers"
)

// normalizeProviderModel applies provider-specific normalization without
// freezing a remote provider's model catalog into the binary. Z.AI publishes
// lowercase GLM model IDs, while its product pages often render them as
// uppercase names. Accept either form and send the canonical lowercase ID.
func normalizeProviderModel(entry providers.Entry, model string) string {
	model = strings.TrimSpace(model)
	if entry.ID != "zai" && entry.ID != "zai-coding-plan" {
		return model
	}
	if strings.HasPrefix(strings.ToLower(model), "glm-") {
		return strings.ToLower(model)
	}
	return model
}

// normalizeEndpointModel also recognizes an explicitly configured Z.AI URL.
// This matters for existing installations that selected "Custom Provider"
// before native Z.AI support existed: their provider ID remains "custom", but
// the /api/(coding/)paas/v4 URL still identifies the target unambiguously.
//
// A request to OpenRouter's own API gets OpenRouter's model ID back; see
// openRouterModelID. Its messages-protocol endpoint is left as it was: it
// maps that protocol's model names itself.
func normalizeEndpointModel(providerID, endpointURL, model string) string {
	if isOpenRouterURL(endpointURL) && !hasMessagesPath(endpointURL) {
		return openRouterModelID(model)
	}
	if inferred := zaiProviderFromURL(endpointURL); inferred != "" {
		providerID = inferred
	}
	entry, ok := providers.LookupBuiltin(providerID)
	if !ok {
		return strings.TrimSpace(model)
	}
	return normalizeProviderModel(entry, model)
}

// openRouterModelID returns model as OpenRouter names it. Every OpenRouter
// model ID has an author part, and OpenRouter's own routers are named under
// its own one: "openrouter/auto", "openrouter/free". Routing and saving a
// model remove a leading "openrouter/" provider prefix, which leaves those
// routers as "auto" or "free", IDs OpenRouter does not have. A model without
// an author part is never an OpenRouter ID, so it gets "openrouter/" back.
func openRouterModelID(model string) string {
	model = strings.TrimSpace(model)
	if model == "" || strings.Contains(model, "/") {
		return model
	}
	return "openrouter/" + model
}

// isOpenRouterURL reports whether rawURL is on OpenRouter's own API host. A
// proxy in front of OpenRouter may name models its own way, so only requests
// that go to OpenRouter itself are rewritten.
func isOpenRouterURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return host == "openrouter.ai" || strings.HasSuffix(host, ".openrouter.ai")
}

// hasMessagesPath reports whether rawURL's path ends in "/messages", the
// messages-protocol endpoint.
func hasMessagesPath(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	return strings.HasSuffix(strings.TrimRight(strings.ToLower(u.Path), "/"), "/messages")
}

func zaiProviderFromURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Hostname(), "api.z.ai") {
		return ""
	}
	path := strings.ToLower(u.Path)
	if strings.Contains(path, "/api/coding/paas/v4") {
		return "zai-coding-plan"
	}
	if strings.Contains(path, "/api/paas/v4") {
		return "zai"
	}
	return ""
}
