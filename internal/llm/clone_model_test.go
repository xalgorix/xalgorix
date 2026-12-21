package llm

import (
	"context"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

type cloneTestResolver struct{ ep Endpoint }

func (r cloneTestResolver) Resolve(ctx context.Context) (Endpoint, error) { return r.ep, nil }

// TestCloneWithModelOverridesResolverModel is the regression guard for the bug
// where a cloned verifier client that shares a per-scan resolver would silently
// fall back to the main model (the resolver, not apiModel, supplies ep.Model).
// The override must beat the resolver's model while leaving the base untouched.
func TestCloneWithModelOverridesResolverModel(t *testing.T) {
	base := NewClient(&config.Config{LLM: "main-model", LLMProvider: "openai"})
	base.resolver = cloneTestResolver{ep: Endpoint{
		URL:   "https://api.example.com/v1/chat/completions",
		Model: "main-model",
	}}

	ep, err := base.resolveRequestEndpoint(context.Background())
	if err != nil {
		t.Fatalf("base resolve: %v", err)
	}
	if !strings.Contains(ep.Model, "main-model") {
		t.Fatalf("base model = %q, want it to contain main-model", ep.Model)
	}

	vc := base.CloneWithModel("verifier-model")
	if vc == base {
		t.Fatal("CloneWithModel returned the same client for a distinct model")
	}
	if vc.resolver == nil {
		t.Fatal("clone lost the shared resolver")
	}
	vep, err := vc.resolveRequestEndpoint(context.Background())
	if err != nil {
		t.Fatalf("clone resolve: %v", err)
	}
	if !strings.Contains(vep.Model, "verifier-model") {
		t.Fatalf("clone model = %q, want verifier-model (override must beat the resolver)", vep.Model)
	}

	// The base client must be unaffected by the clone's override.
	ep2, _ := base.resolveRequestEndpoint(context.Background())
	if strings.Contains(ep2.Model, "verifier-model") {
		t.Errorf("base model leaked the override: %q", ep2.Model)
	}

	// An empty or unchanged model returns the receiver unchanged (no-op).
	if base.CloneWithModel("") != base {
		t.Error("empty model should return the receiver")
	}
	if base.CloneWithModel("main-model") != base {
		t.Error("unchanged model should return the receiver")
	}
}
