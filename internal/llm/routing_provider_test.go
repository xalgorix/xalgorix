package llm

import "testing"

// TestRoutingProviderID pins the routing decision RoutingProviderID reports
// and checks that it is the one routingProvider makes.
func TestRoutingProviderID(t *testing.T) {
	cases := []struct {
		model, explicit, apiBase string
		want                     string
	}{
		{"", "", "", ""},
		{"m", "", "", ""},
		{"m", "openai", "", "openai"},
		{"m", " OpenAI ", "", "openai"},
		{"openai/m", "", "", "openai"},
		{"OpenAI/m", "", "", "openai"},
		{"unknownvendor/m", "", "", ""},
		{"unknownvendor/m", "openai", "", "openai"},
		// A single-vendor provider left over from an earlier setup does not
		// route another vendor's prefixed model.
		{"anthropic/claude-sonnet-4-5", "openai", "", "anthropic"},
		// A provider that hosts other vendors' models routes them itself.
		{"anthropic/claude-sonnet-4-5", "openrouter", "", "openrouter"},
		{"openai/gpt-oss", "ollama", "", "ollama"},
		{"openai/m", "custom", "", "openai"},
		{"m", "custom", "", "custom"},
		{"custom/m", "custom", "", "custom"},
		{"vercel/openai/gpt-5", "", "", "vercel"},
	}
	for _, tc := range cases {
		got := RoutingProviderID(tc.model, tc.explicit, tc.apiBase)
		if got != tc.want {
			t.Errorf("RoutingProviderID(%q, %q, %q) = %q, want %q", tc.model, tc.explicit, tc.apiBase, got, tc.want)
		}
		if routed, _ := routingProvider(tc.model, tc.explicit, tc.apiBase); routed != got {
			t.Errorf("routingProvider(%q, %q, %q) = %q, RoutingProviderID = %q", tc.model, tc.explicit, tc.apiBase, routed, got)
		}
	}
}
