package tools

import "strings"

// SanitizeEnviron returns a copy of env with every SecretEnvKey entry removed.
// Entries without an '=' are preserved unchanged. It does NOT strip the wider
// XALGORIX_* namespace; callers that want that apply it alongside SecretEnvKey.
func SanitizeEnviron(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if key, _, ok := strings.Cut(kv, "="); ok && SecretEnvKey(key) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// List returns all registered tool names.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.tools))
	for name := range r.tools {
		names = append(names, name)
	}
	return names
}
