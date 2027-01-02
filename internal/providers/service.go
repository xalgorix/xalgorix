// Package providers — read-only Service wrapper around Builtin().
//
// v4.4.22 dropped the runtime-editable JSON catalog. Service is now
// a thin façade over Builtin() so the rest of the codebase
// (internal/auth.Store, internal/llm.NewCompositeResolver, the web
// handlers) keeps the same Read-API surface — List, Get, IsEmpty —
// without needing to know the catalog is compiled-in.
package providers

import (
	"context"
	"sort"
)

// Service exposes the compiled-in catalog through the same
// (List, Get, IsEmpty) surface the v4.4.21 file-backed catalog
// offered. There is no mutation surface.
//
// A nil *Service is treated as an empty catalog by every method.
type Service struct{}

// NewService constructs the read-only Service backed by Builtin().
// The constructor takes no path: the catalog ships compiled-in.
func NewService() *Service { return &Service{} }

// List returns every catalog entry in alphabetical-by-ID order.
// The returned slice is a copy, so callers may change it.
func (s *Service) List(ctx context.Context) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil {
		return []Entry{}, nil
	}
	out := Builtin()
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Get returns the entry for id (case-insensitive trim) plus a
// (entry, found, error) tuple matching the historical signature.
// The error is reserved for ctx cancellation so future async
// callers continue to honor request lifetimes.
func (s *Service) Get(ctx context.Context, id string) (Entry, bool, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, false, err
	}
	if s == nil {
		return Entry{}, false, nil
	}
	e, ok := LookupBuiltin(id)
	return e, ok, nil
}
