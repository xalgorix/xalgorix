// Package reconmemory persists the attack surface discovered during a scan so a
// later scan of the same target host can reuse it instead of rediscovering it
// from scratch. It is deliberately conservative:
//
//   - Opt-in. Nothing is written or read unless the caller enables it.
//   - Time-bounded. Records older than the caller's TTL are ignored on load.
//   - Advisory only. The caller seeds loaded endpoints as unconfirmed leads for
//     the agent to re-verify; this package never marks anything tested, trusted,
//     or reportable.
//
// Records are plain JSON files under a single directory (one per target host),
// written atomically with owner-only permissions, mirroring the rest of the
// scan's on-disk state.
package reconmemory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// maxEndpoints bounds how many endpoints one target record may hold, so a
// long-lived target cannot grow the file without limit.
const maxEndpoints = 5000

// Record is the persisted recon for one target host.
type Record struct {
	// Target is the normalized host the record is keyed by (scheme and path
	// stripped), kept for readability and for the seeding note.
	Target string `json:"target"`
	// Endpoints are the distinct endpoints discovered across prior scans of the
	// target, sorted.
	Endpoints []string `json:"endpoints"`
	// UpdatedAt is when the record was last written (UTC).
	UpdatedAt time.Time `json:"updated_at"`
}

// Store reads and writes recon records under one directory (e.g.
// <DataDir>/recon-memory). The zero value is unusable; call New.
type Store struct {
	dir string
	// ns optionally isolates records under a namespace subdirectory (for example
	// a tenant/org id), so a DataDir shared across tenants cannot cross-read.
	// Empty keeps the flat layout and the original single-tenant behavior.
	ns string
}

// New returns a Store rooted at dir. dir is created lazily on the first Save.
func New(dir string) *Store {
	return &Store{dir: strings.TrimSpace(dir)}
}

// WithNamespace returns a copy of the Store that isolates its records under the
// given namespace (for example a tenant or organization id). Records written
// under one namespace are never read under another, even when the underlying
// DataDir is shared across tenants; an empty namespace keeps the flat layout, so
// single-tenant and self-hosted behavior is unchanged. A nil receiver stays nil.
func (s *Store) WithNamespace(ns string) *Store {
	if s == nil {
		return nil
	}
	return &Store{dir: s.dir, ns: strings.TrimSpace(ns)}
}

// normalizeHost reduces a target to a stable host key: lower-cased, with any
// scheme, userinfo, path, query and fragment removed, and a trailing dot
// stripped. "https://user@Example.com:8443/app?x=1" becomes "example.com:8443".
// The port is kept so two services on one host stay distinct.
func normalizeHost(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return ""
	}
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	return strings.TrimSuffix(t, ".")
}

// baseDir is the directory records live in: the store root, or a per-namespace
// subdirectory when a namespace is set. The namespace is hashed so the directory
// name is filesystem-safe regardless of the namespace string.
func (s *Store) baseDir() string {
	if s.ns == "" {
		return s.dir
	}
	sum := sha256.Sum256([]byte(s.ns))
	return filepath.Join(s.dir, "ns-"+hex.EncodeToString(sum[:])[:16])
}

// path returns the record file path for a normalized host. The host is hashed so
// the filename is always filesystem-safe regardless of the host's characters;
// the human-readable host is stored inside the record.
func (s *Store) path(host string) string {
	sum := sha256.Sum256([]byte(host))
	return filepath.Join(s.baseDir(), hex.EncodeToString(sum[:])[:16]+".json")
}

// Load returns the record for target when one exists and, if ttl > 0, is no
// older than ttl. A ttl <= 0 disables the freshness check (used internally to
// merge on save). It returns ok=false on any miss: no store dir, unknown
// target, unreadable or malformed file, an expired record, or an empty one.
func (s *Store) Load(target string, ttl time.Duration) (*Record, bool) {
	if s == nil || s.dir == "" {
		return nil, false
	}
	host := normalizeHost(target)
	if host == "" {
		return nil, false
	}
	data, err := os.ReadFile(s.path(host))
	if err != nil {
		return nil, false
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	if ttl > 0 && time.Since(rec.UpdatedAt) > ttl {
		return nil, false
	}
	if len(rec.Endpoints) == 0 {
		return nil, false
	}
	return &rec, true
}

// Save merges endpoints into the record for target's host (union with whatever
// is already stored, regardless of age), caps and sorts them, and writes the
// record atomically. It is a no-op — returning nil — when the store is disabled,
// the target has no host, or there is nothing to store.
func (s *Store) Save(target string, endpoints []string) error {
	if s == nil || s.dir == "" {
		return nil
	}
	host := normalizeHost(target)
	if host == "" || len(endpoints) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(endpoints))
	if existing, ok := s.Load(target, 0); ok {
		for _, e := range existing.Endpoints {
			set[e] = struct{}{}
		}
	}
	for _, e := range endpoints {
		if e = strings.TrimSpace(e); e != "" {
			set[e] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	list := make([]string, 0, len(set))
	for e := range set {
		list = append(list, e)
	}
	sort.Strings(list)
	if len(list) > maxEndpoints {
		list = list[:maxEndpoints]
	}
	rec := Record{Target: host, Endpoints: list, UpdatedAt: time.Now().UTC()}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.baseDir(), 0o700); err != nil {
		return err
	}
	// Write to a unique temp file, then rename into place. The rename is atomic,
	// so a reader never sees a partial file; the unique name keeps two concurrent
	// saves of the same target from corrupting each other's temp (last rename
	// wins, each with a complete file). os.CreateTemp creates the file with 0600.
	f, err := os.CreateTemp(s.baseDir(), "recon-*.json.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path(host)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
