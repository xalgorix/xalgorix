// Package web — per-scan endpoint resolver (Wave E task 5.3).
//
// resolveScanCredentials translates a single ScanRequest into the
// effective llm.Endpoint the scan will POST to, applying the four
// precedence rules from Requirement 11:
//
//  1. R11.2: When ScanRequest.ProviderProfile is non-empty, look up
//     the matching Auth_Profile in Profile_Store and the matching
//     Catalog_Entry in Catalog_Service, build the URL via
//     buildEndpoint, and populate (Auth, APIKey | AccessToken)
//     from the profile.
//  2. R11.3: When ProviderProfile is empty, defer to
//     legacyOrCatalogDefaultEndpoint: the provider the operator
//     configured, through the active profile or the settings.
//  3. R11.4: Ad-hoc Model / APIKey / APIBase overrides take
//     precedence over whatever step 1 or 2 produced. APIKey
//     additionally forces Auth=AuthAPIKey so a pasted key never
//     gets sent as an OAuth bearer token by mistake.
//  4. R11.6: An unknown ProviderProfile (or profile referencing a
//     missing catalog entry, or an uninitialized store) returns
//     errUnknownProviderProfile so the /api/scan handler can map
//     it to HTTP 400 BEFORE any scan goroutine spawns.
//
// The /api/scan handler calls resolveScanCredentials early as a
// precondition check; the actual scan goroutine resolves through
// the LLM client's composite resolver as before, so this helper is
// not yet on the hot path of an in-flight request. Surfacing the
// 400 here is purely a fail-fast against a misspelled profile id.
//
// Validates: Requirements 11.1, 11.2, 11.3, 11.4, 11.5, 11.6.
package web

import (
	"context"
	"errors"
	"log"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/auth"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
)

// errAPIBaseNeedsKey is returned when a scan request moves LLM traffic to a
// host the operator did not configure without supplying its own api_key.
var errAPIBaseNeedsKey = errors.New("api_base points to a different host than the configured LLM endpoint; include api_key in the same request (stored provider credentials are never sent to a request-supplied host)")

// checkScanRequestDestinations validates the outbound destinations a scan
// request chooses — the notification webhook and the LLM api_base — before
// any scan state exists. Every wire entry point that starts a scan (POST
// /api/scan and the WebSocket scan message) must call it.
func (s *Server) checkScanRequestDestinations(ctx context.Context, req ScanRequest) error {
	if err := s.validateScanWebhook(req.DiscordWebhook); err != nil {
		return err
	}
	if req.MachineOrigin {
		if err := s.checkMachineScanSources(req); err != nil {
			return err
		}
	}
	return s.checkScanAPIBaseOverride(ctx, req)
}

var (
	errMachineScanContextPath = errors.New("scan_context from an API token must be a context upload (under the data directory's context folder)")
	errMachineSourceRepoPath  = errors.New("source_repo from an API token must be an http:// or https:// git URL; local paths and ssh remotes are operator-only")
)

// checkMachineScanSources limits what a machine API token may name as scan
// inputs. scan_context and source_repo are read from the scanner host and fed
// to the agent (and so to whatever LLM endpoint the scan uses), so a machine
// client may only point scan_context at a context upload and source_repo at a
// remote http(s) repository. An ssh remote would be fetched with the
// operator's SSH keys, so it stays operator-only, like local paths; the
// http(s) clone itself runs without the operator's git setup and through the
// scan's dial guard (agent.resolveScanSource). Operator sessions keep full
// access.
//
// Source uploads (<dataDir>/sources) stay operator-only for now: their
// directory names are predictable and appear in code-scan event logs, and
// nothing records who uploaded them, so accepting them would let a token
// scan the operator's own uploaded code.
func (s *Server) checkMachineScanSources(req ScanRequest) error {
	if p := strings.TrimSpace(req.ScanContext); p != "" && !s.isUploadPath("context", p) {
		return errMachineScanContextPath
	}
	if repo := strings.TrimSpace(req.SourceRepo); repo != "" && !isMachineSourceRepoURL(repo) {
		return errMachineSourceRepoPath
	}
	return nil
}

// isUploadPath reports whether p resolves, symlinks included, to a path inside
// <dataDir>/<folder> ("context" for POST /api/upload-context). A path that
// does not exist (yet) is refused, and so is the folder itself.
func (s *Server) isUploadPath(folder, p string) bool {
	if s.dataDir == "" || !filepath.IsAbs(p) {
		return false
	}
	root, err := filepath.EvalSymlinks(filepath.Join(s.dataDir, folder))
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// isMachineSourceRepoURL reports whether repo is a source_repo a machine API
// token may name: an http:// or https:// URL with a host. codesearch opens an
// existing local directory in place and clones local "*.git" paths, which a
// machine client must not be able to reach, and an ssh:// or scp-like remote
// would authenticate with the operator's SSH keys. Schemes are matched
// case-sensitively, as the clone path matches them, and a host starting with
// "-" is refused so it can never be read as an option.
func isMachineSourceRepoURL(repo string) bool {
	if !strings.HasPrefix(repo, "https://") && !strings.HasPrefix(repo, "http://") {
		return false
	}
	u, err := url.Parse(repo)
	return err == nil && u.Hostname() != "" && !strings.HasPrefix(u.Hostname(), "-")
}

// scanConfigForRun is the config a registered scan run uses: cfg itself for
// operator scans, and cfg without the operator's global defaults for scans a
// machine API token started.
func scanConfigForRun(req ScanRequest, cfg *config.Config) *config.Config {
	if req.MachineOrigin {
		return withoutOperatorScanDefaults(cfg)
	}
	return cfg
}

// withoutOperatorScanDefaults returns a copy of cfg without the operator's
// global target credentials, scan context and source repo. A machine API
// token chooses its own targets and may choose its own LLM endpoint, so those
// operator-only values would otherwise reach a destination the token holder
// controls: the target credentials are attached to every request the scan
// makes and are written into the prompt, and the context and source are read
// into the prompt. Per-scan values in the request still apply.
func withoutOperatorScanDefaults(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	c := *cfg
	c.TargetAuth = ""
	c.TargetAuthSecondary = ""
	c.ScanContext = ""
	c.SourceRepo = ""
	return &c
}

// applyScanLLMOverrides copies a request's ad-hoc LLM overrides into the
// per-scan config copy. A caller-supplied api_key replaces the stored
// credential set for this scan, including the rotation pool: otherwise the
// key rotator would swap the operator's pooled keys in on later requests to
// whatever api_base the caller chose.
func (s *Server) applyScanLLMOverrides(ctx context.Context, cfg *config.Config, req ScanRequest) {
	if req.Model != "" {
		// A model for one scan replaces only the model: it must not move the
		// stored key to another provider. When the settings name the provider
		// in the model ("<provider>/<model>" in XALGORIX_LLM), the new model
		// is read as if it had been typed there under that provider, so the
		// scan routes exactly as the settings do, whatever shape the new
		// model has. Not when XALGORIX_LLM_PROVIDER names the provider (it
		// stays), when the request brings its own api_base, or when the
		// active profile decides the endpoint. A stale active profile does
		// not: the scan then falls back to the settings.
		model := req.Model
		if strings.TrimSpace(cfg.LLMProvider) == "" && req.APIBase == "" && !s.activeProfileInUse(ctx, cfg) {
			if provider := llm.RoutingProviderID(cfg.LLM, "", cfg.APIBase); provider != "" && !strings.HasPrefix(strings.ToLower(model), provider+"/") {
				model = provider + "/" + model
			}
		}
		cfg.LLM = model
	}
	if req.APIKey != "" {
		cfg.APIKey = req.APIKey
		cfg.APIKeys = nil
	}
	if req.APIBase != "" {
		cfg.APIBase = req.APIBase
	}
}

// activeProfileInUse reports whether a scan's endpoint comes from the active
// profile: XALGORIX_LLM_PROFILE names a stored profile that resolves to an
// endpoint. A profile that was deleted, or whose provider left the catalog,
// does not count, because the scan then falls back to the settings.
func (s *Server) activeProfileInUse(ctx context.Context, cfg *config.Config) bool {
	if cfg == nil || strings.TrimSpace(cfg.LLMProfile) == "" {
		return false
	}
	_, prof := s.defaultScanEndpoint(ctx, cfg)
	return prof != nil
}

// startScheduledScan starts a scheduled scan (the timer or "run now"). The
// schedule's model is applied the way a scan request's model is, so it
// replaces only the model and the provider and its key stay.
func (s *Server) startScheduledScan(req ScanRequest) string {
	scanCfg := *s.cfg
	s.applyScanLLMOverrides(context.Background(), &scanCfg, req)
	instanceID := randomSlug()
	if s.runScheduledScanFn != nil {
		s.runScheduledScanFn(req, &scanCfg, instanceID)
	} else {
		go s.runMultiScan(req, &scanCfg, instanceID)
	}
	return instanceID
}

// checkScanAPIBaseOverride guards the ad-hoc api_base override (R11.4) when a
// scan request arrives, so the caller gets a 400 instead of a scan that fails
// later. It runs the same rule resolveScanCredentials enforces when the scan
// builds its LLM client (apiBaseOverrideError), against the per-scan config
// the request would produce.
//
// The lookups run on a context that ignores cancellation: a client that
// disconnects mid-request must not turn a failed store lookup into "no stored
// credential". The use-time check in resolveScanCredentials is what actually
// keeps credentials on their endpoint; this is the early, friendlier error.
func (s *Server) checkScanAPIBaseOverride(ctx context.Context, req ScanRequest) error {
	if strings.TrimSpace(req.APIBase) == "" || strings.TrimSpace(req.APIKey) != "" || s.cfg == nil {
		return nil
	}
	scanCfg := *s.cfg
	s.applyScanLLMOverrides(context.WithoutCancel(ctx), &scanCfg, req)
	if _, err := s.resolveScanCredentials(context.WithoutCancel(ctx), req, &scanCfg); errors.Is(err, errAPIBaseNeedsKey) {
		return err
	}
	return nil
}

// apiBaseOverrideError enforces the api_base rule on the endpoint a scan is
// about to use. Stored credentials (the configured key or key pool, an auth
// profile's key or OAuth token) belong to the endpoint they resolve to.
// Machine API tokens are deliberately kept away from provider credentials (see
// machineTokenRouteDenylist), so a scan request may only point LLM traffic
// outside that endpoint when it brings its own api_key.
//
// ep is the endpoint after the override merge and cfg is the per-scan config:
// the LLM client can attach cfg's key and rotate its key pool in on top of
// ep's own credential, so all of them count. An override is "the same
// endpoint" when it has the stored endpoint's origin and one path is a segment
// prefix of the other, so a path-scoped gateway tenant cannot be swapped for
// another. An endpoint that carries no stored credential is unaffected.
func (s *Server) apiBaseOverrideError(ctx context.Context, req ScanRequest, cfg *config.Config, ep llm.Endpoint) error {
	override := strings.TrimSpace(req.APIBase)
	if override == "" || strings.TrimSpace(req.APIKey) != "" {
		return nil
	}
	carries := ep.APIKey != "" || ep.AccessToken != ""
	if cfg != nil && (strings.TrimSpace(cfg.APIKey) != "" || len(cfg.APIKeys) > 0) {
		carries = true
	}
	if !carries || sameEndpointScope(override, s.storedEndpointURL(ctx, req, cfg)) {
		return nil
	}
	return errAPIBaseNeedsKey
}

// storedEndpointURL is where the stored credential is meant to go: the same
// resolution without the request's api_base or model, run against the
// operator's own base URL and model. The per-scan config already carries the
// overrides, so the operator's values are read from the server config; a
// model override must not redefine which host the stored credential belongs
// to.
func (s *Server) storedEndpointURL(ctx context.Context, req ScanRequest, cfg *config.Config) string {
	var opCfg config.Config
	if cfg != nil {
		opCfg = *cfg
	}
	operatorBase := ""
	if s.cfg != nil {
		operatorBase = s.cfg.APIBase
		opCfg.LLM = s.cfg.LLM
	}
	opCfg.APIBase = operatorBase
	stored := req
	stored.APIBase = ""
	stored.Model = ""
	if ep, err := s.resolveScanCredentials(ctx, stored, &opCfg); err == nil && ep.URL != "" {
		return ep.URL
	}
	return operatorBase
}

// endpointOrigin returns the lower-cased scheme://host:port of an http(s) URL,
// or "" when raw is not an absolute http(s) URL.
func endpointOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	switch scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return ""
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// sameEndpointScope reports whether override stays on the stored endpoint:
// same origin, the same query when the override sets one, and one cleaned
// path a segment prefix of the other. Paths are compared decoded and with dot
// segments resolved, so "/v1/../other" counts as "/other".
func sameEndpointScope(override, stored string) bool {
	origin := endpointOrigin(override)
	if origin == "" || origin != endpointOrigin(stored) {
		return false
	}
	o, err := url.Parse(strings.TrimSpace(override))
	if err != nil {
		return false
	}
	st, err := url.Parse(strings.TrimSpace(stored))
	if err != nil {
		return false
	}
	if o.RawQuery != "" && o.RawQuery != st.RawQuery {
		return false
	}
	// Some servers treat ";" path parameters (e.g. "..;") as dot segments, or
	// "\" as a path separator, and a "%" left after decoding means the path
	// was encoded twice. path.Clean resolves none of these the way such a
	// server would, so never count such an override as in scope.
	if strings.ContainsAny(o.Path, `;\%`) {
		return false
	}
	op, sp := cleanURLPath(o.Path), cleanURLPath(st.Path)
	return pathSegmentPrefix(op, sp) || pathSegmentPrefix(sp, op)
}

func cleanURLPath(p string) string {
	return strings.TrimRight(path.Clean("/"+p), "/")
}

// pathSegmentPrefix reports whether prefix is p or an ancestor of p on a
// segment boundary ("" is the root and prefixes everything).
func pathSegmentPrefix(prefix, p string) bool {
	return prefix == "" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// errUnknownProviderProfile is returned by resolveScanCredentials
// whenever the supplied ProviderProfile cannot be mapped to a live
// (Catalog_Entry, Auth_Profile) tuple. The handler maps this to
// HTTP 400 with the canonical body "unknown provider profile" per
// Requirement 11.6. Declared as a sentinel (rather than ad-hoc
// fmt.Errorf) so test code and future callers can errors.Is on it.
var errUnknownProviderProfile = errors.New("unknown provider profile")

// resolveScanCredentials returns the effective LLM endpoint for one
// scan. The full precedence rule lives in the package doc above; in
// summary: profile lookup (R11.2) → configured provider (R11.3)
// → ad-hoc override merge (R11.4). Unknown ProviderProfile values
// return errUnknownProviderProfile so the /api/scan handler can
// fail fast with HTTP 400 (R11.6).
//
// Validates: Requirements 11.2, 11.3, 11.4, 11.6.
func (s *Server) resolveScanCredentials(ctx context.Context, req ScanRequest, cfg *config.Config) (llm.Endpoint, error) {
	var ep llm.Endpoint

	if req.ProviderProfile != "" {
		// Profile-driven resolution requires both stores to be
		// live. A nil catalog or profile store on a request that
		// names a profile is indistinguishable from a "missing"
		// profile from the operator's point of view, so collapse
		// both to errUnknownProviderProfile rather than surfacing
		// a 503 — the dashboard shows one error envelope either
		// way and the operator's first remediation step is the
		// same: re-check the spelling of the profile key.
		if s.profiles == nil || s.catalog == nil {
			return llm.Endpoint{}, errUnknownProviderProfile
		}
		prof, ok, err := s.profiles.Get(ctx, req.ProviderProfile)
		if err != nil {
			return llm.Endpoint{}, err
		}
		if !ok {
			return llm.Endpoint{}, errUnknownProviderProfile
		}
		entry, ok, err := s.catalog.Get(ctx, prof.Provider)
		if err != nil {
			return llm.Endpoint{}, err
		}
		if !ok {
			// Profile references a catalog entry that no longer
			// exists. From the operator's point of view this is
			// the same failure mode as a missing profile — the
			// "<provider>:<profileId>" key cannot be resolved
			// to an outbound endpoint.
			return llm.Endpoint{}, errUnknownProviderProfile
		}
		// Shared catalog endpoint builder (llm.BuildCatalogEndpoint)
		// — the single source of truth for URL shape, auth wiring,
		// and vendor headers. Using it here keeps the per-scan path
		// byte-identical to the composite resolver, including the
		// openai_responses (Codex / ChatGPT) path + its required
		// chatgpt-account-id / OpenAI-Beta / originator headers.
		built, berr := llm.BuildCatalogEndpoint(entry, prof, "", cfg.APIBase)
		if berr != nil {
			return llm.Endpoint{}, berr
		}
		ep = built
	} else {
		// No provider_profile → the configured provider
		// (Requirement 11.3). The helper returns a zero Endpoint
		// when no provider is configured at all; we leave it
		// zero here so the ad-hoc overrides below can still
		// populate it (the operator may be supplying APIBase +
		// APIKey + Model directly).
		ep = s.legacyOrCatalogDefaultEndpoint(ctx, cfg)
	}

	// Ad-hoc override merge (Requirement 11.4). The same
	// authenticated-operator gate already enforced on /api/scan
	// admits the override path; this helper only merges values.
	//
	// Order matters: APIKey is processed before Model/APIBase so
	// the Auth flip to AuthAPIKey takes effect even on requests
	// that also override Model. APIKey also clears AccessToken so
	// a stale OAuth bearer never rides along on a request the
	// operator explicitly steered to API-key auth.
	if req.APIKey != "" {
		ep.Auth = llm.AuthAPIKey
		ep.APIKey = req.APIKey
		ep.AccessToken = ""
	}
	if req.Model != "" {
		ep.Model = req.Model
	}
	if req.APIBase != "" {
		// Best-effort override: callers historically pass the
		// full chat-completions / messages / generateContent
		// URL here, so we just trim the trailing slash and use
		// it verbatim. The legacy resolver behaved identically
		// (Client.resolveEndpoint set apiBase from cfg.APIBase
		// without re-deriving the version segment), so this
		// preserves the existing override semantics.
		ep.URL = strings.TrimRight(req.APIBase, "/")
	}
	// Enforced here, where the endpoint the scan will use is built, and not
	// only when the request arrived: the stores can change between the two
	// (a profile saved while the scan waited in the queue, or a lookup that
	// failed then and succeeds now).
	if err := s.apiBaseOverrideError(ctx, req, cfg, ep); err != nil {
		return llm.Endpoint{}, err
	}
	return ep, nil
}

// scanLLMClientForRequest is the swallow-error wrapper around
// buildScanLLMClient used at scanSession construction. The
// /api/scan precondition has already short-circuited the
// errUnknownProviderProfile case so any error here is a transient
// "the underlying file lock contended" / "profile race-deleted"
// shape; logging and returning nil keeps the scan running with the
// agent's default client (and surfaces the credential gap at first
// chat call) rather than tearing down the scan goroutine.
//
// Validates: B1 (per-scan provider_profile resolver wiring).
func (s *Server) scanLLMClientForRequest(req ScanRequest, scanCfg *config.Config) *llm.Client {
	client, err := s.buildScanLLMClient(context.Background(), req, scanCfg)
	if err != nil {
		if strings.TrimSpace(req.APIBase) != "" && strings.TrimSpace(req.APIKey) == "" {
			// The default client would send scanCfg's stored key (or a pooled
			// one) to the request's api_base. Fail the scan's LLM calls with a
			// non-retryable error instead.
			log.Printf("[scan] refusing LLM endpoint for instance=%q profile=%q: %v", req.InstanceID, req.ProviderProfile, err)
			return llm.NewClient(scanCfg, llm.WithResolver(refusedEndpointResolver{msg: errAPIBaseNeedsKey.Error()}))
		}
		log.Printf("[scan] resolver wiring failed for instance=%q profile=%q: %v (falling back to default client)", req.InstanceID, req.ProviderProfile, err)
		return nil
	}
	return client
}

// refusedEndpointResolver fails every LLM request of a scan whose endpoint was
// refused. It returns *llm.ConfigError so the client gives up at once instead
// of retrying, and it never yields an endpoint, so no credential is sent.
type refusedEndpointResolver struct{ msg string }

func (r refusedEndpointResolver) Resolve(context.Context) (llm.Endpoint, error) {
	return llm.Endpoint{}, &llm.ConfigError{Msg: r.msg}
}

// buildScanLLMClient returns a *llm.Client primed with a fixed
// resolver that reflects this scan's resolved provider_profile (or
// the configured provider's endpoint when ProviderProfile is
// empty). Callers thread the returned client into agent.NewAgent
// via agent.WithLLMClient so the scan goroutine's outbound LLM
// traffic carries the operator's chosen credentials — which closes
// the B1 gap where a per-scan provider_profile setting was silently
// ignored because runScanInstance only built llm.NewClient(cfg)
// with no resolver attached.
//
// The Endpoint baked into the resolver is whatever
// resolveScanCredentials produced: the same precedence-merged
// (URL, model, headerStyle, auth, credentials) the /api/scan
// precondition check already validated. We deliberately do NOT
// re-evaluate the catalog/legacy gate at chat-call time — doing so
// would let a mid-scan catalog edit silently retarget the in-flight
// scan, which is a worse property than freezing the endpoint at
// scan start.
//
// On any resolver error (errUnknownProviderProfile or otherwise)
// buildScanLLMClient surfaces the error to the caller so the scan
// never starts with a half-resolved client. When nothing is configured
// (a zero Endpoint without an error), the returned client fails every
// request: with the client's own resolver error when it has one,
// otherwise with a *ConfigError carrying errNoProviderConfigured.
//
// Validates: B1 (per-scan provider_profile resolver wiring).
func (s *Server) buildScanLLMClient(ctx context.Context, req ScanRequest, cfg *config.Config) (*llm.Client, error) {
	ep, err := s.resolveScanCredentials(ctx, req, cfg)
	if err != nil {
		return nil, err
	}
	if ep.URL == "" {
		// No endpoint resolved: nothing is configured, or the settings name
		// a provider the client cannot route (a model or key from the
		// request alone leaves the URL empty). A fixed resolver without a
		// URL would fail every request with a transport error and retry it.
		// The scan's requests then fail with a configuration error instead,
		// which stops the scan at its first LLM call:
		//   - the client's own resolver error, when it has one, says what is
		//     missing;
		//   - otherwise the client would build a URL by itself. With a base
		//     URL in the settings or the request that is the operator's own
		//     server (a local server may need no model name), so it is
		//     kept; without one it is the default host, reached with no
		//     model configured, so it is refused.
		client := llm.NewClient(cfg)
		if _, rerr := client.ResolveEndpoint(ctx); rerr != nil {
			return llm.NewClient(cfg, llm.WithResolver(refusedEndpointResolver{msg: rerr.Error()})), nil
		}
		if strings.TrimSpace(cfg.APIBase) != "" {
			return client, nil
		}
		return llm.NewClient(cfg, llm.WithResolver(refusedEndpointResolver{msg: errNoProviderConfigured})), nil
	}
	return llm.NewClient(cfg, llm.WithResolver(llm.NewFixedResolver(ep))), nil
}

// errNoProviderConfigured is the configuration error of a scan that has no
// model provider to send its requests to.
const errNoProviderConfigured = "no model provider configured: choose a provider and model in Settings, or set XALGORIX_LLM_PROFILE to a saved credential, or XALGORIX_LLM with XALGORIX_API_KEY (XALGORIX_LLM_PROVIDER and XALGORIX_API_BASE for a local or custom server)"

// isZeroEndpoint reports whether ep carries no useful routing
// information — used by buildScanLLMClient to decide whether to
// install a fixed resolver or to fall back to the LLM client's
// default resolver. A nonzero URL is the strongest signal of
// usefulness; APIKey / AccessToken alone (with no URL) means the
// operator pasted credentials but did not steer them anywhere, so
// the legacy resolver's providerBases-derived URL still applies.
func isZeroEndpoint(ep llm.Endpoint) bool {
	return ep.URL == "" && ep.Model == "" && ep.APIKey == "" && ep.AccessToken == ""
}

// modelForConfiguredProvider strips a matching legacy "<provider>/" prefix
// from XALGORIX_LLM while preserving provider-native IDs that contain a slash.
// Mirrors the legacy resolver's model derivation
// (internal/llm/resolver.go) so the active-profile path and the
// legacy path agree on the outbound model string. Returns "" when
// cfg.LLM is empty so callers fall back to the catalog default.
func modelForConfiguredProvider(llmValue, provider string) string {
	model := strings.TrimSpace(llmValue)
	prefix := strings.ToLower(strings.TrimSpace(provider)) + "/"
	if prefix != "/" && strings.HasPrefix(strings.ToLower(model), prefix) {
		model = model[len(prefix):]
	}
	return strings.TrimSpace(model)
}

// legacyOrCatalogDefaultEndpoint returns the endpoint of the provider the
// operator configured, for a scan that names no provider_profile:
//
//  1. A provider that needs no credential (XALGORIX_LLM_PROVIDER, no active
//     profile).
//  2. The active profile (XALGORIX_LLM_PROFILE).
//  3. XALGORIX_LLM_PROVIDER, XALGORIX_LLM, XALGORIX_API_KEY and
//     XALGORIX_API_BASE, resolved by the LLM client itself.
//
// A saved profile that is not the active one is never used: it may belong to
// a provider the operator has moved away from, so neither its key nor the
// scan's traffic may go there. When nothing resolves the endpoint is zero;
// the caller may still fill it from ad-hoc Model/APIKey/APIBase overrides
// (Requirement 11.4), and otherwise the first LLM call reports the
// configuration error.
//
// Validates: Requirements 2.1, 2.2, 2.3, 11.3.
func (s *Server) legacyOrCatalogDefaultEndpoint(ctx context.Context, cfg *config.Config) llm.Endpoint {
	ep, _ := s.defaultScanEndpoint(ctx, cfg)
	return ep
}

// defaultScanEndpoint is legacyOrCatalogDefaultEndpoint that also returns the
// active profile when the endpoint carries its credential, or nil when it
// does not (a local runtime, the key from the settings, or no endpoint).
func (s *Server) defaultScanEndpoint(ctx context.Context, cfg *config.Config) (llm.Endpoint, *auth.Profile) {
	// Credential-free providers are persisted independently from model names.
	// Resolve them before profile-based routing so a previous cloud credential
	// can never override an explicitly selected local provider.
	if cfg != nil && strings.TrimSpace(cfg.LLMProvider) != "" && strings.TrimSpace(cfg.LLMProfile) == "" && s.catalog != nil {
		if entry, ok, err := s.catalog.Get(ctx, strings.TrimSpace(cfg.LLMProvider)); err == nil && ok {
			allowsNone := false
			for _, method := range entry.AuthMethods {
				if method == "none" {
					allowsNone = true
					break
				}
			}
			if allowsNone {
				if strings.TrimSpace(cfg.APIBase) != "" {
					entry.BaseURL = strings.TrimSpace(cfg.APIBase)
				}
				if ep, berr := llm.BuildCatalogEndpoint(entry, auth.Profile{}, modelForConfiguredProvider(cfg.LLM, cfg.LLMProvider), cfg.APIBase); berr == nil {
					return ep, nil
				}
			}
		}
	}
	// Branch 0 — active credential pointer (cfg.LLMProfile) wins.
	// This mirrors the composite resolver's defaultCatalogPick
	// (internal/llm/resolver.go): when XALGORIX_LLM_PROFILE names a
	// "<provider>:<profileId>" that resolves to a live
	// (Auth_Profile, Catalog_Entry) pair, that profile's endpoint
	// is used directly. Without this branch a scan with no per-request
	// ProviderProfile but a configured active profile would
	// silently fall through to the settings and drop the
	// operator's chosen credentials.
	if cfg != nil && strings.TrimSpace(cfg.LLMProfile) != "" && s.catalog != nil && s.profiles != nil {
		key := strings.TrimSpace(cfg.LLMProfile)
		if prof, ok, err := s.profiles.Get(ctx, key); err == nil && ok {
			if entry, ok, err := s.catalog.Get(ctx, prof.Provider); err == nil && ok {
				// The operator's typed model (cfg.LLM, stripped of
				// any "<provider>/" prefix) wins over the catalog
				// default so XALGORIX_LLM=google/gemini-test-model
				// routes to gemini-test-model rather than the
				// catalog's first listed model.
				preferModel := modelForConfiguredProvider(cfg.LLM, prof.Provider)
				if ep, berr := llm.BuildCatalogEndpoint(entry, prof, preferModel, cfg.APIBase); berr == nil {
					return ep, &prof
				}
			}
		}
	}

	// Branch 1 — provider, model, key and base from the settings. The result
	// has to be the complete endpoint: the ad-hoc overrides replace single
	// fields of it, and a model alone would leave a scan without a URL.
	if cfg != nil && strings.TrimSpace(cfg.LLM) != "" {
		if ep, err := llm.NewClient(cfg).ResolveEndpoint(ctx); err == nil {
			return ep, nil
		}
	}
	return llm.Endpoint{}, nil
}
