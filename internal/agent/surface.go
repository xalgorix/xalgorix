// Package agent — surface.go introduces the typed, machine-readable attack
// surface the planner and applicability logic consume. The "Endpoint
// Inventory" note remains the human/model-facing mirror; this store adds what
// prose cannot carry reliably: per-endpoint method, parameters, content types,
// and derived features (graphql, websocket, upload, workflow, xml, …).
//
// Applicability replaces the old "every required class against every
// discovered endpoint" completion floor: a coverage gap now exists only for
// (class, endpoint) pairs the OBSERVED surface says are testable — /robots.txt
// is no longer demanded through XXE/SSTI/CSRF, while a state-changing
// /api/checkout automatically carries business-logic and race-condition
// obligations. Rules are generic (method + parameters + content type + path
// semantics), never target-specific.
package agent

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// SeededSurfaceEndpoint is one endpoint from an operator-supplied artifact
// (OpenAPI/Swagger, HAR, Postman) — the richest per-endpoint metadata source.
type SeededSurfaceEndpoint struct {
	Path   string
	Method string
	Params []string
	Source string
}

// SurfaceParameter is one observed input location on an endpoint.
type SurfaceParameter struct {
	Name     string
	Location string // query | body | header | path | unknown
}

// SurfaceEndpoint is the typed per-endpoint record. It is derived from
// evidence (seeded artifacts, observed requests, the notes inventory) and
// never invented: an unknown method stays "".
type SurfaceEndpoint struct {
	Endpoint     string // coverage-matrix alias (host+path or path)
	Path         string
	Method       string   // primary observed method (compat view); "" unknown
	Methods      []string // every observed method, sorted, uppercased - real routes commonly serve GET + POST + ...
	ContentTypes []string
	Parameters   []SurfaceParameter
	Features     []string // graphql, websocket, upload, workflow, xml, json, object-scoped, static-asset, auth-surface, admin-surface, jwt
	Source       string
}

// HasFeature reports whether the endpoint carries a derived feature.
func (se *SurfaceEndpoint) HasFeature(f string) bool {
	return slices.Contains(se.Features, f)
}

// stateChanging reports whether ANY observed method mutates state.
func (se *SurfaceEndpoint) stateChanging() bool {
	for _, m := range se.Methods {
		switch strings.ToUpper(m) {
		case "POST", "PUT", "PATCH", "DELETE":
			return true
		}
	}
	switch strings.ToUpper(se.Method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// hasMethod reports whether the endpoint was observed with the method.
func (se *SurfaceEndpoint) hasMethod(method string) bool {
	for _, m := range se.Methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return strings.EqualFold(se.Method, method)
}

// ── Feature detection (path/param/content-type evidence only) ────────────────

var staticAssetExts = []string{".css", ".js", ".mjs", ".cjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"}
var staticAssetPaths = []string{"/robots.txt", "/sitemap.xml", "/favicon", "/.well-known/", "/static/", "/assets/", "/vendor/"}
var apiSchemaPaths = map[string]bool{"/openapi.json": true, "/openapi.yaml": true, "/swagger.json": true, "/swagger.yaml": true}

func isStaticAssetPath(path string) bool {
	lp := strings.ToLower(strings.SplitN(path, "?", 2)[0])
	if apiSchemaPaths[lp] {
		return true
	}
	for _, p := range staticAssetPaths {
		if strings.HasPrefix(lp, p) || strings.Contains(lp, p) {
			return true
		}
	}
	for _, ext := range staticAssetExts {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

// contentDiscoveryArtifactSuffixes are file extensions whose endpoints are
// static downloads / backups / dumps — content-discovery EXPOSURE targets, not
// injection surface (no parameter to inject into).
var contentDiscoveryArtifactSuffixes = []string{
	".log", ".bak", ".old", ".orig", ".save", ".swp", ".swo", ".tmp",
	".sql", ".dump", ".backup", ".zip", ".tar", ".tar.gz", ".tgz", ".gz",
	".rar", ".7z", ".war", ".jar", ".class",
}

// contentDiscoveryArtifactMarkers are substrings that mark an endpoint as a
// content-discovery artifact: VCS metadata, server-config/secret files, OS and
// editor cruft. These are discovered by dirbusting to flag EXPOSURE (handled by
// the information-exposure class), but they are static files that cannot hold an
// injection, so they must not owe sqli/xss/ssrf/… obligations.
var contentDiscoveryArtifactMarkers = []string{
	"/.git", "/.svn", "/.hg", "/.bzr", "/cvs/", "/.idea", "/.vscode",
	".htaccess", ".htpasswd", "web.config", "/.env", ".npmrc", ".dockerignore",
	".gitignore", ".ds_store", "thumbs.db", "desktop.ini", "access.log",
	"error.log", "error_log",
}

// isContentDiscoveryArtifact reports whether a path is a non-injectable
// content-discovery artifact (VCS metadata, config/secret file, log, OS cruft,
// backup/dump) or the scanner's OWN synthetic 404-baseline control probe. Such
// endpoints owe information-exposure only, never injection classes: holding them
// as per-class injection obligations is unsatisfiable and blocks convergence.
func isContentDiscoveryArtifact(path string) bool {
	lp := strings.ToLower(strings.SplitN(path, "?", 2)[0])
	// The engine's own 404-baseline control probe (random hex suffix).
	if strings.Contains(lp, "__xalgorix") || strings.Contains(lp, "nonexistent_control") {
		return true
	}
	for _, m := range contentDiscoveryArtifactMarkers {
		if strings.Contains(lp, m) {
			return true
		}
	}
	for _, s := range contentDiscoveryArtifactSuffixes {
		if strings.HasSuffix(lp, s) {
			return true
		}
	}
	return false
}

func isGraphQLPath(path string) bool {
	return strings.Contains(strings.ToLower(path), "graphql")
}

func isWebSocketPath(path string) bool {
	lp := strings.ToLower(path)
	return strings.HasPrefix(lp, "/ws") || strings.Contains(lp, "/websocket") || strings.Contains(lp, "/socket")
}

// isWebSocketEndpoint reports WebSocket surface evidence from the full
// endpoint string (ws://wss:// schemes, socket.io references) in addition to
// the path shape.
func isWebSocketEndpoint(endpoint, path string) bool {
	lpe := strings.ToLower(strings.TrimSpace(endpoint))
	if strings.Contains(lpe, "ws://") || strings.Contains(lpe, "wss://") ||
		strings.Contains(lpe, "socket.io") {
		return true
	}
	return isWebSocketPath(path)
}

var uploadPathKeywords = []string{"upload", "import", "attach", "avatar", "media", "photo", "image", "document", "file"}

func isUploadPath(path string) bool {
	lp := strings.ToLower(path)
	for _, k := range uploadPathKeywords {
		if strings.Contains(lp, k) {
			return true
		}
	}
	return false
}

var authPathKeywords = []string{"login", "signin", "sign-in", "signup", "sign-up", "register", "auth", "token", "session", "password", "logout", "mfa", "otp", "oauth", "sso"}
var adminPathKeywords = []string{"admin", "dashboard", "console", "internal", "management"}
var workflowPathKeywords = []string{"checkout", "order", "cart", "payment", "pay", "coupon", "promo", "booking", "reservation", "ticket", "vote", "transfer", "withdraw", "refund", "invoice", "subscription", "subscribe", "redeem", "referral", "balance", "checkout"}

func containsAnyKeyword(s string, keywords []string) bool {
	ls := strings.ToLower(s)
	for _, k := range keywords {
		if strings.Contains(ls, k) {
			return true
		}
	}
	return false
}

// isObjectScopedPath reports a path whose final segments reference a concrete
// object (id, uuid, number) — the classic BOLA/IDOR surface.
func isObjectScopedPath(path string) bool {
	segs := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return false
	}
	last := strings.ToLower(segs[len(segs)-1])
	if last == "" {
		return false
	}
	if strings.Contains(last, "{") || strings.Contains(last, "<") {
		return true // route template: /api/users/{id}
	}
	// pure number or uuid-like token
	isNum := last != "" && strings.Trim(last, "0123456789") == ""
	if isNum {
		return true
	}
	if len(last) >= 8 {
		hexish := strings.Trim(last, "0123456789abcdefABCDEF-")
		if len(hexish) <= 1 && strings.Count(last, "-") >= 2 {
			return true // uuid-like
		}
	}
	return false
}

var idLikeParams = []string{"id", "uid", "user_id", "userid", "order_id", "orderid", "account", "account_id", "customer", "customer_id", "owner", "owner_id", "doc", "doc_id", "file", "file_id", "uuid", "ref", "reference"}
var fileishParams = []string{"file", "path", "filename", "filepath", "template", "tpl", "page", "doc", "document", "download", "view", "include", "load", "lang", "theme", "name", "resource"}
var urlishParams = []string{"url", "uri", "link", "next", "redirect", "redirect_uri", "callback", "webhook", "host", "domain", "site", "fetch", "dest", "target", "return", "return_url", "continue"}
var roleParams = []string{"role", "roles", "isadmin", "admin", "is_admin", "privilege", "permissions", "scopes", "scope", "user_type", "usertype", "account_type"}

func hasParamLike(params []string, candidates []string) bool {
	for _, p := range params {
		lp := strings.ToLower(p)
		if slices.Contains(candidates, lp) {
			return true
		}
	}
	return false
}

// ── Surface construction ──────────────────────────────────────────────────────

// buildSurfaceEndpoint derives the typed record for one discovered endpoint
// from every evidence source the state holds.
func buildSurfaceEndpoint(state *ScanState, endpoint string) *SurfaceEndpoint {
	se := &SurfaceEndpoint{Endpoint: endpoint, Source: "notes"}
	observedKeys := observedSurfaceKeys(state, endpoint)
	// Split host/path like the coverage aliases.
	value := strings.TrimSpace(endpoint)
	path := value
	if parsed, ok := parseSurfacePath(value); ok {
		path = parsed
	}
	se.Path = path

	// Seed artifact metadata (richest source).
	methods := map[string]bool{}
	paramSeen := map[string]bool{}
	for _, s := range state.SeededSurface {
		if samePath(s.Path, path) || samePath(s.Path, value) {
			if m := strings.ToUpper(strings.TrimSpace(s.Method)); m != "" {
				methods[m] = true
			}
			for _, p := range s.Params {
				if p == "" || paramSeen[p+":unknown"] {
					continue
				}
				paramSeen[p+":unknown"] = true
				se.Parameters = append(se.Parameters, SurfaceParameter{Name: p, Location: "unknown"})
			}
			se.Source = "context"
		}
	}
	// Observed methods from real requests: EVERY method the surface saw -
	// a later POST never replaces an earlier GET and vice versa.
	for _, m := range sortedObservedMethods(state, endpoint) {
		methods[m] = true
	}
	// Runtime black-box parameter observations (query/form/JSON/multipart).
	for _, alias := range observedKeys {
		for _, p := range state.ObservedEndpointParameters[alias] {
			key := p.Name + ":" + p.Location
			if p.Name == "" || paramSeen[key] {
				continue
			}
			paramSeen[key] = true
			se.Parameters = append(se.Parameters, p)
		}
	}
	se.Methods = sortedStringSet(methods)
	se.Method = primaryMethod(se.Methods)
	// Content types observed for this endpoint.
	for _, alias := range observedKeys {
		if cts := state.EndpointContentTypes[alias]; cts != "" {
			se.ContentTypes = append(se.ContentTypes,
				strings.FieldsFunc(cts, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })...)
		}
	}
	se.ContentTypes = dedupeStrings(se.ContentTypes)

	se.Features = deriveEndpointFeatures(se, state)
	return se
}

func deriveEndpointFeatures(se *SurfaceEndpoint, state *ScanState) []string {
	features := []string{}
	path := se.Path
	if isStaticAssetPath(path) {
		features = append(features, "static-asset")
	}
	// Content-discovery artifacts (VCS metadata, config/secret files, logs, OS
	// cruft, backups, the scanner's own control probe) are discovery/exposure
	// targets, not injection surface. Flagged only under ConvergeFinish so the
	// legacy applicability is byte-identical when the flag is off.
	if state != nil && state.ConvergeFinish && isContentDiscoveryArtifact(path) {
		features = append(features, "discovery-artifact")
	}
	if isGraphQLPath(path) {
		features = append(features, "graphql")
	}
	if isWebSocketEndpoint(se.Endpoint, path) {
		features = append(features, "websocket")
	}
	if isUploadPath(path) {
		features = append(features, "upload")
	}
	if containsAnyKeyword(path, authPathKeywords) {
		features = append(features, "auth-surface")
	}
	if containsAnyKeyword(path, adminPathKeywords) {
		features = append(features, "admin-surface")
	}
	if containsAnyKeyword(path, workflowPathKeywords) {
		features = append(features, "workflow")
	}
	if isObjectScopedPath(path) {
		features = append(features, "object-scoped")
	}
	for _, ct := range se.ContentTypes {
		lct := strings.ToLower(ct)
		switch {
		case strings.Contains(lct, "xml"):
			features = append(features, "xml")
		case strings.Contains(lct, "json"):
			features = append(features, "json")
		case strings.Contains(lct, "multipart"):
			features = append(features, "multipart")
		}
	}
	var paramNames []string
	for _, p := range se.Parameters {
		paramNames = append(paramNames, p.Name)
	}
	if hasParamLike(paramNames, roleParams) {
		features = append(features, "role-param")
	}
	if hasParamLike(paramNames, idLikeParams) {
		features = append(features, "object-scoped")
	}
	if hasParamLike(paramNames, fileishParams) {
		features = append(features, "file-param")
	}
	if hasParamLike(paramNames, urlishParams) {
		features = append(features, "url-param")
	}
	if len(se.Parameters) > 0 {
		features = append(features, "parameterized")
	}
	// Global tech signals apply to every endpoint conservatively.
	if state != nil && state.DetectedTechs["graphql"] && isGraphQLPath(path) {
		// already covered
		_ = se
	}
	return dedupeStrings(features)
}

// sortedObservedMethods returns every method observed for an endpoint
// (across its coverage-alias keys), sorted.
func sortedObservedMethods(state *ScanState, endpoint string) []string {
	if state == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, alias := range observedSurfaceKeys(state, endpoint) {
		for m, observed := range state.ObservedEndpointMethods[alias] {
			if observed {
				seen[strings.ToUpper(m)] = true
			}
		}
	}
	return sortedStringSet(seen)
}

// A scoped request enriches a matching relative inventory path, and a
// concrete request enriches its route template, without adding a separate
// plan obligation for each path parameter value.
func observedSurfaceKeys(state *ScanState, endpoint string) []string {
	seen := map[string]bool{}
	for _, alias := range endpointCoverageAliases(endpoint) {
		seen[alias] = true
	}
	if state == nil {
		return sortedStringSet(seen)
	}
	wanted := endpointCoverageLookupAliases(endpoint)
	isTemplate := routeTemplateCovers(endpoint, endpoint)
	addMatching := func(key string) {
		if isScanArtifactURL(key) || isProbeArtifactEndpoint(key) {
			return
		}
		for _, observed := range endpointCoverageAliases(key) {
			for _, alias := range wanted {
				if observed == alias || (isTemplate && endpointTemplateMatches(alias, observed)) {
					seen[key] = true
					return
				}
			}
		}
	}
	for key := range state.ObservedEndpointMethods {
		addMatching(key)
	}
	for key := range state.ObservedEndpointParameters {
		addMatching(key)
	}
	for key := range state.EndpointContentTypes {
		addMatching(key)
	}
	return sortedStringSet(seen)
}

// sortedStringSet joins a set of non-empty strings in sorted order.
func sortedStringSet(in map[string]bool) []string {
	out := make([]string, 0, len(in))
	for s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// primaryMethod picks the compat single-method view: the first
// state-changing method, else the first sorted method.
func primaryMethod(methods []string) string {
	for _, m := range methods {
		switch strings.ToUpper(m) {
		case "POST", "PUT", "PATCH", "DELETE":
			return strings.ToUpper(m)
		}
	}
	if len(methods) > 0 {
		return methods[0]
	}
	return ""
}

// parseSurfacePath extracts the path portion of a URL-ish endpoint string.
func parseSurfacePath(value string) (string, bool) {
	value = strings.TrimSpace(value)
	for _, scheme := range []string{"http://", "https://", "ws://", "wss://"} {
		if strings.HasPrefix(value, scheme) {
			if cut := strings.Index(value, "://"); cut > 0 {
				rest := value[cut+3:]
				if slash := strings.Index(rest, "/"); slash >= 0 {
					return rest[slash:], true
				}
				return "/", true
			}
		}
	}
	if strings.HasPrefix(value, "/") {
		return value, true
	}
	if slash := strings.Index(value, "/"); slash > 0 {
		return value[slash:], true
	}
	return "", false
}

func samePath(a, b string) bool {
	return normalizeCoveragePath(strings.ToLower(strings.TrimSpace(a))) == normalizeCoveragePath(strings.ToLower(strings.TrimSpace(b)))
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// inputTestedClasses are the classes that are tested by sending a value, so any
// route that takes one owes them, whatever the parameter is called.
var inputTestedClasses = []string{
	"sqli", "xss", "ssti", "cmdi", "path_traversal", "crlf", "ssrf", "redos",
}

// ApplicableClassesForEndpoint returns the canonical vulnerability classes the
// OBSERVED surface makes testable on this endpoint. Evidence-lean endpoints
// (a bare path from the notes inventory) conservatively keep the full
// baseline-class floor, except static assets which are discovery-only.
func ApplicableClassesForEndpoint(state *ScanState, endpoint string) []string {
	se := buildSurfaceEndpoint(state, endpoint)
	return se.ApplicableClasses()
}

// ApplicableClasses computes the applicable class set from typed evidence.
//
// A route only known by its path owes every baseline class, unless it is a
// static asset, which drops to discovery-only. Once it was requested, what it
// takes decides: input brings in the classes that are tested through input, and
// without any the route still owes the search for hidden parameters, because
// one plain request cannot show that there are none.
func (se *SurfaceEndpoint) ApplicableClasses() []string {
	classes := make(map[string]bool)
	add := func(ids ...string) {
		for _, id := range ids {
			if CanonicalVulnClassID(id) != "" || id == "information-exposure" {
				classes[id] = true
			}
		}
	}

	if se.HasFeature("static-asset") {
		// Discovery-only: content discovery covers it; no injection/authz
		// obligation exists for robots.txt or an asset path.
		return []string{"information-exposure"}
	}
	if se.HasFeature("discovery-artifact") {
		// VCS metadata, config/secret files, logs, OS cruft, backups, and the
		// scanner's own control probe: an exposure finding if reachable, but a
		// static file has no parameter to inject — so it owes information-exposure
		// only, never the injection-class floor. (ConvergeFinish-gated feature.)
		return []string{"information-exposure"}
	}

	structured := se.Method != "" || len(se.Parameters) > 0 || len(se.ContentTypes) > 0

	// Surface-specific lanes first.
	if se.HasFeature("graphql") {
		add("idor", "business-logic", "race-conditions", "sqli", "graphql", "authorization")
	}
	if se.HasFeature("websocket") {
		add("auth", "idor", "sqli", "xss", "race-conditions", "websocket")
	}
	if se.HasFeature("upload") || se.HasFeature("multipart") {
		add("file-upload", "xss", "path_traversal", "idor")
	}
	if se.HasFeature("xml") {
		add("xxe", "sqli")
	}
	if se.HasFeature("auth-surface") {
		add("auth", "auth-bypass")
	}
	if se.HasFeature("admin-surface") {
		add("idor", "privilege-escalation", "auth-bypass")
	}
	if se.HasFeature("workflow") {
		add("business-logic", "race-conditions")
	}
	if se.HasFeature("object-scoped") {
		add("idor")
	}
	if se.HasFeature("role-param") {
		add("privilege-escalation", "mass-assignment")
	}
	if se.HasFeature("url-param") {
		add("ssrf", "open-redirect")
	}
	if se.HasFeature("file-param") {
		add("path_traversal")
	}
	if se.HasFeature("json") {
		add("nosqli", "sqli")
	}

	// Generic input classes for any parameterized endpoint or any
	// non-GET/HEAD/OPTIONS method observed on it.
	nonGetMethod := false
	for _, m := range se.Methods {
		if m != "" && m != "GET" && m != "HEAD" && m != "OPTIONS" {
			nonGetMethod = true
			break
		}
	}
	takesInput := se.HasFeature("parameterized") || nonGetMethod
	if takesInput {
		add(inputTestedClasses...)
		add("parameter_mining")
	}
	// State-changing obligations.
	if se.stateChanging() {
		add("csrf", "idor", "business-logic", "race-conditions")
		for _, m := range se.Methods {
			if strings.EqualFold(m, "PUT") || strings.EqualFold(m, "PATCH") {
				add("mass-assignment")
				break
			}
		}
	}

	switch {
	case takesInput:
	case structured:
		if !se.HasFeature("graphql") && !se.HasFeature("websocket") {
			add("parameter_mining")
		}
	default:
		// No structured evidence beyond the path: keep the historical
		// baseline floor so a notes-only inventory never silently loses class
		// obligations.
		for _, c := range requiredCoverageClasses() {
			classes[c] = true
		}
	}

	out := make([]string, 0, len(classes))
	for c := range classes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// classAppliesToEndpoint answers whether a (class, endpoint) pair is an
// applicable coverage obligation. Unknown classes conservatively apply.
func classAppliesToEndpoint(state *ScanState, endpoint, class string) bool {
	if endpoint == "/.dockerenv" || endpoint == "/dev/null" {
		return false
	}
	if host := hostOfEndpoint(endpoint); host != "" && !hostOwesContentDiscovery(state, host) {
		return false
	}
	if !endpointInTargetBoundary(state, endpoint) {
		return false
	}
	classID := CanonicalVulnClassID(class)
	if classID == "" {
		return true // unknown class: never silently drop obligations
	}
	return slices.Contains(ApplicableClassesForEndpoint(state, endpoint), classID)
}

// ApplicableEndpointsForClass returns the discovered endpoints where a class
// is applicable (bounded, deterministic order).
func ApplicableEndpointsForClass(state *ScanState, class string) []string {
	if state == nil {
		return nil
	}
	var out []string
	for _, ep := range state.DiscoveredEndpoints {
		if classAppliesToEndpoint(state, ep, class) {
			out = append(out, ep)
		}
	}
	sort.Strings(out)
	return out
}

// observedReDoSInputs excludes the conservative baseline for paths with no
// observed input. A repeated-input probe is required when parameters, a
// request-bearing method, or a GraphQL endpoint provide a concrete surface.
func observedReDoSInputs(state *ScanState) []string {
	var out []string
	for _, endpoint := range ApplicableEndpointsForClass(state, "redos") {
		se := buildSurfaceEndpoint(state, endpoint)
		input := se.HasFeature("parameterized") || se.HasFeature("graphql")
		for _, method := range se.Methods {
			if method != "GET" && method != "HEAD" && method != "OPTIONS" {
				input = true
				break
			}
		}
		if input {
			out = append(out, endpoint)
		}
	}
	return out
}

// ── Observation recording ─────────────────────────────────────────────────────

// curlMethodRe matches curl's explicit method flag.
var curlMethodRe = regexp.MustCompile(`(?i)(?:-X\s*|--request[= ]\s*)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)

// methodFromCurlCmd extracts the HTTP method a command uses. -X/--request is
// authoritative; --data/-d/--json imply POST; -T implies PUT; a bare curl is
// a GET.
func methodFromCurlCmd(cmd string) string {
	if m := curlMethodRe.FindStringSubmatch(cmd); m != nil {
		return strings.ToUpper(m[1])
	}
	lc := strings.ToLower(cmd)
	if strings.Contains(lc, "--data") || strings.Contains(lc, " -d") || strings.Contains(lc, "--json") {
		return "POST"
	}
	if strings.Contains(lc, " -t ") || strings.Contains(lc, "--upload-file") {
		return "PUT"
	}
	if strings.Contains(lc, "curl") {
		return "GET"
	}
	return ""
}

// isWriteMethod reports a method that sends data to change something.
func isWriteMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH":
		return true
	}
	return false
}

// contentTypeHdrRe matches a Content-Type header value in a command or headers
// argument.
var contentTypeHdrRe = regexp.MustCompile(`(?i)content-type["']?\s*[:=]\s*["']?([a-z0-9/+.-]+)`)

func contentTypeFromCmd(cmd string) string {
	if m := contentTypeHdrRe.FindStringSubmatch(cmd); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// recordEndpointMethod records one observed HTTP method for an endpoint.
// Real routes commonly serve several methods; the model is a SET, so a later
// observation can never replace or downgrade an earlier one (GET then POST
// keeps BOTH, and either observation order produces the same state).
func recordEndpointMethod(state *ScanState, endpoint, method string) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if state == nil || endpoint == "" || method == "" {
		return
	}
	if state.ObservedEndpointMethods == nil {
		state.ObservedEndpointMethods = make(map[string]map[string]bool)
	}
	set, ok := state.ObservedEndpointMethods[endpoint]
	if !ok {
		set = make(map[string]bool)
		state.ObservedEndpointMethods[endpoint] = set
	}
	set[method] = true
}

func recordEndpointContentType(state *ScanState, endpoint, contentType string) {
	contentType = strings.TrimSpace(strings.ToLower(contentType))
	if state == nil || endpoint == "" || contentType == "" {
		return
	}
	if state.EndpointContentTypes == nil {
		state.EndpointContentTypes = make(map[string]string)
	}
	seen := map[string]bool{}
	for _, ct := range strings.FieldsFunc(state.EndpointContentTypes[endpoint], func(r rune) bool {
		return r == ',' || r == ';' || r == ' '
	}) {
		seen[ct] = true
	}
	seen[contentType] = true
	state.EndpointContentTypes[endpoint] = strings.Join(sortedStringSet(seen), ",")
}
