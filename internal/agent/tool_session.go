package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// A ToolSession runs the engine's testing tools for a caller that does its own
// reasoning, such as a person's own assistant connected over MCP. It prepares
// everything a scan prepares (sessions, API description, ledger, findings) but
// never runs the engine's agent loop and never calls a model.
//
// The caller is outside the engine, so a session is stricter than a scan: only
// the tools in sessionTools exist, every request is held to a closed list of
// hosts (hostScope), and stored sessions are used but never shown.
type ToolSession struct {
	agent   *Agent
	ctx     context.Context // ends with the session
	cancel  context.CancelFunc
	scope   *hostScope
	dir     string
	tools   map[string]tools.ToolSnapshot
	names   []string
	running chan struct{} // holds one token while a tool runs
	rate    time.Duration
	grace   time.Duration // see stopGrace
	info    string
	rules   string // the person's own instruction

	signInCookies *regexp.Regexp    // see signInCookies
	firstHeaders  map[string]string // the first account's session
	cookiesNoted  bool              // the caller was told that a sign-in cookie is missing
}

// ToolSessionOptions configures a ToolSession.
type ToolSessionOptions struct {
	// Targets are the URLs or hosts the tools may test. At least one.
	Targets []string
	// PageHosts are further hosts (or *.domain) the browser may load pages,
	// scripts and other resources from. They are never tested.
	PageHosts []string
	// Instruction is the person's own text about the engagement. A request
	// rate it names is enforced.
	Instruction string
}

// sessionTools are the engine tools a session offers, and whether each sends
// requests to the target. A tool belongs here only if everything it can reach
// is held by hostScope; TestToolSessionRefusesOtherHosts exercises each one.
// Shell, file, search, delegation and planning tools are left out: the
// caller has its own, and theirs answer to its own permissions.
var sessionTools = map[string]bool{
	"http_request":           true,
	"browser_action":         true,
	"page_agent":             true,
	"discover_client_routes": true,
	"authz_matrix":           true,
	"batch_probe":            true,
	"probe_hypothesis":       true,
	"probe_body_contract":    true,
	"verify_sqli":            true,
	"verify_ssti":            true,
	"verify_path_traversal":  true,
	"verify_authbypass":      true,
	"verify_xxe":             true,
	"verify_csrf":            true,
	"verify_timing":          true,
	"verify_oob":             false,
	"oob_callback":           false,
	"record_hypothesis":      false,
	"read_ledger":            false,
	"list_skills":            false,
	"search_skills":          false,
	"read_skill":             false,
	"report_vulnerability":   false,
}

// sessionHiddenParams are parameters a session does not offer: a proxy chosen
// by the caller would be a connection to a host outside the scope.
var sessionHiddenParams = map[string]bool{"proxy": true}

// accountParam is the parameter a session adds to http_request when an account
// is set up, so the caller can send as each account without seeing a session.
var accountParam = tools.Parameter{
	Name:        "account",
	Description: "Whose session to send: first (default), second, or none for a signed-out request.",
}

// sessionWording replaces the parts of the engine's texts that name tools a
// session does not have.
var sessionWording = strings.NewReplacer(
	"link the finding via add_hypothesis_evidence(kind=finding_ref)", "pass its hypothesis_id",
	", satisfying the finish gate without a separate add_hypothesis_evidence call", "",
	"a source-route hypothesis from scan_source_routes, or an ingested/authenticated endpoint", "one from the API description",
	"with add_note and finish gracefully", "in your own notes",
	"with add_note", "in your own notes",
)

// NewToolSession prepares a session. The caller must Close it.
func NewToolSession(cfg *config.Config, opts ToolSessionOptions) (*ToolSession, error) {
	if cfg == nil {
		cfg = config.Get()
	}
	guard := scopeguard.Config{BindAddr: "127.0.0.1", Port: 0, AllowLocalTargets: cfg.AllowLocalTargets}
	scope, targets, err := newHostScope(guard, opts.Targets, opts.PageHosts)
	if err != nil {
		return nil, err
	}

	// The setting stays on between sessions. Without a local target it would
	// let a public name that starts to point here reach this machine.
	guard.AllowLocalTargets = scope.local

	if cfg.DataDir == "" {
		return nil, errors.New("no data directory: set XALGORIX_DATA_DIR")
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	name := "mcp-" + time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(id[:])
	dir := filepath.Join(cfg.DataDir, "mcp", name)

	sc := scanctx.New(name, dir)
	if err := reporting.RestoreContext(sc.ID, dir, nil); err != nil {
		return nil, fmt.Errorf("create the session folder: %w", err)
	}
	sc.Ledger.SetPersistPath(dir)
	sc.Terminal.SetWorkDir(dir)
	sc.Browser.SetSessionPath(dir)
	scanctx.Activate(sc)

	// A scan installs the command-line tools its shell commands use when it
	// starts. A session runs no shell commands, so it must leave the
	// person's machine as it is.
	httpxFixOnce.Do(func() {})

	a := NewAgent(cfg, "XalgorixSession", nil, guard, sc)
	a.hostScope = scope
	a.targets = targets
	a.sourceRepo = "" // the caller reads source with its own tools
	sc.SetTargets(targets)
	a.registry.SetDestinationGuard(scope.checkDestination)
	a.registry.SetLeanSchema(true)
	a.registry.SetRequestContext(func() context.Context { return a.ctx })
	reporting.RegisterEngineProof(a.registry)
	a.prepareScanEnvironment()
	a.secretValues = append(a.secretValues, secretHeaderValues(cfg.ScanHeaders)...)
	a.secretValues = append(a.secretValues, secretParts(a.secretValues)...)
	policy := EffectiveRequestRatePolicy(cfg, opts.Instruction)
	sc.SetRequestRatePolicy(policy)

	ctx, cancel := context.WithCancel(context.Background())
	s := &ToolSession{
		agent:   a,
		ctx:     ctx,
		cancel:  cancel,
		scope:   scope,
		dir:     dir,
		tools:   map[string]tools.ToolSnapshot{},
		running: make(chan struct{}, 1),
		rate:    policy.Delay(),
		grace:   stopGrace,
		rules:   strings.TrimSpace(opts.Instruction),
	}
	// From XALGORIX_TARGET_AUTH, or captured in an API recording.
	s.firstHeaders = a.sessionAuthHeaders()
	for _, t := range a.registry.VisibleToolSnapshots() {
		if _, ok := sessionTools[t.Name]; !ok {
			continue
		}
		params := make([]tools.Parameter, 0, len(t.Parameters)+1)
		for _, p := range t.Parameters {
			if !sessionHiddenParams[p.Name] {
				p.Description = sessionWording.Replace(p.Description)
				params = append(params, p)
			}
		}
		if t.Name == "http_request" && len(s.firstAccount())+len(s.secondAccount()) > 0 {
			params = append(params, accountParam)
		}
		t.Parameters = params
		t.Description = sessionWording.Replace(t.Description)
		if t.Name == "authz_matrix" {
			t.Description = sessionAuthzDescription
		}
		s.tools[t.Name] = t
		s.names = append(s.names, t.Name)
	}
	s.signInCookies = signInCookies(s.firstAccount(), s.secondAccount())
	s.signInBrowser()
	s.info = s.describe(policy)
	return s, nil
}

// checkSessionRequest reports why a ToolSession may not send a request to
// rawURL: its host is not a target, or the call was given up on. It allows
// everything in a scan.
func (a *Agent) checkSessionRequest(rawURL string) error {
	if a.hostScope == nil {
		return nil
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return errors.New("the call was canceled")
	}
	return a.hostScope.checkRequest(rawURL)
}

// newHostScope builds the closed host list and returns the targets as URLs.
func newHostScope(guard scopeguard.Config, rawTargets, rawPages []string) (*hostScope, []string, error) {
	scope := &hostScope{}
	var targets []string
	for _, raw := range rawTargets {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		rule, target, err := parseTargetRule(raw)
		if err != nil {
			return nil, nil, err
		}
		open := guard
		open.AllowLocalTargets = false
		if scopeguard.IsLocalOrListener(open, target) {
			if !guard.AllowLocalTargets {
				return nil, nil, fmt.Errorf("target %q is this machine: set XALGORIX_ALLOW_LOCAL_TARGETS=true to test an app running here", raw)
			}
			scope.local = true
			if rule.port == "" {
				// Every port of this machine would include unrelated
				// services, so hold a local target to the one it means.
				rule.port = "443"
				if strings.HasPrefix(target, "http://") {
					rule.port = "80"
				}
			}
		}
		scope.targets = append(scope.targets, rule)
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil, nil, errors.New("at least one --target is required")
	}
	for _, raw := range rawPages {
		rule, err := parsePageHostRule(raw)
		if err != nil {
			return nil, nil, err
		}
		scope.pages = append(scope.pages, rule)
	}
	return scope, targets, nil
}

// plainWord matches a value that is no secret, such as "accepted" in a consent
// cookie. Redacting it would blank an ordinary word in every result.
var plainWord = regexp.MustCompile(`^[A-Za-z]?[a-z_-]{0,18}$`)

// commonPassword holds passwords that are ordinary words on a web page.
var commonPassword = map[string]bool{"password": true, "username": true, "security": true, "administrator": true}

// secretHeaderValues returns the values of the headers sent with every request
// (--header and XALGORIX_SCAN_HEADERS) that may be a login or a key. A page
// can show the headers it got. The browser's name is no secret, and short or
// plain words, such as a name or "staging", would be missing from every
// result.
func secretHeaderValues(headers []string) []string {
	var out []string
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ":")
		value = strings.TrimSpace(value)
		if strings.EqualFold(strings.TrimSpace(name), "User-Agent") || len(value) < shortestSecret || plainWord.MatchString(value) {
			continue
		}
		out = append(out, value)
	}
	return out
}

// shortestSecret is the length from which part of a session is hidden.
// Shorter parts would redact ordinary text.
const shortestSecret = 8

// secretParts returns the parts of stored header values that can turn up on
// their own in a response: the token of "Bearer <token>", the password of a
// "Basic" login and the value of each cookie.
func secretParts(values []string) []string {
	const shortest = shortestSecret
	var out []string
	for _, v := range values {
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ' ' }) {
			if name, value, ok := strings.Cut(part, "="); ok && name != "" && len(value) >= shortest {
				part = value
			}
			if strings.HasPrefix(part, "http://") || strings.HasPrefix(part, "https://") || strings.HasPrefix(part, "http%3A") || strings.HasPrefix(part, "https%3A") {
				continue // a cookie that remembers a page
			}
			add := func(secret string, isPassword bool) {
				// As it is, in a URL, as a host name and in some JSON.
				for _, form := range []string{secret, url.QueryEscape(secret), strings.ToLower(secret), strings.ReplaceAll(secret, "/", `\/`)} {
					if len(form) >= shortest && form != v && (isPassword || !plainWord.MatchString(form)) && !slices.Contains(out, form) {
						out = append(out, form)
					}
				}
			}
			add(part, false)
			if login, err := base64.StdEncoding.DecodeString(part); err == nil {
				if _, password, ok := strings.Cut(string(login), ":"); ok && strings.HasPrefix(v, "Basic ") {
					add(string(login), true)
					// A test login may use an ordinary word, which would then
					// be missing from every result.
					add(password, !commonPassword[strings.ToLower(password)])
				}
			}
		}
	}
	return out
}

const redacted = "***REDACTED***"

// redactCutSecrets redacts secrets that a tool shortened before the session
// saw its result, such as a long cookie shown by its first 80 characters. A
// different token that only begins the same way is left alone.
func redactCutSecrets(text string, secrets []string) string {
	const shortest = 16
	for _, secret := range secrets {
		if len(secret) <= shortest || !strings.Contains(text, secret[:shortest]) {
			continue
		}
		var b strings.Builder
		for {
			start := strings.Index(text, secret[:shortest])
			if start < 0 {
				break
			}
			end := start + shortest
			for i := shortest; i < len(secret) && end < len(text) && text[end] == secret[i]; i++ {
				end++
			}
			b.WriteString(text[:start])
			if after := text[end:]; after == "" || strings.HasPrefix(after, "..") || !strings.ContainsRune(tokenChars, rune(after[0])) {
				b.WriteString(redacted)
			} else {
				b.WriteString(text[start:end])
			}
			text = text[end:]
		}
		text = b.String() + text
	}
	return text
}

const tokenChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=%"

// Tools returns the tools the session offers, sorted by name.
func (s *ToolSession) Tools() []tools.ToolSnapshot {
	out := make([]tools.ToolSnapshot, 0, len(s.names))
	for _, name := range s.names {
		out = append(out, s.tools[name])
	}
	return out
}

// SendsRequests reports whether a tool sends requests to the target.
func (s *ToolSession) SendsRequests(name string) bool { return sessionTools[name] }

// Dir is the folder the session's findings are saved in.
func (s *ToolSession) Dir() string { return s.dir }

// Info describes the session to the caller: targets, sign-in, API description
// and where findings go. It carries no secrets.
func (s *ToolSession) Info() string {
	more := ""
	pages, background := s.scope.allRefused()
	if len(pages) > 0 {
		more += "\nHosts the browser was kept from so far: " + strings.Join(pages, ", ") + "\n"
	}
	if len(background) > 0 {
		more += "\nAlso refused, usually the browser's own background requests: " + strings.Join(background, ", ") + "\n"
	}
	return s.info + s.Present(more, "")
}

// Instruction is the person's own text about the engagement, or "".
func (s *ToolSession) Instruction() string { return s.Present(s.rules, "") }

// Targets returns the session's targets as the scope lists them.
func (s *ToolSession) Targets() string { return joinRules(s.scope.targets) }

// Findings returns the findings reported in this session.
func (s *ToolSession) Findings() []reporting.Vulnerability {
	return reporting.GetVulnerabilitiesForContext(s.agent.scanCtx.ID)
}

// Cancel gives up on the running tool and refuses further calls.
func (s *ToolSession) Cancel() { s.cancel() }

// Close stops a running tool and the browser, and ends the session. A session
// without findings leaves no folder behind.
func (s *ToolSession) Close() {
	id := s.agent.scanCtx.ID
	s.cancel()
	s.agent.scanCtx.Close() // ends what a browser action waits for
	select {
	case s.running <- struct{}{}: // kept, so no tool starts from here on
	case <-time.After(s.grace / 2):
		browser.Interrupt(id)
	}
	s.agent.Stop()
	keep := len(s.Findings()) > 0
	browser.CleanupContext(id)
	scanctx.Deactivate(id)
	httpclient.SetSessionAuth(id, nil)
	httpclient.SetSessionAuthB(id, nil)
	reporting.CleanupContext(id)
	if !keep {
		if err := os.RemoveAll(s.dir); err != nil {
			log.Printf("[session] could not remove the empty session folder: %v", err)
		}
	}
}

// Call runs one tool. Tools run one at a time: they share a browser and a
// ledger, and timing checks must not compete with other requests. A refusal or
// failure comes back in the result's Error, worded for the caller.
func (s *ToolSession) Call(ctx context.Context, name string, args map[string]string) (result tools.Result) {
	defer s.recoverTool(name, &result)
	if refusal := s.checkCall(name, args); refusal != "" {
		return tools.Result{Error: refusal}
	}

	limit := s.agent.hardTimeoutFor(name)
	if (name == "browser_action" || name == "page_agent") && limit > browserCallLimit {
		limit = browserCallLimit
	}
	waitCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	const tooLate = "canceled before the tool started"
	select {
	case s.running <- struct{}{}:
	case <-waitCtx.Done():
		return tools.Result{Error: tooLate}
	}
	if waitCtx.Err() != nil {
		<-s.running
		return tools.Result{Error: tooLate}
	}
	// From here on, so that waiting for another tool does not count.
	callCtx, stop := context.WithTimeout(waitCtx, limit)
	defer stop()
	done := make(chan tools.Result, 1)
	call := newSessionCall()
	go func() {
		// Held until the tool really ends, so a canceled or timed-out call
		// never overlaps the next one. The call is marked over first, so
		// once the next call holds the slot, a late endBrowserCall cannot
		// interrupt that call's browser.
		defer func() { call.end(); <-s.running }()
		s.agent.ctx = callCtx // the tools stop sending when it ends
		if s.rate > 0 && sessionTools[name] {
			select {
			case <-time.After(s.rate):
			case <-callCtx.Done():
				return
			}
		}
		done <- s.execute(name, args)
	}()

	select {
	case result := <-done:
		return s.finish(result)
	case <-callCtx.Done():
		if usesBrowser(name) {
			go s.endBrowserCall(call)
		}
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return tools.Result{Error: fmt.Sprintf("%s did not finish within %s", name, limit)}
		}
		return tools.Result{Error: "canceled"}
	}
}

// browserCallLimit bounds one browser action. A page can hold one up, and
// nothing else runs meanwhile.
const browserCallLimit = 3 * time.Minute

// stopGrace is how long a canceled browser action may take to end by itself.
const stopGrace = 10 * time.Second

// usesBrowser reports whether a tool drives the browser.
func usesBrowser(tool string) bool {
	return tool == "browser_action" || tool == "page_agent" || tool == "discover_client_routes"
}

// endBrowserCall kills the browser when a call that was given up on does not
// end by itself: a page can keep an action waiting for as long as it was asked
// to, and until then no other tool could run.
func (s *ToolSession) endBrowserCall(call *sessionCall) {
	select {
	case <-call.ended:
	case <-time.After(s.grace):
		call.interrupt(func() { browser.Interrupt(s.agent.scanCtx.ID) })
	}
}

// sessionCall is one tool call that holds the session's slot.
type sessionCall struct {
	mu    sync.Mutex
	over  bool
	ended chan struct{}
}

func newSessionCall() *sessionCall {
	return &sessionCall{ended: make(chan struct{})}
}

// end marks the call over. The call releases the slot only after this, and
// this waits for an interrupt in progress, so an interrupt never reaches
// the call that runs next.
func (c *sessionCall) end() {
	c.mu.Lock()
	c.over = true
	c.mu.Unlock()
	close(c.ended)
}

// interrupt runs stop unless the call is already over. A timer and the end
// of the call can be ready at the same moment, and select picks either.
func (c *sessionCall) interrupt(stop func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.over {
		stop()
	}
}

// checkCall returns why a call is refused before anything runs, or "".
func (s *ToolSession) checkCall(name string, args map[string]string) string {
	tool, ok := s.tools[name]
	if !ok {
		return fmt.Sprintf("there is no tool %q in this session", name)
	}
	known := make(map[string]bool, len(tool.Parameters))
	var knownNames []string
	for _, p := range tool.Parameters {
		known[p.Name] = true
		knownNames = append(knownNames, p.Name)
	}
	for k := range args {
		if !known[k] {
			return fmt.Sprintf("%s has no argument %q. It takes: %s", name, k, strings.Join(knownNames, ", "))
		}
	}

	// hostScope stops an out-of-scope request wherever it leaves. Checking
	// the arguments as well gives the caller the reason straight away.
	if raw := strings.TrimSpace(args["url"]); raw != "" {
		if err := s.checkURLArgument(name, raw, args); err != nil {
			return err.Error()
		}
	}
	if name == "http_request" {
		if _, err := s.accountHeaders(args["account"]); err != nil {
			return err.Error()
		}
	}
	if name == "report_vulnerability" {
		endpoint := endpointAddress(args["endpoint"])
		if strings.TrimSpace(args["target"]) == "" && leadingScheme(endpoint) == "" && len(s.agent.targets) > 1 {
			return "report_vulnerability needs target here, because this session has several: " + joinRules(s.scope.targets)
		}
		if target := strings.TrimSpace(args["target"]); target != "" {
			if err := s.scope.checkRequest(target); err != nil {
				return fmt.Sprintf("target: %v", err)
			}
		}
		if leadingScheme(endpoint) != "" {
			if err := s.scope.checkRequest(endpoint); err != nil {
				return fmt.Sprintf("endpoint: %v", err)
			}
		}
	}
	if reason, blocked := s.agent.firstToolBlockReason(name, args); blocked {
		return reason
	}
	return ""
}

// opensPage reports whether a browser_action call only opens its URL, rather
// than testing it as verify_xss does.
func opensPage(args map[string]string) bool {
	switch strings.TrimSpace(args["command"]) {
	case "launch", "goto", "new_tab":
		return true
	case "":
		return strings.TrimSpace(args["nonce"]) == "" // see dispatchBrowserAction
	}
	return false
}

func (s *ToolSession) checkURLArgument(tool, raw string, args map[string]string) error {
	switch tool {
	case "browser_action":
		if !opensPage(args) {
			return s.scope.checkRequest(raw)
		}
		// The browser may also open allowed page hosts, about:blank and
		// data: documents; its own policy covers every other scheme.
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil
		}
		host, err := normalizeHost(u.Hostname())
		if err == nil && allowed(s.scope.pages, host, requestPort(u)) {
			return nil
		}
		return s.scope.checkRequest(raw)
	default:
		if strings.HasPrefix(raw, "/") {
			return nil // a path is resolved against the target
		}
		return s.scope.checkRequest(raw)
	}
}

// recoverTool, deferred, turns a panic into a failed result.
func (s *ToolSession) recoverTool(name string, result *tools.Result) {
	if r := recover(); r != nil {
		if s.ctx.Err() == nil { // the browser library panics when canceled
			log.Printf("[session] tool %s panicked: %v\n%s", name, r, debug.Stack())
		}
		*result = tools.Result{Error: name + " failed unexpectedly"}
	}
}

func (s *ToolSession) execute(name string, args map[string]string) (result tools.Result) {
	defer s.recoverTool(name, &result)
	copied := make(map[string]string, len(args)+1)
	for k, v := range args {
		copied[k] = v
	}
	switch name {
	case "report_vulnerability":
		if strings.TrimSpace(copied["target"]) == "" {
			copied["target"] = s.agent.primaryTargetURL()
			endpoint := endpointAddress(copied["endpoint"])
			if u, err := url.Parse(endpoint); err == nil && u.Host != "" && leadingScheme(endpoint) != "" {
				copied["target"] = u.Scheme + "://" + u.Host
			}
		}
	case "http_request":
		// One tool runs at a time, so the stored session can be swapped for
		// the length of this call.
		if headers, err := s.accountHeaders(copied["account"]); err == nil {
			id := s.agent.scanCtx.ID
			httpclient.SetSessionAuth(id, headers)
			defer httpclient.SetSessionAuth(id, s.firstHeaders)
		}
		delete(copied, "account")
	}
	sends := s.callbackSends(name, copied)
	result, err := s.agent.registry.Execute(name, copied)
	if err == nil && result.Error == "" {
		// A refused or failed request never reached the target.
		for _, c := range sends {
			s.agent.oobSends.sent(c.token, c.path)
		}
	}
	if name == "oob_callback" {
		token, _ := result.Metadata["oob_token"].(string)
		s.agent.oobSends.created(token)
	}
	var missing *tools.MissingParamsError
	switch {
	case errors.As(err, &missing):
		result.Error = fmt.Sprintf("%s needs: %s", name, strings.Join(missing.Missing, ", "))
	case err != nil && result.Error == "":
		result.Error = err.Error()
	}
	if !s.cookiesNoted && result.Error == "" && browser.StartCookiesFailed(s.agent.scanCtx.ID) > 0 {
		s.cookiesNoted = true
		result.Output += "\nNote: some of the first account's cookies could not be set in the browser. If a page is not signed in, sign in through it."
	}
	return result
}

// callbackSend is a callback address that a call carries to a target, and the
// path it goes to: "" when it is typed into the open page, whose forms may
// post anywhere.
type callbackSend struct{ token, path string }

// sendUnconfirmed lists tools that report a failed request in their output
// rather than as an error, so a call that ran does not show that an address
// reached the target.
var sendUnconfirmed = map[string]bool{"authz_matrix": true}

// callbackSends returns the callback addresses a call carries to a target.
// The browser may also be on an allowed page host, which is not one. A call
// that names no URL, such as a batch_probe list or a hypothesis_id, does not
// say which endpoint received the address, so it is left out: recording it
// with an empty path would let verify_oob accept any endpoint.
func (s *ToolSession) callbackSends(name string, args map[string]string) []callbackSend {
	if !sessionTools[name] || sendUnconfirmed[name] {
		return nil
	}
	address := strings.TrimSpace(args["url"])
	if name == "browser_action" && !browserLoadsURL(args) {
		// This command does not go to url, so an address there is not sent.
		args = maps.Clone(args)
		delete(args, "url")
		address = ""
	}
	tokens := s.agent.oobSends.carriedBy(args)
	if len(tokens) == 0 {
		return nil
	}
	var path string
	switch {
	case address != "":
		if !strings.HasPrefix(address, "/") && s.scope.checkRequest(address) != nil {
			return nil
		}
		path = endpointPath(address)
	case name == "browser_action" || name == "page_agent":
		page := browser.GetCurrentPageForCtx(s.agent.scanCtx.ID)
		if page == nil {
			return nil
		}
		info, err := page.Timeout(5 * time.Second).Info()
		if err != nil || s.scope.checkRequest(info.URL) != nil {
			return nil
		}
	default:
		return nil
	}
	sends := make([]callbackSend, 0, len(tokens))
	for _, token := range tokens {
		sends = append(sends, callbackSend{token, path})
	}
	return sends
}

// browserLoadsURL reports whether a browser_action call goes to its url, as
// dispatchBrowserAction runs it. With no command, a url means verify_xss,
// launch or goto, unless code or fields name another action first.
func browserLoadsURL(args map[string]string) bool {
	switch strings.TrimSpace(args["command"]) {
	case "launch", "goto", "new_tab", "verify_xss", "verify_path_template_xss":
		return true
	case "":
		return strings.TrimSpace(args["nonce"]) != "" ||
			(strings.TrimSpace(args["code"]) == "" && strings.TrimSpace(args["fields"]) == "")
	}
	return false
}

// signInBrowser gives the browser the first account's cookies, so its pages
// open signed in without the caller seeing the session.
func (s *ToolSession) signInBrowser() {
	var start []browser.StartCookie
	for _, target := range s.agent.targets {
		u, err := url.Parse(target)
		if err != nil {
			continue
		}
		hosts := []string{u.Host}
		// A target name also covers its www. form, and the reverse.
		if bare, ok := strings.CutPrefix(u.Host, "www."); ok {
			hosts = append(hosts, bare)
		} else if name := u.Hostname(); strings.Contains(name, ".") && net.ParseIP(name) == nil {
			hosts = append(hosts, "www."+u.Host)
		}
		for _, host := range hosts {
			for _, c := range cookiePairs(s.firstAccount()) {
				start = append(start, browser.StartCookie{Name: c[0], Value: c[1], URL: u.Scheme + "://" + host + "/"})
			}
		}
	}
	browser.SetStartCookies(s.agent.scanCtx.ID, start)
}

// firstAccount returns the first account's session headers.
func (s *ToolSession) firstAccount() map[string]string { return s.firstHeaders }

// secondAccount returns the second account's session headers.
func (s *ToolSession) secondAccount() map[string]string {
	return httpclient.ParseAuthHeaders(s.agent.targetAuthB)
}

// accountHeaders returns the session headers http_request sends for a value of
// accountParam.
func (s *ToolSession) accountHeaders(account string) (map[string]string, error) {
	switch strings.ToLower(strings.TrimSpace(account)) {
	case "":
		return s.firstAccount(), nil
	case "first":
		if h := s.firstAccount(); len(h) > 0 {
			return h, nil
		}
		return nil, errors.New("no first account is set up. The person can set XALGORIX_TARGET_AUTH and restart the server")
	case "none":
		return nil, nil
	case "second":
		if h := s.secondAccount(); len(h) > 0 {
			return h, nil
		}
		return nil, errors.New("no second account is set up. The person can set XALGORIX_TARGET_AUTH_B and restart the server")
	}
	return nil, fmt.Errorf("account %q is not one of first, second, none", account)
}

// cookiePairs returns the name and value of each cookie in a Cookie header.
func cookiePairs(headers map[string]string) [][2]string {
	var out [][2]string
	for k, v := range headers {
		if !strings.EqualFold(k, "Cookie") {
			continue
		}
		for _, part := range strings.Split(v, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && name != "" && value != "" {
				out = append(out, [2]string{name, value})
			}
		}
	}
	return out
}

// signInCookies matches the value of each sign-in cookie where http_request
// and get_cookies show cookies. A site that renews a session gives it a value
// that is not among the stored secrets.
func signInCookies(accounts ...map[string]string) *regexp.Regexp {
	var names []string
	for _, account := range accounts {
		for _, c := range cookiePairs(account) {
			if len(secretParts([]string{c[0] + "=" + c[1]})) > 0 {
				names = append(names, regexp.QuoteMeta(c[0]))
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return regexp.MustCompile(`(?m)^((?:Set-Cookie:|  ) ?(?:` + strings.Join(names, "|") + `) ?= ?)[^;\s]+`)
}

// MaxResultBytes caps one result. Assistants put a whole result into their
// context, and some move a longer one to a file instead.
const MaxResultBytes = 48000

// Present prepares text for the caller: tool names that exist here, secrets
// redacted, length capped. hint says how to get at what was left out.
func (s *ToolSession) Present(text, hint string) string {
	text = s.agent.redactSecrets(sessionWording.Replace(text))
	if s.signInCookies != nil {
		text = s.signInCookies.ReplaceAllString(text, "${1}"+redacted)
	}
	return capText(redactCutSecrets(text, s.agent.secretValues), hint)
}

// finish prepares a result for the caller and names the page destinations
// refused during the call.
func (s *ToolSession) finish(result tools.Result) tools.Result {
	const hint = "Ask for less: a smaller max_bytes, or one element of the page."
	result.Output = s.Present(result.Output, hint)
	result.Error = s.Present(result.Error, hint)
	if refused := s.scope.newlyRefused(); len(refused) > 0 {
		note := s.Present("The browser was kept from these hosts, which are outside this session: "+strings.Join(refused, ", ")+
			". If the page does not work without one, ask the person to restart the server with --allow-host <host>.", "")
		if result.Error != "" {
			result.Error += "\n" + note
		} else {
			result.Output += "\n" + note
		}
	}
	return result
}

func capText(text, hint string) string {
	if len(text) <= MaxResultBytes {
		return text
	}
	const tail = 5000
	return strings.ToValidUTF8(text[:MaxResultBytes-tail], "") +
		fmt.Sprintf("\n\n[%d of %d bytes left out here. %s]\n\n", len(text)-MaxResultBytes, len(text), hint) +
		strings.ToValidUTF8(text[len(text)-tail:], "")
}

func (s *ToolSession) describe(policy scanctx.RequestRatePolicy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Targets (the only hosts the tools may test): %s\n", joinRules(s.scope.targets))
	if len(s.scope.pages) > 0 {
		fmt.Fprintf(&b, "Hosts browser pages may also load from (not targets): %s\n", joinRules(s.scope.pages))
	}
	if s.rules != "" {
		fmt.Fprintf(&b, "Instructions from the person running this: %s\n", s.rules)
	}
	if policy.Enabled() {
		fmt.Fprintf(&b, "Request rate: at most %s per second. Tool calls are spaced to keep to it; opening a page sends more requests at once.\n", formatRatePolicyValue(policy.MaxRPS))
	}

	first := headerNames(s.firstAccount())
	second := headerNames(s.secondAccount())
	b.WriteString("\nSign-in:\n")
	switch {
	case first == "" && second == "":
		b.WriteString("- No account is set up. The tools send anonymous requests unless you pass headers yourself. The person can set XALGORIX_TARGET_AUTH, and XALGORIX_TARGET_AUTH_B for a second account, when starting the server.\n")
	default:
		if first != "" {
			fmt.Fprintf(&b, "- First account: %s. http_request and the probe tools send it for you.\n", first)
		}
		if second != "" {
			fmt.Fprintf(&b, "- Second account: %s. authz_matrix uses it, and http_request sends it with account=second. Use that to find its own objects and to read what it gets.\n", second)
		}
		b.WriteString("- http_request with account=none sends a signed-out request.\n")
		if len(cookiePairs(s.firstAccount())) > 0 {
			b.WriteString("- The browser starts signed in as the first account.\n")
		} else {
			b.WriteString("- The browser is not signed in, because no account has a cookie session it could use. Sign in through the page.\n")
		}
		b.WriteString("- authz_matrix replays one request as every account and signed out, and compares the answers. It is the way to test for one user reaching another's data (IDOR/BOLA).\n")
	}

	if other := s.otherAPIHosts(); other != "" {
		fmt.Fprintf(&b, "\nThe API description also names hosts that are not targets: %s. Requests to them are refused. If a target serves the same paths, use its address. If not, ask the person to restart the server with another --target.\n", other)
	}
	if s.agent.scanContextBriefing != "" {
		b.WriteString("\n" + urlLogin.ReplaceAllString(strings.TrimSpace(s.agent.scanContextBriefing), "://"+redacted+"@") + "\n")
	} else if s.agent.scanContext != "" {
		b.WriteString("\nThe API description given in XALGORIX_SCAN_CONTEXT could not be read. The server's log says why.\n")
	}

	fmt.Fprintf(&b, "\nFindings you report are saved in %s\n", filepath.Join(s.dir, "findings.json"))
	return s.Present(b.String(), "The full list is in the API description the person gave.")
}

// urlLogin matches the login in a URL, which an API
// description can carry.
var urlLogin = regexp.MustCompile(`://[^/\s@]+@`)

// otherAPIHosts lists the addresses the API description names that are not
// targets, or "".
func (s *ToolSession) otherAPIHosts() string {
	const most = 10 // a recording can name dozens
	var out []string
	for _, origin := range s.agent.surfaceOrigins {
		if s.scope.checkRequest(origin) != nil {
			out = append(out, origin)
		}
	}
	if len(out) > most {
		out = append(out[:most], fmt.Sprintf("and %d more", len(out)-most))
	}
	return strings.Join(out, ", ")
}

func headerNames(headers map[string]string) string {
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
