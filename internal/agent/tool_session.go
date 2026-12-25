package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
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
	scope   *hostScope
	dir     string
	tools   map[string]tools.ToolSnapshot
	names   []string
	running chan struct{} // holds one token while a tool runs
	rate    time.Duration
	info    string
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
	"search_skills":          false,
	"read_skill":             false,
	"report_vulnerability":   false,
}

// sessionHiddenParams are parameters a session does not offer: a proxy chosen
// by the caller would be a connection to a host outside the scope.
var sessionHiddenParams = map[string]bool{"proxy": true}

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
	// No model means no second opinion on a finding. Without a verifier a
	// finding counts as verified only on engine-recorded or concrete proof.
	reporting.Register(a.registry)
	a.prepareScanEnvironment()
	a.secretValues = append(a.secretValues, secretParts(a.secretValues)...)
	policy := EffectiveRequestRatePolicy(cfg, opts.Instruction)
	sc.SetRequestRatePolicy(policy)

	s := &ToolSession{
		agent:   a,
		scope:   scope,
		dir:     dir,
		tools:   map[string]tools.ToolSnapshot{},
		running: make(chan struct{}, 1),
		rate:    policy.Delay(),
	}
	for _, t := range a.registry.VisibleToolSnapshots() {
		if _, ok := sessionTools[t.Name]; !ok {
			continue
		}
		params := make([]tools.Parameter, 0, len(t.Parameters))
		for _, p := range t.Parameters {
			if !sessionHiddenParams[p.Name] {
				params = append(params, p)
			}
		}
		t.Parameters = params
		s.tools[t.Name] = t
		s.names = append(s.names, t.Name)
	}
	s.info = s.describe(opts.Instruction, policy)
	return s, nil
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

// secretParts returns the parts of stored header values that can turn up on
// their own in a response: the token of "Bearer <token>" and the value of each
// cookie.
func secretParts(values []string) []string {
	const shortest = 8 // shorter parts would redact ordinary text
	var out []string
	for _, v := range values {
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ' ' }) {
			if name, value, ok := strings.Cut(part, "="); ok && name != "" && len(value) >= shortest {
				part = value
			}
			if len(part) >= shortest && part != v {
				out = append(out, part)
			}
		}
	}
	return out
}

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
	info := s.info
	if refused := s.scope.allRefused(); len(refused) > 0 {
		info += "\nHosts the browser was kept from so far: " + strings.Join(refused, ", ") + "\n"
	}
	return info
}

// Targets returns the session's targets as the scope lists them.
func (s *ToolSession) Targets() string { return joinRules(s.scope.targets) }

// Findings returns the findings reported in this session.
func (s *ToolSession) Findings() []reporting.Vulnerability {
	return reporting.GetVulnerabilitiesForContext(s.agent.scanCtx.ID)
}

// Close stops the browser and ends the session. A session without findings
// leaves no folder behind.
func (s *ToolSession) Close() {
	keep := len(s.Findings()) > 0
	id := s.agent.scanCtx.ID
	browser.CleanupContext(id)
	s.agent.scanCtx.Close()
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
func (s *ToolSession) Call(ctx context.Context, name string, args map[string]string) tools.Result {
	if refusal := s.checkCall(name, args); refusal != "" {
		return tools.Result{Error: refusal}
	}

	select {
	case s.running <- struct{}{}:
	case <-ctx.Done():
		return tools.Result{Error: "canceled before the tool started"}
	}
	if s.rate > 0 && sessionTools[name] {
		select {
		case <-time.After(s.rate):
		case <-ctx.Done():
			<-s.running
			return tools.Result{Error: "canceled before the tool started"}
		}
	}

	done := make(chan tools.Result, 1)
	go func() {
		// Held until the tool really ends, so a canceled or timed-out call
		// never overlaps the next one.
		defer func() { <-s.running }()
		done <- s.execute(name, args)
	}()

	limit := s.agent.hardTimeoutFor(name)
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case result := <-done:
		return s.finish(result)
	case <-ctx.Done():
		return tools.Result{Error: "canceled"}
	case <-timer.C:
		if name == "browser_action" || name == "page_agent" || name == "discover_client_routes" {
			// Closing the browser ends whatever the tool is waiting for.
			go browser.CleanupContext(s.agent.scanCtx.ID)
		}
		return tools.Result{Error: fmt.Sprintf("%s did not finish within %s", name, limit)}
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
		if err := s.checkURLArgument(name, raw); err != nil {
			return err.Error()
		}
	}
	if name == "report_vulnerability" {
		for _, key := range []string{"target", "endpoint"} {
			raw := strings.TrimSpace(args[key])
			if raw == "" || (key == "endpoint" && !strings.Contains(raw, "://")) {
				continue
			}
			if err := s.scope.checkRequest(raw); err != nil {
				return fmt.Sprintf("%s: %v", key, err)
			}
		}
	}
	if reason, blocked := s.agent.firstToolBlockReason(name, args); blocked {
		return reason
	}
	return ""
}

func (s *ToolSession) checkURLArgument(tool, raw string) error {
	switch tool {
	case "browser_action":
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

func (s *ToolSession) execute(name string, args map[string]string) (result tools.Result) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[session] tool %s panicked: %v\n%s", name, r, debug.Stack())
			result = tools.Result{Error: name + " failed unexpectedly"}
		}
	}()
	copied := make(map[string]string, len(args)+1)
	for k, v := range args {
		copied[k] = v
	}
	if name == "report_vulnerability" && strings.TrimSpace(copied["target"]) == "" {
		copied["target"] = s.agent.primaryTargetURL()
	}
	signedIn := ""
	if name == "browser_action" {
		signedIn = s.signInBrowser(copied)
	}
	result, err := s.agent.registry.Execute(name, copied)
	var missing *tools.MissingParamsError
	switch {
	case errors.As(err, &missing):
		result.Error = fmt.Sprintf("%s needs: %s", name, strings.Join(missing.Missing, ", "))
	case err != nil && result.Error == "":
		result.Error = err.Error()
	}
	if signedIn != "" && result.Error == "" {
		result.Output += "\n" + signedIn
	}
	return result
}

// signInBrowser puts the first account's cookies into a browser about to be
// launched, so its pages open signed in without the caller seeing the session.
// It turns the pending launch into a goto of the same URL. It returns a note
// for the caller, or "" when it did nothing.
func (s *ToolSession) signInBrowser(args map[string]string) string {
	command := strings.TrimSpace(args["command"])
	target := strings.TrimSpace(args["url"])
	if target == "" || (command != "launch" && command != "") ||
		strings.TrimSpace(args["code"]+args["fields"]+args["nonce"]) != "" ||
		browser.GetCurrentPageForCtx(s.agent.scanCtx.ID) != nil {
		return ""
	}
	cookies := cookiePairs(s.firstAccount())
	if len(cookies) == 0 {
		return ""
	}
	run := func(a map[string]string) error {
		res, err := s.agent.registry.Execute("browser_action", a)
		if err == nil && res.Error != "" {
			err = errors.New(res.Error)
		}
		return err
	}
	if err := run(map[string]string{"command": "launch"}); err != nil {
		return "" // the caller's own launch reports the failure
	}
	args["command"] = "goto"
	set, failed := 0, 0
	for _, rule := range s.scope.targets {
		for _, c := range cookies {
			if err := run(map[string]string{"command": "set_cookie", "name": c[0], "text": c[1], "domain": rule.host}); err != nil {
				failed++
				continue
			}
			set++
		}
	}
	if set == 0 {
		return "Note: the first account's cookies could not be set in the browser. Sign in through the page instead."
	}
	if failed > 0 {
		return "Note: some of the first account's cookies could not be set in the browser. If the page is not signed in, sign in through it."
	}
	return "The browser carries the first account's cookies."
}

// firstAccount returns the first account's session headers.
func (s *ToolSession) firstAccount() map[string]string {
	if h := httpclient.ParseAuthHeaders(s.agent.targetAuth); len(h) > 0 {
		return h
	}
	return s.agent.sessionAuthHeaders()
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

// maxSessionResultBytes caps one result. Assistants put a whole result into
// their context, and several refuse much larger ones.
const maxSessionResultBytes = 60000

// finish prepares a result for the caller: secrets redacted, page
// destinations refused during the call named, length capped.
func (s *ToolSession) finish(result tools.Result) tools.Result {
	result.Output = capSessionText(s.agent.redactSecrets(result.Output))
	result.Error = capSessionText(s.agent.redactSecrets(result.Error))
	if refused := s.scope.newlyRefused(); len(refused) > 0 {
		note := "The browser was kept from these hosts, which are outside this session: " + strings.Join(refused, ", ") +
			". Some can be the browser's own background requests. If the page does not work without one, ask the person to restart the server with --allow-host <host>."
		if result.Error != "" {
			result.Error += "\n" + note
		} else {
			result.Output += "\n" + note
		}
	}
	return result
}

func capSessionText(text string) string {
	if len(text) <= maxSessionResultBytes {
		return text
	}
	const tail = 5000
	return strings.ToValidUTF8(text[:maxSessionResultBytes-tail], "") +
		fmt.Sprintf("\n\n[%d of %d bytes left out here. Ask for less: a smaller max_bytes, or one element of the page.]\n\n",
			len(text)-maxSessionResultBytes, len(text)) +
		strings.ToValidUTF8(text[len(text)-tail:], "")
}

func (s *ToolSession) describe(instruction string, policy scanctx.RequestRatePolicy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Targets (the only hosts the tools may test): %s\n", joinRules(s.scope.targets))
	if len(s.scope.pages) > 0 {
		fmt.Fprintf(&b, "Hosts browser pages may also load from (not targets): %s\n", joinRules(s.scope.pages))
	}
	if text := strings.TrimSpace(instruction); text != "" {
		fmt.Fprintf(&b, "Instructions from the person running this: %s\n", text)
	}
	if policy.Enabled() {
		fmt.Fprintf(&b, "Request rate: at most %s per second. The request tools keep to it.\n", formatRatePolicyValue(policy.MaxRPS))
	}

	first := headerNames(s.firstAccount())
	second := headerNames(httpclient.ParseAuthHeaders(s.agent.targetAuthB))
	b.WriteString("\nSign-in:\n")
	switch {
	case first == "" && second == "":
		b.WriteString("- No account is set up. The tools send anonymous requests unless you pass headers yourself. The person can set XALGORIX_TARGET_AUTH, and XALGORIX_TARGET_AUTH_B for a second account, when starting the server.\n")
	default:
		if first != "" {
			fmt.Fprintf(&b, "- First account: %s. http_request and the probe tools send it for you; pass that header with an empty value to http_request to send the request signed out.\n", first)
		}
		if second != "" {
			fmt.Fprintf(&b, "- Second account: %s. authz_matrix uses it.\n", second)
		}
		if len(cookiePairs(s.firstAccount())) == 0 && first != "" {
			b.WriteString("- The browser is not signed in, because the session is not a cookie. Sign in through the page.\n")
		}
		b.WriteString("- authz_matrix replays one request as every account and signed out, and compares the answers. It is the way to test for one user reaching another's data (IDOR/BOLA).\n")
	}

	if s.agent.scanContextBriefing != "" {
		b.WriteString("\n" + strings.TrimSpace(s.agent.redactSecrets(s.agent.scanContextBriefing)) + "\n")
	} else if s.agent.scanContext != "" {
		b.WriteString("\nThe API description given in XALGORIX_SCAN_CONTEXT could not be read. The server's log says why.\n")
	}

	fmt.Fprintf(&b, "\nFindings you report are saved in %s\n", filepath.Join(s.dir, "findings.json"))
	return capSessionText(b.String())
}

func headerNames(headers map[string]string) string {
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
