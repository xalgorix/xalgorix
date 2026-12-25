package agent

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// hostScope is the closed list of hosts a ToolSession may reach. A scan's
// target boundary (target_scope.go) is a set of refusals tuned not to cost the
// engine's own agent coverage; a session's tools are driven by an assistant
// outside the engine, so here everything not listed is refused.
//
// It is applied to the URL a tool is called with (ToolSession.checkCall), and
// where requests leave: to every redirect hop of http_request
// (Agent.checkHTTPHop), to everything the probe and verify tools send
// (Agent.sendRaw), and to every destination a browser page asks for
// (tools.DestinationGuard).
type hostScope struct {
	targets []hostRule // hosts the tools may test
	pages   []hostRule // more hosts browser pages may load from, never tested
	local   bool       // a target is this machine

	mu       sync.Mutex
	refused  []string // page destinations refused in this session
	reported int      // how many of them newlyRefused has returned
}

// hostRule is one allowed host.
type hostRule struct {
	host       string // as normalizeHost returns it
	port       string // "" allows every port
	subdomains bool   // the host and every name below it
}

func (r hostRule) String() string {
	out := r.host
	if strings.Contains(out, ":") {
		out = "[" + out + "]"
	}
	if r.subdomains {
		out = "*." + out
	}
	if r.port != "" {
		out += ":" + r.port
	}
	return out
}

// matches reports whether the rule allows host (as normalizeHost returns it)
// on port. A name also allows its www. form, and the reverse.
func (r hostRule) matches(host, port string) bool {
	if r.port != "" && r.port != port {
		return false
	}
	if host == r.host {
		return true
	}
	if net.ParseIP(r.host) != nil || net.ParseIP(host) != nil {
		return false
	}
	if r.subdomains {
		return strings.HasSuffix(host, "."+r.host)
	}
	return sameSiteHost(host, r.host)
}

// normalizeHost returns host in the one form rules are compared in: lower
// case, no trailing dot, ASCII (punycode) for a name and canonical text for an
// IP address. Anything that is neither is an error, so an unusual spelling of
// an address ("0x7f.1") is never compared loosely.
func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", errors.New("no host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	name := strings.ToLower(host)
	if !asciiHostName.MatchString(name) {
		// Not plain ASCII: convert it as net/http and browsers do.
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || !asciiHostName.MatchString(ascii) {
			return "", fmt.Errorf("%q is not a host name", host)
		}
		name = ascii
	}
	return name, nil
}

// asciiHostName matches a lower-case ASCII host name. Underscores are not
// valid in one but do occur in internal names.
var asciiHostName = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$`)

// parseTargetRule reads a --target value: a URL or host, with an optional
// port. It also returns the URL the tools use for it.
func parseTargetRule(raw string) (hostRule, string, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "*") {
		return hostRule{}, "", fmt.Errorf("target %q: name each host with its own --target", raw)
	}
	if _, _, err := net.ParseCIDR(raw); err == nil {
		return hostRule{}, "", fmt.Errorf("target %q is a network range: name each host with its own --target", raw)
	}
	u, err := parseHTTPURL(raw)
	if err != nil {
		return hostRule{}, "", fmt.Errorf("target %q: %w", raw, err)
	}
	if u.User != nil {
		return hostRule{}, "", errors.New("a target URL must not carry a user name or password: put the session in XALGORIX_TARGET_AUTH")
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return hostRule{}, "", fmt.Errorf("target %q: %w", raw, err)
	}
	return hostRule{host: host, port: u.Port()}, u.String(), nil
}

// parsePageHostRule reads an --allow-host value: a host or *.domain, with an
// optional port. A URL is accepted for its host.
func parsePageHostRule(raw string) (hostRule, error) {
	raw = strings.TrimSpace(raw)
	name, wildcard := strings.CutPrefix(raw, "*.")
	if strings.Contains(name, "*") {
		return hostRule{}, fmt.Errorf("allowed host %q: a * may only stand first, as in *.example.com", raw)
	}
	u, err := parseHTTPURL(name)
	if err != nil {
		return hostRule{}, fmt.Errorf("allowed host %q: %w", raw, err)
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return hostRule{}, fmt.Errorf("allowed host %q: %w", raw, err)
	}
	if wildcard {
		// *.com, *.co.uk or a shared hosting domain would allow strangers'
		// sites.
		if _, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil || net.ParseIP(host) != nil {
			return hostRule{}, fmt.Errorf("allowed host %q covers unrelated sites: name the exact host", raw)
		}
	}
	return hostRule{host: host, port: u.Port(), subdomains: wildcard}, nil
}

// parseHTTPURL parses raw the way the HTTP tools do: anything without an
// http:// or https:// prefix gets https://. The scope check and the request
// must read a URL alike, or one could be checked and another sent.
func parseHTTPURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("no URL")
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		switch scheme := leadingScheme(raw); strings.ToLower(scheme) {
		case "":
		case "http", "https":
			return nil, fmt.Errorf("write %s:// in lower case", strings.ToLower(scheme))
		default:
			return nil, fmt.Errorf("scheme %q is not http or https", scheme)
		}
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	if u.Hostname() == "" {
		return nil, errors.New("no host")
	}
	return u, nil
}

var schemePrefix = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://`)

// leadingScheme returns the scheme raw starts with, or "". An address further
// on, as in /go?to=https://example.com, is part of the request.
func leadingScheme(raw string) string {
	if m := schemePrefix.FindStringSubmatch(raw); m != nil {
		return m[1]
	}
	return ""
}

var methodPrefix = regexp.MustCompile(`^[A-Z]{3,8}\s+`)

// endpointAddress returns the address in an endpoint as a finding names it,
// without the method that may stand before it ("GET /orders").
func endpointAddress(endpoint string) string {
	return methodPrefix.ReplaceAllString(strings.TrimSpace(endpoint), "")
}

// endpointPath returns the path of an endpoint, without a / at its end.
func endpointPath(endpoint string) string {
	address := endpointAddress(endpoint)
	if !strings.HasPrefix(address, "/") {
		if u, err := parseHTTPURL(address); err == nil && (leadingScheme(address) != "" || strings.Contains(u.Host, ".") || u.Port() != "") {
			return "/" + strings.Trim(u.Path, "/")
		}
	}
	address, _, _ = strings.Cut(address, "#")
	address, _, _ = strings.Cut(address, "?")
	if path, err := url.PathUnescape(address); err == nil {
		address = path
	}
	return "/" + strings.Trim(address, "/")
}

// requestPort returns the port an http or https URL is requested on.
func requestPort(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "http":
		return "80"
	default:
		return "443"
	}
}

// checkRequest reports why a tool may not send a request to rawURL, or nil
// when its host is a target.
func (s *hostScope) checkRequest(rawURL string) error {
	u, err := parseHTTPURL(rawURL)
	if err != nil {
		return err
	}
	port := requestPort(u)
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return err
	}
	if allowed(s.targets, host, port) {
		return nil
	}
	if allowed(s.pages, host, port) {
		return fmt.Errorf("%s is allowed only for pages the browser loads, not as a target. %s", host, s.describe())
	}
	return fmt.Errorf("%s is outside this session. %s", net.JoinHostPort(host, port), s.describe())
}

// checkDestination is the tools.DestinationGuard of a session's browser:
// targets, plus the hosts pages may load from.
func (s *hostScope) checkDestination(address string) error {
	name, port, err := net.SplitHostPort(address)
	if err == nil {
		var host string
		if host, err = normalizeHost(name); err == nil &&
			(allowed(s.targets, host, port) || allowed(s.pages, host, port)) {
			return nil
		}
	}
	s.noteRefused(address)
	return egressproxy.ErrOutOfScope
}

func allowed(rules []hostRule, host, port string) bool {
	for _, r := range rules {
		if r.matches(host, port) {
			return true
		}
	}
	return false
}

// describe names the targets and who can change them.
func (s *hostScope) describe() string {
	return "Targets: " + joinRules(s.targets) +
		". Only the person who started this server can change them, by restarting it with other options."
}

func joinRules(rules []hostRule) string {
	names := make([]string, 0, len(rules))
	for _, r := range rules {
		names = append(names, r.String())
	}
	return strings.Join(names, ", ")
}

// maxRefusedNoted bounds how many refused page destinations a session
// remembers.
const maxRefusedNoted = 50

func (s *hostScope) noteRefused(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.refused) < maxRefusedNoted && !slices.Contains(s.refused, address) {
		s.refused = append(s.refused, address)
	}
}

// newlyRefused returns the page destinations refused for the first time since
// the last call. A page asks for the same hosts on every load; naming each one
// once is enough.
func (s *hostScope) newlyRefused() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	pages, _ := splitBackground(s.refused[s.reported:])
	s.reported = len(s.refused)
	return pages
}

// allRefused returns every page destination refused in this session, with the
// ones Chromium also contacts by itself apart.
func (s *hostScope) allRefused() (pages, background []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return splitBackground(s.refused)
}

// backgroundHosts are hosts Chromium contacts on its own, whatever the page.
var backgroundHosts = map[string]bool{
	"accounts.google.com":                     true,
	"www.google.com":                          true,
	"clients2.google.com":                     true,
	"clients2.googleusercontent.com":          true,
	"android.clients.google.com":              true,
	"mtalk.google.com":                        true,
	"update.googleapis.com":                   true,
	"redirector.gvt1.com":                     true,
	"edgedl.me.gvt1.com":                      true,
	"content-autofill.googleapis.com":         true,
	"optimizationguide-pa.googleapis.com":     true,
	"safebrowsingohttpgateway.googleapis.com": true,
	"passwordsleakcheck-pa.googleapis.com":    true,
	"chromewebstore.googleapis.com":           true,
}

func splitBackground(refused []string) (pages, background []string) {
	for _, address := range refused {
		if host, _, err := net.SplitHostPort(address); err == nil && backgroundHosts[host] {
			background = append(background, address)
		} else {
			pages = append(pages, address)
		}
	}
	return pages, background
}
