package browser

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// Chromium opens whatever URL it is given over CDP, including file://,
// view-source:file://, chrome:// and other schemes that read the local machine
// rather than the network. A page on file:// can also read any other local
// file from execute_js. That would let browser_action read files the agent's
// file tools refuse (scanner credentials, keys, other scans' data), so every
// URL the tool is asked to open must be a web URL.
//
// data: stays allowed: a data: document has an opaque origin and Chromium
// refuses its requests for file:// URLs, just as it does for http(s) pages.

// checkNavigationURL reports why rawURL may not be opened by the browser tool,
// or returns nil when it may. An empty URL is allowed: callers skip navigation
// or open about:blank for it.
//
// The scheme is read the way Chromium reads it (the text before the first
// ':'), not with net/url: net/url rejects URLs Chromium opens unchanged, such
// as a stray '%' in a path or fragment, which XSS payload URLs often carry.
func checkNavigationURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	// Chromium strips tabs and newlines anywhere in a URL before choosing a
	// scheme ("fi\tle:" opens as "file:"), so refuse every control character.
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("browser_action refuses %q: control characters are not allowed in a URL", truncate(trimmed, 120))
		}
	}
	scheme, rest, ok := strings.Cut(trimmed, ":")
	if ok && validURLScheme(scheme) {
		switch strings.ToLower(scheme) {
		case "http", "https":
			if urlAuthority(rest) == "" {
				return fmt.Errorf("browser_action refuses %q: an http(s) URL needs a host", truncate(trimmed, 120))
			}
			return nil
		case "about":
			page, _, _ := strings.Cut(rest, "#")
			if strings.EqualFold(page, "blank") {
				return nil
			}
		case "data":
			return nil
		}
	}
	return fmt.Errorf("browser_action only opens http(s) URLs (plus about:blank and data:); refusing %q. Read local files with the file tools, which apply the scan's file policy", truncate(trimmed, 120))
}

// validURLScheme reports whether s is a syntactically valid URL scheme
// (RFC 3986: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )).
func validURLScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// urlAuthority returns the authority of the part of an http(s) URL after
// "scheme:", or "" when it has none. Only the "//authority" form counts; a
// host-less form such as "https:/x" is refused rather than guessed at.
func urlAuthority(rest string) string {
	if !strings.HasPrefix(rest, "//") {
		return ""
	}
	authority := rest[2:]
	if i := strings.IndexAny(authority, "/?#\\"); i >= 0 {
		authority = authority[:i]
	}
	return authority
}

// localSchemes are schemes whose documents come from the local machine or the
// browser itself rather than from a scanned target.
var localSchemes = map[string]bool{
	"file":             true,
	"filesystem":       true,
	"view-source":      true,
	"chrome":           true,
	"chrome-untrusted": true,
	"chrome-search":    true,
	"chrome-extension": true,
	"devtools":         true,
}

// isLocalSchemeURL reports whether a page URL reported by Chromium is a
// local-resource document.
func isLocalSchemeURL(pageURL string) bool {
	scheme, _, ok := strings.Cut(strings.TrimSpace(pageURL), ":")
	if !ok {
		return false
	}
	return localSchemes[strings.ToLower(scheme)]
}

// leaveLocalPage moves p back to about:blank and returns an error when it is
// showing a local-resource document. checkNavigationURL already refuses such
// URLs; this keeps the guarantee for anything read back from the tool's tabs
// if Chromium ever lands on one some other way.
func leaveLocalPage(p *rod.Page) error {
	if p == nil {
		return nil
	}
	for _, pageURL := range committedPageURLs(p) {
		if isLocalSchemeURL(pageURL) {
			_ = p.Timeout(5 * time.Second).Navigate("about:blank")
			return fmt.Errorf("browser_action refused to show a local document (%s); only web pages may be opened", truncate(pageURL, 120))
		}
	}
	return nil
}

// committedPageURLs returns the page URL as reported by the target and by the
// browser's navigation history. The target info can briefly be empty or stale
// right after a cross-process navigation; the history entry comes from the
// browser process and does not need the page's JavaScript to run.
func committedPageURLs(p *rod.Page) []string {
	var urls []string
	if info, err := p.Info(); err == nil && info != nil {
		urls = append(urls, info.URL)
	}
	if h, err := (proto.PageGetNavigationHistory{}).Call(p.Timeout(5 * time.Second)); err == nil && h != nil &&
		h.CurrentIndex >= 0 && h.CurrentIndex < len(h.Entries) && h.Entries[h.CurrentIndex] != nil {
		urls = append(urls, h.Entries[h.CurrentIndex].URL)
	}
	return urls
}

// readsPageContent lists browser_action commands that return content from the
// current tab; they re-check the tab before reading.
var readsPageContent = map[string]bool{
	"snapshot":               true,
	"screenshot":             true,
	"get_html":               true,
	"execute_js":             true,
	"extract_links":          true,
	"discover_client_routes": true,
	"iframe":                 true,
	"wait":                   true,
}
