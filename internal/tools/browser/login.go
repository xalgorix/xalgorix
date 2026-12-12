package browser

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// Credential login: when the operator supplies a login URL + username/password
// instead of a pre-captured session, the engine drives the embedded browser to
// log in at scan start, captures the resulting session cookie, and folds it
// into the session-auth spec (role A, or role B for IDOR/BOLA). This lets an
// operator who has credentials — but not a copied cookie or a logged-in HAR —
// still exercise the post-login attack surface.
//
// The login runs through the SAME scope guard http_request and browser_action
// use (bindDialGuard below), so the login navigation, its redirects and every
// subresource are held to the engagement scope and cannot reach the operator's
// own machine or internal network.

// LoginInput describes one operator-supplied credential login.
type LoginInput struct {
	LoginURL string
	Username string
	Password string
	// Optional CSS selectors. When empty, a small set of conventional
	// candidates is tried (see the *Candidates vars below), which covers the
	// common username/password/submit shapes. Supply them for pages the
	// heuristics miss (custom components, multi-step flows).
	UsernameSelector string
	PasswordSelector string
	SubmitSelector   string
	// ClearCookiesFirst wipes the browser profile's cookies before navigating,
	// so a login does not inherit a previous identity's session. Used for the
	// second account (role B) so its capture is clean.
	ClearCookiesFirst bool
}

func (in LoginInput) valid() bool {
	return strings.TrimSpace(in.LoginURL) != "" &&
		in.Username != "" && in.Password != ""
}

var usernameSelectorCandidates = []string{
	`input[autocomplete="username"]`,
	`input[type="email"]`,
	`input[name="username"]`,
	`input[name="email"]`,
	`input[name="user"]`,
	`input[name="login"]`,
	`input[id="username"]`,
	`input[id="email"]`,
	`input[id="user"]`,
	`input[type="text"]`,
}

var passwordSelectorCandidates = []string{
	`input[type="password"]`,
	`input[autocomplete="current-password"]`,
	`input[name="password"]`,
	`input[id="password"]`,
}

// LoginAndCaptureCookies drives the scan's embedded browser to in.LoginURL,
// fills the username and password, submits the form, and returns a
// "Cookie: name=value; …" header line for the session the login established —
// the exact format an operator would otherwise paste into target_auth, so the
// rest of the pipeline treats a credential login and a pasted cookie
// identically.
//
// It returns ("", nil) when the login produced no cookies (the caller then
// continues unauthenticated for that role rather than failing the scan), and a
// non-nil error only when the browser could not be driven (launch failure,
// fields not found). It never returns the password; callers must register it
// for redaction before calling.
func LoginAndCaptureCookies(ctxID string, guard tools.DialGuard, in LoginInput) (string, error) {
	if !in.valid() {
		return "", fmt.Errorf("credential login requires login_url, username and password")
	}
	in.LoginURL = strings.TrimSpace(in.LoginURL)

	var cookieLine string
	_, err := withBrowserTransportRecovery(ctxID, func() (tools.Result, error) {
		// Apply the scan's local-network guard to this scan's browser store
		// before it launches, exactly as browserActionForRegistry does.
		bindDialGuard(ctxID, guard)

		if _, e := launchBrowser(ctxID, in.LoginURL, ""); e != nil {
			return tools.Result{}, fmt.Errorf("launch login browser: %w", e)
		}
		s := getBrowserStoreByID(ctxID)
		if s.page == nil {
			return tools.Result{}, fmt.Errorf("browser not launched")
		}

		if in.ClearCookiesFirst {
			_ = proto.NetworkClearBrowserCookies{}.Call(s.page)
			if _, e := navigateTo(ctxID, in.LoginURL); e != nil {
				return tools.Result{}, fmt.Errorf("re-open login page: %w", e)
			}
		}

		if _, e := fillFirstField(ctxID, in.UsernameSelector, usernameSelectorCandidates, in.Username); e != nil {
			return tools.Result{}, fmt.Errorf("username field: %w", e)
		}
		if _, e := fillFirstField(ctxID, in.PasswordSelector, passwordSelectorCandidates, in.Password); e != nil {
			return tools.Result{}, fmt.Errorf("password field: %w", e)
		}
		if _, e := submitForm(ctxID, in.SubmitSelector); e != nil {
			return tools.Result{}, fmt.Errorf("submit login: %w", e)
		}

		cookieLine = buildCookieHeader(s.page)
		return tools.Result{}, nil
	})
	if err != nil {
		return "", err
	}
	return cookieLine, nil
}

// fillFirstField types text into the first matching field. An explicit selector
// is tried alone; otherwise each candidate is probed with a short timeout so a
// page missing one shape falls through to the next quickly. Returns the
// selector used.
func fillFirstField(ctxID, explicit string, candidates []string, text string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		if typeShort(ctxID, explicit, text) {
			return explicit, nil
		}
		return "", fmt.Errorf("selector %q not found or not fillable", explicit)
	}
	for _, sel := range candidates {
		if typeShort(ctxID, sel, text) {
			return sel, nil
		}
	}
	return "", fmt.Errorf("no matching field (tried %d conventional selectors — supply an explicit selector)", len(candidates))
}

// typeShort fills a field with a short per-attempt timeout, using the
// non-panicking rod element API so a missing candidate is a clean miss rather
// than a crash. Returns false when the element is absent or cannot be filled.
func typeShort(ctxID, selector, text string) bool {
	s := getBrowserStoreByID(ctxID)
	if s.page == nil {
		return false
	}
	el, err := s.page.Timeout(2 * time.Second).Element(parseSelector(selector))
	if err != nil || el == nil {
		return false
	}
	if err := el.ScrollIntoView(); err != nil {
		return false
	}
	if err := el.SelectAllText(); err != nil {
		// A pristine field may have nothing to select — not fatal.
		_ = err
	}
	return el.Input(text) == nil
}

// buildCookieHeader reads the current page's cookies (via CDP, so HttpOnly
// session cookies are included) and renders them as a single
// "Cookie: n1=v1; n2=v2" header line. Returns "" when there are no cookies.
func buildCookieHeader(page *rod.Page) string {
	cookies, err := page.Cookies([]string{})
	if err != nil || len(cookies) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(cookies))
	pairs := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		pairs = append(pairs, c.Name+"="+c.Value)
	}
	if len(pairs) == 0 {
		return ""
	}
	return "Cookie: " + strings.Join(pairs, "; ")
}
