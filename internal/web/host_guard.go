package web

import (
	"net"
	"net/http"
	"strings"
)

// DNS rebinding defense for listeners that answer without authentication.
//
// With no dashboard credentials configured, the server binds to loopback and
// "only this machine can connect" is its only access control. A web page the
// operator visits can get around that with DNS rebinding: the page's hostname
// first resolves to the attacker's server, then re-resolves to 127.0.0.1, and
// from then on the browser treats http://attacker-host:<port>/ as the page's
// own origin. Origin, Referer and Sec-Fetch-Site all look same-origin, so the
// CSRF check and the WebSocket origin check pass, and the page can read every
// response (settings export, scan data, the event stream).
//
// The one thing the attacker cannot choose is the Host header: the browser
// always sends the attacker's hostname. Answering only requests addressed to
// a loopback name or an IP address closes the attack for every route,
// including /ws, before authentication or CSRF run.

// hostGuardRejectMessage is the body sent for a refused Host header. It tells
// an operator who reached the dashboard through a custom hostname how to keep
// using it.
const hostGuardRejectMessage = "Forbidden: without a login, this server only answers requests " +
	"addressed to localhost or an IP address. To use another hostname, add it to " +
	"XALGORIX_ALLOWED_HOSTS (for the dashboard, setting a dashboard password also works).\n"

// hostHeaderAllowed reports whether a request's Host header is safe to serve
// on an unauthenticated listener:
//
//   - exactly "localhost" (names under ".localhost" are not accepted: some
//     resolvers send them to DNS, where a hostile network could answer);
//   - any IP address literal (a rebinding page always uses a hostname, so a
//     literal address means the browser really targeted that address);
//   - an exact match for one of the operator's extra hostnames (which are
//     only as trustworthy as the DNS that resolves them).
//
// The port is ignored so SSH tunnels and port forwards keep working. An empty
// Host (HTTP/1.0 without one) is allowed: browsers always send Host, so such
// a request cannot come from a rebinding page.
func hostHeaderAllowed(hostHeader string, extra []string) bool {
	host := normalizeHostName(hostHeader)
	if host == "" {
		return strings.TrimSpace(hostHeader) == ""
	}
	if host == "localhost" {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, name := range extra {
		if n := normalizeHostName(name); n != "" && n == host {
			return true
		}
	}
	return false
}

// normalizeHostName strips the port, IPv6 brackets, one trailing dot and
// surrounding whitespace from a Host header or configured hostname, and
// lowercases the result.
func normalizeHostName(raw string) string {
	host := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

// hostGuardMiddleware refuses requests whose Host header fails
// hostHeaderAllowed while active() reports true. active is evaluated per
// request so a password configured at runtime turns the guard off without a
// restart (authenticated deployments behind reverse proxies use arbitrary
// hostnames, and a rebinding page has no session there anyway).
func hostGuardMiddleware(active func() bool, extra []string) func(http.Handler) http.Handler {
	allowed := append([]string(nil), extra...)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if active() && !hostHeaderAllowed(r.Host, allowed) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(hostGuardRejectMessage))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
