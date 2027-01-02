package web

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"golang.org/x/net/idna"
)

// notifyHTTPTimeout bounds every outbound notification request so a slow or
// unresponsive endpoint never pins a goroutine.
const notifyHTTPTimeout = 30 * time.Second

var (
	errWebhookURL = errors.New("discord_webhook must be an absolute http(s) URL")
	// errWebhookDestination is returned for a per-scan webhook that points at
	// this machine, the dashboard listener, or a link-local / cloud-metadata
	// address. Scan targets get the same self-scan protection (scopeguard);
	// notifications must not become a way around it.
	errWebhookDestination = errors.New("discord_webhook must not point at this machine, the dashboard listener, or a link-local/metadata address")
	// errWebhookUnresolved refuses a webhook name that does not resolve on
	// this machine when the egress proxy runs on this machine: that proxy is
	// only handed checked addresses (see webhookProxyTransport).
	errWebhookUnresolved = errors.New("discord_webhook host does not resolve on this machine, and the egress proxy on this machine is only given checked addresses")

	// cloudMetadataIPs are instance-metadata / host-agent addresses that sit
	// outside the link-local range, so the range checks below miss them.
	cloudMetadataIPs = []net.IP{
		net.ParseIP("fd00:ec2::254"),
		net.ParseIP("fd20:ce::254"),
		net.ParseIP("100.100.100.200"),
		net.ParseIP("168.63.129.16"),
	}

	// numericHostRe matches host names made only of decimal or 0x-hex
	// numbers ("2130706433", "0x7f.1", "127.1", "0"). net.ParseIP rejects
	// them, but some resolvers and proxies read them as IPv4 addresses.
	numericHostRe = regexp.MustCompile(`(?i)^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+)){0,3}$`)
)

// webhookIPBlocked reports address classes no notification webhook has a
// legitimate reason to reach, independent of the scope-guard configuration:
// unspecified, link-local (which includes the 169.254.169.254 metadata
// service), multicast, IPv4-compatible IPv6 (::a.b.c.d, which some stacks
// route to the embedded IPv4 address), and the known metadata addresses
// outside link-local.
func webhookIPBlocked(ip net.IP) bool {
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip.To4() == nil && len(ip) == net.IPv6len && !ip.IsLoopback() && bytes.Equal(ip[:12], make([]byte, 12)) {
		return true
	}
	return slices.ContainsFunc(cloudMetadataIPs, ip.Equal)
}

// isOperatorWebhook reports whether webhook is the operator-configured global
// endpoint (XALGORIX_DISCORD_WEBHOOK / settings). Only the operator can set
// that value, so it is trusted as-is; every other webhook arrives with a scan
// or schedule request and is guarded.
func (s *Server) isOperatorWebhook(webhook string) bool {
	global := strings.TrimSpace(s.discordWebhook)
	return global != "" && strings.TrimSpace(webhook) == global
}

// validateScanWebhook checks a per-scan or per-schedule webhook URL supplied
// by an API caller before it is stored. Empty means "use the global default".
// RFC1918 hosts stay allowed (a LAN relay is legitimate and scan targets may
// be private too); this machine's own addresses follow the same
// AllowLocalTargets opt-in as scan targets, and the dashboard listener is
// never reachable. notificationClient enforces the same rules again when the
// notification is sent: against the address actually connected to, or, through
// an egress proxy, against the addresses the name resolves to then (see
// webhookProxyTransport). That covers DNS answers that change after this check,
// except where a proxy on another machine looks the name up again itself.
func (s *Server) validateScanWebhook(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || s.isOperatorWebhook(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errWebhookURL
	}
	host, _, err := webhookHost(u.Hostname())
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		if webhookIPBlocked(ip) {
			return errWebhookDestination
		}
	} else if addrs, err := scopeguard.LookupHost(host); err == nil {
		// A name that resolves to a link-local/metadata address is refused
		// up front too: when an egress proxy applies, the dial guard below
		// never sees the destination address (webhookProxyTransport checks
		// the name's addresses again when the notification is sent).
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && webhookIPBlocked(ip) {
				return errWebhookDestination
			}
		}
	}
	if s.isBlockedTarget(raw) {
		return errWebhookDestination
	}
	return nil
}

// webhookDialGuard is a net.Dialer Control hook: it runs after DNS resolution,
// against the exact IP being connected to, so a hostname that re-resolves to
// a blocked address between validation and delivery is still refused.
func (s *Server) webhookDialGuard(_, address string, _ syscall.RawConn) error {
	return s.checkWebhookAddress(address)
}

// checkWebhookAddress refuses a caller-supplied webhook connection to address,
// an "ip:port".
func (s *Server) checkWebhookAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errWebhookDestination
	}
	ip := net.ParseIP(host)
	if ip == nil || webhookIPBlocked(ip) || s.isBlockedTarget(address) {
		return errWebhookDestination
	}
	return nil
}

// webhookProxyOnThisMachine reports whether the egress proxy at u runs on this
// machine. A variable so tests can treat a loopback test proxy as a remote one.
var webhookProxyOnThisMachine = egressproxy.ProxyURLOnThisMachine

// notificationClient returns the HTTP client used to deliver a Discord
// notification to webhook. The operator's global webhook keeps a plain client.
// Any other (caller-supplied) webhook gets a client that checks every
// connection with webhookDialGuard and does not follow redirects, so neither
// a redirect nor a re-resolving hostname can steer the POST somewhere the
// request-time validation would have refused. When an egress proxy from the
// environment applies, the proxy resolves and connects to the destination, so
// webhookProxyTransport checks the destination when the notification is sent
// instead.
//
// Whether a webhook is the operator's is decided at send time: if the global
// webhook changes mid-scan, a scan still holding the old value is treated as
// caller-supplied from then on.
func (s *Server) notificationClient(webhook string) *http.Client {
	if s.isOperatorWebhook(webhook) {
		return &http.Client{Timeout: notifyHTTPTimeout}
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr := base.Clone()
	tr.DisableKeepAlives = true
	var proxyURL *url.URL
	if u, err := url.Parse(webhook); err == nil && tr.Proxy != nil {
		if p, perr := tr.Proxy(&http.Request{URL: u}); perr == nil && p != nil {
			proxyURL = p
		}
	}
	client := &http.Client{
		Timeout: notifyHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if proxyURL == nil {
		d := &net.Dialer{Timeout: notifyHTTPTimeout, KeepAlive: 30 * time.Second, Control: s.webhookDialGuard}
		tr.DialContext = d.DialContext
		client.Transport = tr
		return client
	}
	// Keep the proxy chosen for the webhook URL: a request sent to a checked
	// address must not be re-matched against NO_PROXY by that address.
	tr.Proxy = http.ProxyURL(proxyURL)
	client.Transport = &webhookProxyTransport{s: s, base: tr, proxy: proxyURL}
	return client
}

// webhookProxyTransport sends a caller-supplied webhook through an egress
// proxy. The proxy resolves and connects to the destination itself, so the
// destination is checked here when the notification is sent, the way the
// guarded local proxy checks one (see proxy.StartGuardedLocal):
//
//   - A proxy on this machine could resolve a name to this machine, so it is
//     only handed a checked address. The name is resolved here, every address
//     it resolves to is checked, and the request is sent to one of them; a
//     name that does not resolve here is refused. TLS and the Host header
//     keep the name.
//   - Any other proxy is sent the name once every address the name resolves
//     to here passes the check. Where that proxy resolves the name, it
//     reaches its own network, not this machine, and a name only it can
//     resolve still works, as it did when the webhook was accepted. This
//     check is best effort: the proxy looks the name up again itself, so an
//     answer that changes between the two lookups is not seen here.
//
// A non-ASCII name is checked, and sent, in its IDNA ASCII form.
//
// Where the proxy runs is decided per request, on the goroutine that sends
// the notification, since it may take a lookup of the proxy's own name.
type webhookProxyTransport struct {
	s     *Server
	base  *http.Transport
	proxy *url.URL
}

// webhookHost returns the host of a webhook URL (hostname as url.URL.Hostname
// gives it) in the form it is checked and connected to, and ascii, the
// hostname converted to its IDNA ASCII form when it was not ASCII ("" when it
// already was). A non-ASCII name is converted with the lookup mapping net/http
// applies, since a resolver only answers for that form; one trailing dot is
// then removed. Conversion can produce any of the forms refused here: full-width
// digits and the ideographic full stop map to ASCII ones.
//
// A trailing dot ("169.254.169.254.") still names the same host, and a zone
// ("fe80::1%eth0") or a non-canonical numeric form ("0x7f.1", "2130706433")
// can reach a blocked address without parsing as an IP. When an egress proxy
// on another machine resolves the name, no check here sees the address it
// connects to, so those forms are refused outright.
func webhookHost(hostname string) (host, ascii string, err error) {
	host = hostname
	if !isASCIIHost(host) {
		if ascii, err = idna.Lookup.ToASCII(host); err != nil {
			return "", "", errWebhookURL
		}
		host = ascii
	}
	host = strings.TrimSuffix(host, ".")
	// Only one trailing dot names the same host. An empty label anywhere
	// ("169.254.169.254..") is no real host, and a proxy that strips extra
	// dots before reading an address would see a form no check here saw.
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", "", errWebhookURL
	}
	if strings.Contains(host, "%") || (net.ParseIP(host) == nil && numericHostRe.MatchString(host)) {
		return "", "", errWebhookDestination
	}
	return host, ascii, nil
}

// isASCIIHost reports whether host has only ASCII characters.
func isASCIIHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (t *webhookProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// A RoundTripper closes the request body even when it sends nothing.
	body := req.Body
	refuse := func(err error) (*http.Response, error) {
		if body != nil {
			_ = body.Close()
		}
		return nil, err
	}
	host, ascii, err := webhookHost(req.URL.Hostname())
	if err != nil {
		return refuse(err)
	}
	if ascii != "" {
		// Send exactly the name that was checked: net/http converts the URL's
		// host for a CONNECT with the lookup mapping, but the Host field,
		// which also becomes a plain-HTTP request line through a proxy,
		// without it, so "MÜNCHEN" and "münchen" would reach different names.
		urlHost := ascii
		if p := req.URL.Port(); p != "" {
			urlHost = net.JoinHostPort(ascii, p)
		}
		req = req.Clone(req.Context())
		req.URL.Host = urlHost
		req.Host = urlHost
	}
	port := req.URL.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			port = "443"
		}
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if addrs, err := scopeguard.LookupHost(host); err == nil {
		if len(addrs) == 0 {
			return refuse(errWebhookDestination)
		}
		for _, a := range addrs {
			// An answer with an IPv6 zone is still that address. One that
			// doesn't parse can't be checked, so the name is refused rather
			// than handed to the proxy unchecked.
			a, _, _ = strings.Cut(a, "%")
			ip := net.ParseIP(a)
			if ip == nil {
				return refuse(errWebhookDestination)
			}
			ips = append(ips, ip)
		}
	}
	onThisMachine := webhookProxyOnThisMachine(t.proxy)
	if len(ips) == 0 && onThisMachine {
		return refuse(errWebhookUnresolved)
	}
	var pick net.IP
	for _, ip := range ips {
		if err := t.s.checkWebhookAddress(net.JoinHostPort(ip.String(), port)); err != nil {
			return refuse(err)
		}
		if pick == nil || (pick.To4() == nil && ip.To4() != nil) {
			pick = ip
		}
	}
	if !onThisMachine {
		return t.base.RoundTrip(req)
	}
	tr := t.base.Clone()
	checked := net.JoinHostPort(pick.String(), port)
	pinned := req.Clone(req.Context())
	pinned.URL.Host = checked
	if pinned.Host == "" {
		pinned.Host = req.URL.Host
	}
	// net/http treats exactly these schemes as SOCKS: the connection goes to
	// the request URL's host and the request is written as to the destination.
	proxyScheme := strings.ToLower(t.proxy.Scheme)
	socks := proxyScheme == "socks5" || proxyScheme == "socks5h"
	if !socks && !strings.EqualFold(req.URL.Scheme, "https") {
		// Through an HTTP proxy, net/http writes the Host field, not the URL's
		// host, into a plain-HTTP request line, which would hand the proxy
		// the name. An opaque "//address/path" puts the checked address
		// there and leaves the Host header with the name.
		path := req.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		pinned.URL.Opaque = "//" + checked + path
	}
	if net.ParseIP(host) == nil && strings.EqualFold(req.URL.Scheme, "https") {
		cfg := tr.TLSClientConfig.Clone()
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if proxyScheme == "https" {
			// net/http also uses TLSClientConfig for the TLS connection to an
			// https:// proxy; that one must still be checked against the
			// proxy's own name, not the webhook's.
			proxyCfg := cfg.Clone()
			proxyCfg.ServerName = t.proxy.Hostname()
			proxyCfg.NextProtos = nil
			d := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: notifyHTTPTimeout, KeepAlive: 30 * time.Second},
				Config:    proxyCfg,
			}
			tr.DialTLSContext = d.DialContext
		}
		cfg.ServerName = host
		tr.TLSClientConfig = cfg
	}
	return tr.RoundTrip(pinned)
}

// The finding notification body is authored once in Discord Markdown
// (**bold**, `code`, ```fenced```) and reused for Telegram. Telegram's HTML
// parse_mode doesn't understand Markdown, so these convert the Discord markers
// to Telegram HTML tags. Fenced blocks are matched before inline code so a
// ``` block isn't chopped up by the single-backtick rule.
var (
	tgFencedCodeRe = regexp.MustCompile("(?s)```[a-zA-Z0-9_-]*\\n?(.*?)```")
	tgInlineCodeRe = regexp.MustCompile("`([^`\n]+?)`")
	tgBoldRe       = regexp.MustCompile(`\*\*([^*]+?)\*\*`)
)

func (s *Server) discordWebhookForScan(webhook string) string {
	if webhook = strings.TrimSpace(webhook); webhook != "" {
		return webhook
	}
	return s.discordWebhook
}

// sendDiscord sends a rich embed message to the configured Discord webhook.
func (s *Server) sendDiscord(color int, title, description string) {
	s.sendDiscordTo(s.discordWebhook, color, title, description)
}

func (s *Server) sendDiscordTo(webhook string, color int, title, description string) {
	s.sendDiscordWithFileTo(webhook, color, title, description, "")
}

// sendDiscordWithFile sends to the global endpoint for legacy callers.
func (s *Server) sendDiscordWithFile(color int, title, description, filePath string) {
	s.sendDiscordWithFileTo(s.discordWebhook, color, title, description, filePath)
}

// sendDiscordWithFileTo captures an immutable per-scan endpoint before the
// asynchronous send. Concurrent scans can never overwrite each other's URL.
func (s *Server) sendDiscordWithFileTo(webhook string, color int, title, description, filePath string) {
	if webhook == "" {
		return
	}

	// If no file, send simple embed
	if filePath == "" {
		s.sendSimpleEmbedTo(webhook, color, title, description)
		return
	}

	// Check if file exists
	fileData, err := os.ReadFile(filePath)
	if err != nil {
		log.Printf("Failed to read PDF for Discord: %v", err)
		// Send embed without file
		s.sendSimpleEmbedTo(webhook, color, title, description+" (PDF generation failed)")
		return
	}

	// Create multipart form data
	var b bytes.Buffer
	writer := multipart.NewWriter(&b)

	// Add payload JSON
	embedPayload := map[string]any{
		"username":   "Xalgorix",
		"avatar_url": "https://raw.githubusercontent.com/xalgord/xalgord/main/assets/logo.png",
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": description,
				"color":       color,
				"timestamp":   time.Now().Format(time.RFC3339),
				"footer": map[string]string{
					"text": "Xalgorix — Autonomous AI Pentesting Engine",
				},
			},
		},
	}
	embedJSON, err := json.Marshal(embedPayload)
	if err != nil {
		log.Printf("Error: failed to marshal Discord embed payload: %v", err)
		return
	}
	if err := writer.WriteField("payload_json", string(embedJSON)); err != nil {
		log.Printf("Error: failed to write Discord payload field: %v", err)
		return
	}

	// Add file
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		log.Printf("Error: failed to create form file for Discord: %v", err)
		return
	}
	if _, err := part.Write(fileData); err != nil {
		log.Printf("Error: failed to write file data for Discord: %v", err)
		return
	}
	_ = writer.Close()

	// Capture content type before goroutine to avoid fragile writer capture
	contentType := writer.FormDataContentType()
	client := s.notificationClient(webhook)

	// Send request
	go func() {
		resp, err := client.Post(webhook, contentType, &b)
		if err != nil {
			log.Printf("Discord webhook file upload error: %v", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 204 {
			respBody, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				log.Printf("Warning: failed to read Discord error response: %v", readErr)
			}
			log.Printf("Discord webhook error: %d %s", resp.StatusCode, string(respBody))
		}
	}()
}

func (s *Server) sendSimpleEmbedTo(webhook string, color int, title, description string) {
	if webhook == "" {
		return
	}
	payload := map[string]any{
		"username":   "Xalgorix",
		"avatar_url": "https://raw.githubusercontent.com/xalgord/xalgord/main/assets/logo.png",
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": description,
				"color":       color,
				"timestamp":   time.Now().Format(time.RFC3339),
				"footer": map[string]string{
					"text": "Xalgorix — Autonomous AI Pentesting Engine",
				},
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return
	}

	client := s.notificationClient(webhook)
	go func() {
		// The destination is the configured notification endpoint; for a
		// caller-supplied webhook, notificationClient refuses this machine,
		// the dashboard listener, link-local/metadata addresses and redirects.
		resp, err := client.Post(webhook, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("Discord webhook error: %v", err)
			return
		}
		resp.Body.Close()
	}()
}

// isBlockedTarget delegates to scopeguard.IsLocalOrListener, the
// authoritative classifier for Local_Or_Listener_Host shared by the
// web fetcher and the agent-side gate. Verdict for every target is
// identical to the pre-relocation in-package implementation; the
// shared package preserves the single-DNS-lookup-per-call contract
// (Requirement 3.8 / design.md → "DNS Lookup Semantics").
func (s *Server) isBlockedTarget(target string) bool {
	return scopeguard.IsLocalOrListener(s.localGuard(nil), target)
}

// localGuard is what tells the scopeguard checks which addresses are this
// machine's or the dashboard's own.
func (s *Server) localGuard(allowLoopbackPorts []int) scopeguard.Config {
	return scopeguard.Config{
		BindAddr:           s.cfg.BindAddr,
		Port:               s.port,
		AllowLoopbackPorts: allowLoopbackPorts,
		AllowLocalTargets:  s.cfg.AllowLocalTargets,
	}
}

// severityMeetsThreshold returns true if the vuln severity is at or above the minimum
// threshold. Empty threshold means "send everything".
// Severity hierarchy: info < low < medium < high < critical
func severityMeetsThreshold(severity, minSeverity string) bool {
	if minSeverity == "" {
		return true // no threshold = send all
	}
	order := map[string]int{
		"info":     0,
		"low":      1,
		"medium":   2,
		"high":     3,
		"critical": 4,
	}
	vulnLevel, ok1 := order[strings.ToLower(severity)]
	minLevel, ok2 := order[strings.ToLower(minSeverity)]
	if !ok1 || !ok2 {
		return true // unknown severity = send it
	}
	return vulnLevel >= minLevel
}

// telegramAPIBase is the fixed Telegram Bot API host. Pinned (not
// operator-configurable) so an attacker-influenced base URL cannot
// create an SSRF surface — the destination is always api.telegram.org
// over HTTPS, matching the security model described in issue #157.
// Declared as a var (not const) solely so tests can point it at a
// local httptest.Server stub; production code never reassigns it.
var telegramAPIBase = "https://api.telegram.org"

// telegramConfigured reports whether Telegram notifications are
// enabled (a bot token AND a chat ID are both set). Used by the
// status/scan endpoints to surface a telegram_configured boolean
// without exposing the token itself.
func (s *Server) telegramConfigured() bool {
	return s.telegramBotToken != "" && s.telegramChatID != ""
}

// telegramFormat builds an HTML-formatted message body from a
// (title, description) pair, mirroring the (color, title, description)
// shape Discord consumes. Telegram has no embed/color concept, so the
// color is ignored; we emit a bold title followed by the description.
// HTML parse_mode is used (rather than MarkdownV2) to avoid
// Markdown-escaping pitfalls noted in issue #157.
func telegramFormat(title, description string) string {
	title = strings.TrimSpace(title)
	description = strings.TrimSpace(description)
	if title == "" {
		return description
	}
	if description == "" {
		return "<b>" + htmlEscape(title) + "</b>"
	}
	return "<b>" + htmlEscape(title) + "</b>\n" + discordMarkdownToTelegramHTML(description)
}

// discordMarkdownToTelegramHTML converts the Discord-flavored Markdown used in
// notification bodies (**bold**, `inline code`, ```fenced blocks```) into the
// subset of HTML Telegram's HTML parse_mode supports (<b>, <code>, <pre>).
// Text is HTML-escaped FIRST so finding content can't inject markup; the
// Markdown markers (*, `) are not HTML-special, so escaping never disturbs
// them. Without this, Telegram renders the raw "**", "`" characters literally.
func discordMarkdownToTelegramHTML(s string) string {
	s = htmlEscape(s)
	// Fenced code first (so its contents aren't mangled by the inline rule).
	s = tgFencedCodeRe.ReplaceAllString(s, "<pre>$1</pre>")
	s = tgInlineCodeRe.ReplaceAllString(s, "<code>$1</code>")
	s = tgBoldRe.ReplaceAllString(s, "<b>$1</b>")
	return s
}

// htmlEscape escapes the four characters Telegram's HTML parse_mode
// treats specially (& < >), so operator/finding text cannot break out
// of the message body or inject markup.
func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// sendTelegram sends a text notification to the configured Telegram
// chat. It is the Telegram counterpart of sendDiscord. Fire-and-forget
// in a goroutine with a 30s timeout, identical to sendSimpleEmbed; a
// slow or blocked Telegram endpoint never stalls a scan. The color
// argument is accepted for signature symmetry with sendDiscord but is
// ignored (Telegram has no color concept).
//
// Early-returns when Telegram is not configured (no bot token or no
// chat ID) so an unconfigured instance makes zero outbound requests.
func (s *Server) sendTelegram(color int, title, description string) {
	s.sendTelegramWithFile(color, title, description, "")
}

// sendTelegramWithFile sends a text notification with an optional file
// attachment (the PDF report) to the configured Telegram chat. It is the
// Telegram counterpart of sendDiscordWithFile. When filePath is empty it
// sends a plain sendMessage; otherwise it sends a sendDocument
// (multipart/form-data) with the file attached and a caption.
//
// Telegram returns HTTP 200 with {"ok": false, ...} on logical errors
// (bad chat ID, bot not in channel, etc.), so in addition to non-2xx
// status codes we log when the response body indicates ok:false.
func (s *Server) sendTelegramWithFile(color int, title, description, filePath string) {
	if !s.telegramConfigured() {
		return
	}

	text := telegramFormat(title, description)

	if filePath == "" {
		// Plain text message via sendMessage.
		payload := url.Values{
			"chat_id":                  {s.telegramChatID},
			"text":                     {text},
			"parse_mode":               {"HTML"},
			"disable_web_page_preview": {"true"},
		}
		endpoint := telegramAPIBase + "/bot" + s.telegramBotToken + "/sendMessage"

		go func() {
			defer safe.Recover("telegram.sendMessage", "")
			client := &http.Client{Timeout: 30 * time.Second}
			resp, err := client.PostForm(endpoint, payload)
			if err != nil {
				log.Printf("Telegram sendMessage error: %v", err)
				return
			}
			defer resp.Body.Close()
			s.logTelegramResponse(resp)
		}()
		return
	}

	// Message + file via sendDocument (multipart/form-data).
	fileData, err := os.ReadFile(filePath)
	if err != nil {
		log.Printf("Failed to read file for Telegram: %v", err)
		// Fall back to a plain text message noting the attachment failed.
		s.sendTelegram(color, title, description+" (report delivery failed)")
		return
	}

	var b bytes.Buffer
	writer := multipart.NewWriter(&b)
	if err := writer.WriteField("chat_id", s.telegramChatID); err != nil {
		log.Printf("Error: failed to write Telegram chat_id field: %v", err)
		return
	}
	if err := writer.WriteField("caption", text); err != nil {
		log.Printf("Error: failed to write Telegram caption field: %v", err)
		return
	}
	if err := writer.WriteField("parse_mode", "HTML"); err != nil {
		log.Printf("Error: failed to write Telegram parse_mode field: %v", err)
		return
	}
	part, err := writer.CreateFormFile("document", filepath.Base(filePath))
	if err != nil {
		log.Printf("Error: failed to create form file for Telegram: %v", err)
		return
	}
	if _, err := part.Write(fileData); err != nil {
		log.Printf("Error: failed to write file data for Telegram: %v", err)
		return
	}
	_ = writer.Close()
	contentType := writer.FormDataContentType()

	endpoint := telegramAPIBase + "/bot" + s.telegramBotToken + "/sendDocument"
	go func() {
		defer safe.Recover("telegram.sendDocument", "")
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Post(endpoint, contentType, &b)
		if err != nil {
			log.Printf("Telegram sendDocument error: %v", err)
			return
		}
		defer resp.Body.Close()
		s.logTelegramResponse(resp)
	}()
}

// logTelegramResponse logs non-2xx responses and logical ok:false
// bodies. Telegram returns 200 with {"ok": false, ...} on logical
// errors (e.g. bot lacks permission, chat not found), so a status-code
// check alone misses those. We read a bounded copy of the body and
// inspect the "ok" field; non-2xx is logged regardless.
func (s *Server) logTelegramResponse(resp *http.Response) {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10)) // 4 KiB cap
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("Telegram API error: HTTP %d %s", resp.StatusCode, string(body))
		return
	}
	var parsed struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && !parsed.OK {
		desc := parsed.Description
		if desc == "" {
			desc = string(body)
		}
		log.Printf("Telegram API logical error: ok=false %s", desc)
	}
}
