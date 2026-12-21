// Package proxy provides Caido proxy integration tools.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/ratelimit"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// globalLimiter is initialized once from config when the package is loaded.
// It is replaced by initLimiter() so tests can override it cleanly.
var globalLimiter *ratelimit.Limiter

func init() {
	initLimiter()
}

func initLimiter() {
	cfg := config.Get()
	rps := cfg.RateLimitRPS
	burst := cfg.RateLimitBurst
	if rps <= 0 {
		rps = 10
	}
	if burst <= 0 {
		burst = 20
	}
	globalLimiter = ratelimit.New(rps, burst)
}

// Register adds proxy tools to the registry.
func Register(r *tools.Registry) {
	r.Register(&tools.Tool{
		Name:        "send_request",
		Description: fmt.Sprintf("Send an HTTP request using the configured outbound proxy when enabled. Proxy-required mode never falls back to a direct request. A response over 10,000 bytes shows only its first 10,000 bytes; the full body (up to %d MiB, after which reading stops) is saved to a file in the scan's tmp/ directory (path in the output); use terminal_execute to inspect it.", defaultMaxResponseBodyBytes>>20),
		Parameters: []tools.Parameter{
			{Name: "method", Description: "HTTP method (GET, POST, PUT, DELETE, etc.)", Required: true},
			{Name: "url", Description: "Target URL", Required: true},
			{Name: "headers", Description: "Request headers as JSON object", Required: false},
			{Name: "body", Description: "Request body", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			return sendRequestGuarded(r.RequestGuard(), r.DialGuard(), terminal.CommandWorkDirForContext(r.GetScanContextID()), args)
		},
	})

	r.Register(&tools.Tool{
		Name:        "list_requests",
		Description: "List HTTP requests captured by a running Caido proxy (for example, a browser first launched with proxy=caido), newest first. Requires CAIDO_API_TOKEN. send_request traffic appears here only when the outbound proxy is the Caido listener.",
		Parameters: []tools.Parameter{
			{Name: "count", Description: "Number of requests to list (default: 20, max: 100)", Required: false},
			{Name: "filter", Description: fmt.Sprintf("Case-insensitive URL substring; searches the newest %d captured requests", caidoFilterScanLimit), Required: false},
		},
		Execute: listRequests,
	})
}

// httpClient returns the configured client. Proxy-required mode never falls
// back to a direct connection when initialization failed. dialGuard, when
// non-nil, checks every connection of the direct client (see
// tools.GuardDials); the proxy pool's shared client is left as it is, since
// the proxy resolves and connects to the destination.
func httpClient(dialGuard tools.DialGuard) (*http.Client, error) {
	cfg := config.Get()
	if cfg.ProxyRequired && !proxy.Required() {
		return nil, fmt.Errorf("proxy-required mode is not initialized")
	}
	// A settings edit cannot disable the live required route before restart.
	if proxy.Required() {
		return proxy.GetClient()
	}
	if viaProxyPool(cfg) {
		return proxy.GetClient()
	}
	// Direct. This includes UseProxy set while the proxy manager is off (no
	// proxy configured, or the setting was changed without a restart): the
	// manager would hand back its own unguarded direct client.
	client := proxy.NewDirectClient(cfg.TLSSkipVerify)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		if dialGuard != nil {
			return nil, fmt.Errorf("direct client transport cannot be guarded")
		}
		return client, nil
	}
	// NewDirectClient's transport is private to this call.
	if err := tools.GuardDials(tr, dialGuard); err != nil {
		return nil, err
	}
	return client, nil
}

// viaProxyPool reports whether send_request routes through the proxy pool.
func viaProxyPool(cfg *config.Config) bool {
	return proxy.Required() || (cfg.UseProxy && proxy.Enabled())
}

func parseHeaders(headersJSON string) (map[string]string, error) {
	if strings.TrimSpace(headersJSON) == "" {
		return nil, nil
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(headersJSON), &headers); err != nil {
		// Some models emit the headers arg as XML elements rather than a JSON
		// object under native tool calling; recover that dialect before erroring.
		if rec, ok := httpclient.RecoverXMLHeaders(headersJSON); ok {
			return rec, nil
		}
		return nil, fmt.Errorf("invalid headers JSON: %w", err)
	}
	return headers, nil
}

func clampRequestCount(raw string) int {
	count := 20
	if strings.TrimSpace(raw) != "" {
		if _, err := fmt.Sscanf(raw, "%d", &count); err != nil {
			count = 20
		}
	}
	if count < 1 {
		return 1
	}
	if count > 100 {
		return 100
	}
	return count
}

// sendRequest runs send_request without guards and without a work directory,
// so it never saves a file: a large body is returned inline.
func sendRequest(args map[string]string) (tools.Result, error) {
	return sendRequestGuarded(nil, nil, "", args)
}

// saveResponseBody writes body to tmp/ under workDir, the work directory of
// the scan's terminal commands (tmp/ is their TMPDIR), and returns the path.
// The file is named after its content. Each distinct body gets its own file,
// so a later request to the same URL (with another session, method or
// payload) never replaces a body the agent still means to read, and fetching
// the same bytes again reuses the file. The body is written to a temporary
// file and renamed into place, so the named file is always complete. All of
// it goes through an os.Root on workDir, so a tmp/ that a command replaced
// with a symlink out of the work directory is refused, not followed.
func saveResponseBody(workDir string, body []byte) (string, error) {
	const scratch = "tmp"
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(scratch, 0o700); err != nil {
		return "", fmt.Errorf("%s/ in the work directory must be a directory inside it (a symlink out of it is not followed): %w", scratch, err)
	}
	sum := sha256.Sum256(body)
	name := filepath.Join(scratch, "send_request_"+hex.EncodeToString(sum[:16])+".txt")
	part := filepath.Join(scratch, ".send_request_"+rand.Text()+".part")
	f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := f.Write(body)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = root.Remove(part)
		return "", err
	}
	if err := root.Rename(part, name); err != nil {
		_ = root.Remove(part)
		return "", err
	}
	return filepath.Join(workDir, name), nil
}

// shellQuote quotes s as one POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// defaultMaxResponseBodyBytes bounds how much of one response send_request
// reads. A target can send an endless body, or a small compressed one that
// inflates without limit (the transport decompresses gzip), and within the
// client's timeout either could fill memory. A body cut here is still saved,
// and the output says it was cut.
const defaultMaxResponseBodyBytes = 32 << 20

// maxResponseBodyBytes is the limit in use, a variable so tests can lower it.
var maxResponseBodyBytes = defaultMaxResponseBodyBytes

// readResponseBody reads at most limit bytes of r. truncated reports that r
// had more than limit bytes.
func readResponseBody(r io.Reader, limit int) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if len(body) > limit {
		return body[:limit], true, err
	}
	return body, false, err
}

// sendRequestGuarded runs one send_request call. guard, when non-nil, is
// applied to every redirect hop before it is followed; dialGuard, when
// non-nil, to every direct connection. The body of a response larger than
// the inline preview is saved under workDir (see saveResponseBody), up to
// maxResponseBodyBytes.
func sendRequestGuarded(guard tools.RequestGuard, dialGuard tools.DialGuard, workDir string, args map[string]string) (tools.Result, error) {
	targetURL := args["url"]
	method := strings.ToUpper(args["method"])

	// Rate-limit before sending — blocks until a token is available for
	// this domain. No-op when XALGORIX_RATE_RPS=0.
	globalLimiter.Wait(targetURL)

	var bodyReader io.Reader
	if body := args["body"]; body != "" {
		bodyReader = strings.NewReader(body)
	}

	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return tools.Result{}, fmt.Errorf("invalid request: %w", err)
	}

	if headersJSON := args["headers"]; headersJSON != "" {
		headers, err := parseHeaders(headersJSON)
		if err != nil {
			return tools.Result{}, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}

	shared, err := httpClient(dialGuard)
	if err != nil {
		return tools.Result{}, err
	}
	// The proxy pool's client is shared; guard a per-request copy. Only a
	// client on the default (follow) redirect policy needs the hop check.
	client := *shared
	refusedHop := func() string { return "" }
	if client.CheckRedirect == nil {
		refusedHop = tools.GuardRedirects(&client, guard)
	}
	resp, err := client.Do(req)
	if err != nil {
		return tools.Result{}, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, truncated, err := readResponseBody(resp.Body, maxResponseBodyBytes)
	if err != nil {
		return tools.Result{}, fmt.Errorf("failed to read response body: %w", err)
	}

	var b strings.Builder
	if note := refusedHop(); note != "" {
		b.WriteString(note + "\n\n")
	}
	viaProxy := viaProxyPool(config.Get())
	if viaProxy {
		b.WriteString("[via proxy pool]\n")
	} else {
		b.WriteString("[direct request]\n")
	}
	b.WriteString(fmt.Sprintf("HTTP/%s %s\n", resp.Proto, resp.Status))
	for k, vs := range resp.Header {
		for _, v := range vs {
			b.WriteString(fmt.Sprintf("%s: %s\n", k, v))
		}
	}
	b.WriteString("\n")

	// For large responses, save the full body to a file so the agent can
	// grep/search it with terminal_execute instead of losing data.
	const previewLimit = 10000
	var savedPath string
	var saveErr error
	if len(respBody) > previewLimit {
		savedPath, saveErr = saveResponseBody(workDir, respBody)
	}

	if savedPath != "" {
		b.Write(respBody[:previewLimit])
		if truncated {
			b.WriteString(fmt.Sprintf("\n\n... [RESPONSE TOO LARGE: cut at %d bytes; the target sent more, and send_request reads no further]\n", len(respBody)))
			b.WriteString(fmt.Sprintf("💾 First %d bytes saved to: %s\n", len(respBody), savedPath))
		} else {
			b.WriteString(fmt.Sprintf("\n\n... [RESPONSE TOO LARGE: %d bytes total]\n", len(respBody)))
			b.WriteString(fmt.Sprintf("💾 Full response saved to: %s\n", savedPath))
		}
		b.WriteString("Use terminal_execute to search it: grep -oE 'pattern' " + shellQuote(savedPath) + "\n")
	} else {
		// Said before the body: the agent's output cap keeps the start.
		switch {
		case saveErr != nil && truncated:
			b.WriteString(fmt.Sprintf("[body cut at %d bytes: the target sent more, and send_request reads no further. It could not be saved to a file (%v); it follows inline, so there is no file to grep]\n", len(respBody), saveErr))
		case saveErr != nil:
			b.WriteString(fmt.Sprintf("[the %d-byte body could not be saved to a file (%v); it follows inline, so there is no file to grep]\n", len(respBody), saveErr))
		case truncated:
			b.WriteString(fmt.Sprintf("[body cut at %d bytes: the target sent more, and send_request reads no further]\n", len(respBody)))
		}
		b.Write(respBody)
	}

	meta := map[string]any{
		"status_code": resp.StatusCode,
		"url":         targetURL,
		"via_proxy":   viaProxy,
	}
	if savedPath != "" {
		meta["saved_to"] = savedPath
		if !truncated {
			meta["full_size"] = len(respBody)
		}
	}
	if truncated {
		meta["truncated"] = true
		meta["read_size"] = len(respBody)
	}
	if saveErr != nil {
		meta["save_error"] = saveErr.Error()
	}

	return tools.Result{
		Output:   b.String(),
		Metadata: meta,
	}, nil
}

// caidoRequestsQuery lists captured requests, newest first. Caido's Request
// type has no url field: the URL is rebuilt from isTls, host, port, path and
// query (see caidoRequest.url). The query was checked against Caido's
// published GraphQL schema, versions 0.1.0 to 0.60.0.
const caidoRequestsQuery = `query ListRequests($first: Int!, $after: String) {
  requests(first: $first, after: $after, order: {by: CREATED_AT, ordering: DESC}) {
    edges { node { id method host port path query isTls response { statusCode } } }
    pageInfo { hasNextPage endCursor }
  }
}`

const (
	// caidoPageSize is the page size used while filtering.
	caidoPageSize = 100
	// caidoFilterScanLimit bounds how many of the newest captured requests a
	// filtered listing reads.
	caidoFilterScanLimit = 1000
	// caidoListTimeout bounds one list_requests call across all its pages.
	caidoListTimeout = 30 * time.Second
)

type caidoRequest struct {
	ID       string          `json:"id"`
	Method   string          `json:"method"`
	Host     string          `json:"host"`
	Port     json.RawMessage `json:"port"`
	Path     string          `json:"path"`
	Query    string          `json:"query"`
	IsTLS    bool            `json:"isTls"`
	Response *struct {
		StatusCode int `json:"statusCode"`
	} `json:"response"`
}

// url rebuilds the request URL, leaving out the scheme's default port.
func (r caidoRequest) url() string {
	scheme, defaultPort := "http", "80"
	if r.IsTLS {
		scheme, defaultPort = "https", "443"
	}
	host := r.Host
	if ip, _, _ := strings.Cut(host, "%"); strings.Contains(host, ":") && net.ParseIP(ip) != nil {
		host = "[" + host + "]"
	}
	if port := strings.Trim(string(r.Port), `"`); port != "" && port != "null" && port != defaultPort {
		host += ":" + port
	}
	u := scheme + "://" + host + r.Path
	if q := strings.TrimPrefix(r.Query, "?"); q != "" {
		u += "?" + q
	}
	return u
}

type caidoRequestsPage struct {
	Data *struct {
		Requests struct {
			Edges []struct {
				Node caidoRequest `json:"node"`
			} `json:"edges"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				EndCursor   string `json:"endCursor"`
			} `json:"pageInfo"`
		} `json:"requests"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func listRequests(args map[string]string) (tools.Result, error) {
	cfg := config.Get()
	if cfg.CaidoAPIToken == "" {
		return tools.Result{Output: "Caido API token not configured. Set CAIDO_API_TOKEN in ~/.xalgorix.env"}, nil
	}

	count := clampRequestCount(args["count"])
	shownFilter := strings.TrimSpace(args["filter"])
	filter := strings.ToLower(shownFilter)
	pageSize, maxPages := count, 1
	if filter != "" {
		pageSize, maxPages = caidoPageSize, caidoFilterScanLimit/caidoPageSize
	}

	ctx, cancel := context.WithTimeout(context.Background(), caidoListTimeout)
	defer cancel()
	gqlURL := fmt.Sprintf("http://127.0.0.1:%d/graphql", caidoPort())
	client := &http.Client{Timeout: 10 * time.Second}
	var matches []caidoRequest
	var notes []string
	scanned := 0
	after := ""
	for page := 0; page < maxPages && len(matches) < count; page++ {
		res, warning, failure := fetchCaidoRequests(ctx, client, gqlURL, cfg.CaidoAPIToken, pageSize, after)
		if failure != nil {
			if page == 0 {
				return *failure, nil
			}
			notes = append(notes, "Stopped early: "+failure.Error+failure.Output)
			break
		}
		if warning != "" && !slices.Contains(notes, warning) {
			notes = append(notes, warning)
		}
		reqs := res.Data.Requests
		for _, edge := range reqs.Edges {
			scanned++
			if filter == "" || strings.Contains(strings.ToLower(edge.Node.url()), filter) {
				matches = append(matches, edge.Node)
				if len(matches) == count {
					break
				}
			}
		}
		next := reqs.PageInfo.EndCursor
		if len(reqs.Edges) == 0 || !reqs.PageInfo.HasNextPage || next == "" || next == after {
			break
		}
		after = next
	}

	var b strings.Builder
	switch {
	case filter == "":
		fmt.Fprintf(&b, "%d captured request(s), newest first:\n", len(matches))
	case len(matches) == 0:
		fmt.Fprintf(&b, "No captured request URL contains %q (searched the newest %d).\n", shownFilter, scanned)
	default:
		fmt.Fprintf(&b, "%d captured request(s) whose URL contains %q, newest first (searched the newest %d):\n", len(matches), shownFilter, scanned)
	}
	for _, r := range matches {
		status := "no response"
		if r.Response != nil {
			status = strconv.Itoa(r.Response.StatusCode)
		}
		fmt.Fprintf(&b, "[%s] %s %s -> %s\n", printable(r.ID), printable(r.Method), printable(r.url()), status)
	}
	for _, n := range notes {
		b.WriteString(n + "\n")
	}
	return tools.Result{
		Output:   b.String(),
		Metadata: map[string]any{"count": len(matches), "scanned": scanned},
	}, nil
}

// fetchCaidoRequests reads one page of captured requests. It returns either
// the page, with any GraphQL errors that came with it as warning, or the
// result to hand the agent instead.
func fetchCaidoRequests(ctx context.Context, client *http.Client, gqlURL, token string, first int, after string) (*caidoRequestsPage, string, *tools.Result) {
	vars := map[string]any{"first": first}
	if after != "" {
		vars["after"] = after
	}
	body, err := json.Marshal(map[string]any{"query": caidoRequestsQuery, "variables": vars})
	if err != nil {
		return nil, "", &tools.Result{Error: fmt.Sprintf("Failed to marshal GraphQL query: %v", err)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gqlURL, bytes.NewReader(body))
	if err != nil {
		return nil, "", &tools.Result{Error: fmt.Sprintf("Failed to create GraphQL request: %v", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", &tools.Result{Output: fmt.Sprintf("Failed to query Caido GraphQL API at %s: %v\nMake sure Caido is running and accessible.", gqlURL, err)}
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", &tools.Result{Error: fmt.Sprintf("Failed to read Caido response: %v", err)}
	}

	var page caidoRequestsPage
	if err := json.Unmarshal(respBody, &page); err != nil {
		return nil, "", &tools.Result{Output: fmt.Sprintf("Caido GraphQL API at %s returned HTTP %d with an unexpected body: %s", gqlURL, resp.StatusCode, truncateForAgent(respBody))}
	}
	var gqlErrors string
	if len(page.Errors) > 0 {
		msgs := make([]string, 0, len(page.Errors))
		for _, e := range page.Errors {
			msgs = append(msgs, e.Message)
		}
		gqlErrors = fmt.Sprintf("Caido GraphQL API error (HTTP %d): %s", resp.StatusCode, printable(strings.Join(msgs, "; ")))
	}
	if page.Data == nil {
		if gqlErrors == "" {
			gqlErrors = fmt.Sprintf("Caido GraphQL API at %s returned HTTP %d without data: %s", gqlURL, resp.StatusCode, truncateForAgent(respBody))
		}
		return nil, "", &tools.Result{Output: gqlErrors}
	}
	return &page, gqlErrors, nil
}

func truncateForAgent(b []byte) string {
	const limit = 500
	if len(b) > limit {
		return printable(strings.ToValidUTF8(string(b[:limit]), "")) + "..."
	}
	return printable(string(b))
}

// printable escapes control and line-separator characters in text taken
// from captured traffic, so a crafted path cannot add lines to the listing.
func printable(s string) string {
	special := func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) }
	if strings.IndexFunc(s, special) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case special(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// caidoPort returns the configured or auto-detected Caido port.
func caidoPort() int {
	if p := config.Get().CaidoPort; p > 0 {
		return p
	}
	return 8080
}
