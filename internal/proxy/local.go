package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// LocalURL returns an unauthenticated HTTP proxy which forwards through the
// configured upstream. Chromium and common CLI tools cannot all consume
// authenticated upstream proxy URLs directly, so this bridge keeps credentials
// out of their command lines. It never connects directly to a requested
// destination when the upstream is unavailable. It binds to the egress
// namespace's gateway address when network isolation is active (so isolated
// scan commands can reach it) and to loopback otherwise.
func LocalURL() (string, error) {
	m := defaultManager.Load()
	if m == nil || !m.required || !m.enabled || m.pool == nil || m.pool.Len() < 1 {
		return "", fmt.Errorf("local proxy requires an initialized, required upstream")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", fmt.Errorf("local proxy manager is closed")
	}
	m.localOnce.Do(func() {
		// Bind the bridge to the egress namespace's gateway address when network
		// isolation is available, so scan commands inside that namespace can
		// reach the proxy — their only route out. Without isolation, stay on
		// loopback for host-process clients (e.g. the browser); scan commands
		// then get no network at all, or are refused, rather than a direct,
		// leaking route (see terminal.IsolateCommand).
		listenAddr := "127.0.0.1:0"
		egressActive := false
		if gw, egErr := ensureEgress(); egErr == nil {
			listenAddr = net.JoinHostPort(gw, "0")
			egressActive = true
		} else {
			log.Printf("[egress] Scan commands cannot be kept behind the required proxy on this machine, so they get no network or are refused (see XALGORIX_PROXY_ALLOW_DIRECT_COMMANDS): %v", egErr)
		}
		// When egress isolation is active the proxy MUST live on the gateway
		// address: scan commands' HTTP_PROXY points at this URL, and inside their
		// network namespace a loopback address is their own empty loopback, not
		// the host proxy. So do not fall back to loopback here — a bind failure is
		// surfaced as an error, which refuses scan commands (fail-closed, no leak)
		// rather than silently handing them an unreachable proxy.
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			m.localErr = fmt.Errorf("listen for local proxy (egress_active=%v): %w", egressActive, err)
			return
		}
		if egressActive {
			// The gateway address is not loopback: by Linux's weak-host model
			// any network namespace on this host (containers included) or any
			// neighbor that routes through it can reach it too. The bridge is
			// unauthenticated and forwards through the operator's upstream, so
			// serve only the clients it exists for.
			ln = &clientFilterListener{Listener: ln, allow: egressBridgeClientAllowed}
		}
		m.localURL = "http://" + ln.Addr().String()
		m.localListener = ln
		// The bridge forwards through healthy upstreams from the pool, failing
		// over on connection errors (see bridgeDialConnect / bridgeRoundTrip).
		handler := &localHandler{manager: m}
		m.localBridge = handler
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		m.localServer = srv
		go func() { _ = srv.Serve(ln) }()
	})
	return m.localURL, m.localErr
}

// clientFilterListener closes accepted connections whose peer address allow
// rejects, before any byte is read from them.
type clientFilterListener struct {
	net.Listener
	allow func(net.IP) bool
}

func (l *clientFilterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if addr, ok := c.RemoteAddr().(*net.TCPAddr); ok && l.allow(addr.IP) {
			return c, nil
		}
		_ = c.Close()
	}
}

// hopByHopHeaders lists headers that must not be forwarded by a proxy (RFC 7230 Section 6.1).
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	for _, val := range h["Connection"] {
		for _, token := range strings.Split(val, ",") {
			if token = strings.TrimSpace(token); token != "" {
				h.Del(token)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

type localHandler struct {
	// upstream is the proxy a legacy single-upstream bridge forwards through;
	// a guarded handler uses fixed or routes instead. The failover bridge uses
	// manager instead and leaves this nil.
	upstream *Proxy
	// transport sends plain-HTTP requests: through upstream for a legacy bridge,
	// directly (with the guard's dial-time check) for a guarded handler.
	transport *http.Transport
	// manager, when non-nil, makes the required-proxy bridge pick a healthy
	// upstream per connection and fail over to another on a connection error, so
	// one dead upstream proxy does not take down every scan.
	manager *Manager
	// bridgeTransports caches one *http.Transport per upstream proxy for the
	// failover HTTP path, so connections to a proxy are reused across requests.
	bridgeTransports sync.Map // *Proxy -> *http.Transport
	// guard, when non-nil, refuses destinations (see StartGuardedLocal).
	guard GuardFunc
	// allowed, when non-nil, is asked about each requested destination
	// before guard (GuardedOptions.Destination).
	allowed GuardFunc
	// fixed is the upstream a guarded handler forwards everything through,
	// or nil.
	fixed *upstreamRoute
	// proxyFor, for a guarded handler without fixed, picks a proxy per
	// destination (GuardedOptions.Proxy); routes caches one route per proxy
	// it picks.
	proxyFor     func(*http.Request) (*url.URL, error)
	routesMu     sync.Mutex
	routes       map[string]*upstreamRoute
	routesClosed bool
	// exempt lists the host:port CONNECT destinations a guarded handler
	// dials directly, without the guard or an upstream.
	exempt map[string]bool
	// tunnels, when non-nil, tracks open CONNECT tunnels so Close can end
	// them.
	tunnels *tunnelSet
}

func (h *localHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.serveConnect(w, r)
		return
	}
	if r.URL == nil || !r.URL.IsAbs() {
		http.Error(w, "absolute URL required", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	removeHopByHopHeaders(out.Header)
	transport := h.transport
	target := requestHostPort(r.URL)
	if h.guard != nil {
		if err := h.checkDestination(target); err != nil {
			refuseDestination(w, target, err)
			return
		}
		route, err := h.routeFor(strings.ToLower(r.URL.Scheme), target)
		if err != nil {
			guardedBadGateway(w, target, err)
			return
		}
		if route != nil {
			transport = route.transport
		}
		if route != nil && route.onThisMachine {
			// Check every address the name resolves to (a name that does
			// not resolve is refused) and send the checked address. Through
			// a SOCKS5 upstream the connection goes to out.URL.Host while
			// the Host header keeps the name. An HTTP upstream would be sent
			// the name in the request line (net/http writes out.Host
			// there), so the checked address is put there instead. Any
			// other upstream is sent the request unchanged.
			pinned, err := h.resolveChecked(r.Context(), target)
			if err != nil {
				refuseDestination(w, target, err)
				return
			}
			out.URL.Host = pinned
			if route.proxy.Type != ProxyTypeSOCKS5 {
				path := r.URL.EscapedPath()
				if path == "" {
					path = "/"
				}
				// RequestURI() turns "//host/path" into scheme://host/path,
				// and net/http then writes it to the request line as is.
				out.URL.Opaque = "//" + pinned + path
			}
		}
	}
	var resp *http.Response
	var err error
	if h.guard == nil && h.manager != nil {
		// Required-proxy bridge: forward through a healthy upstream, failing
		// over to another on a connection error.
		resp, err = h.bridgeRoundTrip(out)
	} else {
		resp, err = transport.RoundTrip(out)
	}
	if err != nil {
		var refused *refusedDestinationError
		if errors.As(err, &refused) {
			refuseDestination(w, refused.address, refused.err)
			return
		}
		if h.guard != nil {
			guardedBadGateway(w, target, err)
			return
		}
		http.Error(w, "upstream proxy request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	removeHopByHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	copyFlushing(w, resp.Body)
}

// copyFlushing copies a response body to w, flushing after every read so
// streamed responses (server-sent events, long polls) reach the client as
// they arrive.
func copyFlushing(w http.ResponseWriter, body io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func (h *localHandler) serveConnect(w http.ResponseWriter, r *http.Request) {
	if _, _, err := net.SplitHostPort(r.Host); err != nil {
		http.Error(w, "CONNECT host:port required", http.StatusBadRequest)
		return
	}
	portCheck := r.Header.Get(PortCheckHeader) != "" && h.guard == nil && h.manager != nil
	var upstreamConn net.Conn
	var upstreamReader io.Reader
	var err error
	if portCheck {
		upstreamConn, upstreamReader, err = h.bridgePortCheck(r.Context(), r.Host)
	} else {
		upstreamConn, upstreamReader, err = h.dialConnect(r.Context(), r.Host)
	}
	if err != nil {
		if portCheck {
			w.Header().Set("Proxy-Status", "local; error="+portCheckFailure(err))
		}
		var refused *refusedDestinationError
		if errors.As(err, &refused) {
			refuseDestination(w, refused.address, refused.err)
			return
		}
		if h.guard != nil {
			guardedBadGateway(w, r.Host, err)
			return
		}
		http.Error(w, "upstream proxy CONNECT failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = upstreamConn.Close() }()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP hijacking unavailable", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()
	if !h.tunnels.add(clientConn, upstreamConn) {
		return
	}
	defer h.tunnels.remove(clientConn, upstreamConn)
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if h.tunnels == nil {
		// The required-proxy bridge serves CLI tools, some of which
		// half-close after sending and then read the reply.
		go func() {
			_, _ = io.Copy(upstreamConn, clientBuffer)
			if tcp, ok := upstreamConn.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		}()
		_, _ = io.Copy(clientConn, upstreamReader)
		return
	}
	// Guarded tunnels carry a browser's traffic to untrusted peers: when
	// either side finishes, close both (the deferred Closes), so a peer
	// that never closes its end cannot hold the tunnel open.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamConn, clientBuffer)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamReader)
		done <- struct{}{}
	}()
	<-done
}

// bridgeTransport returns a cached *http.Transport that forwards through prx,
// building one on first use so connections to a given upstream are reused.
func (h *localHandler) bridgeTransport(prx *Proxy) (*http.Transport, error) {
	if v, ok := h.bridgeTransports.Load(prx); ok {
		if tr, ok := v.(*http.Transport); ok {
			return tr, nil
		}
	}
	u, err := prx.URL()
	if err != nil {
		return nil, err
	}
	tr := clonedDefaultTransport()
	tr.Proxy = http.ProxyURL(u)
	actual, _ := h.bridgeTransports.LoadOrStore(prx, tr)
	if t, ok := actual.(*http.Transport); ok {
		return t, nil
	}
	return tr, nil
}

// bridgeRoundTrip forwards a plain-HTTP request through a healthy upstream,
// failing over to another upstream on a connection error. The upstream's own
// HTTP error responses are returned as-is (not retried). A request that carries
// a body is tried once, since a consumed body cannot be resent, and so is a
// non-idempotent request once it may have reached the target (see
// retryOnAnotherUpstream). A failure caused by the client giving up is not
// held against the upstream.
func (h *localHandler) bridgeRoundTrip(out *http.Request) (*http.Response, error) {
	attempts := max(h.manager.poolLen(), 1)
	if out.Body != nil && out.Body != http.NoBody {
		attempts = 1
	}
	tried := make(map[*Proxy]bool, attempts)
	var lastErr error
	for i := 0; i < attempts; i++ {
		prx := h.manager.pickUpstream()
		if prx == nil || tried[prx] {
			break
		}
		tried[prx] = true
		tr, err := h.bridgeTransport(prx)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := tr.RoundTrip(out)
		if err == nil {
			h.manager.reportUpstream(prx, true)
			return resp, nil
		}
		lastErr = err
		if out.Context().Err() != nil {
			// The client disconnected or its deadline passed: every
			// further attempt would fail the same way, and none of it
			// says anything about the upstream.
			break
		}
		h.manager.reportUpstream(prx, false)
		if !retryOnAnotherUpstream(out, err) {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream proxy available")
	}
	return nil, lastErr
}

// retryOnAnotherUpstream reports whether a failed forward may be sent again
// through another upstream. Idempotent methods may; other methods only when
// the failure happened while connecting to the proxy, before anything could
// reach the target. Otherwise a DELETE or bodyless POST that the target
// already processed would run twice, from two egress addresses.
func retryOnAnotherUpstream(req *http.Request, err error) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "proxyconnect"
}

// bridgeDialConnect opens a CONNECT tunnel to target through a healthy upstream,
// failing over to another upstream on error. CONNECT carries no request body, so
// every upstream in the pool can be tried.
func (h *localHandler) bridgeDialConnect(ctx context.Context, target string) (net.Conn, io.Reader, error) {
	attempts := max(h.manager.poolLen(), 1)
	tried := make(map[*Proxy]bool, attempts)
	var lastErr error
	for i := 0; i < attempts; i++ {
		prx := h.manager.pickUpstream()
		if prx == nil || tried[prx] {
			break
		}
		tried[prx] = true
		conn, reader, err := dialThroughUpstream(ctx, prx, target)
		if err == nil {
			h.manager.reportUpstream(prx, true)
			return conn, reader, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			// The client gave up; not the upstream's fault (see
			// bridgeRoundTrip).
			break
		}
		h.manager.reportUpstream(prx, false)
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream proxy available")
	}
	return nil, nil, lastErr
}

// dialThroughUpstream opens a connection to target through proxy p. The TCP
// connection to p gets 15 seconds and the exchange after it (the CONNECT
// request and reply, or the SOCKS5 handshake) is bounded by
// upstreamHandshakeTimeout, so a stalled upstream cannot hold the caller.
func dialThroughUpstream(ctx context.Context, p *Proxy, target string) (net.Conn, io.Reader, error) {
	proxyAddress := net.JoinHostPort(p.Host, p.Port)
	if p.Type == ProxyTypeSOCKS5 {
		var auth *xproxy.Auth
		if p.Username != "" {
			auth = &xproxy.Auth{User: p.Username, Password: p.Password}
		}
		dialer, err := xproxy.SOCKS5("tcp", proxyAddress, auth, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, nil, err
		}
		cd, ok := dialer.(xproxy.ContextDialer)
		if !ok {
			return nil, nil, errors.New("SOCKS5 dialer does not support deadlines")
		}
		// The SOCKS5 dialer applies the context's deadline to the
		// handshake and clears it once the connection is established, so
		// the TCP connect and the handshake together get
		// upstreamHandshakeTimeout.
		ctx, cancel := context.WithTimeout(ctx, upstreamHandshakeTimeout)
		defer cancel()
		conn, err := cd.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, nil, err
		}
		return conn, conn, nil
	}
	var conn net.Conn
	var err error
	if p.Type == ProxyTypeHTTPS {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", proxyAddress, &tls.Config{ServerName: p.Host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", proxyAddress)
	}
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(upstreamHandshakeTimeout))
	var request strings.Builder
	fmt.Fprintf(&request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if p.Username != "" {
		credentials := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
		fmt.Fprintf(&request, "Proxy-Authorization: Basic %s\r\n", credentials)
	}
	request.WriteString("\r\n")
	if _, err := io.WriteString(conn, request.String()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, nil, &upstreamStatusError{code: resp.StatusCode}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, nil
}
