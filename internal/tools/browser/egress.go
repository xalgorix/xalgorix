package browser

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// errBrowserControlEndpoint refuses a page connection to the browser's own
// DevTools endpoint.
var errBrowserControlEndpoint = errors.New("it is the browser's own DevTools endpoint")

// liveDevtools counts, per port, the browsers this process runs whose
// DevTools endpoint listens there. Every guarded browser refuses all of
// them, not only its own: scans running side by side each have a browser,
// and one scan's page must not reach another scan's browser either.
var liveDevtools = struct {
	sync.Mutex
	ports map[int]int
}{ports: map[int]int{}}

func isLiveDevtoolsPort(port int) bool {
	liveDevtools.Lock()
	defer liveDevtools.Unlock()
	return liveDevtools.ports[port] > 0
}

// controlEndpointGuard wraps a scan's dial guard so the guarded browser can
// never connect to a DevTools endpoint of a browser this process runs,
// whatever the scan's guard allows. The endpoint listens on loopback and
// answers plain HTTP: when a scan may reach the operator's machine (local
// targets allowed), a scanned page's script could otherwise open, list and
// drive the browser's tabs, including tabs on local files, which
// browser_action itself never opens. A browser's port is only known once
// Chromium has started, so it is registered after launch (refuseDevTools);
// no page has loaded before then.
type controlEndpointGuard struct {
	guard tools.DialGuard
	port  atomic.Int32 // this browser's registered DevTools port; 0 if none
}

func newControlEndpointGuard(guard tools.DialGuard) *controlEndpointGuard {
	return &controlEndpointGuard{guard: guard}
}

// check is the dial guard handed to the egress proxy.
func (g *controlEndpointGuard) check(address string) error {
	if port, ok := localPort(address); ok && isLiveDevtoolsPort(port) {
		return errBrowserControlEndpoint
	}
	return g.guard(address)
}

// refuseDevTools registers the DevTools port from the WebSocket URL the
// launcher returned. It fails when the URL carries no usable port, so the
// caller can stop rather than run a browser whose endpoint is reachable.
func (g *controlEndpointGuard) refuseDevTools(wsURL string) error {
	port, err := devtoolsPort(wsURL)
	if err != nil {
		return err
	}
	liveDevtools.Lock()
	defer liveDevtools.Unlock()
	if old := int(g.port.Swap(int32(port))); old != 0 { //nolint:gosec // G115: devtoolsPort returns 1..65535
		releaseDevtoolsPortLocked(old)
	}
	liveDevtools.ports[port]++
	return nil
}

// release unregisters this browser's DevTools port once the browser is
// gone. It is safe on a nil guard and when called more than once.
func (g *controlEndpointGuard) release() {
	if g == nil {
		return
	}
	liveDevtools.Lock()
	defer liveDevtools.Unlock()
	if port := int(g.port.Swap(0)); port != 0 {
		releaseDevtoolsPortLocked(port)
	}
}

func releaseDevtoolsPortLocked(port int) {
	if liveDevtools.ports[port] <= 1 {
		delete(liveDevtools.ports, port)
		return
	}
	liveDevtools.ports[port]--
}

// devtoolsPort returns the TCP port of a DevTools WebSocket URL.
func devtoolsPort(wsURL string) (int, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return 0, errors.New("unreadable DevTools URL")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("DevTools URL has no port")
	}
	return port, nil
}

// localPort returns the port of address ("host:port") when the host is this
// machine's loopback: a loopback or unspecified IP address (0.0.0.0 and ::
// connect to the local host) or the name localhost. The port is compared as
// a number, as a dialer reads it ("09222" is 9222). The egress proxy calls
// the guard again with every address a name resolves to, so other names
// that resolve to loopback are caught by their addresses.
func localPort(address string) (int, bool) {
	host, p, err := net.SplitHostPort(address)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i] // IPv6 zone
	}
	if ip := net.ParseIP(host); ip != nil {
		return port, ip.IsLoopback() || ip.IsUnspecified()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return port, host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// bindGuards records a registry's guards on the scan's browser store, so the
// browser this scan launches routes every connection through them. The agent's
// argument checks only see the URL a browser_action call names; redirects,
// subresources, scripts and WebSockets the page itself opens never pass
// through them. dial is the scan's local-network guard, the one http_request
// and send_request apply to every connection. dest, when set, limits which
// hosts pages may ask for at all (see tools.DestinationGuard). The caller
// holds the store's action lock (withBrowserTransportRecovery), so
// CleanupContext cannot swap the store between binding and launch. A nil dial
// guard leaves the store unchanged.
func bindGuards(ctxID string, dial tools.DialGuard, dest tools.DestinationGuard) {
	if dial == nil {
		return
	}
	s := getBrowserStoreByID(ctxID)
	s.mu.Lock()
	s.dialGuard = dial
	s.destinationGuard = dest
	s.mu.Unlock()
}

// browserUpstreamProxy returns the proxy URL Chromium is to use for a
// browser_action proxy argument, or "" for a direct connection.
func browserUpstreamProxy(proxy string) string {
	switch proxy {
	case "", "none":
		return ""
	case "caido":
		return fmt.Sprintf("http://127.0.0.1:%d", detectCaidoPort())
	default:
		return proxy
	}
}

// egressUpstream returns the proxy a guarded browser's traffic is forwarded
// through after the guard's checks, or nil when there is none. In
// proxy-required mode that is the operator's required upstream itself (the
// guard proxy speaks to it directly, so its credentials never reach
// Chromium's arguments). Whether the upstream runs on this machine, and so
// must be handed checked addresses rather than names, is decided by the
// guard proxy (see egressproxy.StartGuardedLocal).
func egressUpstream(proxy string, required bool) (*egressproxy.Proxy, error) {
	if required {
		p := egressproxy.GetProxy()
		if p == nil {
			return nil, fmt.Errorf("required browser proxy unavailable")
		}
		return p, nil
	}
	raw := browserUpstreamProxy(proxy)
	if raw == "" {
		return nil, nil
	}
	p, err := egressproxy.Parse(raw)
	if err != nil {
		// Do not echo the value: a proxy URL may carry credentials.
		return nil, fmt.Errorf("invalid browser proxy setting")
	}
	return p, nil
}

// startEgressGuard starts the loopback proxy a guarded browser sends all of
// its traffic through. Each destination is checked with guard before any
// connection is made; on a direct connection the proxy also checks the
// address it dials after DNS resolution. Without an upstream the proxy
// follows HTTP_PROXY, HTTPS_PROXY and NO_PROXY, as http_request does and as
// Chromium would without a --proxy-server, so a host whose only way out is an
// environment-configured proxy keeps a working browser. bridgeAddr, when
// set, is the extension bridge's loopback address, which the embedded
// extension must still reach; the bridge itself admits only the extension
// (checkBridgeOrigin). dest, when set, is asked first about every destination
// a page requests.
func startEgressGuard(up *egressproxy.Proxy, guard tools.DialGuard, dest tools.DestinationGuard, bridgeAddr string) (*egressproxy.GuardedLocal, error) {
	opts := egressproxy.GuardedOptions{Destination: egressproxy.GuardFunc(dest)}
	if up == nil {
		opts.Proxy = http.ProxyFromEnvironment
	}
	if bridgeAddr != "" {
		opts.Exempt = append(opts.Exempt, bridgeAddr)
	}
	return egressproxy.StartGuardedLocal(up, egressproxy.GuardFunc(guard), opts)
}
