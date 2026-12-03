//go:build linux

package proxy

// Scan egress isolation (Linux).
//
// Proxy environment variables (HTTP_PROXY/ALL_PROXY) are not a security
// boundary: a scan subprocess that opens its own socket — a raw Python
// urllib opener, a raw TCP connect, an IPv6 connection the SOCKS proxy does
// not cover — egresses straight from the host and leaks the host's real IP to
// the target. (That is exactly how a VPS IPv6 address reached a target during
// an unauthorized scan.)
//
// This closes that path at the network layer. A single shared "egress" network
// namespace is created once (per engine) with a veth to the host. The only
// route inside it is a connected /30 to the local proxy's gateway address;
// there is NO default route and NO IPv6 address/route, so any direct
// destination — v4 or v6 — is simply unreachable. The local proxy binds to the
// gateway address, so the namespace can reach the proxy and nothing else. Scan
// shell/python commands run inside this namespace (nsenter --net), so their
// only way out is through the proxy, which forwards through the upstream — the
// target never sees the host. The namespace also has none of the host's
// interfaces, so a command cannot read the host's addresses to exfiltrate them.
//
// Requires root (CAP_NET_ADMIN) and iproute2. When unavailable the setup fails
// and the caller falls back to a no-egress namespace (see scan_namespace_linux),
// which still cannot leak — it just has no network.

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// egressNSName is the shared egress network namespace (iproute2-managed,
	// persistent at /var/run/netns). One per engine, shared by all scans.
	egressNSName = "xalgorix-egress"
	egressNSPath = "/var/run/netns/" + egressNSName

	// veth pair: the host end stays in the host netns and holds the gateway
	// address the local proxy binds to; the peer is moved into the egress ns.
	// Interface names must be <= 15 bytes.
	egressVethHost = "xalgoreg0"
	egressVethPeer = "xalgoregp"

	// A small private /30 that is deliberately unusual to avoid colliding with
	// the host's own networks. Host side is the gateway the proxy binds to.
	egressGatewayIP = "10.63.63.1"
	egressPeerIP    = "10.63.63.2"
	egressCIDRBits  = "30"
)

var (
	egressOnce  sync.Once
	egressReady atomic.Bool
	egressErr   error
)

// ensureEgress sets up the shared egress network namespace exactly once and
// returns the gateway address the local proxy must bind to so the namespace can
// reach it. A non-nil error means isolation is unavailable; the caller then
// keeps scan commands off the host network entirely (fail-closed).
func ensureEgress() (string, error) {
	egressOnce.Do(func() {
		if egressErr = setupEgressNamespace(); egressErr == nil {
			egressReady.Store(true)
		}
	})
	if !egressReady.Load() {
		return "", egressErr
	}
	return egressGatewayIP, nil
}

// EgressNamespace ensures the egress namespace exists (only in proxy-required
// mode) and returns the nsenter --net path for it. ok is false when isolation
// is off or could not be set up; the caller must then deny the command the host
// network rather than let it egress directly.
func EgressNamespace() (nsPath string, ok bool) {
	if !Required() {
		return "", false
	}
	if _, err := ensureEgress(); err != nil {
		return "", false
	}
	return egressNSPath, true
}

// egressBridgeClientAllowed reports whether a connection to the local proxy
// bridge, bound to the gateway address, comes from a client the bridge serves:
// the egress namespace's peer address (scan commands) or this host itself (the
// browser and other engine-side clients connect from the gateway address or
// loopback). Other network namespaces and neighbors that route through the
// host can reach the gateway address too, and must not get an unauthenticated
// relay to the operator's upstream. Spoofed sources cannot pass: a packet from
// another interface claiming one of the host's own addresses is dropped as a
// martian, and a forged peer address never completes the TCP handshake.
func egressBridgeClientAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4.Equal(net.ParseIP(egressPeerIP)) || ip4.Equal(net.ParseIP(egressGatewayIP))
}

func setupEgressNamespace() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("egress isolation requires root")
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		return fmt.Errorf("iproute2 (ip) not found: %w", err)
	}

	// Remove any stale namespace/veth from a previous engine run before
	// rebuilding, so setup is idempotent across restarts. Errors are ignored:
	// the resources may simply not exist.
	cleanupEgress(ipPath)

	for _, args := range egressSetupSteps() {
		if err := runIP(ipPath, args...); err != nil {
			cleanupEgress(ipPath)
			return fmt.Errorf("egress setup failed at `ip %s`: %w", strings.Join(args, " "), err)
		}
	}
	// Belt and braces: make sure IPv6 cannot be used from inside the namespace
	// even if the kernel autoconfigured a link-local address, by disabling it
	// on the peer and loopback. Best-effort — the lack of an IPv6 route already
	// prevents egress; a failure here is not fatal.
	_ = runIP(ipPath, "netns", "exec", egressNSName, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1")
	_ = runIP(ipPath, "netns", "exec", egressNSName, "sysctl", "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1")
	return nil
}

// egressSetupSteps is the ordered list of `ip` invocations that build the
// egress namespace. It deliberately adds NO default route and NO IPv6 address
// or route: the connected /30 to the gateway is the only reachable route, so a
// direct destination (v4 or v6) is simply unreachable and cannot leak the host.
func egressSetupSteps() [][]string {
	return [][]string{
		{"netns", "add", egressNSName},
		{"link", "add", egressVethHost, "type", "veth", "peer", "name", egressVethPeer},
		{"link", "set", egressVethPeer, "netns", egressNSName},
		{"addr", "add", egressGatewayIP + "/" + egressCIDRBits, "dev", egressVethHost},
		{"link", "set", egressVethHost, "up"},
		{"-n", egressNSName, "link", "set", "lo", "up"},
		{"-n", egressNSName, "addr", "add", egressPeerIP + "/" + egressCIDRBits, "dev", egressVethPeer},
		{"-n", egressNSName, "link", "set", egressVethPeer, "up"},
	}
}

func cleanupEgress(ipPath string) {
	_ = runIP(ipPath, "netns", "del", egressNSName)
	_ = runIP(ipPath, "link", "del", egressVethHost)
}

func runIP(ipPath string, args ...string) error {
	out, err := exec.Command(ipPath, args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}
