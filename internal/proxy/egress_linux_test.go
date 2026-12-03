//go:build linux

package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The whole no-leak guarantee rests on the egress namespace having ONLY a
// connected /30 route to the proxy gateway: no default route and no IPv6, so a
// direct destination (v4 or v6) is simply unreachable.
func TestEgressSetupSteps_NoDefaultRouteOrIPv6(t *testing.T) {
	steps := egressSetupSteps()
	if len(steps) == 0 {
		t.Fatal("no egress setup steps")
	}
	for _, s := range steps {
		j := strings.Join(s, " ")
		if strings.Contains(j, "default") {
			t.Fatalf("egress must not add a default route; found: ip %s", j)
		}
		if strings.Contains(j, "inet6") || strings.Contains(j, "::") {
			t.Fatalf("egress must not configure IPv6; found: ip %s", j)
		}
	}

	var all strings.Builder
	for _, s := range steps {
		all.WriteString(strings.Join(s, " "))
		all.WriteByte('\n')
	}
	for _, want := range []string{
		"netns add " + egressNSName,
		"link set " + egressVethPeer + " netns " + egressNSName,
		"addr add " + egressGatewayIP + "/" + egressCIDRBits + " dev " + egressVethHost,
		"addr add " + egressPeerIP + "/" + egressCIDRBits + " dev " + egressVethPeer,
		"link set lo up",
	} {
		if !strings.Contains(all.String(), want) {
			t.Fatalf("egress steps missing %q; got:\n%s", want, all.String())
		}
	}
}

// The namespace must exist before its veth peer is moved into it.
func TestEgressSetupSteps_NamespaceBeforePeerMove(t *testing.T) {
	steps := egressSetupSteps()
	nsAdd, peerMove := -1, -1
	for i, s := range steps {
		j := strings.Join(s, " ")
		if strings.Contains(j, "netns add") {
			nsAdd = i
		}
		if strings.Contains(j, "link set "+egressVethPeer) && strings.Contains(j, "netns "+egressNSName) {
			peerMove = i
		}
	}
	if nsAdd < 0 {
		t.Fatal("no `netns add` step")
	}
	if peerMove < 0 {
		t.Fatal("peer is never moved into the namespace")
	}
	if nsAdd > peerMove {
		t.Fatalf("namespace must be created (step %d) before the peer is moved in (step %d)", nsAdd, peerMove)
	}
}

// A /30 point-to-point link means the only connected route is to the gateway.
func TestEgressAddressingIsSlash30Pair(t *testing.T) {
	if egressCIDRBits != "30" {
		t.Fatalf("egress must use a /30 point-to-point link, got /%s", egressCIDRBits)
	}
	if egressGatewayIP == egressPeerIP {
		t.Fatal("gateway and peer addresses must differ")
	}
	if egressVethHost == egressVethPeer {
		t.Fatal("veth ends must have distinct names")
	}
	if len(egressVethHost) > 15 || len(egressVethPeer) > 15 {
		t.Fatal("veth interface names must be <= 15 bytes")
	}
}

// The bridge listens on the gateway address, which other network namespaces
// and neighbors routing through the host can also reach; only the egress
// peer and the host itself may use it.
func TestEgressBridgeClientAllowed(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{egressPeerIP, true},
		{egressGatewayIP, true},
		{"127.0.0.1", true},
		{"::1", true},
		{"::ffff:" + egressPeerIP, true},
		{"10.63.63.3", false},
		{"172.17.0.2", false},
		{"192.168.1.20", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
	} {
		if got := egressBridgeClientAllowed(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("egressBridgeClientAllowed(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if egressBridgeClientAllowed(nil) {
		t.Error("a nil address must be refused")
	}
}

func netnsRun(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out), err
}

// End to end (root, opt-in: it creates network namespaces on the host): a
// second network namespace that routes through the host, like a container on
// the same machine, must not be able to relay through the bridge, while the
// egress namespace still can.
func TestEgressBridgeRefusesOtherNamespaces(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("XALGORIX_NETNS_TESTS") != "1" {
		t.Skip("needs root and XALGORIX_NETNS_TESTS=1 (creates network namespaces)")
	}
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("iproute2 not installed")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "via-upstream")
	}))
	defer upstream.Close()
	if err := InitWithPolicy(true, true, upstream.URL, "", "roundrobin", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Close(); cleanupEgress(ipPath) })
	localURL, err := LocalURL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(localURL, egressGatewayIP) {
		t.Skipf("egress isolation not active here (bridge at %s)", localURL)
	}

	const ns, hostEnd, nsEnd = "xalgorix-test-nb", "xalgortnb0", "xalgortnbp"
	cleanup := func() { _, _ = netnsRun(ipPath, "netns", "del", ns); _, _ = netnsRun(ipPath, "link", "del", hostEnd) }
	cleanup()
	t.Cleanup(cleanup)
	for _, s := range [][]string{
		{"netns", "add", ns},
		{"link", "add", hostEnd, "type", "veth", "peer", "name", nsEnd},
		{"link", "set", nsEnd, "netns", ns},
		{"addr", "add", "10.62.62.1/30", "dev", hostEnd},
		{"link", "set", hostEnd, "up"},
		{"-n", ns, "addr", "add", "10.62.62.2/30", "dev", nsEnd},
		{"-n", ns, "link", "set", nsEnd, "up"},
		{"-n", ns, "route", "add", "default", "via", "10.62.62.1"},
	} {
		if out, err := netnsRun(append([]string{ipPath}, s...)...); err != nil {
			t.Fatalf("ip %s: %v %s", strings.Join(s, " "), err, out)
		}
	}

	out, _ := netnsRun(ipPath, "netns", "exec", ns, "curl", "-s", "-m", "5", "-x", localURL, "http://example.invalid/")
	if strings.Contains(out, "via-upstream") || hits.Load() != 0 {
		t.Fatalf("another network namespace relayed through the bridge: %q (upstream hits %d)", out, hits.Load())
	}
	out, err = netnsRun(ipPath, "netns", "exec", egressNSName, "curl", "-s", "-m", "5", "-x", localURL, "http://example.invalid/")
	if err != nil || out != "via-upstream" {
		t.Fatalf("egress namespace lost the bridge: err=%v out=%q", err, out)
	}
	if resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(localURL) }}}).Get("http://example.invalid/"); err != nil {
		t.Fatalf("host-side client lost the bridge: %v", err)
	} else {
		_ = resp.Body.Close()
	}
}
