//go:build linux

package proxy

import (
	"strings"
	"testing"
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
