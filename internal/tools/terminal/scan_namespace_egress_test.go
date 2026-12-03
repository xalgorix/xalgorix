//go:build linux

package terminal

import (
	"strings"
	"testing"
)

func TestScanNamespaceInitScript_NetIsolateRaisesLoopback(t *testing.T) {
	isolated := scanNamespaceInitScript(true)
	if !strings.Contains(isolated, "ip link set lo up") {
		t.Fatal("a net-isolated scan namespace must raise its own loopback")
	}

	shared := scanNamespaceInitScript(false)
	if strings.Contains(shared, "link set lo up") {
		t.Fatal("without network isolation the init must not touch loopback (it shares the host net namespace)")
	}

	// Both variants keep the mount setup and the readiness handshake.
	for _, want := range []string{"mount --make-rslave", "mount -t proc", "echo ready", "while read"} {
		if !strings.Contains(isolated, want) {
			t.Fatalf("isolated init missing %q", want)
		}
		if !strings.Contains(shared, want) {
			t.Fatalf("shared init missing %q", want)
		}
	}
}
