//go:build !linux

package proxy

import (
	"errors"
	"net"
)

// Network-namespace egress isolation is implemented only on Linux. On other
// platforms the local proxy stays on loopback and scan commands are not
// network-isolated (there is no scan process isolation off Linux either).

var errEgressUnsupported = errors.New("egress isolation is only available on Linux")

func ensureEgress() (string, error) { return "", errEgressUnsupported }

// egressBridgeClientAllowed is unused off Linux (isolation is never active).
func egressBridgeClientAllowed(ip net.IP) bool { return ip.IsLoopback() }

// EgressNamespace always reports unavailable off Linux.
func EgressNamespace() (string, bool) { return "", false }
