//go:build !linux

package proxy

import "errors"

// Network-namespace egress isolation is implemented only on Linux. On other
// platforms the local proxy stays on loopback and scan commands are not
// network-isolated (there is no scan process isolation off Linux either).

var errEgressUnsupported = errors.New("egress isolation is only available on Linux")

func ensureEgress() (string, error) { return "", errEgressUnsupported }

// EgressNamespace always reports unavailable off Linux.
func EgressNamespace() (string, bool) { return "", false }
