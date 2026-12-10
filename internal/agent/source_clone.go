package agent

import (
	"fmt"
	"net/http"

	"github.com/xalgord/xalgorix/v4/internal/config"
	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/tools/codesearch"
)

// SetSourceUntrusted marks the scan's source repository as chosen by a
// machine API token rather than the operator. Such a reference is cloned only
// over http(s), without the host's git setup, and through the scan's dial
// guard (see resolveScanSource). Call before Run().
func (a *Agent) SetSourceUntrusted(v bool) { a.sourceUntrusted = v }

// SourceUntrusted reports whether the scan's source repository is marked as
// chosen by a machine API token (see SetSourceUntrusted).
func (a *Agent) SourceUntrusted() bool { return a.sourceUntrusted }

// inheritScanInputs gives a delegated agent the root's per-scan inputs: target
// credentials, whitebox source (and whether a machine API token chose it),
// context artifact and code-scan mode. A delegated agent resolves the source
// itself when the root has not, so it must clone it the same way.
func (a *Agent) inheritScanInputs(sub *Agent) {
	sub.SetTargetAuth(a.targetAuth)
	sub.SetTargetAuthSecondary(a.targetAuthB)
	sub.SetSourceRepo(a.sourceRepo)
	sub.SetSourceUntrusted(a.sourceUntrusted)
	sub.SetScanContext(a.scanContext)
	sub.SetCodeScanMode(a.codeScanMode)
}

// resolveScanSource resolves the scan's source repository into dest.
//
// An operator's reference resolves as it always has: an existing local
// directory is used in place and a git URL is cloned with the host's git
// setup. A reference a machine API token chose must not reach more than the
// scan's own requests may, so it is cloned only as an http(s) URL, in an
// isolated git environment, through a loopback proxy that applies the scan's
// dial guard (checkDialAddr) to every connection git makes, redirects and
// re-resolved names included. That keeps the clone off the scanning machine
// itself, the dashboard's listener and the cloud metadata service, and keeps
// the operator's git credentials and SSH keys out of it.
func (a *Agent) resolveScanSource(dest string) (string, error) {
	if !a.sourceUntrusted {
		return codesearch.ResolveSource(a.sourceRepo, dest)
	}
	guard, err := startSourceCloneGuard(a.checkDialAddr)
	if err != nil {
		return "", fmt.Errorf("source clone guard: %w", err)
	}
	defer func() { _ = guard.Close() }()
	return codesearch.ResolveSourceWith(a.sourceRepo, dest, codesearch.CloneOptions{
		Untrusted: true,
		Proxy:     guard.URL(),
	})
}

// startSourceCloneGuard starts the guarded loopback proxy an untrusted clone
// connects through. It is routed like the scan browser's: through the
// operator's proxy in proxy-required mode, otherwise directly or through the
// HTTP_PROXY / HTTPS_PROXY the environment sets (NO_PROXY applies to that
// routing choice only; every destination is still checked).
func startSourceCloneGuard(guard egressproxy.GuardFunc) (*egressproxy.GuardedLocal, error) {
	if config.Get().ProxyRequired || egressproxy.Required() {
		up := egressproxy.GetProxy()
		if up == nil {
			return nil, fmt.Errorf("required proxy unavailable")
		}
		return egressproxy.StartGuardedLocal(up, guard, egressproxy.GuardedOptions{})
	}
	return egressproxy.StartGuardedLocal(nil, guard, egressproxy.GuardedOptions{Proxy: http.ProxyFromEnvironment})
}
