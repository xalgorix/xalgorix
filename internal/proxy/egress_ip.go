package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultEgressEchoURL is the IP-echo service used to learn which public
// address outbound traffic leaves from. It answers a plain GET with the
// caller's IP address as the whole response body.
const DefaultEgressEchoURL = "https://api.ipify.org"

const (
	// egressProbeTimeout bounds one echo request through one upstream.
	egressProbeTimeout = 15 * time.Second
	// egressFailureMaxAge caps how long a failed probe is reused, so a proxy
	// that recovers shows up again soon even when maxAge is long.
	egressFailureMaxAge = time.Minute
	// egressEchoBodyLimit bounds the echo response read; an IP address is short.
	egressEchoBodyLimit = 256
)

// Egress modes reported in EgressReport.Mode.
const (
	EgressModeDirect = "direct" // no proxy: traffic leaves from this host's own address
	EgressModeProxy  = "proxy"  // traffic leaves through the configured upstream proxies
)

// EgressIP is one public address outbound traffic can leave from.
type EgressIP struct {
	// IP is the address the echo service saw. Empty when the probe failed.
	IP string `json:"ip,omitempty"`
	// Active marks the address new connections use now. With sticky failover
	// only one proxy is active; with rotation every proxy is.
	Active bool `json:"active"`
	// CoolingDown reports that this proxy failed recently and failover is
	// skipping it for now.
	CoolingDown bool      `json:"cooling_down,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
	// Error is a short, credential-free reason when the probe failed.
	Error string `json:"error,omitempty"`
}

// EgressReport lists the public addresses outbound traffic leaves from, in
// upstream order. It never contains proxy hosts, ports, or credentials.
type EgressReport struct {
	Mode string     `json:"mode"`
	IPs  []EgressIP `json:"ips"`
}

type egressProbe struct {
	ip  string
	err string
	at  time.Time
}

// egressCache keeps the last probe result per upstream. Probes belong to one
// Manager (nil = direct mode); re-initializing the proxy manager or changing
// mode discards them.
type egressCache struct {
	mu     sync.Mutex
	owner  *Manager
	mode   string
	probes []egressProbe
}

var egressState egressCache

// EgressStatus reports the public IP addresses outbound traffic currently
// leaves from. Each upstream is probed through itself against echoURL
// (DefaultEgressEchoURL when empty); results are reused for maxAge (failed
// probes for at most egressFailureMaxAge). Active and cooling-down flags are
// always computed fresh, so a failover shows immediately even when the IPs
// come from the cache. Probes never feed back into failover health.
func EgressStatus(ctx context.Context, echoURL string, maxAge time.Duration) EgressReport {
	if strings.TrimSpace(echoURL) == "" {
		echoURL = DefaultEgressEchoURL
	}
	owner, mode, targets := egressTargets(time.Now())

	egressState.mu.Lock()
	defer egressState.mu.Unlock()

	if egressState.owner != owner || egressState.mode != mode || len(egressState.probes) != len(targets) {
		egressState.owner = owner
		egressState.mode = mode
		egressState.probes = make([]egressProbe, len(targets))
	}

	now := time.Now()
	var stale []int
	for i, pr := range egressState.probes {
		limit := maxAge
		if pr.err != "" && limit > egressFailureMaxAge {
			limit = egressFailureMaxAge
		}
		if pr.at.IsZero() || now.Sub(pr.at) >= limit {
			stale = append(stale, i)
		}
	}
	if len(stale) > 0 {
		// Detach from the caller's cancellation: a client that disconnects
		// must not leave canceled-request errors in the shared cache.
		probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), egressProbeTimeout+5*time.Second)
		var wg sync.WaitGroup
		for _, i := range stale {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ip, err := probeEgressIP(probeCtx, targets[i].proxy, echoURL)
				res := egressProbe{ip: ip, at: time.Now()}
				if err != nil {
					res.ip = ""
					res.err = describeEgressError(err)
				}
				egressState.probes[i] = res
			}(i)
		}
		wg.Wait()
		cancel()
	}

	report := EgressReport{Mode: mode, IPs: make([]EgressIP, len(targets))}
	for i, t := range targets {
		pr := egressState.probes[i]
		report.IPs[i] = EgressIP{
			IP:          pr.ip,
			Active:      t.active,
			CoolingDown: t.coolingDown,
			CheckedAt:   pr.at.UTC(),
			Error:       pr.err,
		}
	}
	return report
}

// egressTargets returns what to probe: every configured upstream when proxy
// routing is on, otherwise one direct probe of this host's own address (an
// entry with a nil proxy).
func egressTargets(now time.Time) (*Manager, string, []poolEntryStatus) {
	m := defaultManager.Load()
	if m == nil || !m.enabled || m.pool == nil {
		return nil, EgressModeDirect, []poolEntryStatus{{active: true}}
	}
	entries := m.pool.statusSnapshot(now, m.required)
	if len(entries) == 0 {
		return nil, EgressModeDirect, []poolEntryStatus{{active: true}}
	}
	return m, EgressModeProxy, entries
}

// errEgressStatus reports a non-200 answer from the echo service (or from a
// proxy that answered instead of forwarding).
type errEgressStatus struct{ code int }

func (e errEgressStatus) Error() string { return fmt.Sprintf("echo request returned HTTP %d", e.code) }

var errEgressNotIP = errors.New("echo service did not return an IP address")

// probeEgressIP asks echoURL for the caller's address, through prx when set.
func probeEgressIP(ctx context.Context, prx *Proxy, echoURL string) (string, error) {
	tr, err := NewTransport(prx)
	if err != nil {
		return "", err
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: egressProbeTimeout}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errEgressStatus{code: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, egressEchoBodyLimit))
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if ip == nil {
		return "", errEgressNotIP
	}
	return ip.String(), nil
}

// describeEgressError turns a probe error into a short reason that never
// carries a proxy URL, host, or credential (transport errors can embed the
// proxy address).
func describeEgressError(err error) string {
	var st errEgressStatus
	if errors.As(err, &st) {
		if st.code == http.StatusProxyAuthRequired {
			return "proxy rejected the login"
		}
		return fmt.Sprintf("echo request returned HTTP %d", st.code)
	}
	if errors.Is(err, errEgressNotIP) {
		return errEgressNotIP.Error()
	}
	msg := strings.ToLower(err.Error())
	var ne net.Error
	switch {
	case strings.Contains(msg, "407") || strings.Contains(msg, "proxy authentication required"):
		return "proxy rejected the login"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timed out"
	case strings.Contains(msg, "connection refused"):
		return "connection refused"
	default:
		return "request failed"
	}
}
