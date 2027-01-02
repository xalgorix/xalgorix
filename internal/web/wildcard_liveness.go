package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// wildcard_liveness.go keeps a wildcard scan from running a full session on
// names that lead nowhere. Discovery collects every name any source ever
// listed, and many of those no longer exist. A name is passed over only if
// nothing answers for it, on two occasions: when its turn comes and again after
// every other host is done. Any doubt counts as an answer.

// stopReasonHostUnreachable marks a host that did not answer. It is the reason
// a session gives that finds its target down.
const stopReasonHostUnreachable = agent.StopReasonTargetUnreachable

const (
	hostDialTimeout   = 5 * time.Second
	hostLookupTimeout = 10 * time.Second
)

// webPorts are tried first, and again at the end. commonPorts are the others
// where a web application or another service usually listens.
var (
	webPorts    = []int{443, 80}
	commonPorts = []int{8443, 8080, 8000, 8888, 3000, 5000, 9000, 9443, 10443, 4443, 7443, 8081, 2083, 2087, 21, 22, 25, 3389}
)

// hostProbe is how a host is checked. Tests replace the network calls.
type hostProbe struct {
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
	// alias returns the name a CNAME record points at, even if that name does
	// not exist, or host itself without one.
	alias func(ctx context.Context, host string) (string, error)
	dial  func(ctx context.Context, address string) error
	// pause is the time between two connections, from the scan's rate limit.
	pause time.Duration
}

func newHostProbe(pause time.Duration, guard scopeguard.Config) hostProbe {
	// Go's own resolver asks for the CNAME record itself. The system's only
	// reports that the name has no address.
	direct := &net.Resolver{PreferGo: true}
	return hostProbe{
		lookup: net.DefaultResolver.LookupIPAddr,
		alias:  direct.LookupCNAME,
		dial: func(ctx context.Context, address string) error {
			// A session could not use these addresses either.
			if scopeguard.IsLocalOrListener(guard, address) || scopeguard.IsInstanceService(address) {
				return errors.New("local address")
			}
			conn, err := (&net.Dialer{Timeout: hostDialTimeout}).DialContext(ctx, "tcp", address)
			if err == nil {
				_ = conn.Close()
			}
			return err
		},
		pause: pause,
	}
}

// answers reports whether anything answers for host. A refused connection
// counts, since a machine is there, and so does a failed DNS query that does
// not say the name is missing, since the fault may be on this side.
func (p hostProbe) answers(ctx context.Context, host string) bool {
	addresses, err := p.resolve(ctx, host)
	if err != nil {
		if !nameMissing(err) {
			return true
		}
		// An alias of a name that no longer exists can be taken over.
		alias, err := p.alias(ctx, host)
		if err != nil {
			return !nameMissing(err)
		}
		return !strings.EqualFold(strings.TrimSuffix(alias, "."), strings.TrimSuffix(host, "."))
	}
	for _, ports := range [][]int{webPorts, commonPorts, webPorts} {
		if p.anyPortAnswers(ctx, addresses, ports) {
			return true
		}
	}
	// Cut short by a stop, the check says nothing.
	return ctx.Err() != nil
}

// nameMissing reports whether err says that a name does not exist.
func nameMissing(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// resolve looks host up, twice if the first answer is that it does not exist.
func (p hostProbe) resolve(ctx context.Context, host string) (addresses []net.IPAddr, err error) {
	for range 2 {
		lookupCtx, cancel := context.WithTimeout(ctx, hostLookupTimeout)
		addresses, err = p.lookup(lookupCtx, host)
		cancel()
		if err == nil {
			break
		}
	}
	return addresses, err
}

func (p hostProbe) anyPortAnswers(ctx context.Context, addresses []net.IPAddr, ports []int) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answered := make(chan struct{}, 1)
	var wg sync.WaitGroup
dials:
	for _, address := range addresses {
		for _, port := range ports {
			wg.Go(func() {
				err := p.dial(ctx, net.JoinHostPort(address.String(), strconv.Itoa(port)))
				if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
					select {
					case answered <- struct{}{}:
					default:
					}
					cancel()
				}
			})
			if p.pause > 0 {
				select {
				case <-ctx.Done():
					break dials
				case <-time.After(p.pause):
				}
			}
		}
	}
	wg.Wait()
	return len(answered) > 0
}

// checksHosts reports whether the run may contact a host before its session.
// A passive scan sends nothing to a target, and behind a proxy this machine may
// not see what the session sees.
func (w *wildcardRun) checksHosts() bool {
	return agent.NormalizeActivityMode(w.req.ReconMode) != agent.ActivityModePassive &&
		agent.NormalizeActivityMode(w.req.ScanIntensity) != agent.ActivityModePassive &&
		!proxy.Enabled() && !proxy.Required() && (w.cfg == nil || !w.cfg.ProxyRequired)
}

// pickHost puts a host that answers at position j and reports true. A host
// that does not answer moves to the end of the list for a second try; at that
// one it is recorded as unreachable, and pickHost reports false. The supplied
// target and the authorized root are always scanned, and so is a host whose
// session already started.
func (w *wildcardRun) pickHost(j int) bool {
	for !w.s.serverShuttingDown() && !w.s.instanceInterrupted(w.req.InstanceID) {
		host := w.hosts[j]
		child := w.child(host)
		if child == nil || child.ID != "" || isMandatoryWildcardEntry(host, w.subject) || !w.checksHosts() {
			break
		}
		if w.hostAnswers(w.ctx, host) {
			child.StopReason = ""
			break
		}
		if child.StopReason == stopReasonHostUnreachable || j == len(w.hosts)-1 {
			log.Printf("[INFO] Subdomain %d/%d skipped, nothing answers: %s", j+1, len(w.hosts), host)
			w.recordUnreachable(j, child)
			return false
		}
		log.Printf("[INFO] Subdomain %d/%d does not answer, trying it again at the end: %s", j+1, len(w.hosts), host)
		child.StopReason = stopReasonHostUnreachable
		w.hosts = append(append(w.hosts[:j:j], w.hosts[j+1:]...), host)
		w.saveProgress(j, -1, "", "")
	}
	return true
}

// child returns the record's entry for host, or nil.
func (w *wildcardRun) child(host string) *SubScanSummary {
	w.loadRecord()
	if w.record == nil {
		return nil
	}
	for i := range w.record.SubScans {
		if w.record.SubScans[i].Target == host {
			return &w.record.SubScans[i]
		}
	}
	return nil
}

// recordUnreachable settles host j without a session.
func (w *wildcardRun) recordUnreachable(j int, child *SubScanSummary) {
	host := w.hosts[j]
	child.Status, child.Completion, child.StopReason = "finished", "partial", stopReasonHostUnreachable
	w.saveProgress(j+1, -1, "", "")
	w.broadcast(WSEvent{
		Type:           "message",
		Content:        fmt.Sprintf("[PHASE 2] Subdomain %d/%d skipped: %s did not answer, neither at its turn nor after the other hosts.", j+1, len(w.hosts), host),
		Target:         host,
		TargetIndex:    w.idx + 1,
		TotalTargets:   w.total,
		SubTargetIndex: j + 1,
		SubTargetTotal: len(w.hosts),
		ParentTarget:   w.target,
	})
}

// neverAnswered reports a host that was passed over without a session.
func (summary SubScanSummary) neverAnswered() bool {
	return summary.ID == "" && summary.StopReason == stopReasonHostUnreachable && isTerminalScanStatus(summary.Status)
}
