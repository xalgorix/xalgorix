package web

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// fakeProbe answers lookups from a table and dials from a list of open ports.
func fakeProbe(names map[string]string, aliases map[string]string, open ...string) (hostProbe, *[]string) {
	var mu sync.Mutex
	var dialed []string
	return hostProbe{
		lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch address := names[host]; address {
			case "":
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			case "broken":
				return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
			default:
				return []net.IPAddr{{IP: net.ParseIP(address)}}, nil
			}
		},
		alias: func(_ context.Context, host string) (string, error) {
			switch alias := aliases[host]; alias {
			case "":
				return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			case "broken":
				return "", &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
			default:
				return alias, nil
			}
		},
		dial: func(_ context.Context, address string) error {
			mu.Lock()
			defer mu.Unlock()
			dialed = append(dialed, address)
			if slices.Contains(open, address) {
				return nil
			}
			if strings.HasPrefix(address, "192.0.2.9:") {
				return &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
			return errors.New("i/o timeout")
		},
	}, &dialed
}

func TestHostAnswers(t *testing.T) {
	names := map[string]string{
		"web.example.test": "192.0.2.1", "odd-port.example.test": "192.0.2.2", "silent.example.test": "192.0.2.3",
		"closed.example.test": "192.0.2.9", "resolver-down.example.test": "broken",
	}
	aliases := map[string]string{"dangling.example.test": "old-app.hosting.test.", "gone.example.test": "gone.example.test.", "alias-unknown.example.test": "broken"}
	probe, dialed := fakeProbe(names, aliases, "192.0.2.1:443", "192.0.2.2:8443")
	for host, want := range map[string]bool{
		"web.example.test":           true,
		"odd-port.example.test":      true,
		"closed.example.test":        true, // refuses connections, so a machine is there
		"resolver-down.example.test": true, // the fault may be on this side
		"dangling.example.test":      true, // can be taken over
		"alias-unknown.example.test": true,
		"silent.example.test":        false,
		"gone.example.test":          false,
		"never-existed.example.test": false,
	} {
		if got := probe.answers(context.Background(), host); got != want {
			t.Errorf("%s answers = %v, want %v", host, got, want)
		}
	}
	tries := 0
	for _, address := range *dialed {
		if address == "192.0.2.3:443" {
			tries++
		}
	}
	if tries != 2 {
		t.Errorf("a silent host was tried %d times on 443, want 2", tries)
	}

	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if !probe.answers(stopped, "silent.example.test") {
		t.Error("a check cut short by a stop counts as no answer")
	}
}

func TestHostProbePausesBetweenConnections(t *testing.T) {
	probe, _ := fakeProbe(map[string]string{"silent.example.test": "192.0.2.3"}, nil)
	probe.pause = time.Millisecond
	started := time.Now()
	probe.answers(context.Background(), "silent.example.test")
	if want := time.Duration(2*len(webPorts)+len(commonPorts)) * time.Millisecond; time.Since(started) < want {
		t.Errorf("took %s, want at least %s", time.Since(started), want)
	}
}

func TestRealProbeNeverDialsThisMachine(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := newTestServer(t, nil)
	if err := newHostProbe(0, s.localGuard(nil)).dial(context.Background(), listener.Addr().String()); err == nil {
		t.Fatal("connected to this machine")
	}
}

// deadHostRun is a wildcard run whose supplied target was scanned already.
func deadHostRun(t *testing.T, id string, cfg *config.Config, mutate func(*ScanRequest), hosts ...string) (*Server, func() ScanRecord) {
	t.Helper()
	s := newTestServer(t, nil)
	s.instances[id] = &ScanInstance{ID: id, ScanMode: "wildcard", Status: "running"}
	dir := s.makeScanDir("example.test")
	children := []SubScanSummary{{
		ID: "root-child", Target: "example.test", Status: "finished", Completion: "full",
		PlanPresent: true, PlanTasksTotal: 3, PlanTasksCompleted: 3,
	}}
	for _, host := range hosts {
		children = append(children, SubScanSummary{Target: host, Status: "pending"})
	}
	s.saveScanRecordTo(&ScanRecord{
		ID: id + "-parent", InstanceID: id, Target: "example.test", ScanMode: "wildcard", Status: "running",
		Discovery: &SubScanSummary{ID: "discovery", Status: "finished", Completion: "full"}, SubScans: children,
	}, dir)
	req := ScanRequest{InstanceID: id, ScanMode: "wildcard", IsResume: true, ResumeScanDir: dir, ResumeDiscoveryDone: true,
		ResumeSubdomains: append([]string{"example.test"}, hosts...), ResumeSubIndex: 1}
	if mutate != nil {
		mutate(&req)
	}
	return s, func() ScanRecord {
		s.runWildcardTarget(context.Background(), cfg, req, "example.test", 0, 1)
		parent, ok := loadScanRecordFromDir(dir)
		if !ok {
			t.Fatal("parent record missing")
		}
		return *parent
	}
}

func TestDeadHostsGetNoSession(t *testing.T) {
	s, run := deadHostRun(t, "dead-hosts", &config.Config{}, nil, "a.example.test", "b.example.test", "c.example.test")
	var asked []string
	s.hostAnswers = func(_ context.Context, host string) bool {
		asked = append(asked, strings.TrimSuffix(host, ".example.test"))
		return false
	}
	parent := run()

	if want := []string{"a", "b", "c", "a", "b", "c"}; !slices.Equal(asked, want) {
		t.Errorf("hosts asked: %v, want each at its turn and once more at the end: %v", asked, want)
	}
	if parent.Status != "finished" || parent.Completion != "partial" || parent.StopReason != "wildcard_assessment_incomplete" {
		t.Errorf("parent: status=%q completion=%q reason=%q", parent.Status, parent.Completion, parent.StopReason)
	}
	if !parent.PlanPresent || parent.PlanTasksTotal != 3 || parent.PlanTasksCompleted != 3 {
		t.Errorf("the plan totals of the scanned host are lost: %+v", parent)
	}
	if parent.SubScanTotal != 4 || parent.SubScanCompleted != 4 || parent.SubScanRemaining != 0 {
		t.Errorf("counters: total=%d completed=%d remaining=%d", parent.SubScanTotal, parent.SubScanCompleted, parent.SubScanRemaining)
	}
	for _, child := range parent.SubScans[1:] {
		if child.ID != "" || child.Status != "finished" || child.Completion != "partial" || child.StopReason != "target_unreachable" {
			t.Errorf("%s: %+v", child.Target, child)
		}
	}
}

// pickedHosts runs the host loop without sessions and returns the hosts that
// would have got one, in order.
func pickedHosts(t *testing.T, w *wildcardRun) []string {
	t.Helper()
	w.loadRecord()
	w.startInventory()
	var picked []string
	for j := w.next; j < len(w.hosts); j++ {
		if w.pickHost(j) {
			picked = append(picked, w.hosts[j])
			w.saveProgress(j+1, -1, "", "finished")
		}
	}
	return picked
}

func pickRun(t *testing.T, answers func(string) bool, hosts ...string) *wildcardRun {
	t.Helper()
	s := newTestServer(t, nil)
	s.instances["pick"] = &ScanInstance{ID: "pick", ScanMode: "wildcard", Status: "running"}
	dir := s.makeScanDir("example.test")
	s.saveScanRecordTo(&ScanRecord{ID: "pick-parent", InstanceID: "pick", Target: "example.test", ScanMode: "wildcard", Status: "running"}, dir)
	return &wildcardRun{
		s: s, ctx: context.Background(), cfg: &config.Config{}, req: ScanRequest{InstanceID: "pick", ScanMode: "wildcard"},
		target: "example.test", total: 1, subject: parseWildcardTarget("example.test"), scanDir: dir, hosts: hosts,
		hostAnswers: func(_ context.Context, host string) bool { return answers(host) },
	}
}

func TestHostThatComesBackIsScanned(t *testing.T) {
	asked := map[string]int{}
	w := pickRun(t, func(host string) bool {
		asked[host]++
		return host == "up.example.test" || (host == "late.example.test" && asked[host] == 2)
	}, "late.example.test", "dead.example.test", "up.example.test", "example.test")
	got := pickedHosts(t, w)
	if want := []string{"up.example.test", "example.test", "late.example.test"}; !slices.Equal(got, want) {
		t.Fatalf("scanned %v, want %v", got, want)
	}
	if asked["example.test"] != 0 {
		t.Error("the supplied target depends on the check")
	}
	if child := w.child("late.example.test"); child.StopReason != "" {
		t.Errorf("a host that came back keeps the reason %q", child.StopReason)
	}
}

// The list a restart reads back has the moved hosts at its end, and a host
// already put off once is not put off again.
func TestPutOffHostsSurviveARestart(t *testing.T) {
	w := pickRun(t, func(host string) bool { return host == "up.example.test" }, "dead.example.test", "up.example.test", "example.test")
	w.loadRecord()
	w.startInventory()
	if !w.pickHost(0) || w.hosts[0] != "up.example.test" {
		t.Fatalf("hosts: %v", w.hosts)
	}
	entry, err := w.s.loadQueueStateEntry(w.s.queueStatePathForInstance("pick"))
	if err != nil || entry.state == nil {
		t.Fatalf("queue state: %v", err)
	}
	want := []string{"up.example.test", "example.test", "dead.example.test"}
	if !slices.Equal(entry.state.WildcardSubdomains, want) || entry.state.WildcardSubIndex != 0 {
		t.Fatalf("saved hosts %v at %d, want %v at 0", entry.state.WildcardSubdomains, entry.state.WildcardSubIndex, want)
	}

	asked := 0
	resumed := *w
	resumed.record, resumed.next = nil, 2
	resumed.hosts = append([]string(nil), entry.state.WildcardSubdomains...)
	resumed.hostAnswers = func(context.Context, string) bool { asked++; return false }
	if got := pickedHosts(t, &resumed); len(got) != 0 || asked != 1 {
		t.Fatalf("after a restart scanned %v, asked %d times", got, asked)
	}
}

func TestHostsAreNotCheckedWhereThatIsNotAllowed(t *testing.T) {
	for name, change := range map[string]func(*wildcardRun){
		"passive recon":   func(w *wildcardRun) { w.req.ReconMode = "passive" },
		"passive testing": func(w *wildcardRun) { w.req.ScanIntensity = "passive" },
		"proxy":           func(w *wildcardRun) { w.cfg = &config.Config{ProxyRequired: true} },
	} {
		w := pickRun(t, func(host string) bool {
			t.Errorf("%s: contacted %s before its session", name, host)
			return false
		}, "a.example.test", "example.test")
		change(w)
		if got := pickedHosts(t, w); len(got) != 2 {
			t.Errorf("%s: scanned only %v", name, got)
		}
	}
}

func TestStartedHostIsNotCheckedAgain(t *testing.T) {
	w := pickRun(t, func(string) bool { return false }, "a.example.test", "example.test")
	w.loadRecord()
	w.startInventory()
	w.child("a.example.test").ID = "saved-session"
	if !w.pickHost(0) || w.hosts[0] != "a.example.test" {
		t.Fatal("an interrupted session was put off or dropped")
	}
}
