package agent

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/codesearch"
)

// hitCounter is a loopback listener standing in for a service on the
// scanning machine; it counts every request it receives.
func hitCounter(t *testing.T, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if h != nil {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func serverPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	_, p, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// sourceTestAgent returns an agent for one scan context whose whitebox source
// is repo, with the given local-machine guard.
func sourceTestAgent(t *testing.T, guard scopeguard.Config, repo string, untrusted bool) (*Agent, *scanctx.ScanContext, chan Event) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	sctx := scanctx.New(t.Name(), t.TempDir())
	t.Cleanup(sctx.Close)
	t.Cleanup(func() { codesearch.SetSourceRoot(sctx.ID, "") })
	events := make(chan Event, 256)
	a := NewAgent(&config.Config{MaxIterations: 1, SkillsDir: t.TempDir()}, "root", events, guard, sctx)
	t.Cleanup(a.Stop)
	a.SetSourceRepo(repo)
	a.SetSourceUntrusted(untrusted)
	return a, sctx, events
}

func drainEvents(events chan Event) []Event {
	var out []Event
	for {
		select {
		case e := <-events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func requireSourceUnavailable(t *testing.T, events chan Event, sctx *scanctx.ScanContext) {
	t.Helper()
	if root := codesearch.GetSourceRoot(sctx.ID); root != "" {
		t.Fatalf("source root = %q, want none", root)
	}
	for _, e := range drainEvents(events) {
		if e.Type == "error" && strings.Contains(e.Content, "Whitebox source unavailable") {
			return
		}
	}
	t.Fatal("no 'Whitebox source unavailable' event")
}

// A source_repo from a machine API token must not make the scanner connect to
// its own loopback services, by address or by name: the scan's own requests
// may not go there either.
func TestUntrustedSourceCloneRefusesScannerLoopback(t *testing.T) {
	srv, hits := hitCounter(t, nil)
	port := serverPort(t, srv)
	for _, repo := range []string{
		srv.URL + "/repo.git",
		"http://localhost:" + strconv.Itoa(port) + "/repo.git",
	} {
		t.Run(repo, func(t *testing.T) {
			a, sctx, events := sourceTestAgent(t, scopeguard.Config{BindAddr: "127.0.0.1"}, repo, true)
			a.prepareScanEnvironment()
			if n := hits.Load(); n != 0 {
				t.Fatalf("untrusted clone reached the scanner's loopback service (%d requests)", n)
			}
			requireSourceUnavailable(t, events, sctx)
		})
	}
}

// A redirect from a reachable origin must not take the clone to a refused
// destination either: git follows it itself, so the check has to apply to
// every connection, not only to the URL the request names.
func TestUntrustedSourceCloneRefusesRedirectToScannerLoopback(t *testing.T) {
	inner, innerHits := hitCounter(t, nil)
	outer, outerHits := hitCounter(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL+r.URL.Path+"?"+r.URL.RawQuery, http.StatusFound)
	})
	// Only the outer listener's port is opened to the scan (as a provisioned
	// code scan's port would be), standing in for a reachable origin.
	guard := scopeguard.Config{BindAddr: "127.0.0.1", AllowLoopbackPorts: []int{serverPort(t, outer)}}
	a, sctx, events := sourceTestAgent(t, guard, outer.URL+"/repo.git", true)
	a.prepareScanEnvironment()
	if outerHits.Load() == 0 {
		t.Fatal("the allowed origin was never asked: the guard refused too much")
	}
	if n := innerHits.Load(); n != 0 {
		t.Fatalf("a redirect took the untrusted clone to a refused loopback service (%d requests)", n)
	}
	requireSourceUnavailable(t, events, sctx)
}

// An operator's own source_repo keeps working as before: the operator may
// clone from a git server on their own machine.
func TestOperatorSourceCloneUnchanged(t *testing.T) {
	srv, hits := hitCounter(t, nil)
	a, _, _ := sourceTestAgent(t, scopeguard.Config{BindAddr: "127.0.0.1"}, srv.URL+"/repo.git", false)
	a.prepareScanEnvironment()
	if hits.Load() == 0 {
		t.Fatal("operator clone of a local git server must still be attempted")
	}
}

// A delegated agent clones the source itself when the root could not, so it
// must inherit the untrusted mark along with the reference.
func TestDelegatedAgentInheritsUntrustedSource(t *testing.T) {
	srv, hits := hitCounter(t, nil)
	root, sctx, events := sourceTestAgent(t, scopeguard.Config{BindAddr: "127.0.0.1"}, srv.URL+"/repo.git", true)
	root.prepareScanEnvironment()
	requireSourceUnavailable(t, events, sctx)

	subEvents := make(chan Event, 256)
	sub := NewAgent(root.cfg, "sub", subEvents, root.localGuard, sctx)
	t.Cleanup(sub.Stop)
	root.inheritScanInputs(sub)
	if sub.sourceRepo != root.sourceRepo || !sub.sourceUntrusted {
		t.Fatalf("delegated agent source = %q untrusted=%v, want %q untrusted=true", sub.sourceRepo, sub.sourceUntrusted, root.sourceRepo)
	}
	sub.prepareScanEnvironment()
	if n := hits.Load(); n != 0 {
		t.Fatalf("a delegated agent cloned the untrusted source unguarded (%d requests)", n)
	}
	requireSourceUnavailable(t, subEvents, sctx)
}
