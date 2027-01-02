package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// Stopping a scan must end the request it is waiting for. It used to wait for
// the target's answer or the request's own timeout.
func TestStopEndsARunningRequest(t *testing.T) {
	waiting := make(chan struct{}, 10)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		waiting <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	for name, call := range map[string]func(ag *Agent, hypothesis string) (tools.Result, error){
		"batch_probe": func(ag *Agent, _ string) (tools.Result, error) {
			return ag.batchProbeTool(map[string]string{"class": "path_traversal", "targets": fmt.Sprintf(`[{"url":"%s/a/"}]`, srv.URL)})
		},
		"probe_hypothesis": func(ag *Agent, hypothesis string) (tools.Result, error) {
			return ag.probeHypothesisTool(map[string]string{"hypothesis_id": hypothesis})
		},
	} {
		t.Run(name, func(t *testing.T) {
			ag := newBatchAgent(t, srv.URL)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			ag.ctx = ctx
			h := ag.scanCtx.Ledger.Upsert(scanctx.Hypothesis{Title: "route", VulnClass: "idor", Endpoint: "/a", Target: srv.URL, Status: scanctx.HypothesisQueued})
			done := make(chan error, 1)
			go func() {
				_, err := call(ag, h.ID)
				done <- err
			}()
			<-waiting
			stop()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the tool call is still waiting 5s after the stop")
			}
			if got, _ := ag.scanCtx.Ledger.Get(h.ID); got.Status != scanctx.HypothesisQueued {
				t.Errorf("the stop changed the hypothesis to %q", got.Status)
			}
		})
	}
}
