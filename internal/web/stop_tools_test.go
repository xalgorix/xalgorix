package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// A stop has to reach the commands of a scan at once, not when its session is
// cleaned up: one that is still being set up would start in between.
func TestStoppingAScanCancelsItsTools(t *testing.T) {
	const id = "stop-tools-0001"
	for name, stop := range map[string]func(s *Server, inst *ScanInstance){
		"stop": func(s *Server, _ *ScanInstance) {
			s.handleInstanceAction(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/instances/"+id+"/stop", nil))
		},
		"pause": func(s *Server, _ *ScanInstance) {
			s.handleInstanceAction(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/instances/"+id+"/pause", nil))
		},
		"stop all": func(s *Server, _ *ScanInstance) {
			s.handleStop(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/stop", nil))
		},
		"stalled": func(s *Server, inst *ScanInstance) { s.reapInstance(inst, time.Now()) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, nil)
			sctx := scanctx.New(id, t.TempDir())
			t.Cleanup(sctx.Close)
			inst := &ScanInstance{ID: id, Status: "running", WorkStarted: true, Targets: "https://stop.invalid/", ScanMode: "single", sctx: sctx}
			s.instancesMu.Lock()
			s.instances[id] = inst
			s.instancesMu.Unlock()
			stop(s, inst)
			if sctx.Ctx.Err() == nil {
				t.Error("the scan's tools were not canceled")
			}
		})
	}
}
