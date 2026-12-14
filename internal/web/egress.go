package web

import (
	"net/http"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/proxy"
)

// egressReportMaxAge is how long probed egress IPs are reused before the
// upstreams are asked again. Which proxy is active is always reported live.
const egressReportMaxAge = 5 * time.Minute

// egressStatusFunc is swapped in tests.
var egressStatusFunc = proxy.EgressStatus

// handleEgress serves GET /api/egress: the public IP addresses outbound scan
// traffic leaves from, in upstream order, with the one in use marked active.
// A front end can show these so users know which addresses to allowlist,
// without hard-coding them. The response never includes proxy hosts, ports,
// or credentials, so machine API tokens may read it.
func (s *Server) handleEgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONStatus(w, http.StatusOK, egressStatusFunc(r.Context(), proxy.DefaultEgressEchoURL, egressReportMaxAge))
}
