package auth

// stopFlow is the cancel side: it cancels the poller's context
// (which unblocks any in-flight HTTP exchange) and runs cleanup.
// Used by tests and by a future HTTP-layer cancel surface.
//
// stopFlow is safe to call concurrently with the poller's
// finishFlow — the underlying sync.Once guarantees at most one
// signal on done, and the cancel is idempotent.
func (d *deviceCodeDriver) stopFlow(flowID string, reason error) {
	raw, ok := d.flows.LoadAndDelete(flowID)
	if !ok {
		return
	}
	flow, ok := raw.(*deviceFlow)
	if !ok {
		return
	}
	if flow.cancel != nil {
		flow.cancel()
	}
	d.finishFlow(flow, reason)
}
