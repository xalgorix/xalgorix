package proxy

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// A rejected peer must be disconnected before the bridge reads its request,
// and the listener must keep serving allowed peers afterwards.
func TestClientFilterListenerDropsRejectedPeers(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var allowed atomic.Bool
	var served atomic.Int32
	ln := &clientFilterListener{Listener: inner, allow: func(net.IP) bool { return allowed.Load() }}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			served.Add(1)
			_, _ = io.WriteString(w, "served")
		}),
		ReadHeaderTimeout: time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	url := "http://" + inner.Addr().String() + "/"
	if resp, err := client.Get(url); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("rejected peer was served (status %d)", resp.StatusCode)
	}
	if served.Load() != 0 {
		t.Fatal("handler ran for a rejected peer")
	}

	allowed.Store(true)
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("allowed peer after a rejection: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "served" || served.Load() != 1 {
		t.Fatalf("allowed peer not served: %q (handler calls %d)", body, served.Load())
	}
}
