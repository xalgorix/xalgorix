package httpclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An answer that stalls after its first bytes fails the read at the timeout.
// KeepPartialBody returns what arrived, marked Truncated; without it the
// request fails as before.
func TestSendRawKeepPartialBody(t *testing.T) {
	const sent = 60 * 1024
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "200000")
		_, _ = w.Write([]byte(strings.Repeat("A", sent)))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	req := RawRequest{URL: srv.URL, TimeoutSec: 1, MaxBodyBytes: MaxBodyBytesHard}
	if resp, err := SendRaw(req); err == nil {
		t.Fatalf("a stalled answer was returned without KeepPartialBody: %d bytes, truncated=%v", len(resp.Body), resp.Truncated)
	}

	req.KeepPartialBody = true
	resp, err := SendRaw(req)
	if err != nil {
		t.Fatalf("KeepPartialBody: %v", err)
	}
	if !resp.Truncated || len(resp.Body) != sent || resp.BodyLen != sent || resp.StatusCode != http.StatusOK {
		t.Errorf("got status %d, %d bytes (BodyLen %d), truncated=%v; want 200, %d bytes, truncated", resp.StatusCode, len(resp.Body), resp.BodyLen, resp.Truncated, sent)
	}
}

// A body longer than the cap is cut at the cap whether or not
// KeepPartialBody is set.
func TestSendRawCapWithKeepPartialBody(t *testing.T) {
	srv := sizedServer(t, 70*1024)
	defer srv.Close()
	for _, keep := range []bool{false, true} {
		resp, err := SendRaw(RawRequest{URL: srv.URL, KeepPartialBody: keep})
		if err != nil {
			t.Fatalf("keep=%v: %v", keep, err)
		}
		if !resp.Truncated || len(resp.Body) != maxBodyBytes || resp.BodyLen != maxBodyBytes+1 {
			t.Errorf("keep=%v: %d bytes (BodyLen %d), truncated=%v; want %d, %d, truncated", keep, len(resp.Body), resp.BodyLen, resp.Truncated, maxBodyBytes, maxBodyBytes+1)
		}
	}
}
