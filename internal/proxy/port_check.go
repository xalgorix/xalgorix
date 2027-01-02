package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

// PortCheckHeader marks a CONNECT request to the local bridge that asks whether
// a port is open. Most ports are closed, so a refusal is the answer and not a
// fault: it is not tried through another upstream, and it does not count against
// the upstream that reported it.
const PortCheckHeader = "X-Port-Check"

// How a connection for a port check failed, in the terms of RFC 9209. The
// bridge sends it in the Proxy-Status header.
const (
	ConnectRefused  = "connection_refused"
	ConnectTimedOut = "connection_timeout"
	ConnectDenied   = "http_request_denied"
	ConnectNoProxy  = "proxy_internal_error" // no upstream could be used, so nothing is known about the port
)

// bridgePortCheck opens a connection for a port check. Only an upstream that
// cannot be used itself is replaced by another one.
func (h *localHandler) bridgePortCheck(ctx context.Context, target string) (net.Conn, io.Reader, error) {
	err := errors.New("no upstream proxy available")
	tried := map[*Proxy]bool{}
	for range max(h.manager.poolLen(), 1) {
		prx := h.manager.pickUpstream()
		if prx == nil || tried[prx] {
			break
		}
		tried[prx] = true
		var conn net.Conn
		var reader io.Reader
		if conn, reader, err = dialThroughUpstream(ctx, prx, target); err == nil {
			h.manager.reportUpstream(prx, true)
			return conn, reader, nil
		}
		if ctx.Err() != nil || upstreamAnswered(err) {
			break
		}
		h.manager.reportUpstream(prx, false)
	}
	return nil, nil, err
}

// upstreamAnswered reports whether err is the upstream's own answer to the
// request, rather than a failure to reach or talk to the upstream.
func upstreamAnswered(err error) bool {
	var status *upstreamStatusError
	return errors.As(err, &status) || socksReply(err) != ""
}

// socksReply returns the reason a SOCKS5 server gave for a refusal. The package
// that speaks SOCKS5 passes it on only as text.
func socksReply(err error) string {
	if err == nil {
		return ""
	}
	_, reply, _ := strings.Cut(err.Error(), "unknown error ")
	return reply
}

// portCheckFailure names how the connection for a port check failed.
func portCheckFailure(err error) string {
	var status *upstreamStatusError
	var netErr net.Error
	reply := socksReply(err)
	switch {
	case errors.As(err, &status):
		switch status.code {
		case http.StatusGatewayTimeout, http.StatusRequestTimeout:
			return ConnectTimedOut
		case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusUnauthorized, http.StatusProxyAuthRequired:
			return ConnectDenied
		}
	case strings.Contains(reply, "not allowed"):
		return ConnectDenied
	case strings.Contains(reply, "TTL expired"), errors.As(err, &netErr) && netErr.Timeout():
		return ConnectTimedOut
	case reply == "":
		return ConnectNoProxy
	}
	return ConnectRefused
}
