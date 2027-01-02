// Package portcheck finds open TCP ports through an HTTP proxy.
//
// When all scan traffic must go through a proxy, scan commands run in a network
// whose only way out is that proxy. Port scanners build their own packets and
// look up names themselves, so nmap and naabu cannot work there: they fail, or
// wait for a name lookup until something ends them. In that mode the terminal
// puts stand-ins for both programs on the PATH. They run this package, which
// asks the proxy for a connection (CONNECT) to each port instead.
package portcheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// Flag is the hidden first argument that makes the xalgorix program run a port
// check. The scanner's name and its arguments follow.
const Flag = "--proxy-port-check"

// UserAgentEnv names the variable with the User-Agent for version detection.
const UserAgentEnv = "XALGORIX_PORT_CHECK_UA"

const (
	maxInFlight       = 50
	defaultInterval   = 50 * time.Millisecond
	defaultHostBudget = 10 * time.Minute
)

// Variables so that tests need not wait.
var (
	connectTimeout = 7 * time.Second
	bannerTimeout  = 3 * time.Second
)

// controlPorts are almost never in use. A connection to both of them means
// that the proxy, or something in front of the target, accepts every port.
var controlPorts = []int{1, 47811}

type portState int

const (
	stateNoProxy  portState = iota // the proxy could not be used, so nothing is known
	stateNoAnswer                  // not reached within the time allowed
	stateClosed                    // no connection
	stateDenied                    // the proxy does not allow this port
	stateUnproven                  // connected, but every port does here and this one said nothing
	stateOpen
)

type portResult struct {
	port    int
	state   portState
	version string
}

type hostResult struct {
	host       string
	ports      []portResult // the ports that were checked
	skipped    int          // ports left when the time for this host ran out
	acceptsAll bool
	noProxy    bool // the proxy did not work, so nothing is known
}

type checker struct {
	proxy     *url.URL
	interval  time.Duration
	budget    time.Duration
	versions  bool
	userAgent string
}

// checkHost checks the ports in the given order, so that the likeliest ones are
// done if the time runs out.
func (c *checker) checkHost(ctx context.Context, host string, ports []int) hostResult {
	ctx, cancel := context.WithTimeout(ctx, c.budget)
	defer cancel()
	res := hostResult{host: host}
	pace := time.NewTicker(c.interval)
	defer pace.Stop()

	// Whether an accepted connection means anything is asked at the same time as
	// the ports themselves; only ports that open wait for the answer.
	control := make(chan struct{})
	go func() {
		defer close(control)
		opened := 0
		for _, r := range c.checkPorts(ctx, pace, host, controlPorts, nil) {
			if r.state == stateOpen {
				opened++
			}
		}
		res.acceptsAll = opened == len(controlPorts)
	}()
	res.ports = c.checkPorts(ctx, pace, host, ports, func() bool {
		<-control
		return res.acceptsAll || ctx.Err() != nil
	})
	<-control
	res.skipped = len(ports) - len(res.ports)
	slices.SortFunc(res.ports, func(a, b portResult) int { return a.port - b.port })
	res.noProxy = slices.ContainsFunc(res.ports, func(r portResult) bool { return r.state == stateNoProxy }) &&
		!slices.ContainsFunc(res.ports, func(r portResult) bool { return r.state > stateNoAnswer })
	return res
}

// checkPorts returns a result for every port it started before ctx ended.
// needProof says whether an open port must also answer; nil means no.
func (c *checker) checkPorts(ctx context.Context, pace *time.Ticker, host string, ports []int, needProof func() bool) []portResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []portResult
		slots   = make(chan struct{}, maxInFlight)
	)
	for _, port := range ports {
		select {
		case <-ctx.Done():
		case <-pace.C:
		}
		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			r := c.checkPort(ctx, host, port, needProof)
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results
}

func (c *checker) checkPort(ctx context.Context, host string, port int, needProof func() bool) portResult {
	r := portResult{port: port}
	conn, state := c.connect(ctx, host, port)
	if state == stateNoProxy { // one more try: another upstream may work
		conn, state = c.connect(ctx, host, port)
	}
	r.state = state
	if state != stateOpen {
		return r
	}
	proof := needProof != nil && needProof()
	if needProof == nil || !c.versions && !proof {
		_ = conn.Close()
		return r
	}
	answered, version := c.identify(ctx, conn, host, port)
	r.version = version
	if proof && !answered {
		r.state = stateUnproven
	}
	return r
}

// connect asks the proxy for a connection to the port.
func (c *checker) connect(ctx context.Context, host string, port int) (net.Conn, portState) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.proxy.Host)
	if err != nil {
		return nil, stateNoProxy
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	target := net.JoinHostPort(host, fmt.Sprint(port))
	reader := bufio.NewReader(conn)
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: 1\r\n\r\n", target, target, egressproxy.PortCheckHeader)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	}
	if err != nil {
		_ = conn.Close()
		return nil, stateNoAnswer
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_ = conn.SetDeadline(time.Time{})
		return &bufferedConn{Conn: conn, r: reader}, stateOpen
	}
	_ = conn.Close()
	switch reason := resp.Header.Get("Proxy-Status"); {
	case strings.HasSuffix(reason, egressproxy.ConnectDenied):
		return nil, stateDenied
	case strings.HasSuffix(reason, egressproxy.ConnectTimedOut):
		return nil, stateNoAnswer
	case strings.HasSuffix(reason, egressproxy.ConnectNoProxy):
		return nil, stateNoProxy
	}
	return nil, stateClosed
}

// bufferedConn reads what arrived together with the proxy's reply first.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// identify closes conn. It reports whether the service sent anything, and what
// it said about itself: a greeting, or the Server header of an HTTP answer.
func (c *checker) identify(ctx context.Context, conn net.Conn, host string, port int) (answered bool, version string) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if !likelyTLS(port) {
		greeting, err := readSome(conn, bannerTimeout)
		if len(greeting) > 0 {
			_ = conn.Close()
			return true, firstLine(greeting)
		}
		wantsTLS := false
		if isTimeout(err) { // connected, and waiting for us to speak
			answered, version, wantsTLS = c.askHTTP(conn, host)
		}
		_ = conn.Close()
		if answered && !wantsTLS {
			return true, version
		}
		// Something that is silent or asked for it may speak TLS.
		var state portState
		if conn, state = c.connect(ctx, host, port); state != stateOpen {
			return answered, version
		}
		stopSecond := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stopSecond()
	}
	defer func() { _ = conn.Close() }()
	// The certificate does not matter: nothing is sent that needs protection.
	secure := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // G402: see above
	_ = conn.SetDeadline(time.Now().Add(bannerTimeout))
	if err := secure.Handshake(); err != nil {
		var alert tls.AlertError
		var record tls.RecordHeaderError
		// An alert or a reply in another protocol is still an answer.
		return answered || errors.As(err, &alert) || errors.As(err, &record), version
	}
	_, version, _ = c.askHTTP(secure, host)
	return true, strings.TrimSpace("TLS " + version)
}

// askHTTP sends one HEAD request.
func (c *checker) askHTTP(conn net.Conn, host string) (answered bool, server string, wantsTLS bool) {
	_ = conn.SetDeadline(time.Now().Add(bannerTimeout))
	if _, err := fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n", host, c.userAgent); err != nil {
		return false, "", false
	}
	reply, _ := readSome(conn, bannerTimeout)
	if len(reply) == 0 {
		return false, "", false
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(reply))), &http.Request{Method: http.MethodHead})
	if err != nil {
		return true, firstLine(reply), false
	}
	_ = resp.Body.Close()
	server = strings.TrimSpace("HTTP " + printable(resp.Header.Get("Server")))
	return true, server, resp.StatusCode == http.StatusBadRequest
}

func readSome(r net.Conn, wait time.Duration) ([]byte, error) {
	_ = r.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, err := r.Read(buf)
	return buf[:n], err
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func likelyTLS(port int) bool {
	switch port {
	case 443, 465, 636, 853, 993, 995, 2053, 2083, 2087, 2096, 4443, 8443, 9443, 10443:
		return true
	}
	return false
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return printable(line)
}

// printable keeps what a target sends from changing the output's layout.
func printable(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return ' '
		}
		return r
	}, s))
	return s[:min(len(s), 80)]
}

// Run checks the targets that the arguments of program ("nmap" or "naabu") name
// and prints the result the way that program would. It returns the exit code.
func Run(ctx context.Context, program string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseArgs(program, args, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s through the proxy: %v\n", program, err)
		return 2
	}
	proxyURL, err := url.Parse(getenv("HTTPS_PROXY"))
	if err != nil || proxyURL.Host == "" {
		_, _ = fmt.Fprintf(stderr, "%s through the proxy: no proxy is set\n", program)
		return 2
	}
	c := &checker{proxy: proxyURL, interval: defaultInterval, budget: defaultHostBudget, versions: opts.versions, userAgent: getenv(UserAgentEnv)}
	if opts.interval > 0 {
		c.interval = opts.interval
	}
	// The scan's own limit holds whatever the command asks for.
	if ms, err := time.ParseDuration(getenv("XALGORIX_RATE_DELAY_MS") + "ms"); err == nil {
		c.interval = max(c.interval, ms)
	}
	if opts.hostBudget > 0 {
		c.budget = min(c.budget, opts.hostBudget)
	}
	if c.userAgent == "" {
		c.userAgent = "Mozilla/5.0"
	}

	started := time.Now()
	out := newReport(program, opts, stdout, stderr)
	failed := 0
	for _, host := range opts.targets {
		if ctx.Err() != nil {
			break
		}
		if !out.host(c.checkHost(ctx, host, opts.ports)) {
			failed++
		}
	}
	out.finish(time.Since(started))
	if err := out.save(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s through the proxy: %v\n", program, err)
		return 1
	}
	if failed == len(opts.targets) {
		return 1
	}
	return 0
}
