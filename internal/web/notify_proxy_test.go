package web

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// proxyRequest is what a test proxy saw: the method ("SOCKS" for a SOCKS5
// connect), the destination the client asked the proxy for (a CONNECT or
// SOCKS target, or the request line's host), the request-line target as sent
// and the Host header.
type proxyRequest struct {
	method, dest, uri, host string
}

type proxyLog struct {
	mu   sync.Mutex
	reqs []proxyRequest
}

func (l *proxyLog) add(r proxyRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r)
}

func (l *proxyLog) all() []proxyRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]proxyRequest(nil), l.reqs...)
}

// listenLoopback listens on 127.0.0.1, over TLS when tlsCfg is set, and
// serves each connection with serve.
func listenLoopback(t *testing.T, tlsCfg *tls.Config, serve func(net.Conn)) net.Listener {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln
}

// readRequestHead reads a request line and headers as sent (net/http would
// fold the Host header into an absolute request line's host).
func readRequestHead(br *bufio.Reader) (method, target string, hdr textproto.MIMEHeader, ok bool) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return "", "", nil, false
	}
	hdr, err = tp.ReadMIMEHeader()
	if err != nil {
		return "", "", nil, false
	}
	parts := strings.Fields(line)
	if len(parts) != 3 {
		return "", "", nil, false
	}
	return parts[0], parts[1], hdr, true
}

// answer204 drains the request body and answers 204.
func answer204(conn net.Conn, br *bufio.Reader, hdr textproto.MIMEHeader) {
	if n, err := strconv.ParseInt(hdr.Get("Content-Length"), 10, 64); err == nil && n > 0 {
		_, _ = io.CopyN(io.Discard, br, n)
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
}

// pipe joins conn to a new connection to tunnelTo until either side closes.
func pipe(conn net.Conn, br *bufio.Reader, tunnelTo string) {
	up, err := net.Dial("tcp", tunnelTo)
	if err != nil {
		return
	}
	defer up.Close()
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(conn, up)
}

// recordingProxy is an HTTP forward proxy on loopback (https:// when tlsCfg
// is set) that records each request and never resolves or dials the
// destination: plain requests get a 204, and a CONNECT is tunneled to
// tunnelTo when set and refused otherwise.
func recordingProxy(t *testing.T, tunnelTo string, tlsCfg *tls.Config) (*url.URL, *proxyLog) {
	t.Helper()
	log := &proxyLog{}
	ln := listenLoopback(t, tlsCfg, func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		method, target, hdr, ok := readRequestHead(br)
		if !ok {
			return
		}
		dest := target
		if method != http.MethodConnect {
			if u, err := url.Parse(target); err == nil {
				dest = u.Host
			}
		}
		log.add(proxyRequest{method: method, dest: dest, uri: target, host: hdr.Get("Host")})
		switch {
		case method != http.MethodConnect:
			answer204(conn, br, hdr)
		case tunnelTo == "":
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		default:
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
			pipe(conn, br, tunnelTo)
		}
	})
	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
	}
	u, _ := url.Parse(scheme + "://" + ln.Addr().String())
	return u, log
}

// socksProxy is a SOCKS5 proxy on loopback that records the target it is
// asked for (a name target is recorded as "name:" + name) and then the
// request sent through it, which it answers with a 204.
func socksProxy(t *testing.T) (*url.URL, *proxyLog) {
	t.Helper()
	log := &proxyLog{}
	ln := listenLoopback(t, nil, func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		var greet [2]byte
		if _, err := io.ReadFull(br, greet[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(br, make([]byte, greet[1])); err != nil {
			return
		}
		_, _ = conn.Write([]byte{5, 0})
		var head [4]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			return
		}
		var host string
		switch head[3] {
		case 1, 4:
			b := make([]byte, map[byte]int{1: 4, 4: 16}[head[3]])
			_, _ = io.ReadFull(br, b)
			host = net.IP(b).String()
		case 3:
			n, _ := br.ReadByte()
			b := make([]byte, n)
			_, _ = io.ReadFull(br, b)
			host = "name:" + string(b)
		}
		var port [2]byte
		_, _ = io.ReadFull(br, port[:])
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		method, target, hdr, ok := readRequestHead(br)
		if !ok {
			return
		}
		dest := net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1])))
		log.add(proxyRequest{method: "SOCKS " + method, dest: dest, uri: target, host: hdr.Get("Host")})
		answer204(conn, br, hdr)
	})
	u, _ := url.Parse("socks5://" + ln.Addr().String())
	return u, log
}

// loopbackOnlyCert is a self-signed certificate for 127.0.0.1 only.
func loopbackOnlyCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test proxy"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert
}

// tlsSink is an HTTPS server whose certificate is issued for example.com,
// counting the requests that reach it.
func tlsSink(t *testing.T) (*httptest.Server, *x509.CertPool, func() int) {
	t.Helper()
	var mu sync.Mutex
	hits := 0
	sink := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(sink.Close)
	roots := x509.NewCertPool()
	roots.AddCert(sink.Certificate())
	return sink, roots, func() int {
		mu.Lock()
		defer mu.Unlock()
		return hits
	}
}

// useEgressProxy makes notificationClient see proxyURL as the environment's
// egress proxy for every destination.
func useEgressProxy(t *testing.T, proxyURL *url.URL, tlsConfig *tls.Config) {
	t.Helper()
	useEgressProxyFunc(t, http.ProxyURL(proxyURL), tlsConfig)
}

func useEgressProxyFunc(t *testing.T, proxyFor func(*http.Request) (*url.URL, error), tlsConfig *tls.Config) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = &http.Transport{Proxy: proxyFor, TLSClientConfig: tlsConfig}
	t.Cleanup(func() { http.DefaultTransport = prev })
}

// treatProxyAsRemote makes notificationClient treat the loopback test proxy
// as a proxy on another machine.
func treatProxyAsRemote(t *testing.T) {
	t.Helper()
	prev := webhookProxyOnThisMachine
	webhookProxyOnThisMachine = func(*url.URL) bool { return false }
	t.Cleanup(func() { webhookProxyOnThisMachine = prev })
}

// stubLookup answers name lookups from answers; other names don't resolve.
func stubLookup(t *testing.T, answers map[string][]string) {
	t.Helper()
	prev := scopeguard.SetLookupHost(func(host string) ([]string, error) {
		if a, ok := answers[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	})
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })
}

func postWebhook(s *Server, webhook string) (int, error) {
	resp, err := s.notificationClient(webhook).Post(webhook, "application/json", strings.NewReader(`{}`))
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

func expectProxyRequests(t *testing.T, log *proxyLog, want ...proxyRequest) {
	t.Helper()
	got := log.all()
	if len(got) != len(want) {
		t.Fatalf("proxy saw %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("proxy request %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestNotificationProxyOnThisMachineGetsTheCheckedAddress(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)

	status, err := postWebhook(s, "http://example.com:8080/hook?wait=true")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("delivery through the local proxy: status %d, err %v", status, err)
	}
	// The request line carries the checked address; the Host header keeps
	// the name, and the query survives.
	expectProxyRequests(t, log, proxyRequest{
		method: http.MethodPost,
		dest:   "93.184.215.14:8080",
		uri:    "http://93.184.215.14:8080/hook?wait=true",
		host:   "example.com:8080",
	})
}

func TestNotificationProxyOnThisMachineRefusesARebindingName(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)

	// The name resolves to a public address when the webhook is accepted...
	answers := map[string][]string{"flip.example": {"93.184.215.14"}}
	stubLookup(t, answers)
	if err := s.validateScanWebhook("http://flip.example/hook"); err != nil {
		t.Fatalf("webhook refused at request time: %v", err)
	}

	// ...and to this machine or the metadata address when it is sent, or to
	// a public address alongside one of those.
	for _, rebound := range [][]string{
		{"127.0.0.1"},
		{"169.254.169.254"},
		{"0.0.0.0"},
		{"93.184.215.14", "127.0.0.1"},
	} {
		answers["flip.example"] = rebound
		if _, err := postWebhook(s, "http://flip.example/hook"); !errors.Is(err, errWebhookDestination) {
			t.Fatalf("rebound to %v: err %v, want a refused destination", rebound, err)
		}
	}
	// A name that doesn't resolve here could resolve to anything at the proxy.
	if _, err := postWebhook(s, "http://unresolvable.example/hook"); !errors.Is(err, errWebhookUnresolved) {
		t.Fatalf("unresolvable name: err %v, want errWebhookUnresolved", err)
	}
	expectProxyRequests(t, log)
}

func TestNotificationProxyStaysTheOneChosenForTheWebhookURL(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	// Like a NO_PROXY entry for IP addresses: no proxy for an IP literal.
	useEgressProxyFunc(t, func(r *http.Request) (*url.URL, error) {
		if net.ParseIP(r.URL.Hostname()) != nil {
			return nil, nil
		}
		return proxyURL, nil
	}, nil)

	status, err := postWebhook(s, "http://example.com:8080/hook")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("delivery: status %d, err %v", status, err)
	}
	expectProxyRequests(t, log, proxyRequest{
		method: http.MethodPost,
		dest:   "93.184.215.14:8080",
		uri:    "http://93.184.215.14:8080/hook",
		host:   "example.com:8080",
	})
}

func TestNotificationSOCKSProxyOnThisMachineConnectsToTheCheckedAddress(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := socksProxy(t)
	useEgressProxy(t, proxyURL, nil)

	status, err := postWebhook(s, "http://example.com:8080/hook?wait=true")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("delivery through the SOCKS proxy: status %d, err %v", status, err)
	}
	// SOCKS connects to the checked address and the request is written as to
	// the destination itself.
	expectProxyRequests(t, log, proxyRequest{
		method: "SOCKS " + http.MethodPost,
		dest:   "93.184.215.14:8080",
		uri:    "/hook?wait=true",
		host:   "example.com:8080",
	})
	if _, err := postWebhook(s, "http://rebind.example/hook"); err == nil {
		t.Fatal("a name resolving to loopback was sent through the SOCKS proxy")
	}
	if n := len(log.all()); n != 1 {
		t.Fatalf("SOCKS proxy saw %d connections, want 1", n)
	}
}

func TestNotificationRemoteProxyIsSentTheNameOnceChecked(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	treatProxyAsRemote(t)

	if status, err := postWebhook(s, "http://example.com:8080/hook"); err != nil || status != http.StatusNoContent {
		t.Fatalf("delivery through the remote proxy: status %d, err %v", status, err)
	}
	// rebind.example and meta.example resolve to loopback and the metadata
	// address here: refused at send time even though the proxy would resolve
	// the name itself.
	for _, refused := range []string{"http://rebind.example/hook", "http://meta.example/hook"} {
		if _, err := postWebhook(s, refused); !errors.Is(err, errWebhookDestination) {
			t.Fatalf("%s: err %v, want a refused destination", refused, err)
		}
	}
	// A name only the remote proxy can resolve still goes through, by name.
	if status, err := postWebhook(s, "http://relay.corp.internal/hook"); err != nil || status != http.StatusNoContent {
		t.Fatalf("proxy-only name: status %d, err %v", status, err)
	}
	expectProxyRequests(t, log,
		proxyRequest{
			method: http.MethodPost,
			dest:   "example.com:8080",
			uri:    "http://example.com:8080/hook",
			host:   "example.com:8080",
		},
		proxyRequest{
			method: http.MethodPost,
			dest:   "relay.corp.internal",
			uri:    "http://relay.corp.internal/hook",
			host:   "relay.corp.internal",
		},
	)
}

// A non-ASCII name only resolves in its IDNA ASCII form, which is also what
// net/http hands the proxy. The send-time check must look up that form, not
// skip the name as unresolvable.
func TestNotificationRemoteProxyChecksTheASCIIFormOfAnIDNName(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	treatProxyAsRemote(t)
	stubLookup(t, map[string][]string{
		"xn--bcher-kva.example":  {"127.0.0.1"},
		"xn--mnchen-3ya.example": {"93.184.215.14"},
	})

	if _, err := postWebhook(s, "http://bücher.example/hook"); !errors.Is(err, errWebhookDestination) {
		t.Fatalf("IDN name resolving to loopback: err %v, want a refused destination", err)
	}
	if _, err := postWebhook(s, "http://BÜCHER.example/hook"); !errors.Is(err, errWebhookDestination) {
		t.Fatalf("upper-case IDN name resolving to loopback: err %v, want a refused destination", err)
	}
	// Upper case maps to the same name for the lookup; the request line must
	// carry that checked form too, not a different encoding of the capitals.
	for _, webhook := range []string{"http://münchen.example:8080/hook", "http://MÜNCHEN.example:8080/hook"} {
		if status, err := postWebhook(s, webhook); err != nil || status != http.StatusNoContent {
			t.Fatalf("%s: status %d, err %v", webhook, status, err)
		}
	}
	// The proxy is sent the ASCII name that was checked.
	sent := proxyRequest{
		method: http.MethodPost,
		dest:   "xn--mnchen-3ya.example:8080",
		uri:    "http://xn--mnchen-3ya.example:8080/hook",
		host:   "xn--mnchen-3ya.example:8080",
	}
	expectProxyRequests(t, log, sent, sent)
}

func TestNotificationProxyOnThisMachinePinsAnIDNName(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	stubLookup(t, map[string][]string{"xn--mnchen-3ya.example": {"93.184.215.14"}})

	if status, err := postWebhook(s, "http://münchen.example:8080/hook"); err != nil || status != http.StatusNoContent {
		t.Fatalf("IDN delivery through the local proxy: status %d, err %v", status, err)
	}
	expectProxyRequests(t, log, proxyRequest{
		method: http.MethodPost,
		dest:   "93.184.215.14:8080",
		uri:    "http://93.184.215.14:8080/hook",
		host:   "xn--mnchen-3ya.example:8080",
	})
}

// Full-width digits and the ideographic full stop convert to the numeric and
// trailing-dot forms that some resolvers read as IPv4 addresses, here the
// metadata address. A proxy on another machine would resolve them itself, so
// they are refused before anything is sent, and when the webhook is set.
func TestNotificationRemoteProxyRefusesNumericFormsAfterIDNAConversion(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	treatProxyAsRemote(t)
	stubLookup(t, nil)

	for _, webhook := range []string{
		"http://０xa9fea9fe/latest/meta-data/",
		"http://２８５２０３９１６６/latest/meta-data/",
		"http://169.254.169.254。/latest/meta-data/",
		"https://０x7f.1/hook",
	} {
		if err := s.validateScanWebhook(webhook); !errors.Is(err, errWebhookDestination) {
			t.Errorf("validateScanWebhook(%q) = %v, want a refused destination", webhook, err)
		}
		if _, err := postWebhook(s, webhook); !errors.Is(err, errWebhookDestination) {
			t.Errorf("%s: err %v, want a refused destination", webhook, err)
		}
	}
	// More than one trailing dot (an empty label) is no real host; a proxy
	// that strips the extra dots would read the address form.
	for _, webhook := range []string{
		"http://169.254.169.254../latest/meta-data/",
		"http://0xa9fea9fe../latest/",
		"http://169.254.169.254。。/latest/meta-data/",
		"https://169.254.169.254..:80/latest/",
		"http://example..com/hook",
	} {
		if err := s.validateScanWebhook(webhook); !errors.Is(err, errWebhookURL) {
			t.Errorf("validateScanWebhook(%q) = %v, want an invalid webhook URL", webhook, err)
		}
		if _, err := postWebhook(s, webhook); !errors.Is(err, errWebhookURL) {
			t.Errorf("%s: err %v, want an invalid webhook URL", webhook, err)
		}
	}
	expectProxyRequests(t, log)
}

// An answer that can't be checked must not let the name through to a proxy
// that resolves it itself.
func TestNotificationRemoteProxyRefusesAnswersItCannotCheck(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	treatProxyAsRemote(t)
	stubLookup(t, map[string][]string{
		"zoned.example": {"fe80::1%eth0"},
		"junk.example":  {"not-an-address"},
		"mixed.example": {"93.184.215.14", "bogus"},
		"empty.example": {},
	})

	for _, name := range []string{"zoned.example", "junk.example", "mixed.example", "empty.example"} {
		if _, err := postWebhook(s, "http://"+name+"/hook"); !errors.Is(err, errWebhookDestination) {
			t.Fatalf("%s: err %v, want a refused destination", name, err)
		}
	}
	expectProxyRequests(t, log)
}

// A zone on an answer doesn't change the address it names: a public address
// with a zone is checked as that address and delivered.
func TestNotificationRemoteProxyChecksAZonedAnswerWithoutTheZone(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	proxyURL, log := recordingProxy(t, "", nil)
	useEgressProxy(t, proxyURL, nil)
	treatProxyAsRemote(t)
	stubLookup(t, map[string][]string{"zoned-public.example": {"2606:4700::1%eth0"}})

	if status, err := postWebhook(s, "http://zoned-public.example/hook"); err != nil || status != http.StatusNoContent {
		t.Fatalf("zoned public answer: status %d, err %v", status, err)
	}
	expectProxyRequests(t, log, proxyRequest{
		method: http.MethodPost,
		dest:   "zoned-public.example",
		uri:    "http://zoned-public.example/hook",
		host:   "zoned-public.example",
	})
}

func TestNotificationProxyOnThisMachineKeepsTheNameForTLS(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	sink, roots, hits := tlsSink(t)

	// The sink's certificate is issued for example.com; the tunnel goes to
	// the sink whatever address is asked for.
	proxyURL, log := recordingProxy(t, sink.Listener.Addr().String(), nil)
	useEgressProxy(t, proxyURL, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})

	status, err := postWebhook(s, "https://example.com/hook")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("TLS delivery through the local proxy: status %d, err %v", status, err)
	}
	expectProxyRequests(t, log, proxyRequest{
		method: http.MethodConnect,
		dest:   "93.184.215.14:443",
		uri:    "93.184.215.14:443",
		host:   "93.184.215.14:443",
	})
	if n := hits(); n != 1 {
		t.Fatalf("TLS sink received %d request(s), want 1", n)
	}
}

func TestNotificationHTTPSProxyOnThisMachineIsVerifiedByItsOwnName(t *testing.T) {
	s := newWebhookTestServer(t, nil)
	sink, roots, hits := tlsSink(t)
	// The proxy's certificate is valid for 127.0.0.1 only, so checking it
	// against the webhook's name would fail.
	proxyCert, proxyCA := loopbackOnlyCert(t)
	roots.AddCert(proxyCA)
	proxyURL, log := recordingProxy(t, sink.Listener.Addr().String(),
		&tls.Config{Certificates: []tls.Certificate{proxyCert}, MinVersion: tls.VersionTLS12})
	useEgressProxy(t, proxyURL, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})

	status, err := postWebhook(s, "https://example.com/hook")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("TLS delivery through an https:// proxy: status %d, err %v", status, err)
	}
	if got := log.all(); len(got) != 1 || got[0].method != http.MethodConnect || got[0].dest != "93.184.215.14:443" {
		t.Fatalf("proxy saw %+v, want one CONNECT to the checked address 93.184.215.14:443", got)
	}
	if n := hits(); n != 1 {
		t.Fatalf("TLS sink received %d request(s), want 1", n)
	}
}
