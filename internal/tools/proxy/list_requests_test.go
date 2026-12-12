package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// fakeCaido serves the part of Caido's GraphQL API that list_requests uses.
// Like Caido, it rejects fields that are not on the Request type (there is
// no url field), returns requests oldest first unless the query orders them
// descending, and pages with opaque cursors.
type fakeCaido struct {
	total int
	node  func(id int) map[string]any

	mu     sync.Mutex
	firsts []int
	afters []string
}

var unknownRequestField = regexp.MustCompile(`\burl\b`)

func (f *fakeCaido) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errors":[{"message":"unauthorized"}]}`))
		return
	}
	var in struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if unknownRequestField.MatchString(in.Query) {
		_, _ = w.Write([]byte(`{"errors":[{"message":"Unknown field \"url\" on type \"Request\""}]}`))
		return
	}
	first, ok := in.Variables["first"].(float64)
	if !ok || first < 1 {
		_, _ = w.Write([]byte(`{"errors":[{"message":"variable first is required"}]}`))
		return
	}
	after, _ := in.Variables["after"].(string)
	f.mu.Lock()
	f.firsts = append(f.firsts, int(first))
	f.afters = append(f.afters, after)
	f.mu.Unlock()

	ids := make([]int, f.total)
	for i := range ids {
		ids[i] = i + 1
	}
	if strings.Contains(in.Query, "ordering: DESC") {
		for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
			ids[i], ids[j] = ids[j], ids[i]
		}
	}
	start := 0
	if after != "" {
		start = len(ids)
		for i, id := range ids {
			if "c"+strconv.Itoa(id) == after {
				start = i + 1
				break
			}
		}
	}
	end := min(start+int(first), len(ids))
	edges := []map[string]any{}
	var endCursor any
	for _, id := range ids[start:end] {
		cursor := "c" + strconv.Itoa(id)
		edges = append(edges, map[string]any{"cursor": cursor, "node": f.node(id)})
		endCursor = cursor
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"requests": map[string]any{
		"edges":    edges,
		"pageInfo": map[string]any{"hasNextPage": end < len(ids), "endCursor": endCursor},
	}}})
}

func (f *fakeCaido) pages() ([]int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.firsts...), append([]string(nil), f.afters...)
}

func useFakeCaido(t *testing.T, h http.Handler) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	cfg := config.Get()
	oldPort, oldToken := cfg.CaidoPort, cfg.CaidoAPIToken
	cfg.CaidoPort = srv.Listener.Addr().(*net.TCPAddr).Port
	cfg.CaidoAPIToken = "test-token"
	t.Cleanup(func() { cfg.CaidoPort, cfg.CaidoAPIToken = oldPort, oldToken })
}

func plainNode(id int, path string) map[string]any {
	return map[string]any{
		"id": strconv.Itoa(id), "method": "GET", "host": "example.test", "port": 443,
		"path": path, "query": "", "isTls": true, "response": map[string]any{"statusCode": 200},
	}
}

func TestListRequestsNewestFirstWithRebuiltURLs(t *testing.T) {
	f := &fakeCaido{total: 5, node: func(id int) map[string]any {
		switch id {
		case 5:
			return map[string]any{"id": "5", "method": "POST", "host": "example.test", "port": 443,
				"path": "/login", "query": "next=%2Fhome", "isTls": true, "response": map[string]any{"statusCode": 302}}
		case 4:
			return map[string]any{"id": "4", "method": "GET", "host": "example.test", "port": 8080,
				"path": "/api/items", "query": "", "isTls": false, "response": map[string]any{"statusCode": 200}}
		case 3:
			return map[string]any{"id": "3", "method": "GET", "host": "example.test", "port": 80,
				"path": "/pending", "query": "", "isTls": false, "response": nil}
		}
		return plainNode(id, fmt.Sprintf("/old/%d", id))
	}}
	useFakeCaido(t, f)

	res, err := listRequests(map[string]string{"count": "3"})
	if err != nil {
		t.Fatalf("listRequests: %v", err)
	}
	want := []string{
		"[5] POST https://example.test/login?next=%2Fhome -> 302",
		"[4] GET http://example.test:8080/api/items -> 200",
		"[3] GET http://example.test/pending -> no response",
	}
	last := -1
	for _, line := range want {
		i := strings.Index(res.Output, line)
		if i < 0 {
			t.Fatalf("output is missing %q:\n%s", line, res.Output)
		}
		if i < last {
			t.Fatalf("requests are not newest first:\n%s", res.Output)
		}
		last = i
	}
	if strings.Contains(res.Output, "/old/") {
		t.Fatalf("listed more than count=3 requests or the oldest ones:\n%s", res.Output)
	}
	if firsts, _ := f.pages(); len(firsts) != 1 || firsts[0] != 3 {
		t.Fatalf("unfiltered listing should read one page of 3, read %v", firsts)
	}
}

func TestListRequestsFilterPagesThroughHistory(t *testing.T) {
	f := &fakeCaido{total: 250, node: func(id int) map[string]any {
		if id%50 == 0 {
			return plainNode(id, "/api/Target")
		}
		return plainNode(id, "/static/app.js")
	}}
	useFakeCaido(t, f)

	res, err := listRequests(map[string]string{"count": "3", "filter": "  API/TARGET "})
	if err != nil {
		t.Fatalf("listRequests: %v", err)
	}
	if strings.Contains(res.Output, "/static/") {
		t.Fatalf("filter was not applied:\n%s", res.Output)
	}
	idx := []int{
		strings.Index(res.Output, "[250] GET https://example.test/api/Target -> 200"),
		strings.Index(res.Output, "[200] GET"),
		strings.Index(res.Output, "[150] GET"),
	}
	if idx[0] < 0 || idx[1] < idx[0] || idx[2] < idx[1] {
		t.Fatalf("want the 3 newest matches 250, 200, 150 in order:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "[100] GET") {
		t.Fatalf("listed more than count=3 matches:\n%s", res.Output)
	}
	firsts, afters := f.pages()
	if len(firsts) != 2 || firsts[0] != caidoPageSize || afters[0] != "" || afters[1] != "c151" {
		t.Fatalf("want two pages of %d (second after the first page's end cursor c151), got firsts=%v afters=%v",
			caidoPageSize, firsts, afters)
	}
}

func TestListRequestsFilterStopsAtScanLimit(t *testing.T) {
	f := &fakeCaido{total: 1500, node: func(id int) map[string]any { return plainNode(id, "/static/app.js") }}
	useFakeCaido(t, f)

	res, err := listRequests(map[string]string{"filter": "admin"})
	if err != nil {
		t.Fatalf("listRequests: %v", err)
	}
	if !strings.Contains(res.Output, `No captured request URL contains "admin" (searched the newest 1000)`) {
		t.Fatalf("unexpected output:\n%s", res.Output)
	}
	if firsts, _ := f.pages(); len(firsts) != caidoFilterScanLimit/caidoPageSize {
		t.Fatalf("read %d pages, want %d", len(firsts), caidoFilterScanLimit/caidoPageSize)
	}
}

func TestListRequestsReportsGraphQLErrors(t *testing.T) {
	useFakeCaido(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":[{"message":"Invalid token"}]}`))
	}))

	res, err := listRequests(nil)
	if err != nil {
		t.Fatalf("listRequests: %v", err)
	}
	if !strings.Contains(res.Output, "Caido GraphQL API error") || !strings.Contains(res.Output, "Invalid token") {
		t.Fatalf("GraphQL error not reported:\n%s", res.Output)
	}
}

func TestCaidoRequestURL(t *testing.T) {
	cases := []struct {
		req  caidoRequest
		want string
	}{
		{caidoRequest{Host: "example.test", Port: json.RawMessage(`443`), Path: "/", IsTLS: true}, "https://example.test/"},
		{caidoRequest{Host: "example.test", Port: json.RawMessage(`"8443"`), Path: "/a", Query: "?b=1", IsTLS: true}, "https://example.test:8443/a?b=1"},
		{caidoRequest{Host: "::1", Port: json.RawMessage(`8080`), Path: "/x"}, "http://[::1]:8080/x"},
		{caidoRequest{Host: "example.test", Path: "/x", Query: "y=2"}, "http://example.test/x?y=2"},
	}
	for _, c := range cases {
		if got := c.req.url(); got != c.want {
			t.Errorf("url() = %q, want %q", got, c.want)
		}
	}
}
