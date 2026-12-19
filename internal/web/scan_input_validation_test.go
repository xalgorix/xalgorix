package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateScanInput(t *testing.T) {
	ok := [][]string{{"example.com"}, {"https://app.example.com/login?x=1"}, {"10.0.0.0/24"}, {"localhost:3100"}, {"[::1]:8080"}, {"host.docker.internal:1389"}, {"0x742d35Cc6634C0532925a3b844Bc454e4438f44e"}, {"code://repo"}, {"https://shop.example/item?id=1'"}, {"https://api.example/v1/users/{id}"}, {"https://app.example/?filter=a|b"}, {"example.com", ""}}
	for _, tg := range ok {
		if err := validateScanInput(tg); err != nil {
			t.Errorf("%v rejected: %v", tg, err)
		}
	}
	bad := [][]string{{""}, {"not a url!!"}, {"", "  "}, {"http://"}, {"https:///"}, {"://x"}, {"1http://x"}, {"<script> alert(1)</script>"}, {"a\nb"}, {"x\x00y"}, {string(make([]byte, 3000))}}
	for _, tg := range bad {
		if err := validateScanInput(tg); err == nil {
			t.Errorf("%q accepted", tg)
		}
	}
}

func TestSecurityHeadersAndReadOnlyEndpoint(t *testing.T) {
	h := securityHeadersMiddleware(readOnlyEndpoint(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	for _, m := range []string{"GET", "HEAD"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(m, "/api/version", nil))
		if rr.Code != 200 {
			t.Errorf("%s -> %d", m, rr.Code)
		}
		if rr.Header().Get("X-Content-Type-Options") != "nosniff" || rr.Header().Get("X-Frame-Options") != "DENY" || rr.Header().Get("Referrer-Policy") == "" {
			t.Errorf("%s: missing hardening headers: %v", m, rr.Header())
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(m, "/api/version", nil))
		if rr.Code != 405 {
			t.Errorf("%s -> %d, want 405", m, rr.Code)
		}
	}
}

func TestInvalidateScanListCacheDropsCache(t *testing.T) {
	s := &Server{}
	s.scanListCache = []scanListItem{{ID: "x"}}
	s.invalidateScanListCache()
	if s.scanListCache != nil {
		t.Fatal("cache not dropped")
	}
}
