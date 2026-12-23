package web

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// multipartBody builds a multipart form with one "file" part of size bytes.
func oversizedMultipart(t *testing.T, filename string, size int) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(bytes.Repeat([]byte("a"), size)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

// The upload handlers used to parse the multipart body without a total size
// cap: ParseMultipartForm's argument only bounds in-memory buffering and the
// rest spools to disk, so an authenticated client (including a machine API
// token) could stream an arbitrarily large upload and fill the data dir.
func TestUploadHandlersCapTotalBody(t *testing.T) {
	s := newTestServer(t, nil)
	cases := []struct {
		name string
		path string
		file string
		size int
		fn   func(http.ResponseWriter, *http.Request)
	}{
		{"upload-logo", "/api/upload-logo", "logo.png", maxLogoUpload + 1<<20, s.handleUploadLogo},
		{"upload-targets", "/api/upload-targets", "targets.txt", maxTargetsUpload + 1<<20, s.handleUploadTargets},
		{"upload-instructions", "/api/upload-instructions", "notes.txt", maxInstructionsUpload + 1<<20, s.handleUploadInstructions},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, ctype := oversizedMultipart(t, tc.file, tc.size)
			r := httptest.NewRequest(http.MethodPost, tc.path, body)
			r.Header.Set("Content-Type", ctype)
			rr := httptest.NewRecorder()
			tc.fn(rr, r)
			if rr.Code == http.StatusOK {
				t.Fatalf("oversized %s upload must be refused, got 200: %s", tc.name, rr.Body.String())
			}
		})
	}
}

// JSON write handlers decoded r.Body with no size cap, so an authenticated
// caller could make the server buffer an arbitrarily large body per request.
func TestJSONWriteHandlersCapBody(t *testing.T) {
	s := newTestServer(t, nil)
	big := `{"targets":["https://example.com"],"instruction":"` + strings.Repeat("a", jsonWriteBodyLimit+1<<10) + `"}`

	post := func(path string, fn func(http.ResponseWriter, *http.Request)) int {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(big))
		rr := httptest.NewRecorder()
		fn(rr, r)
		return rr.Code
	}
	if code := post("/api/schedules", s.handleSchedules); code == http.StatusOK {
		t.Fatalf("oversized /api/schedules body must be refused, got 200")
	}
	if len(s.schedules) != 0 {
		t.Fatalf("oversized schedule body must not create a schedule")
	}
	if code := post("/api/scan", s.handleScan); code == http.StatusOK {
		t.Fatalf("oversized /api/scan body must be refused, got %d", code)
	}
	if code := post("/api/pool", s.handleKeyPool); code == http.StatusOK {
		t.Fatalf("oversized /api/pool body must be refused, got %d", code)
	}
	// A body inside the limit still parses.
	small, _ := json.Marshal(map[string]any{"targets": []string{"https://example.com"}})
	r := httptest.NewRequest(http.MethodPost, "/api/schedules", bytes.NewReader(small))
	rr := httptest.NewRecorder()
	s.handleSchedules(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("small /api/schedules body must be accepted, got %d: %s", rr.Code, rr.Body.String())
	}
}
