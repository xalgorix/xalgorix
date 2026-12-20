package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Quotes may be ", ' or a backtick: rolldown writes dynamic imports as
// import(`./x.js`).
var (
	// <script src="/assets/…"> and <link href="/assets/…"> in index.html.
	bundleHTMLRef = regexp.MustCompile(`(?:src|href)="/(assets/[^"?#]+)"`)
	// Static and dynamic imports between chunks: from"./x.js", import(`./x.js`).
	bundleImportRef = regexp.MustCompile("(?:from|import)\\s*\\(?\\s*[\"'`]\\./([A-Za-z0-9_.-]+\\.(?:js|css))[\"'`]")
	// Vite's preload dependency list (__vite__mapDeps): "assets/x.js".
	bundlePreloadRef = regexp.MustCompile("[\"'`]assets/([A-Za-z0-9_.-]+\\.(?:js|css))[\"'`]")
	// url(...) in CSS: fonts and images emitted next to the stylesheet.
	bundleCSSURLRef = regexp.MustCompile(`url\(\s*["']?(?:/assets/|\./)([A-Za-z0-9_.-]+)["']?\s*\)`)
)

// TestEmbeddedBundleReferencesResolve follows index.html and the chunk graph
// and fails when the committed dashboard bundle references an asset that is
// not embedded, or embeds an asset nothing references. The bundle is committed
// as many generated files, so a partial commit of a rebuild, or a merge of two
// rebuilds, can leave a page pointing at a chunk the binary doesn't have (or
// leave stale chunks behind).
func TestEmbeddedBundleReferencesResolve(t *testing.T) {
	index, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	seen := map[string]bool{}
	var queue []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			queue = append(queue, p)
		}
	}
	for _, m := range bundleHTMLRef.FindAllStringSubmatch(string(index), -1) {
		add(m[1])
	}
	if len(queue) == 0 {
		t.Fatal("index.html references no /assets/ files")
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		data, err := staticFiles.ReadFile("static/" + p)
		if err != nil {
			t.Errorf("the bundle references %s, which is not embedded: %v", p, err)
			continue
		}
		var refs []*regexp.Regexp
		switch {
		case strings.HasSuffix(p, ".js"):
			refs = []*regexp.Regexp{bundleImportRef, bundlePreloadRef}
		case strings.HasSuffix(p, ".css"):
			refs = []*regexp.Regexp{bundleCSSURLRef}
		}
		for _, re := range refs {
			for _, m := range re.FindAllStringSubmatch(string(data), -1) {
				add("assets/" + m[1])
			}
		}
	}

	entries, err := fs.ReadDir(staticFiles, "static/assets")
	if err != nil {
		t.Fatalf("read embedded static/assets: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if p := "assets/" + e.Name(); !seen[p] {
			t.Errorf("%s is embedded but nothing in the bundle references it (stale file from an earlier build?)", p)
		}
	}
}
