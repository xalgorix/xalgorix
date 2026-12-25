package browser

import (
	"regexp"
	"testing"

	"github.com/go-rod/rod/lib/proto"
	"github.com/ysmood/gson"
)

var consoleCall = regexp.MustCompile(`console\.\w+\(`)

func TestPrintsMarker(t *testing.T) {
	const n = "XV-8f3a"
	for message, want := range map[string]bool{
		// What a payload prints when it runs.
		"XV-8f3a":                       true,
		"xv-8f3a":                       true,
		"payload fired: XV-8f3a done":   true,
		"XSS (XV-8f3a)":                 true,
		"it's XV-8f3a":                  true,
		`{"marker":"XV-8f3a"}`:          true,
		"alert('XV-8f3a') gave XV-8f3a": true,
		// What a page shows when it repeats the payload.
		"loaded /static?q=<script>alert('XV-8f3a')</script>":             false,
		"loaded /static?q=%3Cscript%3Ealert(%27XV-8f3a%27)%3C/script%3E": false,
		"loaded /static?q=%253Cscript%253Ealert(%2527XV-8f3a%2527)":      false,
		"No results for &lt;script&gt;alert(&#39;XV-8f3a&#39;)":          false,
		`{"q":"<script>alert(\"XV-8f3a\")</script>"}`:                    false,
		"search <svg onload=alert`XV-8f3a`>":                             false,
		"search <img src=x onerror=alert(/XV-8f3a/)>":                    false,
		"search ';window.__xss='XV-8f3a';//":                             false,
		"search onerror=alert;throw 'XV-8f3a'":                           false,
		"search alert('fired XV-8f3a now')":                              false,
		"nothing here":                                                   false,
	} {
		if got := printsMarker(message, n); got != want {
			t.Errorf("printsMarker(%q) = %v, want %v", message, got, want)
		}
	}
	// A number needs no quotes, as in the path template check.
	if printsMarker("/invite/{{constructor.constructor('window.__xss=411740911')()}}", "411740911") {
		t.Error("the source of the path template payload counts as proof")
	}
	if !printsMarker("411740911", "411740911") {
		t.Error("a printed number does not count")
	}
	if printsMarker("anything", " ") {
		t.Error("an empty marker matches")
	}
}

func TestMarkerSent(t *testing.T) {
	const n = "XV-8f3a"
	for _, c := range []struct {
		name, url, data string
		sent, asCode    bool
	}{
		{"script", "https://app/s?q=<script>alert('XV-8f3a')</script>", "", true, true},
		{"encoded script", "https://app/s?q=%3Cscript%3Ealert(%27XV-8f3a%27)%3C%2Fscript%3E", "", true, true},
		{"path template", "https://app/i/{{constructor.constructor(%27alert(1);//XV-8f3a%27)()}}", "", true, true},
		{"form body", "https://app/s", "q=%3Csvg+onload%3Dalert(%60XV-8f3a%60)%3E", true, true},
		{"fragment", "https://app/#<img src=x onerror=alert('XV-8f3a')>", "", true, true},
		{"fragment route", "https://app/#/search?q=<img src=x onerror=alert('XV-8f3a')>", "", true, true},
		{"javascript address", "https://app/go?to=javascript:alert%28%27XV-8f3a%27%29", "", true, true},
		{"plain value", "https://app/s?q=XV-8f3a", "", true, false},
		{"plain words", "https://app/s?q=hello+XV-8f3a", "", true, false},
		{"in harmless markup", "https://app/s?q=<b>XV-8f3a</b>", "", true, false},
		{"plain segment", "https://app/invite/XV-8f3a", "", true, false},
		{"plain fragment", "https://app/#q=XV-8f3a", "", true, false},
		{"plain form value", "https://app/s", "q=XV-8f3a&x=1", true, false},
		{"stored earlier", "https://app/profile/7", "", false, false},
		{"no address", "", "", false, false},
	} {
		if sent, asCode := markerSent(c.url, c.data, n); sent != c.sent || asCode != c.asCode {
			t.Errorf("%s: sent=%v asCode=%v, want %v %v", c.name, sent, asCode, c.sent, c.asCode)
		}
	}
}

func TestDOMMarkersNeedAScript(t *testing.T) {
	const n = "XV-8f3a"
	for _, c := range []struct {
		name              string
		asCode            bool
		xss, wname, title string
		want              bool
	}{
		{"window.__xss", false, n, "", "", true},
		{"window.name", false, "", n, "", true},
		{"title set by the payload", true, "", "", n, true},
		{"title with the escaped payload", true, "", "", "Results for <script>document.title='XV-8f3a'</script>", false},
		{"title with a cleaned payload", true, "", "", "Results for alertXV-8f3a", false},
		{"title, marker not in this request", false, "", "", n, false},
		{"window.name with the address", true, "", "https://app/?q=<script>alert('XV-8f3a')</script>", "", false},
		{"nothing", true, "", "", "Shop", false},
	} {
		ctxID := "dom-" + t.Name() + c.name
		clearExecSignals(ctxID)
		recordDOMMarkers(ctxID, n, c.asCode, c.xss, c.wname, c.title)
		if _, got := matchExecNonce(execSignalsFor(ctxID), n); got != c.want {
			t.Errorf("%s: confirmed=%v, want %v", c.name, got, c.want)
		}
		clearExecSignals(ctxID)
	}
}

func TestConsoleSignalLeavesOutExtensions(t *testing.T) {
	event := func(source string) *proto.RuntimeConsoleAPICalled {
		return &proto.RuntimeConsoleAPICalled{
			Type:       proto.RuntimeConsoleAPICalledTypeLog,
			Args:       []*proto.RuntimeRemoteObject{{Value: gson.New("XV-8f3a")}, nil},
			StackTrace: &proto.RuntimeStackTrace{CallFrames: []*proto.RuntimeCallFrame{{URL: source}}},
		}
	}
	if sig, ok := consoleSignal(event("https://app/x")); !ok || sig.Kind != "console:log" || sig.Message != "XV-8f3a" {
		t.Errorf("a message of the page is lost: %+v %v", sig, ok)
	}
	if _, ok := consoleSignal(event("chrome-extension://abcdef/content.js")); ok {
		t.Error("a message of an extension counts")
	}
	noStack := event("")
	noStack.StackTrace = nil
	if _, ok := consoleSignal(noStack); !ok {
		t.Error("a message without a call stack is lost")
	}
}

// Every message the extension writes into a page would be a console signal.
func TestContentScriptDoesNotLog(t *testing.T) {
	data, err := extensionFS.ReadFile("extension/content.js")
	if err != nil {
		t.Fatal(err)
	}
	if m := consoleCall.Find(data); m != nil {
		t.Errorf("content.js calls %s", m)
	}
}
