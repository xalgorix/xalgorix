package pageagent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
)

// Every command has to work without the extension too, because a browser may
// refuse to load it.
func TestCommandsWithoutTheExtension(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<title>Shop</title><nav><ul><li><a href="#orders">Orders</a></li></ul></nav>
<button id="late" aria-expanded="false" onclick="this.setAttribute('aria-expanded','true')">Menu</button>`)
	}))
	defer srv.Close()
	cfg := config.Get()
	old := cfg.AllowLocalTargets
	cfg.AllowLocalTargets = true
	defer func() { cfg.AllowLocalTargets = old }()

	sc := scanctx.New("page-agent-test", t.TempDir())
	sc.Browser.SetSessionPath(t.TempDir())
	scanctx.Activate(sc)
	defer scanctx.Deactivate(sc.ID)
	defer browser.CleanupContext(sc.ID)
	r := tools.NewRegistry()
	r.SetScanContextID(sc.ID)
	browser.Register(r)
	Register(r)
	run := func(name string, args map[string]string) string {
		res, err := r.Execute(name, args)
		if err != nil {
			return "ERROR " + err.Error()
		}
		return res.Output + res.Error
	}
	if out := run("browser_action", map[string]string{"command": "launch", "url": srv.URL + "/"}); !strings.Contains(out, "Shop") {
		t.Skipf("no browser here: %s", out)
	}
	browser.GetBridge().Stop()
	if browser.ExtensionConnected(sc.ID) {
		t.Fatal("the extension is still connected")
	}
	for _, c := range []struct {
		args map[string]string
		want string
	}{
		{map[string]string{"command": "discover_menus"}, "Orders"},
		{map[string]string{"command": "discover_ui"}, "Orders"},
		{map[string]string{"command": "get_menu_tree"}, "Orders"},
		{map[string]string{"command": "get_element_state", "id": "@xpa1"}, "Element State [@xpa1]"},
		{map[string]string{"command": "wait_element", "selector": "#late", "timeout": "3"}, "wait_element succeeded"},
		{map[string]string{"command": "wait_element", "selector": "#never", "timeout": "1"}, "wait_element failed"},
		{map[string]string{"command": "hover_probe", "id": "@xpa1"}, "@xpa1"},
	} {
		if out := run("page_agent", c.args); !strings.Contains(out, c.want) || strings.Contains(out, "ERROR") {
			t.Errorf("%v: want %q, got %s", c.args, c.want, out)
		}
	}
}
