package agent

import (
	"slices"
	"strings"
	"testing"
)

func abuseState() *ScanState {
	s := NewScanState()
	s.ReconDone, s.EndpointInventorySaved = true, true
	for _, o := range []SurfaceObservation{
		{Endpoint: "app.test/api/users", Method: "POST", ContentType: "application/json"},
		{Endpoint: "app.test/api/profile", Method: "PATCH", ContentType: "application/json", Parameters: []SurfaceParameter{{Name: "role", Location: "body"}}},
		{Endpoint: "app.test/login", Method: "POST"},
		{Endpoint: "app.test/admin/users", Method: "GET"},
		{Endpoint: "app.test/cart/checkout", Method: "POST"},
	} {
		o.Source, o.Promote = "request", true
		RecordSurfaceObservation(s, o)
	}
	return s
}

func TestAbuseRequestsCountAsTests(t *testing.T) {
	const base = "https://app.test"
	for name, tc := range map[string]struct {
		args  map[string]string
		route string
		want  string
	}{
		"operator in JSON": {map[string]string{"tool_name": "http_request", "method": "POST", "url": base + "/api/users", "body": `{"name":{"$ne":null}}`}, "/api/users", "nosqli"},
		"operator in a shell-escaped body": {map[string]string{"tool_name": "terminal_execute",
			"command": `curl -s -X POST https://app.test/api/users -H 'Content-Type: application/json' -d "{\"name\":{\"\$gt\":\"\"}}"`}, "/api/users", "nosqli"},
		"operator in a form":           {map[string]string{"tool_name": "terminal_execute", "command": `curl https://app.test/api/users --data 'name[$regex]=^a'`}, "/api/users", "nosqli"},
		"operator, percent-encoded":    {map[string]string{"tool_name": "http_request", "url": base + "/api/users?name%5B%24ne%5D=x"}, "/api/users", "nosqli"},
		"operator in a script":         {map[string]string{"tool_name": "python_action", "code": "import requests\nrequests.post('https://app.test/api/users' , json={'name': {'$ne': None}})"}, "/api/users", "nosqli"},
		"extra property":               {map[string]string{"tool_name": "http_request", "method": "PATCH", "url": base + "/api/profile", "body": `{"bio":"x","isAdmin": true}`}, "/api/profile", "mass-assignment"},
		"role in a write":              {map[string]string{"tool_name": "http_request", "method": "PATCH", "url": base + "/api/profile", "body": `{"role":"admin"}`}, "/api/profile", "mass-assignment"},
		"role in a write, other class": {map[string]string{"tool_name": "http_request", "method": "PATCH", "url": base + "/api/profile", "body": `{"roles":["ROLE_ADMIN"]}`}, "/api/profile", "privilege-escalation"},
		"role in a cookie":             {map[string]string{"tool_name": "terminal_execute", "command": `curl https://app.test/admin/users -H 'Cookie: session=abc; role=admin'`}, "/admin/users", "privilege-escalation"},
		"role in a piped body":         {map[string]string{"tool_name": "terminal_execute", "command": `echo '{"role":"admin"}' | curl -X PATCH https://app.test/api/profile -d @-`}, "/api/profile", "mass-assignment"},
		"protected route by another path": {map[string]string{"tool_name": "terminal_execute",
			"command": `curl -s --path-as-is https://app.test/admin/..;/users`}, "/admin/users", "auth-bypass"},
		"protected route in a header": {map[string]string{"tool_name": "terminal_execute", "command": `curl https://app.test/ -H 'X-Original-URL: /admin/users'`}, "/admin/users", "auth-bypass"},
		"injection at the login":      {map[string]string{"tool_name": "http_request", "method": "POST", "url": base + "/login", "body": "user=admin' or '1'='1&pass=x"}, "/login", "auth-bypass"},
		"operator at the login":       {map[string]string{"tool_name": "http_request", "method": "POST", "url": base + "/login", "body": `{"user":"admin","pass":{"$ne":1}}`}, "/login", "auth-bypass"},
		"unsigned token":              {map[string]string{"tool_name": "http_request", "url": base + "/admin/users", "headers": `{"Authorization":"Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."}`}, "/admin/users", "auth-bypass"},
		"bypass verifier":             {map[string]string{"tool_name": "verify_authbypass", "url": base + "/admin/users"}, "/admin/users", "auth-bypass"},
		"negative quantity":           {map[string]string{"tool_name": "http_request", "method": "POST", "url": base + "/cart/checkout", "body": `{"item":4,"quantity":-1}`}, "/cart/checkout", "business-logic"},
		"tiny price":                  {map[string]string{"tool_name": "terminal_execute", "command": `curl https://app.test/cart/checkout -d 'unit_price=0.01&item=4'`}, "/cart/checkout", "business-logic"},
		"free order":                  {map[string]string{"tool_name": "http_request", "method": "POST", "url": base + "/cart/checkout", "body": `{"total":0}`}, "/cart/checkout", "business-logic"},
	} {
		s := abuseState()
		if endpointTestedForClass(s, tc.route, tc.want) {
			t.Fatalf("%s: counted before the request", name)
		}
		trackCall(s, tc.args)
		if !endpointTestedForClass(s, tc.route, tc.want) {
			t.Errorf("%s: %s is not recorded for %s", name, tc.want, tc.route)
		}
	}
}

// Ordinary requests, and commands that only look for such text, are not tests.
func TestOrdinaryRequestsAreNotAbuseTests(t *testing.T) {
	for name, args := range map[string]map[string]string{
		"opening an admin page":         {"tool_name": "http_request", "url": "https://app.test/admin/users"},
		"signing in":                    {"tool_name": "http_request", "method": "POST", "url": "https://app.test/login", "body": "user=alice&pass=secret"},
		"registering a normal role":     {"tool_name": "http_request", "method": "POST", "url": "https://app.test/api/users", "body": `{"name":"alice","role":"user","admin":false}`},
		"a normal order":                {"tool_name": "http_request", "method": "POST", "url": "https://app.test/cart/checkout", "body": `{"item":4,"quantity":1,"price":10.50,"total":105}`},
		"a list page":                   {"tool_name": "http_request", "url": "https://app.test/api/users?total=0&amount=-1"},
		"searching the answer":          {"tool_name": "terminal_execute", "command": `curl -s https://app.test/api/users | grep -i '"role":"admin"'`},
		"searching the answer, twice":   {"tool_name": "terminal_execute", "command": `curl -s https://app.test/api/users -o /tmp/u; grep 'isAdmin: true' /tmp/u && jq '.[] | select(.role=="admin")' /tmp/u`},
		"naming a class":                {"tool_name": "terminal_execute", "command": `echo "checking role=admin and quantity=-1 next"; curl -s https://app.test/api/users`},
		"shell variables":               {"tool_name": "terminal_execute", "command": `for in in 1 2; do curl -s "https://app.test/api/users?id=$in"; done; echo "$in"`},
		"a role check in a script":      {"tool_name": "python_action", "code": "r = requests.get('https://app.test/api/users')\nif r.json()['role'] == 'admin': print(r.text)"},
		"a trailing slash":              {"tool_name": "http_request", "url": "https://app.test/admin/users/"},
		"a percent-encoded normal path": {"tool_name": "http_request", "url": "https://app.test/admin/users/J%C3%BCrgen"},
	} {
		s := abuseState()
		trackCall(s, args)
		for class := range evidenceHints {
			// Two object ids in one loop are an access test.
			if s.VulnClassesTested[class] && (class != "idor" || name != "shell variables") {
				t.Errorf("%s counts as a %s test", name, class)
			}
		}
	}
}

func TestAccessMatrixCountsTheIdentitiesThatAnswered(t *testing.T) {
	report := "Authorization matrix for GET /admin/users (host app.test):\n" +
		"  • primary session (role A): status 200, 40 bytes  [authorized baseline]\n"
	signedOut := "  • anonymous: status 401, 12 bytes  — denied\n"
	second := "  • second account (role B): status 403, 12 bytes  — denied\n"
	for name, tc := range map[string]struct {
		output          string
		bypass, escalat bool
	}{
		"both":             {report + second + signedOut, true, true},
		"signed out only":  {report + signedOut, true, false},
		"request failed":   {report + "  • anonymous: request error: timeout\n", false, false},
		"no second person": {"authz_matrix needs at least two identities to compare, but this scan only has anonymous access configured.", false, false},
	} {
		s := abuseState()
		hookVerifierEvidenceBridge(s, map[string]string{"tool_name": "authz_matrix", "url": "https://app.test/admin/users", "output": tc.output})
		if got := endpointTestedForClass(s, "/admin/users", "auth-bypass"); got != tc.bypass {
			t.Errorf("%s: auth-bypass = %v", name, got)
		}
		if got := endpointTestedForClass(s, "/admin/users", "privilege-escalation"); got != tc.escalat {
			t.Errorf("%s: privilege-escalation = %v", name, got)
		}
	}
}

// Testing the classes closes their tasks without a word from the model.
func TestTestedAbuseTasksComplete(t *testing.T) {
	s := abuseState()
	s.Plan = AutoPlanFromState(s)
	s.PlanBuilt = true
	taskID := func(class string) string {
		if class == "idor" {
			return class
		}
		return "test-" + class
	}
	for class, hint := range evidenceHints {
		task := s.Plan.Get(taskID(class))
		if task == nil || !strings.Contains(task.Notes, hint) {
			t.Fatalf("%s: task %+v does not say what counts as a test", class, task)
		}
		for _, route := range ApplicableEndpointsForClass(s, class) {
			if !strings.HasPrefix(route, "app.test") {
				route = "app.test" + route
			}
			if class == "parameter_mining" {
				hookReconResultTracker(s, map[string]string{"tool_name": "terminal_execute",
					"command": "arjun -u https://" + route, "output": "[*] Scanning 0/1: https://" + route + "\n[-] No parameters were discovered."})
				continue
			}
			trackCall(s, map[string]string{"tool_name": "http_request", "method": "PATCH", "url": "https://" + route,
				"headers": `{"X-Original-URL":"` + strings.TrimPrefix(route, "app.test") + `"}`,
				"body":    `{"isAdmin":true,"name":{"$ne":null},"quantity":-5}`})
			if class == "idor" {
				trackCall(s, map[string]string{"tool_name": "authz_matrix", "url": "https://" + route, "output": "report"})
			}
		}
	}
	reconcilePlan(s)
	for class := range evidenceHints {
		if task := s.Plan.Get(taskID(class)); task.Status != TaskCompleted {
			t.Errorf("%s is %s after every route was tested", class, task.Status)
		}
	}
}

func TestBusinessLogicCompletesOnANoteOnceItsRoutesWereRequested(t *testing.T) {
	s := abuseState()
	s.Plan = AutoPlanFromState(s)
	a := &Agent{state: s}
	note := "Reused the coupon twice and skipped the payment step on checkout; the server refused both."
	update := func(notes string) string {
		r, err := a.updatePlanTool(map[string]string{"task_id": "test-business-logic", "status": "completed", "notes": notes})
		if err != nil {
			t.Fatal(err)
		}
		return r.Error
	}
	if msg := update(note); !strings.Contains(msg, "request every listed route") {
		t.Fatalf("completed before the routes were requested, or without saying what counts: %q", msg)
	}
	for _, route := range ApplicableEndpointsForClass(s, "business-logic") {
		s.EndpointsTested["app.test/"+strings.TrimPrefix(strings.TrimPrefix(route, "app.test"), "/")] = true
	}
	if msg := update("done"); msg == "" {
		t.Fatal("completed on an empty note")
	}
	if msg := update(note); msg != "" {
		t.Fatalf("refused: %s", msg)
	}
	if !taskCoverageComplete(s, s.Plan.Get("test-business-logic")) {
		t.Fatal("the routes the note covers are not recorded, so the next round would reopen the task")
	}
	RecordSurfaceObservation(s, SurfaceObservation{Endpoint: "app.test/refund", Method: "POST", Source: "request", Promote: true})
	if taskCoverageComplete(s, s.Plan.Get("test-business-logic")) {
		t.Fatal("a workflow route found later does not count as untested")
	}
}

func TestStraightenedRoute(t *testing.T) {
	for in, want := range map[string]string{
		"h.test/admin/..;/users": "h.test/admin/users",
		"h.test//admin":          "h.test/admin",
		"h.test/%2e/admin":       "h.test/admin",
		"h.test/admin%20":        "h.test/admin",
		"h.test/admin/.":         "h.test/admin",
		"/admin;x=1/users":       "/admin/users",
	} {
		if got, bent := straightenedRoute(in); got != want || !bent {
			t.Errorf("%s → %s, %v; want %s", in, got, bent, want)
		}
	}
	for _, in := range []string{"h.test/admin", "h.test/admin/", "h.test/", "h.test", "", "/a%2Fb", "h.test/caf%C3%A9"} {
		if got, bent := straightenedRoute(in); got != in || bent {
			t.Errorf("%q changed to %q, %v", in, got, bent)
		}
	}
}

// Every class the engine plans must have a request, tool or note that completes
// it. Five had none, and nothing noticed.
func TestEveryPlannedClassCanBeTested(t *testing.T) {
	samples := map[string]string{
		"sqli": "' or 1=1", "xss": "<script>alert(1)</script>", "ssti": "{{7*7}}", "crlf": "%0d%0a", "cmdi": "$(id)",
		"path_traversal": "../../etc/passwd", "ssrf": "http://169.254.169.254/", "xxe": "<!entity x system 'file:///x'>",
		"prototype-pollution": "__proto__", "graphql": "__schema", "websocket": "wss://", "file-upload": "multipart/form-data",
		"open-redirect": "next=http://x", "cors": "origin: https://x", "cookie-security": "samesite", "deserialization": "ysoserial",
		"race-conditions": "last-byte", "subdomain-takeover": "subjack", "email-security": "dmarc", "cloud-config": "s3api",
		"cloud-storage": "s3.amazonaws.com", "cms-security": "wpscan", "idor": "id=2",
	}
	// Completed by a tool, by the auth dimensions or by a note.
	other := []string{"csrf", "parameter_mining", "auth", "redos", "dirbusting", "broken-link-hijacking", "content-spoofing", "novel-testing"}
	// Never planned: no route owes them.
	unplanned := []string{"secret-exposure", "dom-xss"}

	planned := append(requiredCoverageClasses(), applicabilityExtraClasses...)
	planned = append(planned, "cookie-security", "subdomain-takeover", "email-security", "cloud-config", "cloud-storage", "cms-security",
		"broken-link-hijacking", "content-spoofing", "novel-testing", "prototype-pollution")
	for _, class := range planned {
		if slices.Contains(other, class) || slices.Contains(unplanned, class) || evidenceHints[class] != "" {
			continue
		}
		payload, ok := samples[class]
		if !ok {
			t.Errorf("%s is planned, and nothing here shows how it can be tested", class)
			continue
		}
		s := NewScanState()
		trackCall(s, map[string]string{"tool_name": "http_request", "method": "POST", "url": "https://app.test/x", "body": payload})
		if !s.VulnClassesTested[class] {
			t.Errorf("%s: %q does not count as a test", class, payload)
		}
	}
}

// A class filed as refused needs one test sent when its tests are recognized.
// Business rules are judged by a note as well, so that class is exempt.
func TestRefusalRuleCoversRecognizedClasses(t *testing.T) {
	for class, want := range map[string]bool{
		"nosqli": true, "mass-assignment": true, "privilege-escalation": true, "auth-bypass": true, "sqli": true,
		"business-logic": false, "auth": false,
	} {
		if got := classNeedsRequestEvidence(class); got != want {
			t.Errorf("%s needs a request = %v, want %v", class, got, want)
		}
	}
}
