package terminal

import "testing"

func TestInjectScanHeaders(t *testing.T) {
	one := []string{"X-Bug-Bounty: ulises2k"}
	two := []string{"X-Bug-Bounty: ulises2k", "X-Scan-ID: e-42"}
	withUA := []string{"X-Bug-Bounty: ulises2k", "User-Agent: Xalgorix-run"}
	tests := []struct {
		name    string
		cmd     string
		headers []string
		want    string
	}{
		{
			name:    "no headers configured is a no-op",
			cmd:     "httpx -silent -u https://t.com",
			headers: nil,
			want:    "httpx -silent -u https://t.com",
		},
		{
			name:    "httpx gets the header",
			cmd:     "httpx -silent -u https://t.com",
			headers: one,
			want:    "httpx -silent -u https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "nuclei gets the header",
			cmd:     "nuclei -u https://t.com -severity high",
			headers: one,
			want:    "nuclei -u https://t.com -severity high -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "non-HTTP tool is untouched",
			cmd:     "nmap -sV t.com",
			headers: one,
			want:    "nmap -sV t.com",
		},
		{
			name:    "a tool only mentioned as an argument is untouched",
			cmd:     "grep -c curl notes.txt",
			headers: one,
			want:    "grep -c curl notes.txt",
		},
		{
			name:    "curl gets the header",
			cmd:     "curl -s https://t.com",
			headers: one,
			want:    "curl -s https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "wget gets the header through --header, never -H",
			cmd:     "wget -q https://t.com",
			headers: one,
			want:    "wget -q https://t.com --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl in a pipe is rewritten",
			cmd:     "cat hosts.txt | curl -s -K -",
			headers: one,
			want:    "cat hosts.txt | curl -s -K - -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl behind xargs is rewritten",
			cmd:     "cat urls.txt | xargs -I{} curl -s {}",
			headers: one,
			want:    "cat urls.txt | xargs -I{} curl -s {} -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl in a loop body is rewritten",
			cmd:     "for u in $(cat urls.txt); do curl -s \"$u\"; done",
			headers: one,
			want:    "for u in $(cat urls.txt); do curl -s \"$u\" -H 'X-Bug-Bounty: ulises2k'; done",
		},
		{
			name:    "an existing curl header is not duplicated",
			cmd:     `curl -s https://t.com -H 'x-bug-bounty: someoneelse'`,
			headers: one,
			want:    `curl -s https://t.com -H 'x-bug-bounty: someoneelse'`,
		},
		{
			name:    "an existing wget --header is not duplicated",
			cmd:     `wget -q https://t.com --header="X-Bug-Bounty: someoneelse"`,
			headers: one,
			want:    `wget -q https://t.com --header="X-Bug-Bounty: someoneelse"`,
		},
		{
			name:    "curl -A keeps the agent's User-Agent",
			cmd:     `curl -s -A "() { :; }; echo vulnerable" https://t.com`,
			headers: withUA,
			want:    `curl -s -A "() { :; }; echo vulnerable" https://t.com -H 'X-Bug-Bounty: ulises2k'`,
		},
		{
			name:    "curl --user-agent keeps the agent's User-Agent",
			cmd:     "curl --user-agent=probe https://t.com",
			headers: withUA,
			want:    "curl --user-agent=probe https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "wget -U keeps the agent's User-Agent",
			cmd:     "wget -q -U probe https://t.com",
			headers: withUA,
			want:    "wget -q -U probe https://t.com --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl without a User-Agent option gets the operator one",
			cmd:     "curl -s https://t.com",
			headers: withUA,
			want:    "curl -s https://t.com -H 'X-Bug-Bounty: ulises2k' -H 'User-Agent: Xalgorix-run'",
		},
		{
			name:    "a wrapper option before curl is not read as curl's",
			cmd:     "stdbuf -eL curl -s https://t.com",
			headers: []string{"Referer: https://scan.example"},
			want:    "stdbuf -eL curl -s https://t.com -H 'Referer: https://scan.example'",
		},
		{
			name:    "curl and wget stages each use their own syntax",
			cmd:     "curl -s https://t.com/a | wget -q -i -",
			headers: one,
			want:    "curl -s https://t.com/a -H 'X-Bug-Bounty: ulises2k' | wget -q -i - --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "only the httpx stage of a pipe is rewritten",
			cmd:     "cat subs.txt | httpx -silent -status-code",
			headers: one,
			want:    "cat subs.txt | httpx -silent -status-code -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "multiple headers each get a -H",
			cmd:     "httpx -u https://t.com",
			headers: two,
			want:    "httpx -u https://t.com -H 'X-Bug-Bounty: ulises2k' -H 'X-Scan-ID: e-42'",
		},
		{
			name:    "an already-present header is not duplicated",
			cmd:     `httpx -u https://t.com -H "X-Bug-Bounty: someoneelse"`,
			headers: one,
			want:    `httpx -u https://t.com -H "X-Bug-Bounty: someoneelse"`,
		},
		{
			name:    "both httpx and nuclei stages are rewritten",
			cmd:     "httpx -silent | nuclei -silent",
			headers: one,
			want:    "httpx -silent -H 'X-Bug-Bounty: ulises2k' | nuclei -silent -H 'X-Bug-Bounty: ulises2k'",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := injectScanHeaders(tc.cmd, tc.headers)
			if got != tc.want {
				t.Fatalf("injectScanHeaders(%q) =\n  %q\nwant\n  %q", tc.cmd, got, tc.want)
			}
		})
	}
}

const testUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Test/1.0"

func TestWithDefaultUserAgent(t *testing.T) {
	t.Run("appends a default UA when none is configured", func(t *testing.T) {
		got := withDefaultUserAgent([]string{"X-Bug-Bounty: u"}, testUA)
		want := []string{"X-Bug-Bounty: u", "User-Agent: " + testUA}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("keeps an operator-configured User-Agent", func(t *testing.T) {
		in := []string{"user-agent: MyScanner/9"}
		got := withDefaultUserAgent(in, testUA)
		if len(got) != 1 || got[0] != in[0] {
			t.Fatalf("operator UA was overridden: %v", got)
		}
	})
	t.Run("empty UA is a no-op", func(t *testing.T) {
		if got := withDefaultUserAgent(nil, "  "); got != nil {
			t.Fatalf("got %v, want nil", got)
		}
	})
}

func TestBlankQuotedText(t *testing.T) {
	bs := string(rune(92)) // a literal backslash
	cases := []struct{ in, want string }{
		{"-A x --data 'cmd=ls -al'", "-A x --data '__________'"},
		{`-d "q=1 -A x" -a y`, `-d "________" -a y`},
		{`-d "a` + bs + `"b -A" -A`, `-d "_______" -A`},
		{`'it''s' -A`, `'__''_' -A`},
		{"x " + bs + "'-A y'", "x " + bs + "'-A y'"}, // escaped quote: -A is outside quotes; the last ' opens an empty quote
		{"--user-agent='Custom/1'", "--user-agent='________'"},
		{"no quotes -a", "no quotes -a"},
	}
	for _, tc := range cases {
		if got := blankQuotedText(tc.in); got != tc.want {
			t.Errorf("blankQuotedText(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if len(blankQuotedText(tc.in)) != len(tc.in) {
			t.Errorf("blankQuotedText(%q) changed the length", tc.in)
		}
	}
}

// TestInjectDefaultUserAgentAnonymizesTools mirrors how InjectScanHeadersIntoCommand
// composes withDefaultUserAgent + injectScanHeaders: with no operator headers,
// each HTTP tool still gets the anonymous default User-Agent, and a User-Agent
// the agent set itself is never overridden.
func TestInjectDefaultUserAgentAnonymizesTools(t *testing.T) {
	inject := func(cmd string) string {
		return injectScanHeaders(cmd, withDefaultUserAgent(nil, testUA))
	}
	cases := []struct{ name, cmd, want string }{
		{"nuclei", "nuclei -u https://t.com", "nuclei -u https://t.com -H 'User-Agent: " + testUA + "'"},
		{"httpx", "httpx -u https://t.com", "httpx -u https://t.com -H 'User-Agent: " + testUA + "'"},
		{"ffuf", "ffuf -u https://t.com/FUZZ", "ffuf -u https://t.com/FUZZ -H 'User-Agent: " + testUA + "'"},
		{"katana", "katana -u https://t.com", "katana -u https://t.com -H 'User-Agent: " + testUA + "'"},
		{"feroxbuster", "feroxbuster -u https://t.com", "feroxbuster -u https://t.com -H 'User-Agent: " + testUA + "'"},
		{"wget uses --header", "wget https://t.com", "wget https://t.com --header='User-Agent: " + testUA + "'"},
		{"curl", "curl https://t.com", "curl https://t.com -H 'User-Agent: " + testUA + "'"},
		// A User-Agent the agent set itself wins; no duplicate is added.
		{"curl -A respected", "curl -A Mozilla/5.0 https://t.com", "curl -A Mozilla/5.0 https://t.com"},
		{"feroxbuster --user-agent respected", "feroxbuster --user-agent Custom/1 -u https://t.com", "feroxbuster --user-agent Custom/1 -u https://t.com"},
		{"feroxbuster -a respected", "feroxbuster -a Custom/1 -u https://t.com", "feroxbuster -a Custom/1 -u https://t.com"},
		{"feroxbuster -A (random agent) respected", "feroxbuster -A -u https://t.com", "feroxbuster -A -u https://t.com"},
		{"feroxbuster --random-agent respected", "feroxbuster --random-agent -u https://t.com", "feroxbuster --random-agent -u https://t.com"},
		{"feroxbuster -aX respected", "feroxbuster -aCustom/1 -u https://t.com", "feroxbuster -aCustom/1 -u https://t.com"},
		{"tool name inside an earlier quoted value", "X='a feroxbuster b' feroxbuster -a Custom/1 -u https://t.com", "X='a feroxbuster b' feroxbuster -a Custom/1 -u https://t.com"},
		{"feroxbuster --headers User-Agent respected", "feroxbuster -u https://t.com --headers 'User-Agent: H/1'", "feroxbuster -u https://t.com --headers 'User-Agent: H/1'"},
		{"katana -headers User-Agent respected", `katana -u https://t.com -headers "User-Agent: Custom/1"`, `katana -u https://t.com -headers "User-Agent: Custom/1"`},
		// An option-like word that is not the User-Agent option still gets the default.
		{"feroxbuster --auto-tune is not -a", "feroxbuster --auto-tune -u https://t.com", "feroxbuster --auto-tune -u https://t.com -H 'User-Agent: " + testUA + "'"},
		{"feroxbuster -a inside a quoted value does not count", "feroxbuster -u https://t.com --data 'cmd=ls -al'", "feroxbuster -u https://t.com --data 'cmd=ls -al' -H 'User-Agent: " + testUA + "'"},
		{"curl -A inside a quoted body does not count", `curl -d "q=1 -A x" https://t.com`, `curl -d "q=1 -A x" https://t.com -H 'User-Agent: ` + testUA + `'`},
		{"wget -U respected", "wget -U Custom/1 https://t.com", "wget -U Custom/1 https://t.com"},
		{"nuclei -H User-Agent respected", `nuclei -u https://t.com -H "User-Agent: Custom/1"`, `nuclei -u https://t.com -H "User-Agent: Custom/1"`},
		// Non-HTTP tools are left alone.
		{"nmap untouched", "nmap -sV t.com", "nmap -sV t.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inject(tc.cmd); got != tc.want {
				t.Fatalf("inject(%q) =\n  %q\nwant\n  %q", tc.cmd, got, tc.want)
			}
		})
	}
}
