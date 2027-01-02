package main

import (
	"os"
	"reflect"
	"testing"
)

func TestParseArgs(t *testing.T) {
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	for _, tc := range []struct {
		name string
		args []string
		want cliArgs
	}{
		{"none", nil, cliArgs{}},
		{"short flags", []string{"-t", "a.test", "-i", "be quick", "-H", "X: 1", "-s", "./src", "-m", "m1", "-p", "9000", "-w"},
			cliArgs{targets: []string{"a.test"}, instruction: "be quick", headers: []string{"X: 1"}, source: "./src", model: "m1", port: 9000, webUI: true}},
		{"inline values", []string{"--target=a.test", "--target=b.test?x=1", "--header=A: b=c", "--bind=0.0.0.0", "--port=81", "--code-scan=review", "--allow-host=c.test"},
			cliArgs{targets: []string{"a.test", "b.test?x=1"}, headers: []string{"A: b=c"}, bind: "0.0.0.0", port: 81, codeScan: "review", allowHosts: []string{"c.test"}}},
		{"a value may look like a flag", []string{"--instruction", "--web"}, cliArgs{instruction: "--web"}},
		{"a flag without its value is ignored", []string{"--web", "--target"}, cliArgs{webUI: true}},
		{"unknown arguments are ignored", []string{"scan", "--nope", "--nope=1", "--web=true", "-t=a.test"}, cliArgs{}},
		{"switches", []string{"-v", "-up", "--setup", "--mcp", "--start", "--stop", "--restart", "--restart-idle", "--uninstall"},
			cliArgs{version: true, update: true, setup: true, mcp: true, start: true, stop: true, restart: true, restartIdle: true, uninstall: true}},
	} {
		os.Args = append([]string{"xalgorix"}, tc.args...)
		if got := parseArgs(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: parseArgs(%q)\n got %+v\nwant %+v", tc.name, tc.args, got, tc.want)
		}
	}
}
