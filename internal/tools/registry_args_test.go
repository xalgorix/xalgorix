package tools

import "testing"

func TestLimitArg(t *testing.T) {
	for value, want := range map[string]int{"": 60, "abc": 60, "0": 60, "-5": 60, "7": 7, " 12 ": 12, "15 files": 15, "200": 200, "201": 200, "9999": 200} {
		if got := LimitArg(map[string]string{"max": value}, "max", 60, 200); got != want {
			t.Errorf("LimitArg(%q) = %d, want %d", value, got, want)
		}
	}
	if got := LimitArg(nil, "max", 10, 25); got != 10 {
		t.Errorf("LimitArg without arguments = %d, want the default 10", got)
	}
}
