package config

import (
	"strings"
	"testing"
)

func TestEffectiveScanUserAgent(t *testing.T) {
	t.Run("defaults to a brand-free browser UA", func(t *testing.T) {
		c := &Config{}
		ua := c.EffectiveScanUserAgent()
		if ua != DefaultScanUserAgent {
			t.Fatalf("got %q, want the default", ua)
		}
		if strings.Contains(strings.ToLower(ua), "xalg") || !strings.Contains(ua, "Mozilla/") {
			t.Fatalf("default UA is not an anonymous browser string: %q", ua)
		}
	})
	t.Run("operator value overrides the default", func(t *testing.T) {
		c := &Config{ScanUserAgent: "MyCorp-Scan/1 (bugbounty)"}
		if got := c.EffectiveScanUserAgent(); got != "MyCorp-Scan/1 (bugbounty)" {
			t.Fatalf("got %q, want the operator value", got)
		}
	})
	t.Run("blank operator value falls back to the default", func(t *testing.T) {
		c := &Config{ScanUserAgent: "   "}
		if got := c.EffectiveScanUserAgent(); got != DefaultScanUserAgent {
			t.Fatalf("got %q, want the default", got)
		}
	})
	t.Run("nil receiver is safe", func(t *testing.T) {
		var c *Config
		if got := c.EffectiveScanUserAgent(); got != DefaultScanUserAgent {
			t.Fatalf("got %q, want the default", got)
		}
	})
}
