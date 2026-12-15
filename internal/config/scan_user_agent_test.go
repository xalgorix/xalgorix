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
	t.Run("a User-Agent scan header wins over the operator value", func(t *testing.T) {
		// The HTTP client and the command rewriter already let it win; the
		// browser, which applies no scan headers, takes it from here.
		c := &Config{
			ScanHeaders:   []string{"X-Bug-Bounty: me", "user-agent:  Handle/1 (bugbounty) "},
			ScanUserAgent: "MyCorp-Scan/1",
		}
		if got := c.EffectiveScanUserAgent(); got != "Handle/1 (bugbounty)" {
			t.Fatalf("got %q, want the scan-header User-Agent", got)
		}
	})
	t.Run("scan headers without a User-Agent leave the operator value", func(t *testing.T) {
		c := &Config{ScanHeaders: []string{"X-Bug-Bounty: me", "X-User-Agent-Note: x"}, ScanUserAgent: "MyCorp-Scan/1"}
		if got := c.EffectiveScanUserAgent(); got != "MyCorp-Scan/1" {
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
