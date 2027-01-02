package web

import (
	"fmt"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

func TestReportPhaseReasonsAreReadable(t *testing.T) {
	scan := layoutScan()
	scan.PhaseStatus = map[string]string{"1": "blocked", "2": "active", "3": "blocked"}
	scan.PhaseReasons = map[string]string{
		"1": "no login",
		"2": "stopped early — work kept",
		"3": "the café’s firewall refused us…",
	}
	dir := t.TempDir()
	s := &Server{dataDir: dir, cfg: &config.Config{Language: config.DefaultLanguage}}
	path, err := s.generateReportAt(scan, dir)
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for _, p := range readPDFText(t, path) {
		if strings.HasPrefix(p.text, "Phase ") {
			phases = append(phases, p.text)
		}
	}
	if len(phases) != 22 {
		t.Fatalf("found %d phase rows, want 22", len(phases))
	}
	for i, want := range []string{" - no login", " - stopped early - work kept", " - the caf?'s firewall refused us..."} {
		if !strings.HasSuffix(phases[i], want) {
			t.Errorf("phase row %q does not end with %q", phases[i], want)
		}
	}
}

func TestReportPhaseReasonsStayClearOfStatus(t *testing.T) {
	scan := layoutScan()
	scan.PhaseStatus, scan.PhaseReasons = map[string]string{}, map[string]string{}
	statuses := []string{"completed", "blocked", "active", "not_applicable"}
	for i := range 22 {
		phase := strconv.Itoa(i + 1)
		scan.PhaseStatus[phase] = statuses[i%len(statuses)]
		scan.PhaseReasons[phase] = "engine coverage evidence: " + strings.Repeat("WWWW, ", 30) + "exercised"
	}
	forEachReportRenderer(t, scan, func(t *testing.T, texts []pdfText) {
		rows := 0
		for _, p := range texts {
			if !strings.HasPrefix(p.text, "Phase ") {
				continue
			}
			rows++
			row := pdfRow(texts, p)
			if status := row[len(row)-1]; status == p || p.right() > status.x {
				t.Errorf("%q ends at %.1f mm, over its status %q at %.1f mm", p.text, p.right(), status.text, status.x)
			}
		}
		if rows != 22 {
			t.Errorf("found %d phase rows, want 22", rows)
		}
	})
}

// Both report renderers have their own recon collector.
func TestReportReconListsAreStable(t *testing.T) {
	args := map[string]string{"cvss": "8.2", "description": "A valid token is exposed"}
	for i := range 12 {
		base := fmt.Sprintf("https://shop.acme.example/%02d", i)
		args[fmt.Sprintf("arg%02d", i)] = strings.Join([]string{base, base + "/b", base + "/c", base + "/d", base + "/e"}, " ")
	}
	collect := func() reporting.ReconSummary {
		return reporting.CollectReconSummary([]reporting.Event{{Type: "tool_call", ToolArgs: maps.Clone(args)}})
	}
	first := collect()
	if len(first.URLs) != 50 {
		t.Fatalf("got %d URLs, want the limit of 50 so that the order matters", len(first.URLs))
	}
	for range 100 {
		next := collect()
		if len(next.DNSRecords) != 0 {
			t.Fatalf("DNS records = %q, want none: they join two unrelated arguments", next.DNSRecords)
		}
		if !reflect.DeepEqual(next, first) {
			t.Fatalf("the same events gave two summaries:\n%v\n%v", first, next)
		}
	}
}

// Output that only reads like a DNS record can hold a secret.
func TestReportDNSRecordsHoldNoOtherText(t *testing.T) {
	scan := layoutScan()
	scan.Events = []WSEvent{{Type: "tool_result", Output: "Logged in at shop.acme.example a session token was returned: SECRET\n" +
		"CVSS 8.2\nA valid token is exposed: SECRET\n" +
		"shop.acme.example.\t300\tIN\tA\t192.0.2.7\tSECRET\n"}}
	forEachReportRenderer(t, scan, func(t *testing.T, texts []pdfText) {
		found := false
		for _, p := range texts {
			if strings.Contains(p.text, "SECRET") {
				t.Errorf("page %d prints %q", p.page, p.text)
			}
			found = found || strings.HasSuffix(p.text, "shop.acme.example. A 192.0.2.7")
		}
		if !found {
			t.Error("the real DNS record is missing")
		}
	})
}
