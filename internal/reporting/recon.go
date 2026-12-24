package reporting

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// ReconSummary holds the structured reconnaissance observations rendered
// in the "Reconnaissance Findings" appendix of the PDF.
type ReconSummary struct {
	DNSRecords   []string
	IPAddresses  []string
	Ports        []string
	Technologies []string
	URLs         []string
}

// HasData reports whether any observation was captured. The report
// renderer skips the entire section when this is false.
func (s ReconSummary) HasData() bool {
	return len(s.DNSRecords)+len(s.IPAddresses)+len(s.Ports)+len(s.Technologies)+len(s.URLs) > 0
}

var (
	ipv4Re     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	openPortRe = regexp.MustCompile(`(?im)\b([0-9]{1,5})/(tcp|udp)\s+open\s+([^\s]+)?([^\r\n]{0,100})`)
)

// agentProseTypes are event types that contain natural language from the
// agent rather than structured tool output. They are skipped during recon
// extraction to avoid false positives — for example "the site uses
// WordPress" matching as a tech detection, or "check the A record"
// matching as a DNS record.
var agentProseTypes = map[string]bool{
	"agent":    true,
	"thought":  true,
	"decision": true,
	"message":  true,
	"llm":      true,
	"phase":    true,
}

// CollectReconSummary walks a list of scan events and extracts DNS
// records, IPs, open ports, technology fingerprints, and observed URLs.
// Agent prose is intentionally skipped. The returned slices are sorted
// for stable rendering and capped at the same per-category limits as the
// previous in-package implementation.
func CollectReconSummary(events []Event) ReconSummary {
	var summary ReconSummary
	seenDNS := map[string]bool{}
	seenIP := map[string]bool{}
	seenPort := map[string]bool{}
	seenTech := map[string]bool{}
	seenURL := map[string]bool{}

	techSignals := map[string][]string{
		"Cloudflare": {"cloudflare", "cf-ray"},
		"Nginx":      {"nginx"},
		"Apache":     {"apache"},
		"IIS":        {"microsoft-iis", "iis/"},
		"WordPress":  {"wordpress", "wp-content"},
		"Laravel":    {"laravel"},
		"PHP":        {"x-powered-by: php", "phpsessid", ".php"},
		"Node.js":    {"node.js", "express", "x-powered-by: express"},
		"Next.js":    {"next.js", "_next/"},
		"React":      {"react", "react-dom"},
		"jQuery":     {"jquery"},
		"Django":     {"django", "csrftoken"},
		"Flask":      {"flask"},
		"Spring":     {"spring", "jsessionid"},
		"Tomcat":     {"tomcat"},
		"GraphQL":    {"graphql"},
	}

	var texts []string
	for _, evt := range events {
		// Skip agent prose — only parse structured tool output to avoid
		// false positives from natural language descriptions.
		if agentProseTypes[evt.Type] {
			continue
		}
		texts = append(texts, EventTexts(evt.Output, evt.Error, evt.ToolArgs, evt.Content)...)
	}

	for _, text := range texts {
		lower := strings.ToLower(text)

		for _, ip := range ipv4Re.FindAllString(text, -1) {
			if validIPv4(ip) {
				addUnique(&summary.IPAddresses, seenIP, ip, 40)
			}
		}

		for _, record := range DNSRecords(text) {
			addUnique(&summary.DNSRecords, seenDNS, record, 40)
		}

		for _, match := range openPortRe.FindAllStringSubmatch(text, -1) {
			if len(match) >= 4 {
				port := strings.TrimSpace(match[1])
				service := strings.TrimSpace(match[3] + match[4])
				if service == "" {
					service = "unknown"
				}
				addUnique(&summary.Ports, seenPort, fmt.Sprintf("%s/%s %s", port, strings.ToLower(match[2]), service), 40)
			}
		}

		for tech, signals := range techSignals {
			for _, signal := range signals {
				if strings.Contains(lower, signal) {
					addUnique(&summary.Technologies, seenTech, tech, 30)
					break
				}
			}
		}

		for _, word := range strings.Fields(text) {
			if strings.Contains(word, "http://") || strings.Contains(word, "https://") {
				if u := ExtractURL(word); u != "" {
					addUnique(&summary.URLs, seenURL, u, 50)
				}
			}
		}
	}

	sort.Strings(summary.DNSRecords)
	sort.Strings(summary.IPAddresses)
	sort.Strings(summary.Ports)
	sort.Strings(summary.Technologies)
	sort.Strings(summary.URLs)
	return summary
}

// EventTexts returns the texts of an event that can hold recon data: output,
// error, arguments in the order of their names, and content. Callers search
// each text on its own, because a match that starts in one and ends in the
// next is not an observation. The fixed order keeps the lists the same in
// every report of a scan, as they stop at a number of rows.
func EventTexts(output, errText string, args map[string]string, content string) []string {
	texts := []string{output, errText}
	for _, name := range slices.Sorted(maps.Keys(args)) {
		texts = append(texts, args[name])
	}
	return append(texts, content)
}

var (
	// dnsRecordRe matches a record up to its value. All of it must be on one
	// line: a record type at the end of a line, as in the question section of
	// dig, has no value.
	dnsRecordRe = regexp.MustCompile(`(?i)((?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\.?)[ \t]+(?:\d+[ \t]+)?(?:in[ \t]+)?(a|aaaa|cname|mx|ns|txt|soa)[ \t]+`)

	// dnsNameRe matches a full domain name. The last label has no digits, which
	// tells a name from a version number, a score or an address.
	dnsNameRe = regexp.MustCompile(`(?i)^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{1,59}|[a-z]{2,63})\.?$`)

	dnsTextRe = regexp.MustCompile(`^(?:"(?:[^"\\]|\\.)*"[ \t]*)+`)
)

const (
	// maxDNSText is how many characters of a TXT record a report shows.
	maxDNSText = 160
	// maxDNSValue is how many bytes after a record type can hold its value.
	// Tool output may be a single line of many megabytes.
	maxDNSValue = 4096
)

// DNSRecords returns the DNS records in the output of a tool, as "name TYPE
// value". Tool output also holds sentences such as "shop.example.com a session
// token was returned: ...", which read like a record. So a value counts only if
// it is one that its type can have, and nothing after it is returned.
func DNSRecords(text string) []string {
	var records []string
	for _, m := range dnsRecordRe.FindAllStringSubmatchIndex(text, -1) {
		name, kind := text[m[2]:m[3]], strings.ToUpper(text[m[4]:m[5]])
		rest, _, _ := strings.Cut(text[m[1]:min(len(text), m[1]+maxDNSValue)], "\n")
		value := dnsValue(kind, strings.TrimSpace(rest))
		if value != "" && dnsNameRe.MatchString(strings.TrimPrefix(name, "*.")) {
			records = append(records, name+" "+kind+" "+value)
		}
	}
	return records
}

// dnsValue returns the value of a record of the given type at the start of
// text, or "" if there is none.
func dnsValue(kind, text string) string {
	if kind == "TXT" {
		value := strings.TrimSpace(dnsTextRe.FindString(text))
		if runes := []rune(value); len(runes) > maxDNSText {
			value = string(runes[:maxDNSText-3]) + "..."
		}
		return value
	}

	var fields []string
	for field := range strings.FieldsSeq(text) {
		// Scripts print values in quotes or brackets.
		fields = append(fields, strings.Trim(field, "\"'`,;()[]{}<>"))
		if len(fields) == 7 { // the longest value, that of a SOA record
			break
		}
	}
	names := func(n int) bool {
		if len(fields) < n {
			return false
		}
		for _, field := range fields[:n] {
			if !dnsNameRe.MatchString(field) {
				return false
			}
		}
		return true
	}
	number := func(i int) bool {
		return i < len(fields) && len(fields[i]) <= 10 && fields[i] != "" && strings.Trim(fields[i], "0123456789") == ""
	}

	switch kind {
	case "A", "AAAA":
		if len(fields) == 0 {
			return ""
		}
		addr, err := netip.ParseAddr(strings.TrimSuffix(fields[0], "."))
		if err != nil || addr.Zone() != "" || addr.Is4() != (kind == "A") {
			return ""
		}
		return addr.String()
	case "CNAME", "NS":
		if names(1) {
			return fields[0]
		}
	case "MX":
		preference := ""
		if number(0) {
			preference = fields[0] + " "
			fields = fields[1:]
		}
		if names(1) || preference != "" && len(fields) > 0 && fields[0] == "." { // a lone dot: no mail
			return preference + fields[0]
		}
	case "SOA":
		if names(2) { // server and contact, then up to five numbers
			end := 2
			for number(end) {
				end++
			}
			return strings.Join(fields[:end], " ")
		}
	}
	return ""
}

func addUnique(values *[]string, seen map[string]bool, value string, max int) {
	value = strings.TrimSpace(value)
	if value == "" || seen[value] || len(*values) >= max {
		return
	}
	seen[value] = true
	*values = append(*values, value)
}

func validIPv4(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		var n int
		if _, err := fmt.Sscanf(part, "%d", &n); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}
