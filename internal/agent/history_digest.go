package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/llm"
)

// history_digest.go turns the messages a long scan has to drop into a short
// summary. The summary is dropped and summarized again about every 30 turns, so
// whatever it does not carry over is gone for the rest of the scan.

const (
	digestMaxFindings  = 30
	digestMaxURLs      = 30
	digestMaxErrors    = 5
	digestMaxOperator  = 10
	digestLineBytes    = 240
	digestCallBytes    = 140
	digestMessageBytes = 1000
	// digestFindingsPerResult keeps one noisy output from filling the list.
	digestFindingsPerResult = 2

	operatorMessagePrefix = "[USER MESSAGE DURING SCAN]: "
	prunedPrefix          = "[CONTEXT PRUNED:"
	compactedPrefix       = "[CONTEXT COMPACTED:"

	digestToolsTitle    = "### Tools Executed"
	digestOperatorTitle = "### Messages From The User During The Scan (still apply)"
	// "Tested" would overstate what this list establishes: it is a lossy
	// inventory of URL mentions, not a record of requests.
	digestURLsTitle     = "### URLs Mentioned (lossy summary — a mention is not evidence of testing)"
	digestFindingsTitle = "### Key Findings"
	digestErrorsTitle   = "### Errors Encountered"
)

var (
	// provenLineRe matches what a working exploit prints; suspectLineRe any
	// line about a weakness. A proven line is preferred within one result.
	provenLineRe  = regexp.MustCompile(`(?i)\bconfirmed\b|\bvulnerable\b|\binjectable\b|\bverified\b|\bexploited\b|\bextracted\b|\bdumped\b|uid=\d+|root:x:0:|XALG-\d|valid credentials|login successful`)
	notProvenRe   = regexp.MustCompile(`(?i)\b(?:not|no|never|isn't|aren't|0)\s+(?:\w+\s+){0,4}(?:confirmed|vulnerable|injectable|verified|exploited|extracted)\b|\bunconfirmed\b`)
	suspectLineRe = regexp.MustCompile(`(?i)vulnerab|injection|\bxss\b|\bsqli\b|\brce\b|\bssrf\b|\bidor\b|bypass|\bleak|\bexposed\b`)

	toolResultHeaderRe = regexp.MustCompile(`^Tool '([^']+)' (?:result:|error: |completed successfully)`)
	digestToolLineRe   = regexp.MustCompile(`^(.+) \(×(\d+)\)$`)
)

// historyDigest collects what a summary keeps, oldest first.
type historyDigest struct {
	tools    map[string]int
	operator []string
	urls     []string
	findings []string
	errors   []string
}

// compactMessages summarizes messages that leave the context: what the user
// asked during the scan, findings with the request that produced them, tools,
// URLs and errors. An earlier summary among them is carried over. archived
// returns the full text of a result that was already shortened, and may be nil.
func compactMessages(msgs []llm.Message, archived func(id string) (string, bool)) string {
	d := historyDigest{tools: make(map[string]int)}
	calls := make(map[string]string) // tool call id -> what was called
	native := slices.ContainsFunc(msgs, func(m llm.Message) bool { return m.Role == "tool" })
	lastCall := ""

	for _, msg := range msgs {
		switch {
		case strings.HasPrefix(msg.Content, prunedPrefix), strings.HasPrefix(msg.Content, compactedPrefix):
			d.addSummary(msg.Content)
			continue
		case strings.HasPrefix(msg.Content, operatorMessagePrefix):
			text := strings.Join(strings.Fields(strings.TrimPrefix(msg.Content, operatorMessagePrefix)), " ")
			d.operator = append(d.operator, trimToValidUTF8(text, digestMessageBytes))
			continue
		}
		d.addURLs(msg.Content)
		switch msg.Role {
		case "assistant":
			// Native tool calls carry the invocation in structured fields, not
			// the text (XALGORIX_NATIVE_TOOL_CALLS).
			for _, tc := range msg.ToolCalls {
				if name := strings.TrimSpace(tc.Function.Name); name != "" {
					d.tools[name]++
					calls[tc.ID] = callSummary(tc.Function.Arguments)
					d.addURLs(calls[tc.ID])
				}
			}
			// XML-dialect tool calls appear inline as <function=tool_name>.
			for _, line := range strings.Split(msg.Content, "\n") {
				if after, ok := strings.CutPrefix(strings.TrimSpace(line), "<function="); ok {
					if name := strings.TrimSuffix(after, ">"); name != "" {
						d.tools[name]++
					}
				}
				if after, ok := strings.CutPrefix(strings.TrimSpace(line), "<parameter="); ok {
					if _, value, ok := strings.Cut(after, ">"); ok {
						lastCall = shortLine(strings.TrimSuffix(value, "</parameter>"), digestCallBytes)
					}
				}
			}
		case "tool":
			d.addResult(msg.Content, calls[msg.ToolCallID], archived)
		case "user":
			// On the native channel user messages are the engine's own
			// reminders; in the XML dialect they carry the tool results.
			if !native {
				d.addResult(msg.Content, lastCall, archived)
			}
			lastCall = ""
		}
	}
	return d.String()
}

// addResult keeps the lines of one tool result that say something was found.
func (d *historyDigest) addResult(content, call string, archived func(id string) (string, bool)) {
	tool := ""
	if m := toolResultHeaderRe.FindStringSubmatch(content); m != nil {
		tool = m[1]
	}
	id, _ := archiveIDFromMessage(content)
	if strings.Contains(content, archiveStubPrefix) {
		id = archiveIDRe.FindString(content)
		if archived != nil {
			if full, ok := archived(id); ok {
				content = full
			}
		}
	}

	var proven, suspect []string
	failed := ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Tool '") {
			header := toolResultHeaderRe.FindString(line)
			if !strings.HasSuffix(header, "error: ") {
				continue
			}
		}
		if len(line) < 8 || strings.HasPrefix(line, archiveMarkerPrefix) {
			continue
		}
		if failed == "" && (strings.Contains(line, "error:") || strings.Contains(line, "Error:")) {
			failed = shortLine(line, digestLineBytes)
		}
		switch {
		case provenLineRe.MatchString(line) && !notProvenRe.MatchString(line):
			proven = append(proven, shortLine(line, digestLineBytes))
		case suspectLineRe.MatchString(line):
			suspect = append(suspect, shortLine(line, digestLineBytes))
		}
	}
	if failed != "" {
		d.errors = append(d.errors, failed)
	}
	// Skill documents, notes and the plan talk about weaknesses all the time,
	// and the scan can read them again. A filed report is a finding.
	if localOnlyTools[tool] && tool != "report_vulnerability" {
		return
	}
	lines := append(proven, suspect...)
	if len(lines) > digestFindingsPerResult {
		lines = lines[:digestFindingsPerResult]
	}
	for _, line := range lines {
		source := strings.TrimSpace(tool + " " + call)
		if id != "" {
			source = strings.TrimSpace(source + " → " + id)
		}
		if source != "" {
			line += " [" + source + "]"
		}
		d.findings = append(d.findings, line)
	}
}

func (d *historyDigest) addURLs(text string) {
	for _, word := range strings.Fields(text) {
		word = strings.TrimLeft(word, "\"'`(<[")
		if (strings.HasPrefix(word, "http://") || strings.HasPrefix(word, "https://")) && len(word) < 200 {
			d.urls = append(d.urls, strings.TrimRight(word, ".,;:)]>\"'`"))
		}
	}
}

// addSummary carries an earlier summary over.
func (d *historyDigest) addSummary(content string) {
	content, _, _ = strings.Cut(content, "\n\n## Your Saved Notes\n")
	section := ""
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "### ") {
			section = line
			continue
		}
		item, ok := strings.CutPrefix(line, "- ")
		if !ok {
			continue
		}
		switch section {
		case digestToolsTitle:
			if m := digestToolLineRe.FindStringSubmatch(item); m != nil {
				n, _ := strconv.Atoi(m[2])
				d.tools[m[1]] += n
			}
		case digestOperatorTitle:
			d.operator = append(d.operator, item)
		case digestURLsTitle:
			d.addURLs(item)
		case digestFindingsTitle:
			d.findings = append(d.findings, item)
		case digestErrorsTitle:
			d.errors = append(d.errors, item)
		}
	}
}

func (d *historyDigest) String() string {
	var sb strings.Builder
	section := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(title + "\n")
		for _, item := range items {
			sb.WriteString("- " + item + "\n")
		}
	}

	tools := make([]string, 0, len(d.tools))
	for name, count := range d.tools {
		tools = append(tools, fmt.Sprintf("%s (×%d)", name, count))
	}
	slices.Sort(tools)
	section(digestOperatorTitle, newestDistinct(d.operator, digestMaxOperator))
	section(digestFindingsTitle, newestFindings(d.findings))
	section(digestToolsTitle, tools)
	section(digestURLsTitle, newestDistinct(d.urls, digestMaxURLs))
	section(digestErrorsTitle, newestDistinct(d.errors, digestMaxErrors))

	if sb.Len() == 0 {
		return "(No structured data could be extracted from pruned messages)\n"
	}
	return sb.String()
}

// newestFindings drops the oldest lines that only mention a weakness first, so
// a proven bug is never pushed out by later noise.
func newestFindings(findings []string) []string {
	findings = newestDistinct(findings, len(findings))
	for i := 0; len(findings) > digestMaxFindings && i < len(findings); {
		if provenLineRe.MatchString(findings[i]) && !notProvenRe.MatchString(findings[i]) {
			i++
			continue
		}
		findings = slices.Delete(findings, i, i+1)
	}
	return newestDistinct(findings, digestMaxFindings)
}

// newestDistinct returns the last limit distinct items in their order.
func newestDistinct(items []string, limit int) []string {
	seen := make(map[string]bool, len(items))
	kept := make([]string, 0, min(limit, len(items)))
	for i := len(items) - 1; i >= 0 && len(kept) < limit; i-- {
		if items[i] == "" || seen[items[i]] {
			continue
		}
		seen[items[i]] = true
		kept = append(kept, items[i])
	}
	slices.Reverse(kept)
	return kept
}

// callSummary names what a tool was called with: its command, URL or, when it
// has neither, all arguments.
func callSummary(arguments string) string {
	var args map[string]any
	if json.Unmarshal([]byte(arguments), &args) == nil {
		for _, key := range []string{"command", "url", "target", "endpoint", "title"} {
			if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
				return shortLine(value, digestCallBytes)
			}
		}
	}
	return shortLine(arguments, digestCallBytes)
}

// shortLine puts text on one line of at most limit bytes.
func shortLine(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= limit {
		return text
	}
	return trimToValidUTF8(text, limit) + "…"
}

// trimRecentMessage shortens a message that stays in the context. The id of the
// archived original stands at its end, so it is kept.
func trimRecentMessage(content string) string {
	if len(content) <= maxRecentMsgBytes {
		return content
	}
	short := trimToValidUTF8(content, maxRecentMsgBytes)
	if id, ok := archiveIDFromMessage(content); ok {
		return short + "\n\n[OUTPUT TRUNCATED TO FIT CONTEXT WINDOW]\n" + archiveToolResultMarker(id)
	}
	return short + "\n\n[OUTPUT TRUNCATED TO FIT CONTEXT WINDOW — re-run with grep/head/jq to re-extract specific data if needed]"
}
