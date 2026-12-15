package terminal

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// scanHeaderTool describes how one HTTP command-line tool takes a custom
// request header, so an operator-configured scan/attribution header can be
// passed straight through to it.
type scanHeaderTool struct {
	name string
	// flag is a fmt template for one header; %s receives the shell-quoted
	// "Name: value".
	flag string
	// dedicated maps a lower-cased header name to the tool's own options for
	// setting that header (curl -A for User-Agent, for example). A header the
	// agent set through one of them counts as already present, so an operator
	// default never overrides a value the agent chose on purpose, such as a
	// User-Agent payload.
	dedicated map[string][]string
}

// scanHeaderTools are the HTTP tools whose invocations get the scan headers
// (and, by default, the anonymous User-Agent — see InjectScanHeadersIntoCommand).
// httpx, nuclei, ffuf, katana, feroxbuster and curl take a repeatable
// -H "Name: value". wget must use --header=: its -H is --span-hosts, so a -H
// would switch on recursive cross-host fetching and turn the header text into
// an extra URL. dedicated maps a header to the tool's own option so a value the
// agent set that way (curl -A, feroxbuster -a, ...) is not duplicated.
var scanHeaderTools = []scanHeaderTool{
	{name: "httpx", flag: "-H %s"},
	{name: "nuclei", flag: "-H %s"},
	{name: "ffuf", flag: "-H %s"},
	{name: "katana", flag: "-H %s"},
	// feroxbuster: -a/--user-agent sets the User-Agent (an appended -H would
	// replace it); -A/--random-agent picks a random one per request, which
	// wins over any -H anyway. Either way the agent chose the User-Agent, so
	// no default is appended.
	{name: "feroxbuster", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"-a", "--user-agent", "-A", "--random-agent"},
	}},
	{name: "curl", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"-A", "--user-agent"},
		"referer":    {"-e", "--referer"},
	}},
	{name: "wget", flag: "--header=%s", dedicated: map[string][]string{
		"user-agent": {"-U", "--user-agent"},
		"referer":    {"--referer"},
	}},
}

// InjectScanHeadersIntoCommand appends scan headers to every httpx, nuclei,
// ffuf, katana, feroxbuster, curl and wget invocation in command, each in that
// tool's own header syntax, so terminal traffic matches the agent's own
// requests. The operator-configured headers (XALGORIX_SCAN_HEADERS / -H) are
// applied, plus a default User-Agent so these tools do not announce themselves
// with their native User-Agent (e.g. "Nuclei - ...") — the scan stays anonymous
// out of the box, or carries the operator's configured identity. It is
// pipe-aware (each piped stage is handled independently) and idempotent: a
// header already present on a stage, or a User-Agent the agent set via the
// tool's own option, is never duplicated. Returns command unchanged when no
// matching tool is invoked.
func InjectScanHeadersIntoCommand(command string) string {
	cfg := config.Get()
	return injectScanHeaders(command, withDefaultUserAgent(cfg.ScanHeaders, cfg.EffectiveScanUserAgent()))
}

// withDefaultUserAgent returns headers with a "User-Agent: <ua>" entry appended
// when the operator did not already configure one, so scan tools present the
// anonymous (or operator-chosen) User-Agent rather than their tool-native one.
// A User-Agent the agent sets on the command itself still wins: the per-segment
// injection skips any header the command already carries.
func withDefaultUserAgent(headers []string, ua string) []string {
	if strings.TrimSpace(ua) == "" {
		return headers
	}
	for _, h := range headers {
		if strings.EqualFold(scanHeaderName(h), "user-agent") {
			return headers
		}
	}
	out := make([]string, 0, len(headers)+1)
	out = append(out, headers...)
	return append(out, "User-Agent: "+ua)
}

// injectScanHeaders is the pure core of InjectScanHeadersIntoCommand, taking
// the header list explicitly so it can be tested without global config.
func injectScanHeaders(command string, headers []string) string {
	if len(headers) == 0 {
		return command
	}
	return rewriteShellSegments(command, func(segment string) string {
		return injectScanHeadersIntoSegment(segment, headers)
	})
}

// injectScanHeadersIntoSegment appends header flags for a single piped stage
// when that stage invokes one of scanHeaderTools. A stage that invokes no such
// tool is returned unchanged.
func injectScanHeadersIntoSegment(segment string, headers []string) string {
	var tool *scanHeaderTool
	for i := range scanHeaderTools {
		if hasToolCommand(segment, scanHeaderTools[i].name) {
			tool = &scanHeaderTools[i]
			break
		}
	}
	if tool == nil {
		return segment
	}
	for _, h := range headers {
		if segmentHasHeader(segment, h) || segmentSetsHeaderViaOption(argsAfterTool(segment, tool.name), h, tool.dedicated) {
			continue
		}
		segment = appendCommandArg(segment, fmt.Sprintf(tool.flag, shellQuote(h)))
	}
	return segment
}

// segmentHasHeader reports whether segment already passes a -H / -header /
// --header flag (or katana's -headers) for the same header name
// (case-insensitive), so an operator-configured header the agent happened to
// add itself is not duplicated.
func segmentHasHeader(segment, header string) bool {
	name := scanHeaderName(header)
	if name == "" {
		return false
	}
	re := regexp.MustCompile(`(?i)(?:^|\s)-{1,2}(?:h|headers?)[=\s]+['"]?` + regexp.QuoteMeta(name) + `\s*:`)
	return re.MatchString(segment)
}

// argsAfterTool returns the part of segment after the first word naming tool
// (bare or as a path), so options of a wrapper in front of it, like the -e of
// "stdbuf -eL curl ...", are not read as the tool's own. The tool word is
// looked up outside quotes (X='a curl b' curl -A x ...). It returns segment
// unchanged when the tool word is not found.
func argsAfterTool(segment, tool string) string {
	re := regexp.MustCompile(`(?i)(?:^|[\s/(])` + regexp.QuoteMeta(tool) + `(?:\s|$)`)
	if loc := re.FindStringIndex(blankQuotedText(segment)); loc != nil {
		return segment[loc[1]:]
	}
	return segment
}

// segmentSetsHeaderViaOption reports whether args set header through one of
// the tool's dedicated options (curl -A "x", wget --user-agent=x, ...). Short
// options may carry their value attached (-Ax), long ones take it after a
// space or "=". Quoted text is ignored, so an option-like word inside a value
// (--data 'cmd=ls -al') does not count.
func segmentSetsHeaderViaOption(args, header string, dedicated map[string][]string) bool {
	opts := dedicated[strings.ToLower(scanHeaderName(header))]
	if len(opts) == 0 {
		return false
	}
	args = blankQuotedText(args)
	for _, opt := range opts {
		pattern := `(?:^|\s)` + regexp.QuoteMeta(opt)
		if strings.HasPrefix(opt, "--") {
			pattern += `(?:[=\s]|$)`
		}
		if regexp.MustCompile(pattern).MatchString(args) {
			return true
		}
	}
	return false
}

// blankQuotedText returns s with every character inside single or double
// quotes replaced by '_' (the quotes stay), following shell rules: no escapes
// inside single quotes, backslash escapes inside double quotes and outside
// quotes. The length is unchanged and no whitespace is added, so options
// outside the quotes keep their word boundaries.
func blankQuotedText(s string) string {
	b := []byte(s)
	var quote byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case quote == 0 && c == '\\':
			i++ // the escaped character is literal text outside quotes
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		case quote == '"' && c == '\\' && i+1 < len(b):
			b[i], b[i+1] = '_', '_'
			i++
		case quote != 0:
			b[i] = '_'
		}
	}
	return string(b)
}

// scanHeaderName returns the trimmed name part of a "Name: value" header, or
// "" when header has no name.
func scanHeaderName(header string) string {
	idx := strings.IndexByte(header, ':')
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(header[:idx])
}
