package web

import (
	"encoding/json"
	"io/fs"
	"log"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
)

// subdomainFiles are the names the discovery session gives its result files.
var subdomainFiles = []string{
	"live_subdomains.txt", "live_subdomains_clean.txt", "live_resolved.txt",
	"all_subdomains.txt", "all_discovered_subdomains.txt", "subdomains.txt",
	"live_hosts.txt", "passive_subfinder.txt", "passive_subfinder2.txt",
	"active_subfinder.txt", "passive_crt.txt", "passive_findomain.txt",
	"passive_assetfinder.txt", "passive_dnsbufferover.txt", "archive_subdomains.txt",
	"resolved_subdomains.txt", "httpx_output.txt", "dnsx_output.txt",
}

// Tools like dnsx color their output; the codes would corrupt the names.
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// subdomainSet collects the names at or below root, each one once.
type subdomainSet struct {
	root  string
	seen  map[string]bool
	names []string
}

func (c *subdomainSet) add(name string) {
	name = strings.ToLower(name)
	if strings.Contains(name, ".") && (name == c.root || strings.HasSuffix(name, "."+c.root)) && !c.seen[name] {
		c.seen[name] = true
		c.names = append(c.names, name)
	}
}

func trimScheme(s string) string {
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	return strings.TrimPrefix(s, "http[s]://")
}

// addFile reads a tool's result file: one name or URL per line, first column.
func (c *subdomainSet) addFile(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(ansiRe.ReplaceAllString(string(data), ""), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Total") || strings.HasPrefix(line, "wc") {
			continue
		}
		if fields := strings.Fields(trimScheme(line)); len(fields) > 0 {
			c.add(strings.TrimRight(fields[0], "/.,;:"))
		}
	}
}

// addFiles reads all result files in dir. A fallback source names itself for the log.
func (c *subdomainSet) addFiles(dir, source string) {
	for _, name := range subdomainFiles {
		before := len(c.names)
		c.addFile(filepath.Join(dir, name))
		if found := len(c.names) - before; found > 0 && source != "" {
			log.Printf("[INFO] Found %d subdomains from %s (%s)", found, filepath.Join(dir, name), source)
		}
	}
}

// addText reads free-form text such as agent notes: plain lines, markdown
// lists, bold names, URLs.
func (c *subdomainSet) addText(text string) {
	text = ansiRe.ReplaceAllString(text, "")
	before := len(c.names)
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for token := range strings.FieldsSeq(line) {
			token = trimScheme(token)
			if slash := strings.Index(token, "/"); slash > 0 {
				token = token[:slash]
			}
			for _, mark := range []string{"**", "__", "`", "*"} {
				token = strings.ReplaceAll(token, mark, "")
			}
			c.add(strings.Trim(token, "/.,;:()[]{}\"'"))
		}
	}
	if len(c.names) > before {
		return
	}

	// Nothing in list form: look for names anywhere in the text.
	lower := strings.ToLower(text)
	if !strings.Contains(lower, c.root) {
		return
	}
	nameRe := regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+` + regexp.QuoteMeta(c.root) + `\b`)
	for _, name := range nameRe.FindAllString(lower, -1) {
		c.add(name)
	}
	if !c.seen[c.root] {
		c.seen[c.root] = true
		c.names = append(c.names, c.root)
	}
}

// collectSubdomains reads discovered subdomains from all known file locations
// and agent notes, AGGREGATING every source instead of letting one preferred
// file mask the others: a dnsx "live" list can be a strict subset of the
// passive lists when resolution flakes, so stopping at the first non-empty
// file silently dropped candidates. root is the registrable discovery domain
// (public-suffix aware and without "www.", from parseWildcardTarget); contextID
// is used for context-aware notes lookup, falling back to the notes saved in
// scanDir when empty (resume).
func (s *Server) collectSubdomains(scanDir, root, contextID string) []string {
	root = strings.ToLower(strings.TrimSpace(root))
	if root == "" {
		return nil
	}
	c := &subdomainSet{root: root, seen: map[string]bool{}}

	// The discovery session's own commands run in scanDir, so that directory
	// (which may be a link) and everything below it covers them. Do not read terminal.GetWorkDir()
	// here: it resolves scanctx.Default(), and by the time this runs the
	// discovery context has been deactivated, so that is another running
	// scan's context or a freshly created cli-default one.
	c.addFiles(scanDir, "")
	_ = filepath.WalkDir(scanDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && slices.Contains(subdomainFiles, d.Name()) {
			c.addFile(path)
		}
		return nil
	})
	// The legacy shared workspace adds to these; it is never masked by them.
	if dir := s.cfg.Workspace; dir != "" && dir != scanDir {
		c.addFiles(dir, "shared workspace")
	}

	// The rest are last-resort fallbacks: /tmp and the home directory can hold
	// leftovers from unrelated scans, and notes span sessions. They only
	// contribute when nothing else did.
	if len(c.names) == 0 {
		c.addFiles("/tmp", "temporary files")
	}
	if len(c.names) == 0 {
		if home, err := os.UserHomeDir(); err == nil && home != scanDir {
			c.addFiles(home, "home directory")
		}
	}
	if len(c.names) == 0 {
		var allNotes map[string]string
		if contextID != "" {
			allNotes = notes.GetAllNotesForContext(contextID)
		} else {
			// Resume: no discovery session runs in this process, so read the
			// notes it saved in its scan folder (scan_session.go persists
			// them to scanDir/notes.json). scanctx.Default() would give
			// another scan's notes, or a new cli-default.
			allNotes = readNotesSnapshot(filepath.Join(scanDir, "notes.json"))
		}
		for key, text := range allNotes {
			key = strings.ToLower(key)
			if strings.Contains(key, "live") || strings.Contains(key, "discovered") || strings.Contains(key, "domain") {
				c.addText(text)
			}
		}
		if len(c.names) == 0 {
			for _, text := range allNotes {
				c.addText(text)
			}
		}
	}

	if len(c.names) == 0 {
		log.Printf("[WARN] No subdomains found after all fallback layers for discovery root: %s", root)
	}
	// A random scan order avoids predictable patterns.
	mathrand.Shuffle(len(c.names), func(i, j int) { c.names[i], c.names[j] = c.names[j], c.names[i] })
	return c.names
}

// readNotesSnapshot reads a notes.json written by the notes tool's disk
// persistence (a JSON object of note key to text). A missing or unreadable
// file yields no notes.
func readNotesSnapshot(path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var snapshot map[string]string
	if err := json.Unmarshal(data, &snapshot); err != nil {
		log.Printf("[wildcard] ignoring unreadable notes snapshot %s: %v", path, err)
		return nil
	}
	return snapshot
}

// cleanTmpSubdomainFiles removes stale subdomain files from /tmp, which could
// bring targets from previous runs into the next scan.
func cleanTmpSubdomainFiles() {
	entries, err := os.ReadDir("/tmp")
	if err != nil {
		log.Printf("[CLEANUP] Failed to read /tmp for cleanup: %v", err)
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		named := strings.HasSuffix(name, ".txt") && (strings.Contains(name, "subdomain") ||
			strings.Contains(name, "live_") || strings.Contains(name, "passive_") || strings.Contains(name, "active_"))
		if entry.IsDir() || (!named && !slices.Contains(subdomainFiles, name)) {
			continue
		}
		path := filepath.Join("/tmp", name)
		if err := os.Remove(path); err == nil {
			log.Printf("[CLEANUP] Removed stale /tmp file: %s", path)
		}
	}
}
