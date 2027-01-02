package portcheck

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// report prints results in the layout of the program that was asked for, and
// keeps the contents of the files it was told to write.
type report struct {
	program string
	opts    options
	out     io.Writer
	notes   io.Writer // for what naabu's plain port list cannot say
	normal  strings.Builder
	grep    strings.Builder
	run     xmlRun
	checked int
}

// The part of nmap's XML that other programs read.
type xmlRun struct {
	XMLName xml.Name  `xml:"nmaprun"`
	Scanner string    `xml:"scanner,attr"`
	Args    string    `xml:"args,attr"`
	Hosts   []xmlHost `xml:"host"`
}

type xmlHost struct {
	Name  xmlHostname `xml:"hostnames>hostname"`
	Ports []xmlPort   `xml:"ports>port"`
}

type xmlHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xmlPort struct {
	Protocol string     `xml:"protocol,attr"`
	Port     int        `xml:"portid,attr"`
	State    xmlState   `xml:"state"`
	Service  xmlService `xml:"service"`
}

type xmlState struct {
	State string `xml:"state,attr"`
}

type xmlService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr,omitempty"`
}

func newReport(program string, opts options, out, notes io.Writer) *report {
	r := &report{program: program, opts: opts, out: out, notes: notes}
	r.run.Scanner, r.run.Args = program, "port check through the proxy"
	if program == "nmap" {
		r.printf("Port check through the configured proxy (TCP connections; nmap itself has no direct network here)\n")
	}
	return r
}

func (r *report) printf(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	r.normal.WriteString(text)
	// nmap writes a file named "-" to standard output, in place of its own.
	if r.opts.grepFile != "-" && r.opts.xmlFile != "-" {
		_, _ = io.WriteString(r.out, text)
	}
}

// host adds one host and reports whether the check said anything about it.
func (r *report) host(res hostResult) bool {
	var open []portResult
	counts := map[portState]int{}
	for _, p := range res.ports {
		counts[p.state]++
		if p.state == stateOpen || p.state == stateUnproven {
			open = append(open, p)
		}
	}
	if r.program == "naabu" {
		r.naabuHost(res, open, counts)
	} else {
		r.nmapHost(res, open, counts)
	}
	r.addToFiles(res, open)
	usable := noResult(res, counts) == ""
	if usable {
		r.checked++
	}
	return usable
}

func (r *report) nmapHost(res hostResult, open []portResult, counts map[portState]int) {
	if reason := noResult(res, counts); reason != "" {
		r.printf("No result for %s: %s\n", res.host, reason)
		return
	}
	r.printf("\nScan report for %s\n", res.host)
	if len(open) > 0 {
		r.printf("%-9s %-13s %-15s %s\n", "PORT", "STATE", "SERVICE", "VERSION")
	}
	for _, p := range open {
		line := fmt.Sprintf("%-9s %-13s %-15s %s", fmt.Sprintf("%d/tcp", p.port), stateName(p.state), r.opts.catalog.name(p.port), p.version)
		r.printf("%s\n", strings.TrimRight(line, " "))
	}
	r.printf("Not open: %d ports without a connection, %d without an answer", counts[stateClosed], counts[stateNoAnswer]+counts[stateNoProxy])
	if n := counts[stateDenied]; n > 0 {
		r.printf(", %d not allowed by the proxy", n)
	}
	r.printf("\n")
	if res.acceptsAll {
		r.printf("Every port accepts connections here, so only ports that answered are listed as open; the others are open|filtered.\n")
	}
	if res.skipped > 0 {
		r.printf("Stopped at the time limit: %d of %d ports were not checked (the most common ones came first).\n", res.skipped, res.skipped+len(res.ports))
	}
}

// noResult says why nothing is known about the host, or "".
func noResult(res hostResult, counts map[portState]int) string {
	switch {
	case res.noProxy:
		return "the proxy could not be used"
	case len(res.ports) > 0 && counts[stateDenied] == len(res.ports):
		return "the proxy does not allow connections to these ports"
	case len(res.ports) == 0:
		return "stopped before the first port was checked"
	}
	return ""
}

func (r *report) naabuHost(res hostResult, open []portResult, counts map[portState]int) {
	if reason := noResult(res, counts); reason != "" {
		_, _ = fmt.Fprintf(r.notes, "No result for %s: %s\n", res.host, reason)
	} else if res.skipped > 0 {
		_, _ = fmt.Fprintf(r.notes, "Stopped at the time limit: %d ports of %s were not checked\n", res.skipped, res.host)
	}
	for _, p := range open {
		if p.state != stateOpen {
			continue
		}
		if r.opts.jsonLines {
			line, _ := json.Marshal(map[string]any{"host": res.host, "port": p.port, "protocol": "tcp"})
			r.printf("%s\n", line)
			continue
		}
		r.printf("%s:%d\n", res.host, p.port)
	}
}

func stateName(s portState) string {
	if s == stateUnproven {
		return "open|filtered"
	}
	return "open"
}

func (r *report) addToFiles(res hostResult, open []portResult) {
	host := xmlHost{Name: xmlHostname{Name: res.host, Type: "user"}}
	var ports []string
	for _, p := range open {
		name := r.opts.catalog.name(p.port)
		host.Ports = append(host.Ports, xmlPort{Protocol: "tcp", Port: p.port, State: xmlState{stateName(p.state)}, Service: xmlService{Name: name, Product: p.version}})
		ports = append(ports, fmt.Sprintf("%d/%s/tcp//%s//%s/", p.port, stateName(p.state), name, strings.ReplaceAll(p.version, "/", "|")))
	}
	r.run.Hosts = append(r.run.Hosts, host)
	fmt.Fprintf(&r.grep, "Host: %s ()\tPorts: %s\n", res.host, strings.Join(ports, ", "))
}

func (r *report) finish(took time.Duration) {
	if r.program != "nmap" {
		return
	}
	if len(r.opts.ignored) > 0 {
		slices.Sort(r.opts.ignored)
		r.printf("Not done, because a proxy cannot carry it: %s\n", strings.Join(slices.Compact(r.opts.ignored), ", "))
	}
	r.printf("\nPort check done: %d of %d hosts checked in %.2f seconds\n", r.checked, len(r.opts.targets), took.Seconds())
}

func (r *report) save() error {
	xmlText := ""
	if r.opts.xmlFile != "" {
		data, err := xml.MarshalIndent(r.run, "", "  ")
		if err != nil {
			return err
		}
		xmlText = xml.Header + string(data) + "\n"
	}
	for _, file := range []struct{ path, content string }{
		{r.opts.normalFile, r.normal.String()}, {r.opts.grepFile, r.grep.String()},
		{r.opts.xmlFile, xmlText}, {r.opts.outputFile, r.normal.String()},
	} {
		switch file.path {
		case "":
		case "-":
			if file.path != r.opts.normalFile {
				_, _ = io.WriteString(r.out, file.content)
			}
		default:
			if err := os.WriteFile(file.path, []byte(file.content), 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}
