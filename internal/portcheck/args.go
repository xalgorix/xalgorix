package portcheck

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errNoUDP = errors.New("UDP ports cannot be checked through a proxy, only TCP ports")

type options struct {
	targets    []string
	ports      []int
	interval   time.Duration // between two connections; 0 = not given
	hostBudget time.Duration // 0 = not given
	versions   bool
	ignored    []string // asked for, but impossible through a proxy
	catalog    portCatalog

	normalFile, grepFile, xmlFile string // nmap -oN, -oG, -oX
	outputFile                    string // naabu -o
	jsonLines                     bool   // naabu -json
}

// Options that take a value this package has no use for. They must be known, or
// their values would be read as targets.
var ignoredWithValue = map[string]map[string]bool{
	"nmap": set("--min-rate", "--max-scan-delay", "--script", "--script-args", "--script-args-file", "--script-timeout",
		"--max-retries", "--min-parallelism", "--max-parallelism", "--min-hostgroup", "--max-hostgroup",
		"--initial-rtt-timeout", "--min-rtt-timeout", "--max-rtt-timeout", "--version-intensity", "--exclude",
		"--excludefile", "--exclude-ports", "--proxies", "--proxy", "--data-length", "--data", "--data-string", "--ttl",
		"--mtu", "--stats-every", "--port-ratio", "--stylesheet", "--datadir", "--servicedb", "--versiondb",
		"--dns-servers", "--source-port", "--spoof-mac", "--ip-options", "--scanflags", "--max-os-tries",
		"-e", "-S", "-g", "-D", "-oS", "-T", "-b", "-sI"),
	"naabu": set("-timeout", "-retries", "-c", "-interface", "-i", "-source-ip", "-exclude-ports", "-ep", "-exclude-hosts",
		"-eh", "-exclude-file", "-ef", "-resolvers", "-r", "-proxy", "-proxy-auth", "-warm-up-time", "-nmap-cli", "-scan-type",
		"-s", "-stats-interval", "-si", "-metrics-port", "-port-threshold", "-pts", "-config", "-input-read-timeout",
		"-ip-version", "-iv", "-exclude-cdn-ports"),
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, name := range names {
		m[name] = true
	}
	return m
}

func parseArgs(program string, args []string, stdin io.Reader) (options, error) {
	opts := options{catalog: loadCatalog()}
	portSpec, top, listFile := "", 0, ""
	udp, tcp := false, false
	if program == "naabu" {
		top = 100
	} else {
		top = 1000
	}
	for i := 0; i < len(args); i++ {
		name, value, attached := strings.Cut(args[i], "=")
		if scans, ok := strings.CutPrefix(name, "-s"); ok && program == "nmap" && len(scans) > 1 { // -sSV is -sS -sV
			split := make([]string, 0, len(scans))
			for _, kind := range scans {
				split = append(split, "-s"+string(kind))
			}
			args = slices.Replace(slices.Clone(args), i, i+1, split...)
			name = args[i]
		}
		if !strings.HasPrefix(name, "-") || name == "-" {
			if program == "nmap" { // naabu takes no bare targets
				opts.targets = append(opts.targets, args[i])
			}
			continue
		}
		if program == "naabu" {
			name = "-" + strings.TrimLeft(name, "-") // -host and --host are the same
		} else if short, rest, ok := attachedValue(args[i]); ok {
			name, value, attached = short, rest, true
		}
		next := func() string {
			if !attached && i+1 < len(args) {
				i++
				value = args[i]
			}
			return value
		}

		var err error
		switch program + " " + name {
		case "nmap -p", "naabu -p", "naabu -port":
			portSpec = next()
		case "nmap --top-ports", "naabu -top-ports", "naabu -tp":
			if v := next(); v == "full" {
				portSpec = "-"
			} else if top, err = strconv.Atoi(v); err != nil || top < 1 {
				return opts, fmt.Errorf("cannot read the number of top ports %q", v)
			}
		case "nmap -F":
			top = 100
		case "nmap --max-rate", "naabu -rate":
			rate, err := strconv.ParseFloat(next(), 64)
			if err != nil || rate <= 0 {
				return opts, fmt.Errorf("cannot read the rate %q", value)
			}
			opts.interval = max(opts.interval, time.Duration(float64(time.Second)/rate))
		case "nmap --scan-delay":
			delay, err := parseNmapTime(next())
			if err != nil {
				return opts, err
			}
			opts.interval = max(opts.interval, delay)
		case "nmap --host-timeout":
			if opts.hostBudget, err = parseNmapTime(next()); err != nil {
				return opts, err
			}
		case "nmap -sV", "nmap -A", "naabu -sV", "naabu -service-version":
			opts.versions = true
			if name == "-A" {
				opts.ignored = append(opts.ignored, "scripts", "OS detection")
			}
		case "nmap -sC":
			opts.ignored = append(opts.ignored, "scripts")
		case "nmap --script":
			next()
			opts.ignored = append(opts.ignored, "scripts")
		case "nmap -O":
			opts.ignored = append(opts.ignored, "OS detection")
		case "nmap -sU":
			udp = true
			opts.ignored = append(opts.ignored, "UDP ports")
		case "nmap -sS", "nmap -sT":
			tcp = true
		case "nmap -sn", "nmap -sP", "nmap -sL":
			portSpec = "80,443"
		case "nmap -iL", "naabu -list", "naabu -l":
			listFile = next()
		case "naabu -host":
			opts.targets = append(opts.targets, strings.Split(next(), ",")...)
		case "nmap -oN":
			opts.normalFile = next()
		case "nmap -oG":
			opts.grepFile = next()
		case "nmap -oX":
			opts.xmlFile = next()
		case "nmap -oA":
			base := next()
			opts.normalFile, opts.grepFile, opts.xmlFile = base+".nmap", base+".gnmap", base+".xml"
		case "naabu -o", "naabu -output":
			opts.outputFile = next()
		case "naabu -json", "naabu -j":
			opts.jsonLines = true
		default:
			if ignoredWithValue[program][name] {
				next()
			}
		}
	}

	if listFile == "" && program == "naabu" && len(opts.targets) == 0 {
		listFile = "-"
	}
	if listFile != "" {
		hosts, err := readHosts(listFile, stdin)
		if err != nil {
			return opts, err
		}
		opts.targets = append(opts.targets, hosts...)
	}
	hosts := opts.targets[:0]
	for _, target := range opts.targets {
		host, err := hostOf(target)
		if err != nil {
			return opts, err
		}
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	opts.targets = hosts
	if len(opts.targets) == 0 {
		return opts, errors.New("no target given")
	}

	if udp && !tcp && !strings.Contains(portSpec, "T:") {
		return opts, errNoUDP
	}
	if portSpec == "" {
		opts.ports = opts.catalog.top(top)
		return opts, nil
	}
	ports, err := parsePorts(portSpec)
	if err != nil {
		return opts, err
	}
	if len(ports) == 0 {
		return opts, errNoUDP
	}
	opts.catalog.likeliestFirst(ports)
	opts.ports = ports
	return opts, nil
}

// attachedValue splits nmap's short options that may have their value attached,
// as in -p80,443 and -T4.
func attachedValue(arg string) (name, value string, ok bool) {
	for _, short := range []string{"-p", "-T"} {
		if rest, found := strings.CutPrefix(arg, short); found && rest != "" {
			return short, strings.TrimPrefix(rest, "="), true
		}
	}
	return "", "", false
}

// parseNmapTime reads nmap's times: a number of seconds, or one with a unit.
func parseNmapTime(s string) (time.Duration, error) {
	if seconds, err := strconv.ParseFloat(s, 64); err == nil && seconds >= 0 {
		return time.Duration(seconds * float64(time.Second)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("cannot read the time %q", s)
	}
	return d, nil
}

func readHosts(path string, stdin io.Reader) ([]string, error) {
	in := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	var hosts []string
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		hosts = append(hosts, strings.Fields(line)...)
	}
	return hosts, lines.Err()
}

// hostOf returns the host name or address of a target, which may be a URL.
func hostOf(target string) (string, error) {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return "", fmt.Errorf("cannot read the target %q", target)
		}
		target = u.Hostname()
	}
	if _, _, err := net.ParseCIDR(target); err == nil {
		return "", fmt.Errorf("address ranges such as %s are not supported; name the hosts", target)
	}
	host := strings.TrimSuffix(strings.Trim(target, "[]"), "/")
	if strings.ContainsAny(host, "/ \t\r\n") {
		return "", fmt.Errorf("cannot read the target %q", target)
	}
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return "", fmt.Errorf("%s would be the proxy's own machine", host)
	}
	return host, nil
}
