package portcheck

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// nmapServicesFile comes with nmap. It says how often each port is open, which
// is what --top-ports goes by.
var nmapServicesFile = "/usr/share/nmap/nmap-services"

// commonPorts stand in for that file when it is missing, likeliest first.
var commonPorts = []struct {
	port int
	name string
}{
	{80, "http"}, {443, "https"}, {22, "ssh"}, {21, "ftp"}, {25, "smtp"}, {8080, "http-proxy"}, {8443, "https-alt"},
	{3389, "ms-wbt-server"}, {53, "domain"}, {110, "pop3"}, {143, "imap"}, {993, "imaps"}, {995, "pop3s"}, {587, "submission"},
	{465, "smtps"}, {3306, "mysql"}, {5432, "postgresql"}, {6379, "redis"}, {27017, "mongod"}, {9200, "elasticsearch"},
	{1433, "ms-sql-s"}, {1521, "oracle"}, {23, "telnet"}, {445, "microsoft-ds"}, {139, "netbios-ssn"}, {135, "msrpc"},
	{111, "rpcbind"}, {389, "ldap"}, {636, "ldaps"}, {5900, "vnc"}, {8000, "http-alt"}, {8888, "sun-answerbook"},
	{3000, "ppp"}, {5000, "upnp"}, {8081, "blackice-icecap"}, {9000, "cslistener"}, {9090, "zeus-admin"}, {9443, "tungsten-https"},
	{10000, "snet-sensor-mgmt"}, {2082, "infowave"}, {2083, "radsec"}, {2086, "gnunet"}, {2087, "eli"}, {2095, "nbx-ser"},
	{2096, "nbx-dir"}, {2052, "clearvisn"}, {2053, "knetd"}, {8880, "cddbp-alt"}, {81, "hosts2-ns"}, {88, "kerberos-sec"},
	{161, "snmp"}, {179, "bgp"}, {199, "smux"}, {427, "svrloc"}, {514, "shell"}, {515, "printer"}, {543, "klogin"}, {548, "afp"},
	{554, "rtsp"}, {631, "ipp"}, {873, "rsync"}, {990, "ftps"}, {1080, "socks"}, {1099, "rmiregistry"}, {1723, "pptp"},
	{1883, "mqtt"}, {2049, "nfs"}, {2121, "ccproxy-ftp"}, {2181, "zookeeper"}, {2222, "EtherNetIP-1"}, {2375, "docker"},
	{2376, "docker-s"}, {2379, "etcd-client"}, {3001, "nessus"}, {3128, "squid-http"}, {3268, "globalcatLDAP"}, {4000, "remoteanything"},
	{4200, "vrml-multi-use"}, {4443, "pharos"}, {4444, "krb524"}, {4848, "appserv-http"}, {5001, "commplex-link"}, {5060, "sip"},
	{5601, "esmagent"}, {5672, "amqp"}, {5984, "couchdb"}, {5985, "wsman"}, {5986, "wsmans"}, {6000, "X11"}, {6443, "sun-sr-https"},
	{7000, "afs3-fileserver"}, {7001, "afs3-callback"}, {7070, "realserver"}, {7443, "oracleas-https"}, {7474, "neo4j"},
	{8001, "vcom-tunnel"}, {8008, "http"}, {8009, "ajp13"}, {8010, "xmpp"}, {8082, "blackice-alerts"}, {8083, "us-srv"},
	{8086, "d-s-n"}, {8088, "radan-http"}, {8089, "unknown"}, {8090, "opsmessaging"}, {8161, "patrol-snmp"}, {8180, "unknown"},
	{8181, "intermapper"}, {8200, "trivnet1"}, {8500, "fmtp"}, {8834, "nessus-xmlrpc"}, {9001, "tor-orport"}, {9042, "cassandra"},
	{9092, "XmlIpcRegSvc"}, {9100, "jetdirect"}, {9300, "vrace"}, {9418, "git"}, {9999, "abyss"}, {10250, "kubelet"},
	{10443, "cirrossp"}, {11211, "memcache"}, {15672, "unknown"}, {27018, "mongod"}, {50000, "ibm-db2"}, {50070, "unknown"},
}

// portCatalog lists TCP ports, likeliest first, with their usual service.
type portCatalog struct {
	order []int
	names map[int]string
}

func loadCatalog() portCatalog {
	if c, ok := readNmapServices(nmapServicesFile); ok {
		return c
	}
	c := portCatalog{names: make(map[int]string, len(commonPorts))}
	for _, p := range commonPorts {
		c.order = append(c.order, p.port)
		c.names[p.port] = p.name
	}
	return c
}

func readNmapServices(path string) (portCatalog, bool) {
	f, err := os.Open(path)
	if err != nil {
		return portCatalog{}, false
	}
	defer f.Close()
	c := portCatalog{names: map[int]string{}}
	frequency := map[int]float64{}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text()) // name port/protocol frequency
		if len(fields) < 3 {
			continue
		}
		number, isTCP := strings.CutSuffix(fields[1], "/tcp")
		port, err := strconv.Atoi(number)
		share, err2 := strconv.ParseFloat(fields[2], 64)
		if !isTCP || err != nil || err2 != nil {
			continue
		}
		c.order = append(c.order, port)
		c.names[port], frequency[port] = fields[0], share
	}
	slices.SortStableFunc(c.order, func(a, b int) int {
		switch {
		case frequency[a] > frequency[b]:
			return -1
		case frequency[a] < frequency[b]:
			return 1
		}
		return 0
	})
	return c, len(c.order) >= len(commonPorts)
}

func (c portCatalog) top(n int) []int { return slices.Clone(c.order[:min(n, len(c.order))]) }

func (c portCatalog) name(port int) string {
	if name := c.names[port]; name != "" {
		return name
	}
	return "unknown"
}

// likeliestFirst sorts ports by the catalog's order; the others follow.
func (c portCatalog) likeliestFirst(ports []int) {
	rank := make(map[int]int, len(c.order))
	for i, port := range c.order {
		rank[port] = i - len(c.order)
	}
	slices.SortStableFunc(ports, func(a, b int) int { return rank[a] - rank[b] })
}

// parsePorts reads a port list such as "22,80,8000-8100" or "T:80,U:53". "-"
// means every port. UDP ports are left out: a proxy carries only TCP.
func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	var ports []int
	udp := false
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if kind, rest, ok := strings.Cut(part, ":"); ok {
			udp, part = strings.EqualFold(kind, "U"), rest
		}
		if part == "" || udp {
			continue
		}
		first, last, isRange := strings.Cut(part, "-")
		if !isRange {
			last = first
		} else if first == "" {
			first = "1"
		}
		if isRange && last == "" {
			last = "65535"
		}
		low, err := strconv.Atoi(first)
		high, err2 := strconv.Atoi(last)
		if err != nil || err2 != nil || low < 0 || high > 65535 || low > high {
			return nil, fmt.Errorf("cannot read the port list %q; use numbers and ranges such as 22,80,8000-8100", spec)
		}
		for port := max(low, 1); port <= high; port++ {
			if !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}
	return ports, nil
}
