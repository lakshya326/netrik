// netrik-scan is a small, fast concurrent TCP-connect port scanner.
//
// It expands IP/CIDR/hostname targets, scans ports across a bounded worker
// pool governed by a global token-bucket rate limiter, and emits greppable
// output byte-compatible with `nmap -oG` so Netrik's Python parser
// (core/parser.py _parse_gnmap) can consume it:  netrik -i scan.gnmap
//
// Stdlib only. Go 1.21+.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Well-known port -> service name (best effort, nmap-ish names).
// ---------------------------------------------------------------------------
var wellKnown = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 43: "whois",
	53: "domain", 79: "finger", 80: "http", 88: "kerberos-sec", 110: "pop3",
	111: "rpcbind", 113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc",
	137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
	161: "snmp", 162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https",
	445: "microsoft-ds", 464: "kpasswd5", 465: "smtps", 500: "isakmp",
	512: "exec", 513: "login", 514: "shell", 515: "printer", 543: "klogin",
	544: "kshell", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
	636: "ldapssl", 873: "rsync", 902: "vmware-auth", 989: "ftps-data",
	990: "ftps", 993: "imaps", 995: "pop3s", 1025: "NFS-or-IIS", 1080: "socks",
	1099: "rmiregistry", 1194: "openvpn", 1352: "lotusnotes", 1433: "ms-sql-s",
	1434: "ms-sql-m", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "upnp",
	2000: "cisco-sccp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
	2181: "zookeeper", 2222: "ssh-alt", 2375: "docker", 2376: "docker-ssl",
	2379: "etcd", 3000: "http", 3128: "squid-http", 3268: "globalcatLDAP",
	3269: "globalcatLDAPssl", 3306: "mysql", 3389: "ms-wbt-server",
	3690: "svn", 4369: "epmd", 4444: "krb524", 4786: "smart-install",
	5000: "upnp", 5060: "sip", 5222: "xmpp-client", 5353: "mdns",
	5432: "postgresql", 5555: "freeciv", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5901: "vnc-1", 5984: "couchdb", 5985: "wsman", 5986: "wsmans",
	6000: "x11", 6379: "redis", 6443: "kubernetes", 6667: "irc", 7001: "weblogic",
	7070: "realserver", 7199: "cassandra-jmx", 8000: "http-alt", 8008: "http",
	8009: "ajp13", 8080: "http-proxy", 8081: "http", 8086: "influxdb",
	8088: "radan-http", 8089: "splunk", 8180: "http", 8443: "https-alt",
	8500: "consul", 8888: "sun-answerbook", 9000: "cslistener", 9042: "cassandra",
	9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch-node",
	9418: "git", 9443: "https-alt", 9999: "abyss", 10000: "webmin",
	11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb",
	50000: "db2", 61616: "activemq",
}

// serviceName returns the well-known name for a port, or "" if unknown.
func serviceName(port int) string { return wellKnown[port] }

// topPorts is a built-in list of ~200 commonly-open TCP ports (nmap-ish top set).
var topPorts = []int{
	1, 3, 7, 9, 13, 17, 19, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 83, 84,
	85, 88, 89, 90, 99, 100, 106, 110, 111, 113, 119, 123, 125, 135, 137, 138,
	139, 143, 144, 161, 179, 199, 211, 222, 254, 255, 259, 264, 280, 301, 306,
	311, 340, 366, 389, 406, 416, 425, 427, 443, 444, 445, 458, 464, 465, 481,
	497, 500, 512, 513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563,
	587, 593, 616, 617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687, 691,
	700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783, 787, 800, 801, 808,
	843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992,
	993, 995, 999, 1000, 1022, 1024, 1025, 1026, 1027, 1028, 1029, 1080, 1099,
	1110, 1234, 1433, 1434, 1521, 1720, 1723, 1755, 1883, 1900, 2000, 2001,
	2049, 2121, 2181, 2222, 2375, 2376, 2379, 2717, 3000, 3001, 3128, 3268,
	3269, 3306, 3389, 3690, 3986, 4000, 4001, 4045, 4369, 4443, 4444, 4786,
	4899, 5000, 5001, 5009, 5051, 5060, 5101, 5190, 5222, 5357, 5432, 5555,
	5601, 5631, 5666, 5672, 5800, 5900, 5901, 5984, 5985, 5986, 6000, 6001,
	6379, 6443, 6646, 6667, 7000, 7001, 7070, 7199, 8000, 8008, 8009, 8080,
	8081, 8086, 8088, 8089, 8180, 8443, 8500, 8888, 9000, 9042, 9090, 9092,
	9100, 9200, 9300, 9418, 9443, 9999, 10000, 11211, 15672, 27017, 32768,
	49152, 49153, 49154, 50000, 61616,
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type job struct {
	ip   string
	port int
}

type portRec struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
}

type hostRec struct {
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname"`
	Ports    []portRec `json:"ports"`
}

// results collects open ports per IP, concurrency-safe.
type results struct {
	mu   sync.Mutex
	open map[string][]int // ip -> open ports
}

func newResults() *results { return &results{open: make(map[string][]int)} }

func (r *results) add(ip string, port int) {
	r.mu.Lock()
	r.open[ip] = append(r.open[ip], port)
	r.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Target expansion
// ---------------------------------------------------------------------------

// expandTargets turns the -targets spec into an ordered, de-duplicated list of
// IPs plus a hostname map (populated when a target is given as a name).
func expandTargets(spec string) ([]string, map[string]string) {
	var tokens []string
	if strings.HasPrefix(spec, "@") {
		tokens = readListFile(spec[1:])
	} else {
		for _, t := range strings.Split(spec, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tokens = append(tokens, t)
			}
		}
	}

	seen := make(map[string]bool)
	hostnames := make(map[string]string)
	var ips []string
	addIP := func(ip, name string) {
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
		if name != "" && hostnames[ip] == "" {
			hostnames[ip] = name
		}
	}

	for _, tok := range tokens {
		switch {
		case strings.Contains(tok, "/"): // CIDR
			for _, ip := range expandCIDR(tok) {
				addIP(ip, "")
			}
		case net.ParseIP(tok) != nil: // literal IP
			addIP(tok, "")
		default: // hostname
			addrs, err := net.LookupHost(tok)
			if err != nil || len(addrs) == 0 {
				warn("skipping unresolvable target %q: %v", tok, err)
				continue
			}
			for _, a := range addrs {
				addIP(a, tok)
			}
		}
	}
	return ips, hostnames
}

// expandCIDR expands an IPv4 CIDR to host addresses, capping large ranges at
// a /16 worth of hosts (65536) so a stray /8 cannot blow up memory.
func expandCIDR(cidr string) []string {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		warn("skipping invalid CIDR %q: %v", cidr, err)
		return nil
	}
	if ip.To4() == nil {
		warn("skipping non-IPv4 CIDR %q (IPv6 expansion unsupported)", cidr)
		return nil
	}
	ones, bits := ipnet.Mask.Size()
	const cap = 1 << 16 // /16
	if bits-ones > 16 {
		warn("CIDR %q is larger than /16; capping expansion to %d hosts", cidr, cap)
	}

	var out []string
	cur := ipnet.IP.Mask(ipnet.Mask).To4()
	c := make(net.IP, len(cur))
	copy(c, cur)
	for i := 0; i < cap; i++ {
		if !ipnet.Contains(c) {
			break
		}
		out = append(out, c.String())
		// increment
		done := true
		for j := len(c) - 1; j >= 0; j-- {
			c[j]++
			if c[j] != 0 {
				done = false
				break
			}
		}
		if done {
			break
		}
	}
	// Drop network & broadcast addresses for prefixes with room to spare.
	if ones <= 30 && len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out
}

func readListFile(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		fatal("cannot read target file %q: %v", path, err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Port spec parsing
// ---------------------------------------------------------------------------

// parsePorts understands "top", "-"/"all", "1-1024", and "22,80,443".
func parsePorts(spec string) []int {
	spec = strings.TrimSpace(spec)
	switch spec {
	case "", "top":
		out := append([]int(nil), topPorts...)
		sort.Ints(out)
		return out
	case "-", "all":
		out := make([]int, 65535)
		for i := range out {
			out[i] = i + 1
		}
		return out
	}

	seen := make(map[int]bool)
	var out []int
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, e1 := strconv.Atoi(strings.TrimSpace(lo))
			b, e2 := strconv.Atoi(strings.TrimSpace(hi))
			if e1 != nil || e2 != nil {
				warn("ignoring bad port range %q", part)
				continue
			}
			if a > b {
				a, b = b, a
			}
			for p := a; p <= b; p++ {
				add(p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				warn("ignoring bad port %q", part)
				continue
			}
			add(p)
		}
	}
	sort.Ints(out)
	return out
}

// ---------------------------------------------------------------------------
// Rate limiter (token bucket)
// ---------------------------------------------------------------------------

// newLimiter returns a channel that yields one token per allowed connection
// attempt, refilled to `rate` tokens/sec. A nil channel means "unlimited".
func newLimiter(rate int, stop <-chan struct{}) <-chan struct{} {
	if rate <= 0 {
		return nil
	}
	// Refill in coarse 10ms ticks so the ticker stays cheap even at high rates.
	const tickMs = 10
	perTick := rate * tickMs / 1000
	if perTick < 1 {
		perTick = 1
	}
	burst := rate
	if burst < perTick {
		burst = perTick
	}
	ch := make(chan struct{}, burst)
	go func() {
		t := time.NewTicker(tickMs * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				for i := 0; i < perTick; i++ {
					select {
					case ch <- struct{}{}:
					default: // bucket full
					}
				}
			}
		}
	}()
	return ch
}

// ---------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------

type counters struct {
	scanned int64
	open    int64
}

func worker(jobs <-chan job, res *results, limit <-chan struct{}, ctr *counters,
	timeout time.Duration, retries int, wg *sync.WaitGroup) {
	defer wg.Done()
	for j := range jobs {
		if limit != nil {
			<-limit // block until a token is available
		}
		addr := net.JoinHostPort(j.ip, strconv.Itoa(j.port))
		for attempt := 0; attempt <= retries; attempt++ {
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err == nil {
				conn.Close() // connect scan: never send data
				res.add(j.ip, j.port)
				atomic.AddInt64(&ctr.open, 1)
				break
			}
			// Only spend extra tokens/attempts on non-fatal failures.
			if attempt < retries && limit != nil {
				<-limit
			}
		}
		atomic.AddInt64(&ctr.scanned, 1)
	}
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return a < b
	}
	a16, b16 := ia.To16(), ib.To16()
	for i := range a16 {
		if a16[i] != b16[i] {
			return a16[i] < b16[i]
		}
	}
	return false
}

// writeGnmap emits nmap -oG compatible greppable output.
func writeGnmap(w *bufio.Writer, res *results, hostnames map[string]string,
	totalPorts int, header, footer string) {
	fmt.Fprintln(w, header)

	ips := make([]string, 0, len(res.open))
	for ip := range res.open {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ipLess(ips[i], ips[j]) })

	for _, ip := range ips {
		ports := res.open[ip]
		sort.Ints(ports)
		host := hostnames[ip]
		fmt.Fprintf(w, "Host: %s (%s)\tStatus: Up\n", ip, host)

		entries := make([]string, len(ports))
		for i, p := range ports {
			// port/state/proto/owner/service/rpc/version -> matches _parse_gnmap
			entries[i] = fmt.Sprintf("%d/open/tcp//%s//", p, serviceName(p))
		}
		closed := totalPorts - len(ports)
		if closed < 0 {
			closed = 0
		}
		fmt.Fprintf(w, "Host: %s (%s)\tPorts: %s\tIgnored State: closed (%d)\n",
			ip, host, strings.Join(entries, ", "), closed)
	}
	fmt.Fprintln(w, footer)
	w.Flush()
}

func writeJSON(path string, res *results, hostnames map[string]string) error {
	ips := make([]string, 0, len(res.open))
	for ip := range res.open {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ipLess(ips[i], ips[j]) })

	out := make([]hostRec, 0, len(ips))
	for _, ip := range ips {
		ports := res.open[ip]
		sort.Ints(ports)
		recs := make([]portRec, len(ports))
		for i, p := range ports {
			recs[i] = portRec{Port: p, Service: serviceName(p)}
		}
		out = append(out, hostRec{IP: ip, Hostname: hostnames[ip], Ports: recs})
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// ---------------------------------------------------------------------------
// Logging helpers
// ---------------------------------------------------------------------------

func warn(format string, a ...any)  { fmt.Fprintf(os.Stderr, "[!] "+format+"\n", a...) }
func fatal(format string, a ...any) { warn(format, a...); os.Exit(1) }

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	targets := flag.String("targets", "", "comma-separated IPs/CIDRs, or @file (one host/CIDR per line)")
	portsSpec := flag.String("ports", "top", `port spec: "1-1024", "22,80,443", "top", or "-"/"all"`)
	rate := flag.Int("rate", 1000, "max new connection attempts per second (token bucket)")
	workers := flag.Int("c", 512, "concurrent workers (goroutines)")
	timeoutMs := flag.Int("timeout", 700, "per-connection timeout in milliseconds")
	retries := flag.Int("retries", 0, "retries per closed/filtered port")
	oG := flag.String("oG", "", "write greppable output to this file (default stdout)")
	oJ := flag.String("oJ", "", "optional JSON output file")
	quiet := flag.Bool("q", false, "quiet (suppress progress to stderr)")
	flag.Parse()

	if strings.TrimSpace(*targets) == "" {
		fatal("no -targets given (try -targets 10.0.0.0/24 -ports top)")
	}
	if *retries < 0 {
		*retries = 0
	}

	ips, hostnames := expandTargets(*targets)
	if len(ips) == 0 {
		fatal("no valid targets after expansion")
	}
	ports := parsePorts(*portsSpec)
	if len(ports) == 0 {
		fatal("no valid ports after parsing %q", *portsSpec)
	}

	timeout := time.Duration(*timeoutMs) * time.Millisecond
	total := int64(len(ips)) * int64(len(ports))
	start := time.Now()

	if !*quiet {
		warn("netrik-scan: %d hosts x %d ports = %d probes | %d workers | %d/s | timeout %dms",
			len(ips), len(ports), total, *workers, *rate, *timeoutMs)
	}

	// Set up the pipeline.
	stop := make(chan struct{})
	limit := newLimiter(*rate, stop)
	jobs := make(chan job, *workers*2)
	res := newResults()
	ctr := &counters{}

	var wg sync.WaitGroup
	nw := *workers
	if nw < 1 {
		nw = 1
	}
	for i := 0; i < nw; i++ {
		wg.Add(1)
		go worker(jobs, res, limit, ctr, timeout, *retries, &wg)
	}

	// Progress reporter.
	progressDone := make(chan struct{})
	if !*quiet {
		go func() {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-progressDone:
					return
				case <-t.C:
					s := atomic.LoadInt64(&ctr.scanned)
					o := atomic.LoadInt64(&ctr.open)
					pct := 0.0
					if total > 0 {
						pct = 100 * float64(s) / float64(total)
					}
					fmt.Fprintf(os.Stderr, "\r[*] %d/%d probes (%.1f%%), %d open   ",
						s, total, pct, o)
				}
			}
		}()
	}

	// Feed jobs (host-major so a host's ports finish close together).
	go func() {
		for _, ip := range ips {
			for _, p := range ports {
				jobs <- job{ip: ip, port: p}
			}
		}
		close(jobs)
	}()

	wg.Wait()
	close(stop)
	close(progressDone)
	if !*quiet {
		fmt.Fprint(os.Stderr, "\r\033[K") // clear progress line
	}

	elapsed := time.Since(start)
	hostsUp := len(res.open)
	openTotal := atomic.LoadInt64(&ctr.open)
	header := fmt.Sprintf("# Netrik fast-scan: %d hosts x %d ports, started %s",
		len(ips), len(ports), start.Format(time.RFC3339))
	footer := fmt.Sprintf("# Netrik done: %d hosts up, %d open ports, scanned in %s",
		hostsUp, openTotal, elapsed.Round(time.Millisecond))

	// Greppable output: file or stdout.
	if *oG == "" {
		w := bufio.NewWriter(os.Stdout)
		writeGnmap(w, res, hostnames, len(ports), header, footer)
	} else {
		f, err := os.Create(*oG)
		if err != nil {
			fatal("cannot create -oG file %q: %v", *oG, err)
		}
		w := bufio.NewWriter(f)
		writeGnmap(w, res, hostnames, len(ports), header, footer)
		f.Close()
		if !*quiet {
			warn("greppable output written to %s", *oG)
		}
	}

	if *oJ != "" {
		if err := writeJSON(*oJ, res, hostnames); err != nil {
			warn("failed to write JSON to %q: %v", *oJ, err)
		} else if !*quiet {
			warn("JSON output written to %s", *oJ)
		}
	}

	if !*quiet {
		warn("%s", strings.TrimPrefix(footer, "# "))
	}
	os.Exit(0)
}
