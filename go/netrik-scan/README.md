# netrik-scan

A small, fast concurrent **TCP-connect** port scanner written in Go (stdlib only,
no external dependencies). It is the front-of-pipeline discovery tool for the
[Netrik](../../) internal-network pentest framework: it produces greppable output
that is byte-compatible with `nmap -oG`, which Netrik's parser
(`core/parser.py` → `_parse_gnmap`) consumes directly.

```
netrik-scan  ->  scan.gnmap  ->  netrik -i scan.gnmap
```

## Build

```sh
cd go/netrik-scan
go build -o netrik-scan .
```

Requires Go 1.21+. Module path: `netrik/netrik-scan`.

## Usage

```
netrik-scan -targets <spec> [flags]
```

| Flag        | Default | Description                                                                 |
|-------------|---------|-----------------------------------------------------------------------------|
| `-targets`  | (req.)  | Comma-separated IPs/CIDRs/hostnames, or `@file` (one host/CIDR per line).    |
| `-ports`    | `top`   | `1-1024`, `22,80,443`, `top` (~200 common ports), or `-`/`all` (1-65535).   |
| `-rate`     | `1000`  | Max **new** connection attempts per second (global token bucket).           |
| `-c`        | `512`   | Concurrent workers (goroutines).                                            |
| `-timeout`  | `700`   | Per-connection timeout in milliseconds.                                     |
| `-retries`  | `0`     | Retries per closed/filtered port.                                          |
| `-oG`       | stdout  | Write greppable (`nmap -oG`) output to this file.                            |
| `-oJ`       | (none)  | Optional JSON output file.                                                   |
| `-q`        | off     | Quiet: suppress the progress line on stderr.                                |

CIDRs are expanded to IPv4 host addresses; network/broadcast are dropped for
prefixes `/30` and larger, and expansion is capped at a `/16` worth of hosts
(65536) so a stray `/8` cannot exhaust memory. Unresolvable or invalid targets
are skipped with a warning; the scan still exits `0`.

### Examples

```sh
# Scan a /24 for the top ports, write greppable output for Netrik.
netrik-scan -targets 10.0.0.0/24 -ports top -oG scan.gnmap

# Feed it straight into Netrik.
netrik -i scan.gnmap

# A specific port range across a target file, faster and quieter.
netrik-scan -targets @hosts.txt -ports 1-1024 -rate 2000 -c 1024 -q -oG scan.gnmap

# Full range on two hosts, plus a JSON artifact.
netrik-scan -targets 10.0.0.5,10.0.0.6 -ports all -oG scan.gnmap -oJ scan.json
```

## Output formats

### Greppable (`-oG`, nmap-compatible)

```
# Netrik fast-scan: 256 hosts x 200 ports, started 2026-07-11T12:00:00Z
Host: 10.0.0.5 ()	Status: Up
Host: 10.0.0.5 ()	Ports: 21/open/tcp//ftp//, 22/open/tcp//ssh//, 445/open/tcp//microsoft-ds//	Ignored State: closed (197)
# Netrik done: 1 hosts up, 3 open ports, scanned in 4.2s
```

Only hosts with at least one open port are listed. Each port entry is
`<port>/open/tcp//<service>//`, where `<service>` is a best-effort name from a
built-in well-known-port map (`ftp`, `ssh`, `smtp`, `http`, `https`,
`microsoft-ds`, …) or empty when unknown.

### JSON (`-oJ`)

```json
[
  {
    "ip": "10.0.0.5",
    "hostname": "",
    "ports": [
      { "port": 21, "service": "ftp" },
      { "port": 22, "service": "ssh" },
      { "port": 445, "service": "microsoft-ds" }
    ]
  }
]
```

## Notes

- **Connect scan only.** On a successful `net.DialTimeout` the connection is
  closed immediately; no data is sent, no banner is grabbed. Version/banner
  fingerprinting is left to Netrik's per-service modules.
- **Rate limiting** is a global token bucket shared by all workers, refilled in
  coarse 10ms ticks, so `-rate` is a ceiling on new connections/sec regardless
  of `-c`.
- Progress (`probes done`, `open found`) is printed to **stderr**; greppable
  output goes to stdout (or `-oG`), so `netrik-scan ... > scan.gnmap` is safe.
