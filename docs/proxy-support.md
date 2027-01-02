# Proxy Support

Xalgorix supports **HTTP**, **HTTPS**, and **SOCKS5** upstream proxies for its built-in HTTP tools. Proxy-required mode also routes its browser, and keeps terminal and Python commands behind the proxy or refuses them (see below). An HTTP/SOCKS5 proxy is not a whole-machine VPN: it carries no ICMP or UDP.

The DNS name of the dashboard is **inbound** configuration. Do not change its A/AAAA record to a purchased proxy IP; the proxy is only for outbound connections from the scanner.

## Quick Start

### Single proxy (environment variable)

```bash
# HTTP / HTTPS proxy — no auth
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_URL="1.2.3.4:8080"

# HTTP / HTTPS proxy — with auth
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_URL="1.2.3.4:8080:username:password"

# SOCKS5 proxy
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_URL="socks5://10.0.0.1:1080"

# SOCKS5 with auth
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_URL="socks5://user:pass@10.0.0.1:1080"
```

### Proxy-required mode for one static egress IP

```bash
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_REQUIRED=true
export XALGORIX_PROXY_URL="http://USER:PASS@PROXY_HOST:PROXY_PORT"
```

Replace the placeholders with the proxy provider's actual host, port, and credentials. URL-encode reserved characters in the username/password and keep the environment file private. This mode requires exactly one `XALGORIX_PROXY_URL`; it does not rotate proxies within a scan. The browser and proxy-aware shell tools use an unauthenticated loopback bridge, so the upstream credentials are not placed in Chromium process arguments. The bridge never falls back to a direct target connection. Missing/invalid proxy configuration prevents startup; an unreachable upstream causes requests to fail.

Restart the scanner after changing proxy settings in the environment file or dashboard; active scans keep their existing process/network state. Validate the observed egress IP against an endpoint you control before starting an authorized scan.

#### Terminal and Python commands

Many programs ignore `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` or use raw network protocols. In proxy-required mode, commands therefore run in a network of their own whose only way out is the proxy. A program that connects directly reaches nothing, and the target never sees the address of the scanner's machine.

This needs Linux, root, and the programs `ip` (iproute2) and `nsenter` (util-linux). In a container it also needs the right to create network namespaces. Where it is not possible, commands get no network or are not started at all, and the scan goes on with the built-in HTTP tools and the browser. The start-up log says so.

If a firewall outside the scanner already blocks direct connections, set `XALGORIX_PROXY_ALLOW_DIRECT_COMMANDS=true` to run commands on such a machine anyway. They then get the proxy variables and nothing else. If they have no network even so, also set `XALGORIX_PROCESS_ISOLATION=false`. Test the firewall against a target you control first.

### Proxy list with rotation

```bash
export XALGORIX_USE_PROXY=true
export XALGORIX_PROXY_FILE="/path/to/proxies.txt"
export XALGORIX_PROXY_ROTATION="roundrobin"   # or "random"
```

See `proxies.txt.example` for the file format.

## Configuration Reference

| Environment Variable      | Default        | Description                                                  |
|---------------------------|----------------|--------------------------------------------------------------|
| `XALGORIX_USE_PROXY`      | `false`        | Set to `true` to enable proxy routing                        |
| `XALGORIX_PROXY_REQUIRED` | `false`        | Require one upstream proxy for built-in HTTP/browser paths; no direct fallback for those paths |
| `XALGORIX_PROXY_URL`      | _(empty)_      | Single proxy string; takes precedence over `PROXY_FILE`      |
| `XALGORIX_PROXY_FILE`     | _(empty)_      | Path to a file with one proxy per line                       |
| `XALGORIX_PROXY_ROTATION` | `roundrobin`   | Rotation strategy: `roundrobin` or `random`                  |
| `XALGORIX_PROXY_ALLOW_DIRECT_COMMANDS` | `false` | With a required proxy, run commands even where they cannot be kept behind it |

All variables can also be placed in `~/.xalgorix.env`.

## Proxy String Formats

| Format                           | Type   | Auth |
|----------------------------------|--------|------|
| `ip:port`                        | HTTP   | No   |
| `ip:port:user:pass`              | HTTP   | Yes  |
| `socks5://ip:port`               | SOCKS5 | No   |
| `socks5://user:pass@ip:port`     | SOCKS5 | Yes  |
| `http://ip:port`                 | HTTP   | No   |
| `http://user:pass@ip:port`       | HTTP   | Yes  |

## How It Works

1. At startup, `proxy.Init()` is called with the values from `config.Config`.
2. Every call to `proxy.GetClient()` returns an `*http.Client` pre-configured with the next proxy in the pool.
3. If the pool is empty or `USE_PROXY=false`, a plain client is returned in normal mode. Proxy-required mode rejects missing or invalid configuration.
4. The `Pool` is goroutine-safe; rotation state is protected by a mutex.

## Adding Proxy Support to New Code

```go
import "github.com/xalgord/xalgorix/v4/internal/proxy"

// Get a client for the next proxy in the rotation
client, err := proxy.GetClient()
if err != nil {
    return err
}
resp, err := client.Get(targetURL)
```
