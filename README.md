# port-sentinel

[![CI](https://github.com/Eng-Ali-Sewar-CYS/port-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Eng-Ali-Sewar-CYS/port-sentinel/actions)
![Rust](https://img.shields.io/badge/rust-stable-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

Fast asynchronous TCP port scanner written in Rust with banner grabbing, service fingerprinting and risk notes.

```
$ port-sentinel scanme.example.com -p top --timeout 800

port-sentinel 0.1.0
Target      : scanme.example.com (203.0.113.10)
Ports       : 46 ports
Timeout     : 800 ms   Concurrency: 512
------------------------------------------------------------------------------
PORT    STATE  SERVICE        BANNER / NOTE
------------------------------------------------------------------------------
22      open   ssh            SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
80      open   http           HTTP/1.1 200 OK | Server: nginx/1.24.0
443     open   https          HTTP/1.1 200 OK | Server: nginx/1.24.0
8080    open   http-alt       HTTP/1.1 403 Forbidden | Server: nginx
------------------------------------------------------------------------------
4 open port(s) out of 46 scanned in 1.21s
```

## Features

- **Async + concurrent** — Tokio-based scanner with a semaphore cap (`--concurrency`, default 512), so thousands of ports finish in seconds.
- **Flexible port specs** — `80`, `80,443`, `1-1024`, `top`, `all`, or any mix like `top,8000-8100`.
- **Banner grabbing** — reads the service banner (SSH, SMTP, FTP, Redis, MySQL...) and sends an HTTP probe on web ports. If a service stays silent it retries with an HTTP probe as a fallback.
- **Service fingerprinting** — classifies from the banner first, then falls back to a built-in port → service table (60+ entries).
- **Risk notes** — flags ports that are dangerous when exposed (Telnet, SMB, Redis, MongoDB, Docker API, RDP, ...).
- **JSON output** — `--json` for piping into other tools / reports.
- **Zero config** — single static binary, no runtime dependencies.

## Install

```bash
git clone https://github.com/Eng-Ali-Sewar-CYS/port-sentinel.git
cd port-sentinel
cargo build --release
./target/release/port-sentinel --help
```

Or install straight from the repo:

```bash
cargo install --git https://github.com/Eng-Ali-Sewar-CYS/port-sentinel
```

## Usage

```
port-sentinel <TARGET> [OPTIONS]

Arguments:
  <TARGET>  Target host name or IP address

Options:
  -p, --ports <PORTS>        Ports to scan: "80,443" | "1-1024" | "top" | "all" [default: top]
  -t, --timeout <MS>         Per-port connection timeout in milliseconds [default: 800]
  -c, --concurrency <N>      Maximum concurrent connections [default: 512]
      --no-banner            Skip banner grabbing (faster)
      --json                 Machine-readable JSON output
  -h, --help                 Print help
  -V, --version              Print version
```

### Examples

```bash
# top 46 ports, default settings
port-sentinel 10.10.10.5

# full TCP sweep, no banner (fastest)
port-sentinel 10.10.10.5 -p all -c 1024 --timeout 300 --no-banner

# specific service ranges
port-sentinel 10.10.10.5 -p 1-1024,3306,6379,27017

# JSON for a report pipeline
port-sentinel 10.10.10.5 -p top --json > scan.json
```

### JSON output

```json
{
  "target": "example.com",
  "addresses": ["93.184.216.34"],
  "ports_scanned": 46,
  "open_ports": [
    {
      "port": 443,
      "service": "https",
      "banner": "HTTP/1.1 200 OK | Server: nginx",
      "note": null
    }
  ],
  "elapsed_ms": 412
}
```

## How it works

1. **Resolve** — the target is resolved with `tokio::net::lookup_host`; every unique IP is scanned.
2. **Spawn** — one task per `(ip, port)` pair is added to a `JoinSet`, each one gated by a `Semaphore` permit.
3. **Connect** — `TcpStream::connect` wrapped in `tokio::time::timeout`; open ports are kept.
4. **Fingerprint** — read up to 256 bytes (optionally after an HTTP `HEAD` probe), sanitize to a printable single line, then classify by keywords (`SSH-`, `HTTP/`, `220 ... SMTP`) with a port-table fallback.
5. **Report** — sorted table or JSON, plus a timing summary.

## Testing

Use the current stable Rust toolchain and Python 3 (the smoke tests use local fixtures only).

```bash
cargo test --locked
cargo build --locked --release
python3 tests/smoke.py target/release/port-sentinel
```

9 unit tests cover port spec parsing (ranges, dedupe, invalid input, `all` = 65535 ports) and banner classification.

## Project layout

```
src/
├── main.rs    # CLI (clap), table/JSON output
├── ports.rs   # port spec parser + TOP_PORTS preset
├── scan.rs    # async scan engine (JoinSet + Semaphore)
└── banner.rs  # banner grab, service table, risk notes
```

## Legal notice

This tool is for **authorized security testing and education only**. Scanning hosts without explicit written permission may violate computer misuse laws. You are responsible for how you use it.

## License

MIT
