# SipCeo V2 — SIP/VoIP Security Auditor

A comprehensive SIP/VoIP security auditing tool for authorized penetration testing of SIP servers in lab environments.

## Features

- **SIP Message Engine** — Build/parse SIP requests & responses with fresh Via branch, Call-ID per transaction
- **Multi-Transport** — UDP, TCP, TLS with automatic fallback
- **Digest Auth Engine** — MD5 + SHA-256 challenge-response with weakness detection
- **Discovery Engine** — OPTIONS fingerprint + SRV DNS discovery for domain targets
- **5-Method Enumeration** — REGISTER, OPTIONS, INVITE, SUBSCRIBE, Timing side-channel with correlation engine
- **Advanced Credential Engine** — Server-aware defaults, pattern generation, keyboard walks, date patterns, leaked password patterns, contextual username generation
- **10 Vulnerability Checks** — No-auth, empty password, static nonce, algorithm downgrade, QOP bypass, anonymous INVITE, registration hijack, TLS support, CVE matching
- **Exploit Engine** — Automatic registration with working credentials
- **Call Test Engine** — INVITE → check response → CANCEL (no actual audio/completed call)
- **Adaptive Rate Control** — Automatic throttling on 429/503 responses
- **Web UI** — Dark-themed dashboard with live SSE log streaming, stats, and results tables
- **Worker Pool** — Concurrent scanning with configurable thread count

## Quick Start

```bash
# Build
go build -o sipceo .

# Run WebUI (default port 8899)
./sipceo web

# Run CLI scan
./sipceo scan

# Version info
./sipceo version
```

## Input Format (targets.txt)

```
192.168.1.10:5060           # IP:Port (UDP default)
192.168.1.10:5060:tcp       # explicit TCP
192.168.1.10:5061:tls       # TLS
pbx.lab.local               # domain (SRV discovery)
192.168.1.0/24:5060         # CIDR sweep
192.168.1.1-50:5060         # range sweep
```

## Configuration (config.json)

```json
{
  "targets_file": "targets.txt",
  "ext_range_from": 100,
  "ext_range_to": 9999,
  "transport": "udp",
  "threads": 10,
  "timeout": 15,
  "test_call_number": "",
  "mode": "full"
}
```

## Modes

| Mode | Description |
|------|-------------|
| `enumerate` | Discover extensions only |
| `crack` | Test credentials only |
| `full` | Full audit (enumerate + crack + vuln scan + call test) |

## Output Files

- `registered_sessions.txt` — Successfully registered extensions
- `enumerated_extensions.txt` — Discovered extensions with confidence scores
- `vulnerabilities.txt` — Detected vulnerabilities
- `call_results.txt` — Test call results

## Architecture

```
main.go
├── SIP Message Engine      # build/parse SIP requests & responses
├── Transport Layer         # UDP + TCP + TLS connections
├── Digest Auth Engine      # MD5 + SHA-256 challenge-response
├── Discovery Engine        # OPTIONS fingerprint + SRV DNS
├── Enumeration Engine      # 5 parallel methods
├── Credential Engine       # advanced username/password generation
├── Vulnerability Engine    # 10 vulnerability checks
├── Exploit Engine          # auth bypass + registration exploit
├── Call Test Engine        # INVITE → check response → CANCEL
├── Result Classifier       # OPEN/WEAK/BYPASS/FOUND/SAFE
└── Worker Pool             # concurrent scanning

webui.go                    # HTTP server + SSE streaming + API
ui.go                       # Embedded HTML/JS/CSS
license.go                  # XTOOLZ license system
desktop.go                  # Browser launcher
discovery_cache.go          # On-disk fingerprint cache
```

## Disclaimer

This tool is designed for **authorized security testing only** in lab/educational environments. Only use against systems you have explicit permission to test.
