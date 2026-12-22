# NP-SS — Network Port & Service Scanner

**Development build 2.0** · Python engine · CLI · Local browser interface · Ephemeral scan results

NP-SS is a learning and assessment tool for network owners and authorized penetration testers. It performs TCP connect scans, labels common service ports, optionally reads short service responses, and highlights ports commonly associated with Windows/Active Directory infrastructure.

> **Authorization required.** Scan only systems and ports that you own or have explicit written permission to assess. An open port is not proof of a vulnerability.

## Current features
- TCP connect scanning with configurable ports, timeout, and concurrency.
- IPv4/IPv6 literals and hostname resolution.
- Common service-name hints (not definitive service/version detection).
- Optional short response collection; HTTP HEAD requests are limited to common HTTP ports.
- AD-related port indicators, not automatic domain-controller identification.
- Evidence-led exposure review with severity labels and defensive remediation guidance for selected common services.
- CLI and local browser UI using the same engine.
- No database, scan history, report export, or persistent scan-result files.
- GUI binds to 127.0.0.1 only.

## Setup
Python 3.10+ recommended.

```bash
python -m venv .venv
# Linux / Kali: source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
```

### GUI
```bash
python main.py gui
```
Open http://127.0.0.1:8765.

### CLI
```bash
python main.py cli --target 127.0.0.1 --ports 22,80,443 --yes-authorized
python main.py cli --target 192.168.1.10 --ports 1-1024 --banner --yes-authorized
```
`--yes-authorized` is operator confirmation, not technical proof of permission.

### Tests
```bash
pytest -q
```

## Privacy and limitations
Results are returned to the active CLI process or browser tab and are not written by NP-SS to a database or report file. This is application-level non-persistence, not forensic RAM erasure: swap, crash dumps, browser memory, terminal scrollback, and external network telemetry may retain artifacts outside the application's control. No export function is included.

This build scans TCP only. UDP, authenticated AD enumeration, comprehensive service/version detection, TLS analysis, topology discovery, exploit validation, and automated remediation are not implemented. Port labels are conventions, not proof of a service or vulnerability.

## Layout
`main.py` launcher · `npss/engine.py` scanner · `npss/validation.py` validation · `npss/cli.py` CLI · `npss/api.py` local API · `web/` interface · `tests/` tests.

## Roadmap
UDP probes with uncertainty states; protocol-aware fingerprints; TLS metadata; AD inventory integrations; evidence-based remediation guidance; expanded tests; packaging and accessibility.

## License
No license has been selected. Standard copyright applies; do not assume redistribution rights.
