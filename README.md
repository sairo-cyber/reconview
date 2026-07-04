# reconview

Fast network reconnaissance. Clear, direct results.

## Install

```bash
pip install -e .
```

## Usage

```bash
reconview scan example.com
reconview scan example.com -v
reconview scan example.com --json
```

## Output example

```
TARGET: example.com

DNS: OK
WHOIS: OK
PORTS: OK
FINGERPRINT: OK

RISK: LOW
CONFIDENCE: 0.77
```

## Modes

**Normal** — crisp summary that fits one screen.

**Verbose (-v)** — live stderr logs.

**JSON (--json)** — full payload with network signals and inference.

## What it does

- DNS — resolution and records
- WHOIS / RDAP — registration data
- Basic port scan — discovered network services
- HTTP fingerprint — web server identification

Results are signal-based and built for fast insight.

## Uninstall

```bash
pip uninstall reconview
```

## Notes

Not a heavy pentest tool. Use it for fast learning, network inspection, and light reconnaissance.

## License

MIT
