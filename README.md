# soc-triage-cli

A zero-dependency TypeScript/Node.js CLI tool for SOC L1/L2 indicator of compromise (IOC) triage. It parses IP addresses, domains, URLs, and file hashes (including defanged strings), enriches them via VirusTotal, AbuseIPDB, RDAP, and DNS, calculates a transparent risk score, and generates a ready-to-paste triage report.

## Features

- **Indicator parsing and normalization:** supports IPv4, IPv6, domains, URLs, MD5, SHA1, and SHA256; automatically refangs inputs like `hxxps://evil[.]example/login` and defangs output in reports.
- **Private/reserved detection:** flags RFC1918, loopback, link-local, CGNAT, and TEST-NET ranges as `PRIVATE` without sending internal assets to external APIs.
- **Log extraction (`--extract-logs`):** extracts and deduplicates IOCs directly from raw SSH, DNS, proxy, or EDR log snippets.
- **Enrichment providers:** VirusTotal API v3 (`VT_API_KEY`), AbuseIPDB API v2 (`ABUSEIPDB_API_KEY`), public RDAP, and DNS A record resolution. The CLI only contacts fixed enrichment endpoints and never fetches target URLs directly.
- **Offline mode (`--offline`):** deterministic built-in fixtures so the workflow can be tested without API keys or network access.
- **Output formats:** plain text (`--format text`), JSON (`--format json`), and Markdown incident report (`--format markdown`).

## Quick start

```bash
pnpm install
pnpm run build
pnpm test
```

Try offline mode on the sample alert log:

```bash
node dist/cli.js --file examples/sample-alert.log --extract-logs --offline --format markdown
```

Run live enrichment (with optional VirusTotal and AbuseIPDB keys):

```bash
export VT_API_KEY="your-virustotal-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-key"
node dist/cli.js 1.1.1.1 --format text
```

Save a Markdown report directly to disk:

```bash
node dist/cli.js 185[.]220[.]101[.]1 --offline --format markdown --out triage-report.md
```

## Scoring rules

The risk score (0 to 100) is transparent and additive across available reputation sources:

- VirusTotal: `>= 5` malicious vendors (+70), `1-4` malicious (+40), `>= 2` suspicious (+20), `1` suspicious (+10).
- AbuseIPDB: confidence `>= 75%` (+45), `25-74%` (+25), `1-24%` (+10).
- Verdicts: `MALICIOUS` (`>= 70`), `SUSPICIOUS` (`35-69`), `LOW` (`10-34`), `BENIGN` (`0`), `PRIVATE` (internal/reserved ranges), or `UNKNOWN` (no reputation source configured).
