# soc-triage-cli

A zero-dependency TypeScript/Node.js CLI for SOC L1/L2 indicator of compromise (IOC) triage. It parses IP addresses, domains, URLs, and file hashes (including defanged strings), queries configured threat-intelligence APIs, calculates an additive risk score, and writes text, JSON, or Markdown reports.

## Capabilities

- Parses IPv4, IPv6, domains, URLs, MD5, SHA1, and SHA256; refangs inputs such as `hxxps[:]//evil[.]example[dot]com/login`, strips embedded URL credentials before lookups, and defangs output in reports.
- Detects private and reserved ranges (RFC1918, loopback, link-local, CGNAT, RFC2544, TEST-NET, IPv6 ULA/link-local/documentation/IPv4-mapped, and internal domain suffixes like `.local`/`.internal`/`.lan`) and skips external lookups for them.
- Extracts and deduplicates IOCs from raw log files with `--extract-logs` while filtering common filenames and email local-parts.
- Enriches public IOCs via VirusTotal API v3 (`VT_API_KEY`), AbuseIPDB API v2 (`ABUSEIPDB_API_KEY`), and public RDAP (`rdap.org`). Active DNS resolution is disabled by default for OPSEC and enabled only with `--dns`.
- Includes an `--offline` mode backed by synthetic fixtures for testing without API keys or network traffic.
- Outputs plain text (`--format text`), JSON (`--format json`), or Markdown (`--format markdown`) with terminal control characters stripped and Markdown table cells escaped.

## Quick start

```bash
pnpm install
pnpm run build
pnpm test
```

Run offline mode against the sample alert log:

```bash
node dist/cli.js --file examples/sample-alert.log --extract-logs --offline --format markdown
```

Run live enrichment (VirusTotal and AbuseIPDB keys are optional):

```bash
export VT_API_KEY="your-virustotal-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-key"
node dist/cli.js 1.1.1.1 --format text
```

Save a Markdown report for a defanged IP (quote brackets in `zsh` to avoid globbing):

```bash
node dist/cli.js '185[.]220[.]101[.]1' --offline --format markdown --out triage-report.md
```

## Scoring and verdicts

- VirusTotal: `>= 5` malicious vendors (+70), `2-4` malicious (+45), `1` malicious (+25), `>= 2` suspicious (+20), `1` suspicious (+10).
- AbuseIPDB: `>= 85%` confidence with `>= 20` reports (+70), `>= 75%` (+45), `25-74%` (+25), `1-24%` (+10).
- Verdicts: `MALICIOUS` (`>= 70`), `SUSPICIOUS` (`35-69`), `LOW` (`10-34`), `BENIGN` (`0` with no reputation lookup errors), `PRIVATE` (internal/reserved range), or `UNKNOWN` (no reputation source succeeded, partial reputation error on score `0`, or missing offline fixture).
- Exit codes: `0` on success, `1` on I/O error or no valid IOCs found, `2` on invalid CLI flags.

## Limitations

- VirusTotal's free tier is limited to 4 requests per minute; for large log files, lower `--concurrency 1` or pre-filter indicators before live enrichment.
- RDAP queries to `rdap.org` follow HTTP redirects to regional registries (RIRs). VirusTotal and AbuseIPDB requests reject redirects (`redirect: 'error'`) so API keys are never forwarded off-origin.
- Enabling `--dns` sends direct A-record lookups from your configured resolver, which can notify an attacker-controlled nameserver.
- Regex log extraction filters common file extensions (`exe`, `pdf`, `html`, etc.) but can still pick up unusual dot-separated tokens from custom log formats.
