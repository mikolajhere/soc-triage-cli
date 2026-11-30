#!/usr/bin/env node
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { enrichIoc } from './enrichment.js';
import { extractIocsFromText, parseIoc, type ParsedIoc } from './ioc.js';
import { formatReport, sanitizeTerminal, type OutputFormat } from './report.js';
import { assessEnrichment, type TriageAssessment } from './scoring.js';

export interface CliArgs {
  iocs: string[];
  filePath?: string;
  extractLogs: boolean;
  format: OutputFormat;
  offline: boolean;
  enableDns: boolean;
  concurrency: number;
  outPath?: string;
  help: boolean;
}

export function parseCliArgs(argv: string[]): CliArgs {
  const result: CliArgs = {
    iocs: [],
    extractLogs: false,
    format: 'text',
    offline: false,
    enableDns: false,
    concurrency: 4,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg) continue;

    if (arg === '-h' || arg === '--help') {
      result.help = true;
    } else if (arg === '--offline') {
      result.offline = true;
    } else if (arg === '--dns') {
      result.enableDns = true;
    } else if (arg === '--extract-logs') {
      result.extractLogs = true;
    } else if (arg === '--file' || arg === '-f') {
      const next = argv[i + 1];
      if (!next) throw new Error('Missing value for --file');
      result.filePath = next;
      i += 1;
    } else if (arg === '--format') {
      const next = argv[i + 1];
      if (next !== 'text' && next !== 'json' && next !== 'markdown') {
        throw new Error('Invalid --format value (expected: text, json, markdown)');
      }
      result.format = next;
      i += 1;
    } else if (arg === '--concurrency') {
      const next = argv[i + 1];
      if (!next || !/^\d+$/.test(next) || Number.parseInt(next, 10) < 1) {
        throw new Error('Invalid --concurrency value (expected integer >= 1)');
      }
      result.concurrency = Math.min(20, Number.parseInt(next, 10));
      i += 1;
    } else if (arg === '--out' || arg === '-o') {
      const next = argv[i + 1];
      if (!next) throw new Error('Missing value for --out');
      result.outPath = next;
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      result.iocs.push(arg);
    }
  }

  return result;
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;

  async function runWorker(): Promise<void> {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx += 1;
      results[idx] = await worker(items[idx]!);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

const HELP_TEXT = `soc-triage - SOC L1/L2 IOC enrichment and triage report CLI

Usage:
  soc-triage <ioc...> [options]
  soc-triage --file <path> [--extract-logs] [options]

Options:
  -f, --file <path>      Read IOCs (one per line) or raw logs from file
  --extract-logs         Extract IPs, domains, URLs, and hashes from free-form log text
  --format <fmt>         Output format: text (default), json, markdown
  --offline              Use built-in offline fixtures (no network calls or API keys needed)
  --dns                  Enable active DNS A-record resolution for domains (off by default for OPSEC)
  --concurrency <n>      Max parallel lookups (default: 4, max: 20)
  -o, --out <path>       Write report to a file instead of stdout
  -h, --help             Show this help

Exit codes:
  0  Success
  1  Runtime or I/O error (or no valid IOCs found)
  2  Invalid CLI usage

Environment variables (optional for live lookups):
  VT_API_KEY             VirusTotal API v3 key
  ABUSEIPDB_API_KEY      AbuseIPDB API v2 key
`;

export async function runCli(argv: string[]): Promise<number> {
  let args: CliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (args.help || (args.iocs.length === 0 && !args.filePath)) {
    process.stdout.write(HELP_TEXT);
    return args.help ? 0 : 2;
  }

  const parsedIocs: ParsedIoc[] = [];
  const seen = new Set<string>();

  const pushUnique = (item: ParsedIoc | null, rawLabel: string): void => {
    if (!item) {
      process.stderr.write(
        `Warning: skipped unrecognized indicator "${sanitizeTerminal(rawLabel)}"\n`
      );
      return;
    }
    const key = `${item.type}:${item.normalized}`;
    if (!seen.has(key)) {
      seen.add(key);
      parsedIocs.push(item);
    }
  };

  for (const raw of args.iocs) {
    pushUnique(parseIoc(raw), raw);
  }

  if (args.filePath) {
    let content: string;
    try {
      content = await fs.readFile(args.filePath, 'utf8');
    } catch (err) {
      process.stderr.write(
        `Error: could not read "${sanitizeTerminal(args.filePath)}": ${err instanceof Error ? err.message : String(err)}\n`
      );
      return 1;
    }

    if (args.extractLogs) {
      for (const item of extractIocsFromText(content)) {
        pushUnique(item, item.raw);
      }
    } else {
      for (const line of content.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        pushUnique(parseIoc(trimmed), trimmed);
      }
    }
  }

  if (parsedIocs.length === 0) {
    process.stderr.write('Error: no valid IOCs found.\n');
    return 1;
  }

  const vtApiKey = process.env['VT_API_KEY'];
  const abuseIpDbApiKey = process.env['ABUSEIPDB_API_KEY'];

  const assessments: TriageAssessment[] = await mapWithConcurrency(
    parsedIocs,
    args.concurrency,
    async (ioc) => {
      const bundle = await enrichIoc(ioc, {
        offline: args.offline,
        enableDns: args.enableDns,
        ...(vtApiKey ? { vtApiKey } : {}),
        ...(abuseIpDbApiKey ? { abuseIpDbApiKey } : {}),
      });
      return assessEnrichment(bundle);
    }
  );

  const output = formatReport(assessments, args.format);
  if (args.outPath) {
    try {
      await fs.writeFile(args.outPath, `${output}\n`, 'utf8');
    } catch (err) {
      process.stderr.write(
        `Error: could not write "${sanitizeTerminal(args.outPath)}": ${err instanceof Error ? err.message : String(err)}\n`
      );
      return 1;
    }
  } else {
    process.stdout.write(`${output}\n`);
  }

  return 0;
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fsSync.realpathSync(entry) === fsSync.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err: unknown) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
