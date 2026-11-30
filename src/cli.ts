#!/usr/bin/env node
import fs from 'node:fs/promises';
import { enrichIoc } from './enrichment.js';
import { extractIocsFromText, parseIoc, type ParsedIoc } from './ioc.js';
import { formatReport, type OutputFormat } from './report.js';
import { assessEnrichment } from './scoring.js';

export interface CliArgs {
  iocs: string[];
  filePath?: string;
  extractLogs: boolean;
  format: OutputFormat;
  offline: boolean;
  outPath?: string;
  help: boolean;
}

export function parseCliArgs(argv: string[]): CliArgs {
  const result: CliArgs = {
    iocs: [],
    extractLogs: false,
    format: 'text',
    offline: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg) continue;

    if (arg === '-h' || arg === '--help') {
      result.help = true;
    } else if (arg === '--offline') {
      result.offline = true;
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

const HELP_TEXT = `soc-triage - SOC L1/L2 IOC enrichment and triage report CLI

Usage:
  soc-triage <ioc...> [options]
  soc-triage --file <path> [--extract-logs] [options]

Options:
  -f, --file <path>    Read IOCs (one per line) or raw logs from file
  --extract-logs       Extract IPs, domains, URLs, and hashes from free-form log text
  --format <fmt>       Output format: text (default), json, markdown
  --offline            Use built-in offline fixtures (no network calls or API keys needed)
  -o, --out <path>     Write report to a file instead of stdout
  -h, --help           Show this help

Environment variables (optional for live lookups):
  VT_API_KEY           VirusTotal API v3 key
  ABUSEIPDB_API_KEY    AbuseIPDB API v2 key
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
      process.stderr.write(`Warning: skipped unrecognized indicator "${rawLabel}"\n`);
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
    const content = await fs.readFile(args.filePath, 'utf8');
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

  const assessments = await Promise.all(
    parsedIocs.map(async (ioc) => {
      const bundle = await enrichIoc(ioc, {
        offline: args.offline,
        ...(vtApiKey ? { vtApiKey } : {}),
        ...(abuseIpDbApiKey ? { abuseIpDbApiKey } : {}),
      });
      return assessEnrichment(bundle);
    })
  );

  const output = formatReport(assessments, args.format);
  if (args.outPath) {
    await fs.writeFile(args.outPath, `${output}\n`, 'utf8');
  } else {
    process.stdout.write(`${output}\n`);
  }

  return 0;
}

const isDirectRun =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('/cli.js') || process.argv[1].endsWith('/cli.ts'));

if (isDirectRun) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
