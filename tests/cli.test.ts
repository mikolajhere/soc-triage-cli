import { describe, expect, it } from 'vitest';
import { parseCliArgs, runCli } from '../src/cli.js';

describe('CLI argument parsing and error handling', () => {
  it('parses flags cleanly and rejects invalid options', () => {
    const parsed = parseCliArgs([
      '--file',
      'examples/sample-alert.log',
      '--extract-logs',
      '--offline',
      '--format',
      'markdown',
      '--concurrency',
      '2',
    ]);
    expect(parsed.filePath).toBe('examples/sample-alert.log');
    expect(parsed.extractLogs).toBe(true);
    expect(parsed.offline).toBe(true);
    expect(parsed.format).toBe('markdown');
    expect(parsed.concurrency).toBe(2);

    expect(() => parseCliArgs(['--format', 'xml'])).toThrow();
    expect(() => parseCliArgs(['--concurrency', '0'])).toThrow();
    expect(() => parseCliArgs(['--nope'])).toThrow();
  });

  it('returns non-zero exit code cleanly when input file does not exist', async () => {
    const code = await runCli(['--file', '/nonexistent/path/alerts.log', '--offline']);
    expect(code).toBe(1);
  });

  it('runs end-to-end in offline mode on examples/sample-alert.log', async () => {
    const code = await runCli([
      '--file',
      'examples/sample-alert.log',
      '--extract-logs',
      '--offline',
      '--format',
      'json',
    ]);
    expect(code).toBe(0);
  });
});
