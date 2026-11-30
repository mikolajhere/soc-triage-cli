import { describe, expect, it } from 'vitest';
import { enrichIoc } from '../src/enrichment.js';
import { parseIoc } from '../src/ioc.js';
import { formatReport, sanitizeTerminal } from '../src/report.js';
import { assessEnrichment } from '../src/scoring.js';

describe('Enrichment, scoring, and reporting', () => {
  it('scores malicious, benign, private, and missing offline fixtures accurately', async () => {
    const bad = parseIoc('185.220.101.1')!;
    const good = parseIoc('1.1.1.1')!;
    const priv = parseIoc('192.168.1.50')!;
    const missing = parseIoc('9.9.9.9')!;

    expect(assessEnrichment(await enrichIoc(bad, { offline: true })).verdict).toBe('MALICIOUS');
    expect(assessEnrichment(await enrichIoc(good, { offline: true })).verdict).toBe('BENIGN');
    expect(assessEnrichment(await enrichIoc(priv, { offline: true })).verdict).toBe('PRIVATE');

    const missingAssessment = assessEnrichment(await enrichIoc(missing, { offline: true }));
    expect(missingAssessment.verdict).toBe('UNKNOWN');
    expect(missingAssessment.reasons[0]).toContain('No offline fixture');
  });

  it('refuses to mark as BENIGN when one reputation source errors or returns empty HTTP 200', async () => {
    const ioc = parseIoc('8.8.8.8')!;
    const partialErrorFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('virustotal.com')) {
        return new Response('rate limited', { status: 429 });
      }
      if (url.includes('abuseipdb.com')) {
        return new Response(
          JSON.stringify({ data: { abuseConfidenceScore: 0, totalReports: 0 } }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ name: 'TEST-NET', country: 'US' }), { status: 200 });
    };

    const bundle = await enrichIoc(ioc, {
      vtApiKey: 'dummy-vt-key',
      abuseIpDbApiKey: 'dummy-abuse-key',
      fetchImpl: partialErrorFetch,
    });
    const assessment = assessEnrichment(bundle);
    expect(assessment.verdict).toBe('UNKNOWN');
    expect(bundle.errors.some((e) => e.includes('VirusTotal: HTTP 429'))).toBe(true);

    // Empty 200 JSON must not produce BENIGN
    const empty200Fetch: typeof fetch = async () => new Response('{}', { status: 200 });
    const emptyBundle = await enrichIoc(ioc, {
      vtApiKey: 'dummy-vt-key',
      abuseIpDbApiKey: 'dummy-abuse-key',
      fetchImpl: empty200Fetch,
    });
    expect(assessEnrichment(emptyBundle).verdict).toBe('UNKNOWN');
  });

  it('sanitizes ANSI escape sequences, escapes markdown table cells, and defangs DNS records', async () => {
    expect(sanitizeTerminal('\x1b[31mRED\x1b[0m\r\nline')).toBe('RED  line');

    const ioc = parseIoc('malicious-login.example.com')!;
    const bundle = await enrichIoc(ioc, { offline: true });
    bundle.rdap = { name: 'EVIL|NET`FAKE\x1b[31m', country: 'XX' };
    const assessment = assessEnrichment(bundle);

    const md = formatReport([assessment], 'markdown');
    expect(md).toContain('Mode: offline');
    expect(md).toContain('198[.]51[.]100[.]42');
    expect(md).toContain('EVIL\\|NET\\`FAKE');
    expect(md).not.toContain('\x1b[');

    const text = formatReport([assessment], 'text');
    expect(text).toContain('198[.]51[.]100[.]42');
    expect(text).not.toContain('\x1b[');
  });
});
