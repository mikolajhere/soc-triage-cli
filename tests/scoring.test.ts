import { describe, expect, it } from 'vitest';
import { enrichIoc } from '../src/enrichment.js';
import { parseIoc } from '../src/ioc.js';
import { formatReport } from '../src/report.js';
import { assessEnrichment } from '../src/scoring.js';

describe('Enrichment, scoring, and reporting', () => {
  it('scores malicious and benign offline fixtures accurately', async () => {
    const bad = parseIoc('185.220.101.1');
    const good = parseIoc('1.1.1.1');
    const priv = parseIoc('192.168.1.50');
    expect(bad && good && priv).toBeTruthy();

    const badAssessment = assessEnrichment(await enrichIoc(bad!, { offline: true }));
    expect(badAssessment.verdict).toBe('MALICIOUS');
    expect(badAssessment.score).toBeGreaterThanOrEqual(70);

    const goodAssessment = assessEnrichment(await enrichIoc(good!, { offline: true }));
    expect(goodAssessment.verdict).toBe('BENIGN');
    expect(goodAssessment.score).toBe(0);

    const privAssessment = assessEnrichment(await enrichIoc(priv!, { offline: true }));
    expect(privAssessment.verdict).toBe('PRIVATE');
  });

  it('handles live VirusTotal and AbuseIPDB responses via mocked fetch and surfaces HTTP errors', async () => {
    const ioc = parseIoc('8.8.8.8')!;
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('virustotal.com')) {
        return new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 70, undetected: 10 },
                as_owner: 'TEST-ASN',
                country: 'US',
              },
            },
          }),
          { status: 200 }
        );
      }
      if (url.includes('abuseipdb.com')) {
        return new Response('rate limited', { status: 429 });
      }
      return new Response(JSON.stringify({ name: 'TEST-NET', country: 'US' }), { status: 200 });
    };

    const bundle = await enrichIoc(ioc, {
      vtApiKey: 'dummy-vt-key',
      abuseIpDbApiKey: 'dummy-abuse-key',
      fetchImpl: mockFetch,
    });
    const assessment = assessEnrichment(bundle);

    expect(assessment.verdict).toBe('SUSPICIOUS');
    expect(assessment.score).toBe(50);
    expect(bundle.errors.some((e) => e.includes('AbuseIPDB: HTTP 429'))).toBe(true);
    expect(bundle.rdap?.name).toBe('TEST-NET');
  });

  it('renders defanged markdown and valid JSON reports', async () => {
    const ioc = parseIoc('185.220.101.1')!;
    const assessment = assessEnrichment(await enrichIoc(ioc, { offline: true }));

    const md = formatReport([assessment], 'markdown');
    expect(md).toContain('# SOC Triage Report');
    expect(md).toContain('185[.]220[.]101[.]1');
    expect(md).toContain('**MALICIOUS**');

    const json = JSON.parse(formatReport([assessment], 'json')) as Array<{ ioc: string; verdict: string }>;
    expect(json[0]?.ioc).toBe('185[.]220[.]101[.]1');
    expect(json[0]?.verdict).toBe('MALICIOUS');
  });
});
