import type { TriageAssessment } from './scoring.js';

export type OutputFormat = 'text' | 'json' | 'markdown';

export function formatReport(assessments: TriageAssessment[], format: OutputFormat): string {
  if (format === 'json') {
    return JSON.stringify(
      assessments.map((a) => ({
        ioc: a.bundle.ioc.defanged,
        type: a.bundle.ioc.type,
        verdict: a.verdict,
        score: a.score,
        mode: a.bundle.mode,
        reasons: a.reasons,
        recommendedActions: a.recommendedActions,
        evidence: {
          virusTotal: a.bundle.virusTotal ?? null,
          abuseIpDb: a.bundle.abuseIpDb ?? null,
          rdap: a.bundle.rdap ?? null,
          dnsRecords: a.bundle.dnsRecords ?? null,
        },
        errors: a.bundle.errors,
      })),
      null,
      2
    );
  }

  if (format === 'markdown') {
    const lines: string[] = [
      '# SOC Triage Report',
      '',
      `Generated: ${new Date().toISOString()}`,
      '',
      '| IOC (defanged) | Type | Verdict | Score |',
      '| --- | --- | --- | --- |',
    ];

    for (const a of assessments) {
      lines.push(`| \`${a.bundle.ioc.defanged}\` | ${a.bundle.ioc.type} | **${a.verdict}** | ${a.score}/100 |`);
    }

    for (const a of assessments) {
      lines.push('', `## \`${a.bundle.ioc.defanged}\` (${a.bundle.ioc.type}) - ${a.verdict} (${a.score}/100)`);
      if (a.bundle.rdap?.name || a.bundle.rdap?.country) {
        lines.push(`- Network/RDAP: ${a.bundle.rdap.name ?? 'n/a'} (${a.bundle.rdap.country ?? 'n/a'})`);
      }
      if (a.bundle.dnsRecords && a.bundle.dnsRecords.length > 0) {
        lines.push(`- DNS A records: ${a.bundle.dnsRecords.join(', ')}`);
      }
      lines.push('', '### Evidence');
      for (const reason of a.reasons) {
        lines.push(`- ${reason}`);
      }
      if (a.bundle.errors.length > 0) {
        lines.push('', '### Lookup notes');
        for (const err of a.bundle.errors) {
          lines.push(`- ${err}`);
        }
      }
      lines.push('', '### Next steps');
      for (const action of a.recommendedActions) {
        lines.push(`- [ ] ${action}`);
      }
    }

    return lines.join('\n');
  }

  // Plain terminal text format
  return assessments
    .map((a) => {
      const parts = [
        `[${a.verdict}] ${a.bundle.ioc.defanged} (${a.bundle.ioc.type}) | score: ${a.score}/100 | mode: ${a.bundle.mode}`,
      ];
      if (a.bundle.rdap?.name) {
        parts.push(`  RDAP: ${a.bundle.rdap.name} (${a.bundle.rdap.country ?? 'n/a'})`);
      }
      if (a.bundle.dnsRecords && a.bundle.dnsRecords.length > 0) {
        parts.push(`  DNS:  ${a.bundle.dnsRecords.join(', ')}`);
      }
      for (const reason of a.reasons) {
        parts.push(`  - ${reason}`);
      }
      for (const err of a.bundle.errors) {
        parts.push(`  ! ${err}`);
      }
      parts.push(`  Next: ${a.recommendedActions[0] ?? 'Review manually.'}`);
      return parts.join('\n');
    })
    .join('\n\n');
}
