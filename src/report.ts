import { defang } from './ioc.js';
import type { TriageAssessment } from './scoring.js';

export type OutputFormat = 'text' | 'json' | 'markdown';

// Strip ANSI escape sequences and C0/C1 control characters to prevent terminal injection (CWE-150)
export function sanitizeTerminal(value: string): string {
  return value
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f]/g, ' ')
    .trim();
}

function escapeMarkdownCell(value: string): string {
  return sanitizeTerminal(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/`/g, '\\`');
}

function defangIpList(ips: string[]): string {
  return ips.map((ip) => defang(ip, 'ipv4')).join(', ');
}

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
          dnsRecords: a.bundle.dnsRecords
            ? a.bundle.dnsRecords.map((ip) => defang(ip, 'ipv4'))
            : null,
        },
        errors: a.bundle.errors,
      })),
      null,
      2
    );
  }

  if (format === 'markdown') {
    const modeLabel = assessments.every((a) => a.bundle.mode === 'offline')
      ? 'offline (synthetic fixtures)'
      : 'live';
    const lines: string[] = [
      '# SOC Triage Report',
      '',
      `- Generated: ${new Date().toISOString()}`,
      `- Mode: ${modeLabel}`,
      '',
      '| IOC (defanged) | Type | Verdict | Score |',
      '| --- | --- | --- | --- |',
    ];

    for (const a of assessments) {
      const safeIoc = escapeMarkdownCell(a.bundle.ioc.defanged);
      lines.push(`| \`${safeIoc}\` | ${a.bundle.ioc.type} | **${a.verdict}** | ${a.score}/100 |`);
    }

    for (const a of assessments) {
      const safeIoc = escapeMarkdownCell(a.bundle.ioc.defanged);
      lines.push('', `## \`${safeIoc}\` (${a.bundle.ioc.type}) - ${a.verdict} (${a.score}/100)`);
      if (a.bundle.rdap?.name || a.bundle.rdap?.country) {
        const rdapName = escapeMarkdownCell(a.bundle.rdap.name ?? 'n/a');
        const rdapCountry = escapeMarkdownCell(a.bundle.rdap.country ?? 'n/a');
        lines.push(`- Network/RDAP: ${rdapName} (${rdapCountry})`);
      }
      if (a.bundle.dnsRecords && a.bundle.dnsRecords.length > 0) {
        lines.push(`- DNS A records (defanged): ${defangIpList(a.bundle.dnsRecords)}`);
      }
      lines.push('', '### Evidence');
      for (const reason of a.reasons) {
        lines.push(`- ${sanitizeTerminal(reason)}`);
      }
      if (a.bundle.errors.length > 0) {
        lines.push('', '### Lookup notes');
        for (const err of a.bundle.errors) {
          lines.push(`- ${sanitizeTerminal(err)}`);
        }
      }
      lines.push('', '### Next steps');
      for (const action of a.recommendedActions) {
        lines.push(`- [ ] ${sanitizeTerminal(action)}`);
      }
    }

    return lines.join('\n');
  }

  return assessments
    .map((a) => {
      const parts = [
        `[${a.verdict}] ${sanitizeTerminal(a.bundle.ioc.defanged)} (${a.bundle.ioc.type}) | score: ${a.score}/100 | mode: ${a.bundle.mode}`,
      ];
      if (a.bundle.rdap?.name) {
        parts.push(
          `  RDAP: ${sanitizeTerminal(a.bundle.rdap.name)} (${sanitizeTerminal(a.bundle.rdap.country ?? 'n/a')})`
        );
      }
      if (a.bundle.dnsRecords && a.bundle.dnsRecords.length > 0) {
        parts.push(`  DNS:  ${defangIpList(a.bundle.dnsRecords)}`);
      }
      for (const reason of a.reasons) {
        parts.push(`  - ${sanitizeTerminal(reason)}`);
      }
      for (const err of a.bundle.errors) {
        parts.push(`  ! ${sanitizeTerminal(err)}`);
      }
      parts.push(`  Next: ${sanitizeTerminal(a.recommendedActions[0] ?? 'Review manually.')}`);
      return parts.join('\n');
    })
    .join('\n\n');
}
