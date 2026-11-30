import type { EnrichmentBundle } from './enrichment.js';

export type Verdict = 'PRIVATE' | 'BENIGN' | 'LOW' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN';

export interface TriageAssessment {
  bundle: EnrichmentBundle;
  score: number;
  verdict: Verdict;
  reasons: string[];
  recommendedActions: string[];
}

export function assessEnrichment(bundle: EnrichmentBundle): TriageAssessment {
  if (bundle.ioc.isPrivate) {
    return {
      bundle,
      score: 0,
      verdict: 'PRIVATE',
      reasons: ['Indicator falls in a private, loopback, or documentation IP/domain range.'],
      recommendedActions: [
        'Verify internal asset ownership in CMDB or DHCP/DNS logs instead of external threat intel.',
      ],
    };
  }

  let score = 0;
  const reasons: string[] = [];
  let hasThreatSignal = false;

  if (bundle.virusTotal) {
    hasThreatSignal = true;
    const { malicious, suspicious } = bundle.virusTotal;
    if (malicious >= 5) {
      score += 70;
      reasons.push(`VirusTotal flagged by ${malicious} security vendors as malicious.`);
    } else if (malicious >= 1) {
      score += 40;
      reasons.push(`VirusTotal flagged by ${malicious} vendor(s) as malicious.`);
    }
    if (suspicious >= 2) {
      score += 20;
      reasons.push(`VirusTotal marked suspicious by ${suspicious} vendors.`);
    } else if (suspicious === 1) {
      score += 10;
      reasons.push('VirusTotal marked suspicious by 1 vendor.');
    }
    if (malicious === 0 && suspicious === 0) {
      reasons.push('VirusTotal reported 0 malicious/suspicious detections.');
    }
  }

  if (bundle.abuseIpDb) {
    hasThreatSignal = true;
    const { abuseConfidenceScore, totalReports } = bundle.abuseIpDb;
    if (abuseConfidenceScore >= 75) {
      score += 45;
      reasons.push(`AbuseIPDB confidence ${abuseConfidenceScore}% (${totalReports} reports).`);
    } else if (abuseConfidenceScore >= 25) {
      score += 25;
      reasons.push(`AbuseIPDB confidence ${abuseConfidenceScore}% (${totalReports} reports).`);
    } else if (abuseConfidenceScore > 0) {
      score += 10;
      reasons.push(`AbuseIPDB low confidence ${abuseConfidenceScore}% (${totalReports} reports).`);
    } else {
      reasons.push('AbuseIPDB confidence 0%.');
    }
  }

  score = Math.min(100, score);

  if (!hasThreatSignal) {
    return {
      bundle,
      score: 0,
      verdict: 'UNKNOWN',
      reasons: [
        'No reputation source returned data (set VT_API_KEY and/or ABUSEIPDB_API_KEY for reputation checks).',
      ],
      recommendedActions: [
        'Configure VirusTotal or AbuseIPDB API keys and re-run triage before closing the alert.',
      ],
    };
  }

  let verdict: Verdict;
  let recommendedActions: string[];

  if (score >= 70) {
    verdict = 'MALICIOUS';
    recommendedActions = [
      'Search SIEM/proxy/EDR logs for all hosts communicating with or executing this indicator.',
      'Consider blocking the indicator at firewall/proxy/EDR per incident response playbook.',
      'Escalate to SOC L2 with affected hostnames, timestamps, and user accounts.',
    ];
  } else if (score >= 35) {
    verdict = 'SUSPICIOUS';
    recommendedActions = [
      'Correlate with endpoint process trees, authentication logs, and user context.',
      'Check whether the traffic belongs to an approved scanner, VPN, or business partner.',
    ];
  } else if (score >= 10) {
    verdict = 'LOW';
    recommendedActions = [
      'Monitor for repeat occurrences or unusual volume before escalating.',
    ];
  } else {
    verdict = 'BENIGN';
    recommendedActions = [
      'Document evidence in the ticket; close as benign if internal telemetry shows no anomalous behavior.',
    ];
  }

  return { bundle, score, verdict, reasons, recommendedActions };
}
