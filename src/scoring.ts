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
      reasons: ['Indicator falls in a private, loopback, or reserved IP/domain range.'],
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
    } else if (malicious >= 2) {
      score += 45;
      reasons.push(`VirusTotal flagged by ${malicious} vendors as malicious.`);
    } else if (malicious === 1) {
      score += 25;
      reasons.push('VirusTotal flagged by 1 vendor as malicious (verify for false positive).');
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
    if (abuseConfidenceScore >= 85 && totalReports >= 20) {
      score += 70;
      reasons.push(`AbuseIPDB high confidence ${abuseConfidenceScore}% (${totalReports} reports).`);
    } else if (abuseConfidenceScore >= 75) {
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
    const reason =
      bundle.mode === 'offline'
        ? 'No offline fixture available for this indicator.'
        : 'No reputation source returned usable data (check VT_API_KEY / ABUSEIPDB_API_KEY and lookup errors).';
    return {
      bundle,
      score: 0,
      verdict: 'UNKNOWN',
      reasons: [reason],
      recommendedActions: [
        'Obtain reputation data from at least one configured source before closing the alert.',
      ],
    };
  }

  const hasReputationError = bundle.errors.some(
    (e) => e.startsWith('VirusTotal:') || e.startsWith('AbuseIPDB:')
  );

  // Never downgrade to BENIGN when another configured reputation provider errored
  if (score === 0 && hasReputationError) {
    return {
      bundle,
      score: 0,
      verdict: 'UNKNOWN',
      reasons: [
        ...reasons,
        'One or more reputation lookups failed; refusing to classify as BENIGN on partial data.',
      ],
      recommendedActions: [
        'Retry failed reputation lookups or verify manually before closing the alert.',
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
