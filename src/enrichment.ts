import dns from 'node:dns/promises';
import type { ParsedIoc } from './ioc.js';

export interface VirusTotalResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation?: number;
  asOwner?: string;
  country?: string;
}

export interface AbuseIpDbResult {
  abuseConfidenceScore: number;
  totalReports: number;
  countryCode?: string;
  isp?: string;
  usageType?: string;
}

export interface RdapResult {
  name?: string;
  country?: string;
  handle?: string;
}

export interface EnrichmentBundle {
  ioc: ParsedIoc;
  virusTotal?: VirusTotalResult;
  abuseIpDb?: AbuseIpDbResult;
  rdap?: RdapResult;
  dnsRecords?: string[];
  errors: string[];
  mode: 'live' | 'offline';
}

export interface EnrichOptions {
  vtApiKey?: string;
  abuseIpDbApiKey?: string;
  enableDns?: boolean;
  offline?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const OFFLINE_FIXTURES: Record<string, Omit<EnrichmentBundle, 'ioc' | 'mode'>> = {
  '1.1.1.1': {
    virusTotal: { malicious: 0, suspicious: 0, harmless: 88, undetected: 5, asOwner: 'CLOUDFLARENET', country: 'US' },
    abuseIpDb: { abuseConfidenceScore: 0, totalReports: 1, countryCode: 'AU', isp: 'Cloudflare, Inc.' },
    rdap: { name: 'APNIC-LABS', country: 'AU', handle: '1.1.1.0 - 1.1.1.255' },
    errors: [],
  },
  '185.220.101.1': {
    virusTotal: { malicious: 14, suspicious: 3, harmless: 62, undetected: 12, asOwner: 'Zwiebelfreunde e.V.', country: 'DE' },
    abuseIpDb: { abuseConfidenceScore: 95, totalReports: 412, countryCode: 'DE', isp: 'Zwiebelfreunde e.V.', usageType: 'Data Center/Web Hosting/Transit' },
    rdap: { name: 'DE-TOR-EXIT', country: 'DE', handle: '185.220.101.0/24' },
    errors: [],
  },
  '44d88612fea8a8f36de82e1278abb02f': {
    virusTotal: { malicious: 64, suspicious: 0, harmless: 0, undetected: 4 },
    errors: [],
  },
  'malicious-login.example.com': {
    virusTotal: { malicious: 9, suspicious: 2, harmless: 51, undetected: 28 },
    dnsRecords: ['198.51.100.42'],
    errors: [],
  },
};

async function fetchJson(
  url: string,
  headers: Record<string, string>,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  allowRedirects: boolean
): Promise<unknown> {
  const res = await fetchImpl(url, {
    method: 'GET',
    headers,
    redirect: allowRedirects ? 'follow' : 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.json();
}

function asNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

async function queryVirusTotal(
  ioc: ParsedIoc,
  apiKey: string,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<VirusTotalResult> {
  let pathSegment: string;
  if (ioc.type === 'ipv4' || ioc.type === 'ipv6') {
    pathSegment = `ip_addresses/${encodeURIComponent(ioc.normalized)}`;
  } else if (ioc.type === 'domain') {
    pathSegment = `domains/${encodeURIComponent(ioc.normalized)}`;
  } else if (ioc.type === 'url') {
    const urlId = Buffer.from(ioc.normalized).toString('base64url');
    pathSegment = `urls/${urlId}`;
  } else {
    pathSegment = `files/${encodeURIComponent(ioc.normalized)}`;
  }

  const data = (await fetchJson(
    `https://www.virustotal.com/api/v3/${pathSegment}`,
    { 'x-apikey': apiKey, accept: 'application/json' },
    fetchImpl,
    timeoutMs,
    false
  )) as {
    data?: {
      attributes?: {
        last_analysis_stats?: Record<string, unknown>;
        reputation?: unknown;
        as_owner?: unknown;
        country?: unknown;
      };
    };
  };

  const attrs = data?.data?.attributes;
  const stats = attrs?.last_analysis_stats;
  if (!stats || typeof stats !== 'object') {
    throw new Error('Missing last_analysis_stats in VirusTotal response');
  }

  const malicious = asNumber(stats['malicious']);
  const suspicious = asNumber(stats['suspicious']);
  const harmless = asNumber(stats['harmless']) ?? 0;
  const undetected = asNumber(stats['undetected']) ?? 0;

  if (malicious === null || suspicious === null) {
    throw new Error('Malformed analysis counters in VirusTotal response');
  }

  const reputation = asNumber(attrs?.reputation);
  return {
    malicious,
    suspicious,
    harmless,
    undetected,
    ...(reputation !== null ? { reputation } : {}),
    ...(typeof attrs?.as_owner === 'string' && attrs.as_owner ? { asOwner: attrs.as_owner } : {}),
    ...(typeof attrs?.country === 'string' && attrs.country ? { country: attrs.country } : {}),
  };
}

async function queryAbuseIpDb(
  ip: string,
  apiKey: string,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<AbuseIpDbResult> {
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
  const data = (await fetchJson(
    url,
    { Key: apiKey, Accept: 'application/json' },
    fetchImpl,
    timeoutMs,
    false
  )) as {
    data?: Record<string, unknown>;
  };

  const d = data?.data;
  if (!d || typeof d !== 'object') {
    throw new Error('Missing data object in AbuseIPDB response');
  }
  const confidence = asNumber(d['abuseConfidenceScore']);
  const totalReports = asNumber(d['totalReports']);
  if (confidence === null || totalReports === null) {
    throw new Error('Malformed confidence fields in AbuseIPDB response');
  }

  return {
    abuseConfidenceScore: confidence,
    totalReports,
    ...(typeof d['countryCode'] === 'string' && d['countryCode']
      ? { countryCode: d['countryCode'] }
      : {}),
    ...(typeof d['isp'] === 'string' && d['isp'] ? { isp: d['isp'] } : {}),
    ...(typeof d['usageType'] === 'string' && d['usageType'] ? { usageType: d['usageType'] } : {}),
  };
}

async function queryRdap(
  ioc: ParsedIoc,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<RdapResult | undefined> {
  if (ioc.type !== 'ipv4' && ioc.type !== 'ipv6' && ioc.type !== 'domain') {
    return undefined;
  }
  const kind = ioc.type === 'domain' ? 'domain' : 'ip';
  const data = (await fetchJson(
    `https://rdap.org/${kind}/${encodeURIComponent(ioc.normalized)}`,
    { accept: 'application/rdap+json, application/json' },
    fetchImpl,
    timeoutMs,
    true
  )) as { name?: unknown; country?: unknown; handle?: unknown; ldhName?: unknown };

  const name =
    typeof data.name === 'string'
      ? data.name
      : typeof data.ldhName === 'string'
        ? data.ldhName
        : undefined;
  return {
    ...(name ? { name } : {}),
    ...(typeof data.country === 'string' && data.country ? { country: data.country } : {}),
    ...(typeof data.handle === 'string' && data.handle ? { handle: data.handle } : {}),
  };
}

export async function enrichIoc(ioc: ParsedIoc, options: EnrichOptions = {}): Promise<EnrichmentBundle> {
  if (ioc.isPrivate) {
    return { ioc, errors: [], mode: options.offline ? 'offline' : 'live' };
  }

  if (options.offline) {
    const fixture = OFFLINE_FIXTURES[ioc.normalized];
    if (fixture) {
      return { ioc, ...fixture, mode: 'offline' };
    }
    return {
      ioc,
      errors: ['No offline fixture for this IOC'],
      mode: 'offline',
    };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 8000;
  const bundle: EnrichmentBundle = { ioc, errors: [], mode: 'live' };

  const tasks: Promise<void>[] = [];

  if (options.vtApiKey) {
    tasks.push(
      queryVirusTotal(ioc, options.vtApiKey, fetchImpl, timeoutMs)
        .then((res) => {
          bundle.virusTotal = res;
        })
        .catch((err: unknown) => {
          bundle.errors.push(`VirusTotal: ${err instanceof Error ? err.message : 'lookup failed'}`);
        })
    );
  }

  if (options.abuseIpDbApiKey && (ioc.type === 'ipv4' || ioc.type === 'ipv6')) {
    tasks.push(
      queryAbuseIpDb(ioc.normalized, options.abuseIpDbApiKey, fetchImpl, timeoutMs)
        .then((res) => {
          bundle.abuseIpDb = res;
        })
        .catch((err: unknown) => {
          bundle.errors.push(`AbuseIPDB: ${err instanceof Error ? err.message : 'lookup failed'}`);
        })
    );
  }

  if (ioc.type === 'ipv4' || ioc.type === 'ipv6' || ioc.type === 'domain') {
    tasks.push(
      queryRdap(ioc, fetchImpl, timeoutMs)
        .then((res) => {
          if (res) bundle.rdap = res;
        })
        .catch((err: unknown) => {
          bundle.errors.push(`RDAP: ${err instanceof Error ? err.message : 'lookup failed'}`);
        })
    );
  }

  if (options.enableDns && ioc.type === 'domain') {
    tasks.push(
      dns
        .resolve4(ioc.normalized)
        .then((ips) => {
          bundle.dnsRecords = ips;
        })
        .catch((err: unknown) => {
          const code = (err as NodeJS.ErrnoException | undefined)?.code;
          if (code !== 'ENOTFOUND' && code !== 'ENODATA') {
            bundle.errors.push(`DNS: ${code ?? 'lookup failed'}`);
          }
        })
    );
  }

  await Promise.all(tasks);
  return bundle;
}
