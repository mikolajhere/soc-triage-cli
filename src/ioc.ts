import net from 'node:net';

export type IocType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'md5' | 'sha1' | 'sha256';

export interface ParsedIoc {
  raw: string;
  normalized: string;
  defanged: string;
  type: IocType;
  isPrivate: boolean;
}

export function refang(input: string): string {
  return input
    .trim()
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[:\]/g, ':');
}

export function defang(value: string, type: IocType): string {
  if (type === 'url') {
    return value
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }
  if (type === 'ipv4' || type === 'domain') {
    return value.replace(/\./g, '[.]');
  }
  return value;
}

export function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = parts as [number, number, number, number];
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast/reserved
  return false;
}

export function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:') ||
    lower.startsWith('2001:db8:')
  );
}

const MD5_RE = /^[a-f0-9]{32}$/i;
const SHA1_RE = /^[a-f0-9]{40}$/i;
const SHA256_RE = /^[a-f0-9]{64}$/i;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function parseIoc(rawInput: string): ParsedIoc | null {
  const cleaned = refang(rawInput);
  if (!cleaned || /\s/.test(cleaned)) {
    return null;
  }

  if (SHA256_RE.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { raw: rawInput, normalized, defanged: normalized, type: 'sha256', isPrivate: false };
  }
  if (SHA1_RE.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { raw: rawInput, normalized, defanged: normalized, type: 'sha1', isPrivate: false };
  }
  if (MD5_RE.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return { raw: rawInput, normalized, defanged: normalized, type: 'md5', isPrivate: false };
  }

  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 4) {
    return {
      raw: rawInput,
      normalized: cleaned,
      defanged: defang(cleaned, 'ipv4'),
      type: 'ipv4',
      isPrivate: isPrivateIpv4(cleaned),
    };
  }
  if (ipVersion === 6) {
    const normalized = cleaned.toLowerCase();
    return {
      raw: rawInput,
      normalized,
      defanged: normalized,
      type: 'ipv6',
      isPrivate: isPrivateIpv6(normalized),
    };
  }

  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      if (!parsed.hostname) return null;
      const isPrivate =
        parsed.hostname === 'localhost' ||
        isPrivateIpv4(parsed.hostname) ||
        isPrivateIpv6(parsed.hostname);
      return {
        raw: rawInput,
        normalized: parsed.toString(),
        defanged: defang(parsed.toString(), 'url'),
        type: 'url',
        isPrivate,
      };
    } catch {
      return null;
    }
  }

  if (DOMAIN_RE.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    const isPrivate = normalized.endsWith('.local') || normalized.endsWith('.internal');
    return {
      raw: rawInput,
      normalized,
      defanged: defang(normalized, 'domain'),
      type: 'domain',
      isPrivate,
    };
  }

  return null;
}

const LOG_TOKEN_RE =
  /(?:hxxps?:\/\/[^\s"'<>]+|https?:\/\/[^\s"'<>]+|\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b|\b(?:\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3})\b|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b)/gi;

export function extractIocsFromText(text: string): ParsedIoc[] {
  const seen = new Set<string>();
  const results: ParsedIoc[] = [];

  for (const match of text.matchAll(LOG_TOKEN_RE)) {
    const token = match[0].replace(/[),.;:]+$/, '');
    const parsed = parseIoc(token);
    if (!parsed) continue;
    const key = `${parsed.type}:${parsed.normalized}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push(parsed);
  }

  return results;
}
