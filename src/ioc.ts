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
  const step1 = input
    .trim()
    .replace(/\[(:\/\/)\]/g, '$1')
    .replace(/\[:\]/g, ':')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[dot\]/gi, '.')
    .replace(/\(dot\)/gi, '.');
  return step1
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://');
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
  if (a === 198 && (b === 18 || b === 19)) return true; // RFC2544 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function expandIpv6(ip: string): number[] | null {
  const clean = ip.replace(/^\[|\]$/g, '').split('%', 1)[0]?.toLowerCase() ?? '';
  if (!clean || net.isIP(clean) !== 6) return null;

  let working = clean;
  // Convert trailing embedded IPv4 (e.g. ::ffff:10.0.0.1) into two 16-bit groups
  const lastColon = working.lastIndexOf(':');
  const tail = lastColon >= 0 ? working.slice(lastColon + 1) : '';
  if (tail.includes('.') && net.isIP(tail) === 4) {
    const octets = tail.split('.').map((o) => Number.parseInt(o, 10));
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;

  const full = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (full.length !== 8) return null;
  const groups = full.map((g) => Number.parseInt(g, 16));
  if (groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

export function isPrivateIpv6(ip: string): boolean {
  const groups = expandIpv6(ip);
  if (!groups) return false;

  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // :: (unspecified) or ::1 (loopback)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 <= 1) {
    return true;
  }
  // IPv4-mapped ::ffff:0:0/96
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    const mapped = `${(g6 >> 8) & 0xff}.${g6 & 0xff}.${(g7 >> 8) & 0xff}.${g7 & 0xff}`;
    return isPrivateIpv4(mapped);
  }
  // Unique Local fc00::/7 (0xfc00..0xfdff)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // Link-Local fe80::/10 (0xfe80..0xfebf)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // Documentation 2001:db8::/32
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // Multicast ff00::/8
  if ((g0 & 0xff00) === 0xff00) return true;

  return false;
}

const PRIVATE_DOMAIN_SUFFIXES = ['.local', '.internal', '.lan', '.home.arpa', '.corp', '.localhost'];

export function isPrivateHost(host: string): boolean {
  const unbracketed = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (!unbracketed || unbracketed === 'localhost') return true;
  const ipVer = net.isIP(unbracketed);
  if (ipVer === 4) return isPrivateIpv4(unbracketed);
  if (ipVer === 6) return isPrivateIpv6(unbracketed);
  return PRIVATE_DOMAIN_SUFFIXES.some((suffix) => unbracketed.endsWith(suffix));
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

  const unbracketed = cleaned.replace(/^\[|\]$/g, '');
  const ipVersion = net.isIP(unbracketed);
  if (ipVersion === 4) {
    return {
      raw: rawInput,
      normalized: unbracketed,
      defanged: defang(unbracketed, 'ipv4'),
      type: 'ipv4',
      isPrivate: isPrivateIpv4(unbracketed),
    };
  }
  if (ipVersion === 6) {
    const normalized = unbracketed.toLowerCase();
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
      // Strip embedded credentials so they are never sent to external reputation services
      parsed.username = '';
      parsed.password = '';
      const normalized = parsed.toString();
      return {
        raw: rawInput,
        normalized,
        defanged: defang(normalized, 'url'),
        type: 'url',
        isPrivate: isPrivateHost(parsed.hostname),
      };
    } catch {
      return null;
    }
  }

  if (DOMAIN_RE.test(cleaned)) {
    const normalized = cleaned.toLowerCase();
    return {
      raw: rawInput,
      normalized,
      defanged: defang(normalized, 'domain'),
      type: 'domain',
      isPrivate: isPrivateHost(normalized),
    };
  }

  return null;
}

const NON_DOMAIN_EXTENSIONS = new Set([
  'exe', 'dll', 'sys', 'msi', 'bat', 'cmd', 'ps1', 'sh', 'vbs', 'jar', 'class', 'java',
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'txt', 'csv', 'log', 'md',
  'html', 'htm', 'css', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'json', 'xml', 'yml', 'yaml',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'zip', 'tar', 'gz', 'rar', '7z',
  'php', 'py', 'rb', 'go', 'rs', 'c', 'cpp', 'h', 'conf', 'cfg', 'ini', 'env', 'sql', 'db',
  'nullpointerexception', 'exception', 'error',
]);

function trimTrailingPunctuation(token: string): string {
  let out = token.replace(/[,.;:]+$/, '');
  while (out.endsWith(')')) {
    const opens = (out.match(/\(/g) ?? []).length;
    const closes = (out.match(/\)/g) ?? []).length;
    if (closes > opens) {
      out = out.slice(0, -1);
    } else {
      break;
    }
  }
  return out;
}

const LOG_TOKEN_RE =
  /(?:hxxps?(?:\[:\]|:)\/\/[^\s"'<>]+|hxxps?\[(:\/\/)\][^\s"'<>]+|https?:\/\/[^\s"'<>]+|\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b|\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3})\b|(?<![a-z0-9._%+-])(?:[a-z0-9-]{1,63}(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.))+[a-z]{2,24}\b)/gi;

export function extractIocsFromText(text: string): ParsedIoc[] {
  const seen = new Set<string>();
  const results: ParsedIoc[] = [];

  for (const match of text.matchAll(LOG_TOKEN_RE)) {
    const rawMatch = match[0];
    const startIdx = match.index ?? 0;
    const endIdx = startIdx + rawMatch.length;

    // Skip local part of an email address (e.g. john.doe@corp.com -> only corp.com is kept)
    if (text[endIdx] === '@') {
      continue;
    }

    const token = trimTrailingPunctuation(rawMatch);
    const parsed = parseIoc(token);
    if (!parsed) continue;

    if (parsed.type === 'domain') {
      const tld = parsed.normalized.split('.').at(-1) ?? '';
      if (NON_DOMAIN_EXTENSIONS.has(tld)) {
        continue;
      }
      // Skip likely class/file names like java.lang.something if prefixed by common non-TLD file words
      const labels = parsed.normalized.split('.');
      if (labels.some((l) => l === 'pdf' || l === 'exe' || l === 'dll') && labels.length >= 3) {
        continue;
      }
    }

    const key = `${parsed.type}:${parsed.normalized}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push(parsed);
  }

  return results;
}
