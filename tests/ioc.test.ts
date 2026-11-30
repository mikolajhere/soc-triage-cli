import { describe, expect, it } from 'vitest';
import {
  defang,
  extractIocsFromText,
  isPrivateHost,
  isPrivateIpv4,
  isPrivateIpv6,
  parseIoc,
  refang,
} from '../src/ioc.js';

describe('IOC parsing, defanging, private-range detection, and log extraction', () => {
  it('refangs and defangs IPs, domains, and URLs in multiple notations', () => {
    expect(refang('hxxps://evil[.]example[.]com/login')).toBe('https://evil.example.com/login');
    expect(refang('hxxps[:]//evil[.]example[dot]com/login')).toBe('https://evil.example.com/login');
    expect(refang('hxxp[://]evil(dot)example[.]com')).toBe('http://evil.example.com');
    expect(refang('185[.]220(.)101[.]1')).toBe('185.220.101.1');
    expect(defang('https://evil.example.com/a', 'url')).toBe('hxxps://evil[.]example[.]com/a');
    expect(defang('1.1.1.1', 'ipv4')).toBe('1[.]1[.]1[.]1');
  });

  it('classifies IPv4, IPv6, domain, URL, MD5, SHA1, and SHA256 and strips URL credentials', () => {
    expect(parseIoc('1.1.1.1')?.type).toBe('ipv4');
    expect(parseIoc('2001:4860:4860::8888')?.type).toBe('ipv6');
    expect(parseIoc('example.com')?.type).toBe('domain');
    expect(parseIoc('https://user:secret@example.com/path')?.normalized).toBe(
      'https://example.com/path'
    );
    expect(parseIoc('44d88612fea8a8f36de82e1278abb02f')?.type).toBe('md5');
    expect(parseIoc('356a192b7913b04c54574d18c28d46e6395428ab')?.type).toBe('sha1');
    expect(
      parseIoc('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')?.type
    ).toBe('sha256');
    expect(parseIoc('not an ioc')).toBeNull();
  });

  it('detects private/reserved IPv4, IPv6, IPv4-mapped IPv6, and private URL hosts accurately', () => {
    expect(isPrivateIpv4('10.0.0.5')).toBe(true);
    expect(isPrivateIpv4('192.168.1.10')).toBe(true);
    expect(isPrivateIpv4('172.20.1.1')).toBe(true);
    expect(isPrivateIpv4('127.0.0.1')).toBe(true);
    expect(isPrivateIpv4('198.18.0.1')).toBe(true);
    expect(isPrivateIpv4('198.51.100.10')).toBe(true);
    expect(isPrivateIpv4('1.1.1.1')).toBe(false);

    expect(isPrivateIpv6('::1')).toBe(true);
    expect(isPrivateIpv6('0:0:0:0:0:0:0:1')).toBe(true);
    expect(isPrivateIpv6('fd00::1')).toBe(true);
    expect(isPrivateIpv6('fe90::1')).toBe(true);
    expect(isPrivateIpv6('2001:0db8::1')).toBe(true);
    expect(isPrivateIpv6('::ffff:10.0.0.1')).toBe(true);
    expect(isPrivateIpv6('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateIpv6('fc::1')).toBe(false); // 0x00fc::1 is NOT fc00::/7
    expect(isPrivateIpv6('2001:4860:4860::8888')).toBe(false);

    expect(parseIoc('http://[::1]/admin')?.isPrivate).toBe(true);
    expect(parseIoc('http://[fd00::1]/secret')?.isPrivate).toBe(true);
    expect(parseIoc('http://app.corp.internal/api')?.isPrivate).toBe(true);
    expect(isPrivateHost('printer.home.arpa')).toBe(true);
  });

  it('extracts IOCs from logs while filtering filenames, emails local-parts, and balanced parens', () => {
    const sampleLog = `
      2026-11-30T10:12:01Z sshd Failed password for john.doe@corp.com from 185.220.101.1 port 51234
      2026-11-30T10:12:02Z sshd Failed password for root from 185(.)220(.)101(.)1 port 51235
      2026-11-30T10:14:00Z proxy GET https://malicious-login.example.com/a(b)
      2026-11-30T10:14:05Z dns query evil-c2[.]example[.]net
      2026-11-30T10:15:00Z edr proc=powershell.exe file=invoice.pdf.exe page=index.html err=java.lang.NullPointerException hash=44d88612fea8a8f36de82e1278abb02f src=10.10.0.4
    `;
    const extracted = extractIocsFromText(sampleLog);
    const normalized = extracted.map((x) => `${x.type}:${x.normalized}`);

    expect(normalized).toContain('ipv4:185.220.101.1');
    expect(normalized).toContain('domain:corp.com');
    expect(normalized).toContain('url:https://malicious-login.example.com/a(b)');
    expect(normalized).toContain('domain:evil-c2.example.net');
    expect(normalized).toContain('md5:44d88612fea8a8f36de82e1278abb02f');
    expect(normalized).toContain('ipv4:10.10.0.4');

    expect(normalized).not.toContain('domain:john.doe');
    expect(normalized).not.toContain('domain:powershell.exe');
    expect(normalized).not.toContain('domain:invoice.pdf.exe');
    expect(normalized).not.toContain('domain:index.html');
    expect(normalized).not.toContain('domain:java.lang.nullpointerexception');
    expect(extracted.filter((x) => x.normalized === '185.220.101.1')).toHaveLength(1);
  });
});
