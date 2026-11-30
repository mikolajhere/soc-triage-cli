import { describe, expect, it } from 'vitest';
import { defang, extractIocsFromText, isPrivateIpv4, parseIoc, refang } from '../src/ioc.js';

describe('IOC parsing, defanging, and log extraction', () => {
  it('refangs and defangs IPs, domains, and URLs', () => {
    expect(refang('hxxps://evil[.]example[.]com/login')).toBe('https://evil.example.com/login');
    expect(refang('185[.]220[.]101[.]1')).toBe('185.220.101.1');
    expect(defang('https://evil.example.com/a', 'url')).toBe('hxxps://evil[.]example[.]com/a');
    expect(defang('1.1.1.1', 'ipv4')).toBe('1[.]1[.]1[.]1');
  });

  it('classifies IPv4, IPv6, domain, URL, MD5, SHA1, and SHA256', () => {
    expect(parseIoc('1.1.1.1')?.type).toBe('ipv4');
    expect(parseIoc('2001:4860:4860::8888')?.type).toBe('ipv6');
    expect(parseIoc('example.com')?.type).toBe('domain');
    expect(parseIoc('https://example.com/path')?.type).toBe('url');
    expect(parseIoc('44d88612fea8a8f36de82e1278abb02f')?.type).toBe('md5');
    expect(parseIoc('356a192b7913b04c54574d18c28d46e6395428ab')?.type).toBe('sha1');
    expect(
      parseIoc('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')?.type
    ).toBe('sha256');
    expect(parseIoc('not an ioc')).toBeNull();
  });

  it('detects private and reserved IPv4 ranges', () => {
    expect(isPrivateIpv4('10.0.0.5')).toBe(true);
    expect(isPrivateIpv4('192.168.1.10')).toBe(true);
    expect(isPrivateIpv4('172.20.1.1')).toBe(true);
    expect(isPrivateIpv4('127.0.0.1')).toBe(true);
    expect(isPrivateIpv4('198.51.100.10')).toBe(true);
    expect(isPrivateIpv4('1.1.1.1')).toBe(false);
    expect(isPrivateIpv4('185.220.101.1')).toBe(false);
  });

  it('extracts and deduplicates IOCs from raw log lines', () => {
    const sampleLog = `
      2026-11-30T10:12:01Z sshd Failed password for admin from 185.220.101.1 port 51234
      2026-11-30T10:12:02Z sshd Failed password for root from 185.220.101.1 port 51235
      2026-11-30T10:14:00Z proxy GET hxxps://malicious-login[.]example[.]com/auth.php
      2026-11-30T10:15:00Z edr hash=44d88612fea8a8f36de82e1278abb02f src=10.10.0.4
    `;
    const extracted = extractIocsFromText(sampleLog);
    const normalized = extracted.map((x) => `${x.type}:${x.normalized}`);

    expect(normalized).toContain('ipv4:185.220.101.1');
    expect(normalized).toContain('url:https://malicious-login.example.com/auth.php');
    expect(normalized).toContain('md5:44d88612fea8a8f36de82e1278abb02f');
    expect(normalized).toContain('ipv4:10.10.0.4');
    expect(extracted.filter((x) => x.normalized === '185.220.101.1')).toHaveLength(1);
  });
});
