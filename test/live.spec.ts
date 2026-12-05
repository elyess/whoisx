import { describe, expect, it } from 'vitest';

import { whois, whoisAsn, whoisDomain, whoisIp } from '../src/index.js';

const RUN_LIVE = process.env['WHOISX_LIVE_TESTS'] === '1';

describe.runIf(RUN_LIVE)('whoisx live end-to-end lookups and parsing', () => {
  it(
    'queries and parses real domains across RDAP and WHOIS',
    async () => {
      const com = await whoisDomain('google.com', { timeoutMs: 15_000 });
      expect(com.parsed.kind).toBe('domain');
      expect(com.parsed.status).toBe('registered');
      expect(com.parsed.domain).toBe('google.com');
      expect(com.parsed.nameservers.length).toBeGreaterThan(0);

      const whoisOrg = await whoisDomain('wikipedia.org', {
        transport: 'whois',
        timeoutMs: 15_000,
      });
      expect(whoisOrg.raw.protocol).toBe('whois');
      expect(whoisOrg.parsed.status).toBe('registered');
      expect(whoisOrg.parsed.domain).toBe('wikipedia.org');

      const de = await whoisDomain('denic.de', { timeoutMs: 15_000 });
      expect(de.parsed.status).toBe('registered');
      expect(de.parsed.domain).toBe('denic.de');
      expect(de.parsed.nameservers.length).toBeGreaterThan(0);
    },
    45_000,
  );

  it(
    'queries and parses real IPv4, IPv6, CIDR, and ASN records',
    async () => {
      const [ip4, ip6, cidr, asn, auto] = await Promise.all([
        whoisIp('8.8.8.8', { timeoutMs: 15_000 }),
        whoisIp('2606:4700:4700::1111', { timeoutMs: 15_000 }),
        whoisIp('1.1.1.0/24', { timeoutMs: 15_000 }),
        whoisAsn('AS13335', { timeoutMs: 15_000 }),
        whois('193.0.6.139', { timeoutMs: 15_000 }),
      ]);

      expect(ip4.parsed.kind).toBe('ip');
      expect(ip4.parsed.status).toBe('registered');
      expect(ip4.parsed.ipVersion).toBe(4);
      expect(ip4.parsed.cidrs.length).toBeGreaterThan(0);

      expect(ip6.parsed.kind).toBe('ip');
      expect(ip6.parsed.status).toBe('registered');
      expect(ip6.parsed.ipVersion).toBe(6);

      expect(cidr.parsed.kind).toBe('ip');
      expect(cidr.parsed.status).toBe('registered');
      expect(cidr.parsed.ipVersion).toBe(4);

      expect(asn.parsed.kind).toBe('asn');
      expect(asn.parsed.status).toBe('registered');
      expect(asn.parsed.asn).toBe(13335);

      expect(auto.parsed.kind).toBe('ip');
      expect(auto.parsed.status).toBe('registered');
    },
    45_000,
  );
});
