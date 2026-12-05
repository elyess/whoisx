import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { LookupResult } from 'whoisx-client';

const lookupMock = vi.fn();
const lookupDomainMock = vi.fn();
const lookupIpMock = vi.fn();
const lookupAsnMock = vi.fn();

vi.mock('whoisx-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('whoisx-client')>();
  return {
    ...actual,
    lookup: (...args: unknown[]) => lookupMock(...args),
    lookupDomain: (...args: unknown[]) => lookupDomainMock(...args),
    lookupIp: (...args: unknown[]) => lookupIpMock(...args),
    lookupAsn: (...args: unknown[]) => lookupAsnMock(...args),
  };
});

import * as clientEntry from '../src/client.js';
import * as rootEntry from '../src/index.js';
import * as parserEntry from '../src/parser.js';

function makeLookupResult(overrides: Partial<LookupResult>): LookupResult {
  return {
    query: 'example.com',
    normalizedQuery: 'example.com',
    kind: 'domain',
    protocol: 'whois',
    tld: 'com',
    raw: 'Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar\nCreation Date: 1995-08-14T04:00:00Z\n',
    encoding: 'utf-8',
    source: 'whois.verisign-grs.com',
    meta: {
      durationMs: 12,
      serverChain: ['whois.verisign-grs.com'],
      hops: [],
      detectedEncoding: 'utf-8',
      encodingMeta: {
        detected: 'utf-8',
        source: 'utf8-fast',
        hadErrors: false,
        wasTranscoded: false,
      },
      truncated: false,
    },
    ...overrides,
  };
}

describe('whoisx umbrella package', () => {
  beforeEach(() => {
    lookupMock.mockReset();
    lookupDomainMock.mockReset();
    lookupIpMock.mockReset();
    lookupAsnMock.mockReset();
  });

  it('re-exports client and parser symbols from ., ./client, and ./parser', () => {
    // ./client exports
    expect(typeof clientEntry.lookup).toBe('function');
    expect(typeof clientEntry.normalizeQuery).toBe('function');
    expect(typeof clientEntry.whoisTcp).toBe('function');
    expect(typeof clientEntry.WhoisError).toBe('function');

    // ./parser exports
    expect(typeof parserEntry.parse).toBe('function');
    expect(typeof parserEntry.parseWhois).toBe('function');
    expect(typeof parserEntry.parseRdap).toBe('function');
    expect(typeof parserEntry.ParseError).toBe('function');

    // Root (.) re-exports both + combined helpers
    expect(typeof rootEntry.lookup).toBe('function');
    expect(typeof rootEntry.parse).toBe('function');
    expect(typeof rootEntry.whois).toBe('function');
    expect(typeof rootEntry.whoisDomain).toBe('function');
    expect(typeof rootEntry.whoisIp).toBe('function');
    expect(typeof rootEntry.whoisAsn).toBe('function');
  });

  it('whois() queries via client and parses via parser (RDAP and WHOIS)', async () => {
    const rdapRes = makeLookupResult({
      protocol: 'rdap',
      source: 'https://rdap.verisign.com/com/v1/domain/example.com',
      rdap: {
        objectClassName: 'domain',
        ldhName: 'example.com',
        status: ['client transfer prohibited'],
        events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
      },
    });
    lookupMock.mockResolvedValueOnce(rdapRes);

    const result = await rootEntry.whois('example.com', {
      timeoutMs: 5000,
      parse: { includeRawFields: true },
    });

    expect(lookupMock).toHaveBeenCalledWith('example.com', { timeoutMs: 5000 });
    expect(result.raw).toBe(rdapRes);
    expect(result.parsed.kind).toBe('domain');
    if (result.parsed.kind === 'domain') {
      expect(result.parsed.domain).toBe('example.com');
      expect(result.parsed.statuses).toEqual(['clientTransferProhibited']);
      expect(result.parsed.dates.created).toBe('1995-08-14T04:00:00.000Z');
    }
  });

  it('whoisDomain(), whoisIp(), and whoisAsn() return narrowed parsed records', async () => {
    lookupDomainMock.mockResolvedValueOnce(makeLookupResult({}));
    const dom = await rootEntry.whoisDomain('example.com');
    expect(dom.parsed.kind).toBe('domain');
    expect(dom.parsed.domain).toBe('example.com');
    expect(dom.parsed.registrar?.name).toBe('Example Registrar');

    lookupIpMock.mockResolvedValueOnce(
      makeLookupResult({
        query: '8.8.8.8',
        normalizedQuery: '8.8.8.8',
        kind: 'ipv4',
        raw: 'NetRange: 8.8.8.0 - 8.8.8.255\nCIDR: 8.8.8.0/24\nOrgName: Google LLC\n',
        source: 'whois.arin.net',
      }),
    );
    const ip = await rootEntry.whoisIp('8.8.8.8');
    expect(ip.parsed.kind).toBe('ip');
    expect(ip.parsed.cidrs).toEqual(['8.8.8.0/24']);
    expect(ip.parsed.organization).toBe('Google LLC');

    lookupAsnMock.mockResolvedValueOnce(
      makeLookupResult({
        query: 'AS13335',
        normalizedQuery: '13335',
        kind: 'asn',
        raw: 'ASNumber: 13335\nASName: CLOUDFLARENET\nOrgName: Cloudflare, Inc.\n',
        source: 'whois.arin.net',
      }),
    );
    const asn = await rootEntry.whoisAsn(13335);
    expect(asn.parsed.kind).toBe('asn');
    expect(asn.parsed.asn).toBe(13335);
    expect(asn.parsed.name).toBe('CLOUDFLARENET');
  });

  it('propagates client validation errors without invoking parser', async () => {
    const invalidErr = new clientEntry.WhoisError('invalid_query', 'Expected an IP address or CIDR block');
    lookupIpMock.mockRejectedValueOnce(invalidErr);

    await expect(rootEntry.whoisIp('AS13335')).rejects.toBe(invalidErr);
  });
});
