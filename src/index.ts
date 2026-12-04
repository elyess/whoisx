import {
  lookup,
  lookupAsn,
  lookupDomain,
  lookupIp,
  type LookupOptions,
  type LookupResult,
} from 'whoisx-client';
import {
  parse,
  parseAsn,
  parseDomain,
  parseIp,
  type ParsedAsnRecord,
  type ParsedDomainRecord,
  type ParsedIpRecord,
  type ParsedRecord,
  type ParseOptions,
} from 'whoisx-parser';

export * from 'whoisx-client';
export * from 'whoisx-parser';

export interface WhoisOptions extends LookupOptions {
  readonly parse?: ParseOptions;
}

export interface WhoisResult<T extends ParsedRecord = ParsedRecord> {
  readonly raw: LookupResult;
  readonly parsed: T;
}

function splitOptions(options: WhoisOptions = {}): {
  lookupOptions: LookupOptions;
  parseOptions: ParseOptions | undefined;
} {
  const { parse: parseOptions, ...lookupOptions } = options;
  return { lookupOptions, parseOptions };
}

/** Queries a domain, IP, CIDR, or ASN via whoisx-client and parses it with whoisx-parser. */
export async function whois(query: string, options?: WhoisOptions): Promise<WhoisResult> {
  const { lookupOptions, parseOptions } = splitOptions(options);
  const raw = await lookup(query, lookupOptions);
  const parsed = parse(raw, parseOptions);
  return { raw, parsed };
}

export async function whoisDomain(
  domain: string,
  options?: WhoisOptions,
): Promise<WhoisResult<ParsedDomainRecord>> {
  const { lookupOptions, parseOptions } = splitOptions(options);
  const raw = await lookupDomain(domain, lookupOptions);
  const parsed = parseDomain(raw, parseOptions);
  return { raw, parsed };
}

export async function whoisIp(
  ip: string,
  options?: WhoisOptions,
): Promise<WhoisResult<ParsedIpRecord>> {
  const { lookupOptions, parseOptions } = splitOptions(options);
  const raw = await lookupIp(ip, lookupOptions);
  const parsed = parseIp(raw, parseOptions);
  return { raw, parsed };
}

export async function whoisAsn(
  asn: string | number,
  options?: WhoisOptions,
): Promise<WhoisResult<ParsedAsnRecord>> {
  const { lookupOptions, parseOptions } = splitOptions(options);
  const raw = await lookupAsn(asn, lookupOptions);
  const parsed = parseAsn(raw, parseOptions);
  return { raw, parsed };
}
