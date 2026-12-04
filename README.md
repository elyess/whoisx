# whoisx

Umbrella TypeScript WHOIS and RDAP package combining [`@elyessz/whoisx-client`](https://github.com/elyess/whoisx-client) and [`@elyessz/whoisx-parser`](https://github.com/elyess/whoisx-parser).

## Install

Install both packages together:

```bash
npm i whoisx
```

Or install either package standalone:

```bash
npm i @elyessz/whoisx-client
npm i @elyessz/whoisx-parser
```

## Usage

### Combined lookup + parse (`whoisx`)

The root entry point re-exports everything from both packages and adds `whois()`, `whoisDomain()`, `whoisIp()`, and `whoisAsn()` to query and parse in one call:

```ts
import { whois, whoisDomain, whoisIp, whoisAsn } from 'whoisx';

const { raw, parsed } = await whois('example.com');
console.log(raw.protocol, raw.source);
console.log(parsed);

const domain = await whoisDomain('bücher.de', { timeoutMs: 8000 });
const ip = await whoisIp('8.8.8.8');
const asn = await whoisAsn('AS13335');
```

### Client entry point (`whoisx/client`)

```ts
import { lookup, lookupDomain, lookupMany, normalizeQuery } from 'whoisx/client';

const res = await lookup('example.com');
console.log(res.raw);
```

### Parser entry point (`whoisx/parser`)

```ts
import { parse, parseDomain, parseRdap } from 'whoisx/parser';

const record = parse(rawWhoisText);
const fromRdap = parseRdap(rdapJsonObject);
```

## Requirements

- Node.js `>= 18.17.0`
- Pure ESM (`"type": "module"`)

## License

[MIT](./LICENSE) © 2025-2026 Elyess Zouaghi
