# iptrust

> Built for [RPG Forge](https://rpgforge.ai), where you can create and play AI-run text RPGs. iptrust decides who gets its free trial credits.

**Is this a person at home, or a server pretending to be one?**

`iptrust` scores an IP address, plus the headers your request already has, for the signs of a VPS, a VPN or proxy exit, or an account farm. You don't need API keys, a paid service, or a database file to download and keep updated. It reads public data: who owns the address (ASN), what the regional registry says the block is for, its reverse DNS, and five public lists that it refreshes itself.

```js
import { createIpTrust } from 'iptrust';

const trust = createIpTrust({ contact: 'myapp (+https://example.com)' });
trust.warm(); // load the network lists now, then every 12 hours

const verdict = await trust.score({
  ip: req.ip,
  userAgent: req.headers['user-agent'],
  acceptLanguage: req.headers['accept-language'],
});
// {
//   score: 8,
//   risky: true,
//   signals: [
//     'hosting network (AS396982 GOOGLE-CLOUD-PLATFORM - Google LLC, US) (+5)',
//     'hosting reverse DNS (1.1.120.34.bc.googleusercontent.com) (+3)',
//   ],
//   asn: { number: '396982', name: 'GOOGLE-CLOUD-PLATFORM - Google LLC, US', country: 'US' },
// }
```

Use it wherever a server or a farm costs you money or trouble: free trials and sign-up credits, comment and review spam, login rate limits, referral bonuses, checkout, votes and polls, or API keys handed out for free.

## Install

```sh
npm install iptrust
```

Node 20 or later. No dependencies.

## What it checks

| Sign                                                                  | Points |
| --------------------------------------------------------------------- | -----: |
| The address is a Tor exit                                             |      5 |
| The address belongs to a hosting network (by AS number or AS name)    |      5 |
| The registry record names the block as hosting or cloud               |      5 |
| The network declares itself a content or hosting network on PeeringDB |      5 |
| Reverse DNS names a server (`ec2-…compute.amazonaws.com`)             |      3 |
| 5+ events from the same /24 (IPv4) or /48 (IPv6) in 24 hours          |      5 |
| 2–4 events from the same block in 24 hours                            |      3 |
| 3+ events from this exact address in 24 hours                         |      4 |
| 1–2 earlier events from this exact address in 24 hours                |      2 |
| No user-agent, or one that is not a browser                           |      3 |
| No `Accept-Language` header                                           |      2 |
| Browser timezone on a different continent from the network            |      2 |
| Throwaway email domain                                                |      4 |
| 30+ events site-wide in the last hour                                 |      3 |

The default threshold is 5. Only a Tor exit, a hosting network or a crowded block reaches it alone; every other sign is worth less, so a `risky` verdict means the address is a rented server, a farm is filling a block, or at least two separate signs agreed. Signs like a VPN, a university network, mobile CGNAT or a traveller's timezone each happen to real people, and one of them on its own won't push someone over the threshold.

A big mobile carrier is never counted as hosting, even when a list says it is. Carriers are recognised by APNIC's estimate of how many people use each network, so a carrier with millions of users stays clean.

A few small home ISPs look like hosting to every public source: WNet in Argentina (AS52465) is on bad-asn-list and has "Hosting" in its name. These are built in as home ISPs, and `homeAsns` adds your own. The verdict says `home ISP (AS52465 - WNet Internet y Hosting, AR) (+0)` and the network rules are skipped.

iCloud Private Relay exits sit on Akamai, Cloudflare and Fastly addresses that look like hosting and are shared by thousands of iPhone users. For an address on Apple's published list, the network, reverse DNS and per-address rules are skipped and the verdict says `iCloud Private Relay exit (+0)`. The header, timezone, email and site-wide rules still apply.

## Options

```js
createIpTrust({
  threshold: 5, // score at which `risky` turns true
  contact: 'myapp (+https://example.com)', // sent to PeeringDB, as its docs ask
  history, // counts of earlier events; without it the block, address and burst rules are skipped
  disposableDomains: ['my-own-list.example'], // added to the built-in throwaway domains
  homeAsns: ['64500'], // home ISPs the lists call hosting, added to the built-in ones
  headers: false, // no HTTP headers to read (a game login, SSH, mail): skip the user-agent and Accept-Language rules
  lookups: { asn, ptr, rdapHost, hostingAsns, eyeballAsns, contentAsns, privateRelay, torExit }, // replace any lookup
});
```

### History

The block, repeat-address and burst rules count earlier events of the kind you are scoring: sign-ups, logins, comments, orders. Give `history` three counters over your own store:

```js
const trust = createIpTrust({
  history: {
    fromIp: (ip) => db.count('signups', { ip, since: '24h' }),
    fromSubnet: (subnet) => db.count('signups', { subnet, since: '24h' }),
    lastHour: () => db.count('signups', { since: '1h' }),
  },
});
```

Store each event's block with `subnetKey(ip)` so `fromSubnet` can match it. Score **before** you record the event, so it doesn't count itself.

For one server without a database, `memoryHistory()` keeps the counts in memory:

```js
import { createIpTrust, memoryHistory } from 'iptrust';

const history = memoryHistory();
const trust = createIpTrust({ history });

const verdict = await trust.score({ ip, userAgent, acceptLanguage });
history.record(ip);
```

### Helpers

- `normalizeIp(ip)`: the same string for every way of writing an address (`::ffff:1.2.3.4` becomes `1.2.3.4`, IPv6 lowercased), or `null` when it isn't an IP.
- `subnetKey(ip)`: the /24 or /48 the address belongs to. Every way of writing the same IPv6 block gives the same key.

## What it does not catch

Residential proxies (traffic sent through real home connections, usually paid for per gigabyte) look like the homes they run through. Catching them takes honeypots and threat feeds, which is what paid services sell. They also cost the abuser money for every request, so for most free-tier abuse the cheap VPS is the real threat, and that is what this catches.

Treat a verdict as a reason to hold something back, like a free trial, a higher rate limit, or posting without review, rather than a reason to block someone. A real person on a work VPN still needs a way in.

## Data

Every lookup goes to free, public sources at runtime. Nothing is bundled except a short list of throwaway email domains and the home ISPs above.

- AS number and name: [Team Cymru](https://www.team-cymru.com/ip-asn-mapping)'s DNS whois, or [RIPEstat](https://stat.ripe.net/docs/data-api/) when Cymru has no answer
- Block registration: ARIN's [RDAP](https://www.arin.net/resources/registry/whois/rdap/) (it redirects to the other registries)
- Hosting networks: [bad-asn-list](https://github.com/brianhama/bad-asn-list)
- Self-declared content networks: [PeeringDB](https://www.peeringdb.com)
- Users per network: [APNIC's AS population estimates](https://stats.labs.apnic.net/aspop)
- iCloud Private Relay exits: [Apple's egress list](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/)
- Tor exits: [the Tor Project's bulk exit list](https://check.torproject.org/torbulkexitlist)

Lookups that fail are treated as unknown, never as a sign, so an outage at a source can only make the score lower.

## License

MIT.

Made for [RPG Forge](https://rpgforge.ai), where it decides who gets the free trial credits for playing AI-run text RPGs.

[![RPG Forge: create and play AI text RPGs at rpgforge.ai](https://raw.githubusercontent.com/RPGForgeAI/iptrust/main/media/worlds-og-1200x630.png)](https://rpgforge.ai)
