import { promises as dns } from 'node:dns';
import { cymruOriginName, normalizeIp } from './address.js';

/** Hosting providers as their reverse DNS spells them: `ec2-54-1-2-3.compute.amazonaws.com`. */
export const HOSTING_PTR =
  /(^|[.-])(hosting|datacenter|dc[0-9]|colo|vps|dedi|iaas|paas|cloud|compute|instance|node[0-9]|srv[0-9]|server|bastion|googleusercontent|amazonaws|usercontent)/i;

/**
 * Infrastructure words in an AS name, for providers the hosting list misses (Google Cloud's
 * AS396982 is on no public list and is simply named "GOOGLE-CLOUD-PLATFORM").
 *
 * "cloud" is not word-bounded so AWS's "GOVCLOUD" matches. None of these occurs in the AS names of
 * the residential test set, 140 carriers across 79 countries.
 */
export const HOSTING_ASN_NAME =
  /(cloud|hosting|datacenter|data.center|colocation|dedicated|\bcolo\b|\bvps\b|\bservers?\b)/i;

/**
 * Hosting words in a registry record's network and organization names.
 *
 * "cloud" counts only when joined to another word ("AmazonCloud", "cloud-1"), because address
 * brokers carry it as a separate word: a Pakistani mobile carrier with millions of users sits in a
 * block administered by "Cloud Innovation Support".
 */
const RDAP_HOSTING_ORG =
  /(web services|ec2|compute(?!r)|hosting|data services|datacenter|data center|colocation|dedicated server|public cloud|cloud services|\bcolo\b|\bvps\b|cloud(?=[a-z0-9_-])|(?<=[a-z0-9_-])cloud)/i;

export interface AsnInfo {
  number: string;
  /** The AS's registered name: "AMAZON-02 - Amazon.com, Inc., US". */
  name: string;
  /** Two-letter registry country of the AS. */
  country: string;
}

/**
 * The autonomous system an address belongs to: Team Cymru's public DNS whois, then RIPEstat when
 * Cymru has no answer. A known home ISP is recognised by its AS number, so one source failing must
 * not leave the scorer reading the block without it.
 *
 * Null when both fail: the scorer reads null as "nothing known", never as a verdict.
 */
export async function lookupAsn(ip: string): Promise<AsnInfo | null> {
  return (await cymruAsn(ip)) ?? (await ripestatAsn(ip));
}

/** One TXT lookup for the AS number, a second for its name. Free, keyless, cached by the resolver. */
async function cymruAsn(ip: string): Promise<AsnInfo | null> {
  const origin = cymruOriginName(ip);
  if (!origin) return null;
  try {
    // "16509 | 54.239.0.0/17 | US | arin | 2000-05-04". A prefix with several origins lists them
    // space-separated in the first field ("15169 43515 | ..."); the first one names the network.
    const originRecords = await dns.resolveTxt(origin);
    const number = originRecords[0]?.join('').split('|')[0]?.trim().split(/\s+/)[0];
    if (!number || !/^\d+$/.test(number)) return null;

    // "16509 | US | arin | 2000-05-04 | AMAZON-02 - Amazon.com, Inc., US"
    const nameRecords = await dns.resolveTxt(`AS${number}.asn.cymru.com`);
    const parts = nameRecords[0]?.join('').split('|') ?? [];
    return { number, name: parts[4]?.trim() ?? '', country: parts[1]?.trim() ?? '' };
  } catch {
    return null;
  }
}

interface PrefixOverview {
  data?: { asns?: Array<{ asn?: number; holder?: string }> };
}

/** RIPEstat's prefix overview: the origin AS and its holder name. It carries no country. */
async function ripestatAsn(ip: string): Promise<AsnInfo | null> {
  const address = normalizeIp(ip);
  if (!address) return null;
  try {
    const response = await fetch(
      `https://stat.ripe.net/data/prefix-overview/data.json?resource=${address}&sourceapp=iptrust`,
      { signal: AbortSignal.timeout(5_000) },
    );
    if (!response.ok) return null;
    const first = ((await response.json()) as PrefixOverview).data?.asns?.[0];
    if (!first?.asn) return null;
    return { number: String(first.asn), name: first.holder ?? '', country: '' };
  } catch {
    return null;
  }
}

/** The PTR for an address, or null when there is none or the lookup fails. */
export async function reverseDns(ip: string): Promise<string | null> {
  const address = normalizeIp(ip);
  if (!address) return null;
  try {
    return (await dns.reverse(address))[0] ?? null;
  } catch {
    return null;
  }
}

interface RdapEntity {
  vcardArray?: [string, Array<[string, unknown, string, unknown]>];
  entities?: RdapEntity[];
}
interface RdapRecord {
  name?: string;
  entities?: RdapEntity[];
}

/** Every `fn` and `org` on a record's entity tree, which nests a few levels deep. */
function collectRdapNames(entities: readonly RdapEntity[]): string[] {
  const out: string[] = [];
  for (const entity of entities) {
    for (const field of entity.vcardArray?.[1] ?? []) {
      if ((field[0] === 'fn' || field[0] === 'org') && typeof field[3] === 'string') {
        out.push(field[3]);
      }
    }
    if (entity.entities) out.push(...collectRdapNames(entity.entities));
  }
  return out;
}

const RDAP_TTL_MS = 24 * 60 * 60 * 1000;
const RDAP_CACHE_MAX = 10_000;

/**
 * Whether the registry names this address's block as hosting.
 *
 * It asks about the block, not the AS, and the two can disagree: AWS announces EC2 space from
 * Verizon Wireless's AS6167, so the AS says "phone network" while the registry says "Amazon Data
 * Services Northern Virginia" with "Amazon EC2 Abuse" as a contact. A real Verizon subscriber block
 * on the same AS is named "WIRELESSDATANETWORK", which names no host.
 *
 * Queried at ARIN, which redirects addresses other registries hold to them. Every organization on
 * the record counts, since the abuse contact is often the one naming the provider.
 */
export function rdapLookup(): (ip: string) => Promise<boolean> {
  const cache = new Map<string, { host: boolean; at: number }>();
  return async (ip) => {
    const address = normalizeIp(ip);
    if (!address) return false;
    const cached = cache.get(address);
    if (cached && Date.now() - cached.at < RDAP_TTL_MS) return cached.host;
    try {
      const response = await fetch(`https://rdap.arin.net/registry/ip/${address}`, {
        signal: AbortSignal.timeout(5_000),
        headers: { accept: 'application/rdap+json' },
      });
      if (!response.ok) return false;
      const record = (await response.json()) as RdapRecord;
      const names = [record.name ?? '', ...collectRdapNames(record.entities ?? [])].join(' | ');
      const host = RDAP_HOSTING_ORG.test(names);
      if (cache.size >= RDAP_CACHE_MAX) cache.clear();
      cache.set(address, { host, at: Date.now() });
      return host;
    } catch {
      return false;
    }
  };
}
