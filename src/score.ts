import { normalizeIp, subnetKey } from './address.js';
import { DISPOSABLE_EMAIL, HOME_ASNS, TIMEZONE_REGION } from './data.js';
import { networkLists } from './lists.js';
import {
  HOSTING_ASN_NAME,
  HOSTING_PTR,
  lookupAsn,
  rdapLookup,
  reverseDns,
  type AsnInfo,
} from './lookups.js';

/**
 * Counts of earlier events of the kind you are scoring (signups, logins, comments, orders).
 * Score before recording the current one, so it is not counted.
 */
export interface EventHistory {
  /** Events from this exact address in the last 24 hours. */
  fromIp(ip: string): Promise<number>;
  /** Events from this block (see `subnetKey`) in the last 24 hours. */
  fromSubnet(subnet: string): Promise<number>;
  /** Events site-wide in the last hour. */
  lastHour(): Promise<number>;
}

export interface ScoreInput {
  ip: string;
  userAgent?: string | undefined;
  acceptLanguage?: string | undefined;
  email?: string | undefined;
  /** IANA zone the browser reported (`Intl.DateTimeFormat().resolvedOptions().timeZone`). */
  timezone?: string | undefined;
}

export interface Verdict {
  score: number;
  /** Each rule that fired, with its points: "hosting network (AS16509 AMAZON-02) (+5)". */
  signals: string[];
  /** Score reached the threshold. Best used to hold back something abusable (a free trial, a
   * rate limit, a review queue), not to refuse the person outright. */
  risky: boolean;
  asn: AsnInfo | null;
}

export interface Lookups {
  asn(ip: string): Promise<AsnInfo | null>;
  ptr(ip: string): Promise<string | null>;
  rdapHost(ip: string): Promise<boolean>;
  hostingAsns(): Promise<Set<string>>;
  eyeballAsns(): Promise<Set<string>>;
  contentAsns(): Promise<Set<string>>;
  /** The address is an iCloud Private Relay exit. */
  privateRelay(ip: string): Promise<boolean>;
  /** The address is a Tor exit. */
  torExit(ip: string): Promise<boolean>;
}

export interface IpTrustOptions {
  /** Without it the clustering and velocity rules are skipped. */
  history?: EventHistory;
  /** Score at which `risky` turns true. Default 5. */
  threshold?: number;
  /** Who you are, sent to PeeringDB as its docs ask: "myapp (+https://example.com)". */
  contact?: string;
  /** Added to the built-in throwaway inbox domains. */
  disposableDomains?: Iterable<string>;
  /** AS numbers you know are home ISPs, added to the built-in ones: never scored as hosting. */
  homeAsns?: Iterable<string>;
  /** Set false when scoring connections that carry no HTTP headers (a game login, SSH, mail):
   * the user-agent and Accept-Language rules are skipped. Default true. */
  headers?: boolean;
  /** Replace any network lookup, for tests or your own data. */
  lookups?: Partial<Lookups>;
}

export interface IpTrust {
  score(input: ScoreInput): Promise<Verdict>;
  /** Load the network lists now and every twelve hours; returns a stop function. */
  warm(): () => void;
  readonly threshold: number;
}

/**
 * Every rule is worth less than the default threshold except a Tor exit, a hosting network and a
 * crowded block, so a risky verdict means one of those, or two things agreeing.
 */
export function createIpTrust(options: IpTrustOptions = {}): IpTrust {
  const threshold = options.threshold ?? 5;
  const lists = networkLists(options.contact ?? 'iptrust (+https://github.com/RPGForgeAI/iptrust)');
  const look: Lookups = {
    asn: lookupAsn,
    ptr: reverseDns,
    rdapHost: rdapLookup(),
    hostingAsns: lists.hostingAsns,
    eyeballAsns: lists.eyeballAsns,
    contentAsns: lists.contentAsns,
    privateRelay: async (ip) => (await lists.privateRelay()).has(ip),
    torExit: async (ip) => (await lists.torExits()).has(ip),
    ...options.lookups,
  };
  const disposable = new Set([...DISPOSABLE_EMAIL, ...(options.disposableDomains ?? [])]);
  const home = new Set([...HOME_ASNS, ...(options.homeAsns ?? [])]);
  const headers = options.headers ?? true;
  const history = options.history;
  // Cymru names often start with the number already: "AS52465 - WNet Internet y Hosting, AR".
  const network = (asn: AsnInfo) =>
    asn.name.startsWith(`AS${asn.number} `) ? asn.name : `AS${asn.number} ${asn.name}`;

  async function score(input: ScoreInput): Promise<Verdict> {
    const ip = normalizeIp(input.ip) ?? input.ip;
    const signals: string[] = [];
    let total = 0;
    const add = (points: number, reason: string) => {
      total += points;
      signals.push(`${reason} (+${points})`);
    };

    // A Private Relay exit is a CDN address shared by thousands of real iPhone users: the network
    // and address rules below would read the CDN, not the person, so they are skipped.
    const relay = await look.privateRelay(ip);
    if (relay) signals.push('iCloud Private Relay exit (+0)');
    if (await look.torExit(ip)) add(5, 'Tor exit');

    // 1. Who owns the address. Matched by AS number, never by operator name alone, and a listed AS
    // with millions of measured users is a carrier whatever the list says (it lists MTN Nigeria).
    // A known home ISP skips every network rule, the registry one included: its records name it too.
    const asn = await look.asn(ip);
    const homeIsp = asn !== null && home.has(asn.number);
    if (homeIsp) signals.push(`home ISP (${network(asn)}) (+0)`);
    if (!relay && !homeIsp) {
      const carrier = asn !== null && (await look.eyeballAsns()).has(asn.number);
      const listed = asn !== null && !carrier && (await look.hostingAsns()).has(asn.number);
      const named = asn !== null && !carrier && HOSTING_ASN_NAME.test(asn.name);
      if (asn && (listed || named)) add(5, `hosting network (${network(asn)})`);
      // The registry check is not gated on the carrier veto: it reads the block, which catches EC2
      // space announced from a carrier's AS while that carrier's own subscriber blocks stay clean.
      else if (await look.rdapHost(ip)) add(5, 'registry names this block as hosting');
      else if (asn && (await look.contentAsns()).has(asn.number))
        add(5, `network self-declared as content/hosting (AS${asn.number})`);

      // 2. Reverse DNS naming a host. Only a positive match scores: clouds and ISPs alike often have none.
      const ptr = await look.ptr(ip);
      if (ptr !== null && HOSTING_PTR.test(ptr)) add(3, `hosting reverse DNS (${ptr})`);
    }

    if (history && !relay) {
      // 3. A farm gets a block and hands out neighbours; per-address counts miss that.
      const subnet = subnetKey(ip);
      if (subnet) {
        const near = await history.fromSubnet(subnet);
        if (near >= 5) add(5, `${near} events from ${subnet} in 24h`);
        else if (near >= 2) add(3, `${near} events from ${subnet} in 24h`);
      }
      // 4. Same address: households share one, so it is worth less than a spread across a block.
      const same = await history.fromIp(ip);
      if (same >= 3) add(4, `${same} events from this IP in 24h`);
      else if (same >= 1) add(2, `${same} prior event from this IP in 24h`);
    }

    // 5. A person on a web page is using a browser, and browsers send Accept-Language.
    if (headers) {
      const ua = input.userAgent?.trim() ?? '';
      if (!ua) add(3, 'no user-agent');
      else if (!/mozilla|safari|chrome|firefox|edge/i.test(ua)) add(3, 'non-browser user-agent');
      if (!input.acceptLanguage) add(2, 'no accept-language');
    }

    // 6. Browser clock and address on different continents: a tiebreaker, never a reason alone.
    if (asn?.country && input.timezone) {
      const region = TIMEZONE_REGION[input.timezone.split('/')[0] ?? ''];
      if (region && !region.includes(asn.country))
        add(2, `timezone ${input.timezone} vs network in ${asn.country}`);
    }

    // 7. Throwaway inbox.
    const domain = input.email?.split('@')[1]?.toLowerCase();
    if (domain && disposable.has(domain)) add(4, `disposable email domain (${domain})`);

    // 8. A burst site-wide, which catches a spread whose addresses each look clean.
    if (history) {
      const hour = await history.lastHour();
      if (hour >= 30) add(3, `${hour} events site-wide in the last hour`);
    }

    return { score: total, signals, risky: total >= threshold, asn };
  }

  return { score, warm: lists.warm, threshold };
}
