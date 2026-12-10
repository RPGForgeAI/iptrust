import { normalizeIp } from './address.js';
import { rangeSet, type RangeSet } from './ranges.js';

/**
 * The public network lists, downloaded and refreshed off the request path: which autonomous systems
 * sell servers (a maintained bad-ASN list), which declare themselves content networks (PeeringDB),
 * which carry millions of real users (APNIC's population estimates), which addresses are iCloud
 * Private Relay exits (Apple) and which are Tor exits (the Tor Project).
 */

const LIST_TTL_MS = 24 * 60 * 60 * 1000;
/** Tor exits come and go within hours. */
const TOR_TTL_MS = 60 * 60 * 1000;
const LIST_REFRESH_EVERY_MS = 12 * 60 * 60 * 1000;

/** How long a list that failed to load is left alone before a score may start another download. */
const LIST_RETRY_AFTER_MS = 10 * 60 * 1000;

/** The most a score waits for a list that has never loaded; an empty list scores every address clean. */
const COLD_LIST_WAIT_MS = 3_000;

/**
 * A downloaded list that refreshes itself.
 *
 * `get` never waits on a stale list (it answers with it while a refresh runs) and waits at most
 * COLD_LIST_WAIT_MS for one that has never loaded, since a request is waiting on it. A load that
 * comes back empty keeps the previous list: yesterday's answer beats none. A list that has never
 * loaded is retried at most once per LIST_RETRY_AFTER_MS. `load` must not throw.
 */
function refreshing<T extends { size: number }>(
  load: () => Promise<T>,
  empty: T,
  ttl = LIST_TTL_MS,
) {
  let current: T | null = null;
  let fetchedAt = 0;
  let inFlight: Promise<void> | null = null;
  let lastAttemptAt = 0;

  // One download even when several requests land together.
  const refresh = (): Promise<void> => {
    if (!inFlight) lastAttemptAt = Date.now();
    inFlight ??= load()
      .then((list) => {
        if (list.size > 0) {
          current = list;
          fetchedAt = Date.now();
        }
      })
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };

  const get = async (): Promise<T> => {
    if (current) {
      if (Date.now() - fetchedAt >= ttl) void refresh();
      return current;
    }
    if (!inFlight && Date.now() - lastAttemptAt < LIST_RETRY_AFTER_MS) return empty;
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      refresh(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, COLD_LIST_WAIT_MS);
      }),
    ]);
    clearTimeout(timer);
    return current ?? empty;
  };

  return { get, refresh };
}

/**
 * Above this many measured users, an autonomous system is an ISP whatever any list says.
 *
 * APNIC samples real browsers worldwide and estimates the user population behind every AS: a
 * count of people, not a guess from a name. The gap is wide: hosting providers sit at or below
 * about a million (AWS 1.00M, Linode 862K, Vultr 796K, OVH 410K, Hetzner 289K, DigitalOcean 174K,
 * Azure 128K, Google Cloud 111K), while large mobile carriers run to tens of millions.
 */
const EYEBALL_USER_FLOOR = 2_000_000;

const APNIC_POP_URL = 'https://stats.labs.apnic.net/cgi-bin/aspop?f=j';
const ASN_LIST_URL =
  'https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv';
const PEERINGDB_URL = 'https://www.peeringdb.com/api/net?fields=asn,info_type';
const PRIVATE_RELAY_URL = 'https://mask-api.icloud.com/egress-ip-ranges.csv';
const TOR_EXITS_URL = 'https://check.torproject.org/torbulkexitlist';

export interface NetworkLists {
  /** AS numbers a maintained list names as hosting providers. Third-party data with mistakes in it. */
  hostingAsns(): Promise<Set<string>>;
  /** AS numbers with more than two million measured users: consumer carriers. */
  eyeballAsns(): Promise<Set<string>>;
  /** AS numbers whose operators register as "Content" in PeeringDB: server-rental businesses. */
  contentAsns(): Promise<Set<string>>;
  /** Apple's published iCloud Private Relay exits: many real people behind each address. */
  privateRelay(): Promise<RangeSet>;
  /** Addresses the Tor Project lists as exit relays. */
  torExits(): Promise<Set<string>>;
  /** Load every list now and every twelve hours after; returns a function that stops the timer. */
  warm(): () => void;
}

/** `contact` identifies the caller to PeeringDB, as its docs ask of automated clients. */
export function networkLists(contact: string): NetworkLists {
  const eyeball = refreshing(fetchEyeballAsns, new Set<string>());
  const hosting = refreshing(fetchHostingAsns, new Set<string>());
  const content = refreshing(() => fetchContentAsns(contact), new Set<string>());
  const relay = refreshing(fetchPrivateRelay, rangeSet([]));
  const tor = refreshing(fetchTorExits, new Set<string>(), TOR_TTL_MS);
  const all = [eyeball, hosting, content, relay, tor];
  return {
    hostingAsns: hosting.get,
    eyeballAsns: eyeball.get,
    contentAsns: content.get,
    privateRelay: relay.get,
    torExits: tor.get,
    warm() {
      const refreshAll = () => void Promise.all(all.map((list) => list.refresh()));
      refreshAll();
      const timer = setInterval(refreshAll, LIST_REFRESH_EVERY_MS);
      timer.unref();
      return () => clearInterval(timer);
    },
  };
}

// Every fetcher answers an empty set on failure, never throws: an empty list scores every address
// clean, which is the safe direction, since a wrongly denied person is the worse error.

async function fetchEyeballAsns(): Promise<Set<string>> {
  const set = new Set<string>();
  try {
    // An 8 MB body that routinely takes 15-30 seconds: only ever downloaded in the background.
    const response = await fetch(APNIC_POP_URL, { signal: AbortSignal.timeout(120_000) });
    if (!response.ok) return set;
    // The feed carries a few bytes that are not valid UTF-8 in operator names, so it is decoded
    // leniently: a replacement character in a name is irrelevant here.
    const text = new TextDecoder('utf-8', { fatal: false }).decode(await response.arrayBuffer());
    const body = JSON.parse(text) as { Data?: Array<{ AS?: number; Users?: number }> };
    for (const row of body.Data ?? []) {
      if (row.AS && (row.Users ?? 0) > EYEBALL_USER_FLOOR) set.add(String(row.AS));
    }
  } catch {
    // empty set, see above
  }
  return set;
}

async function fetchHostingAsns(): Promise<Set<string>> {
  const set = new Set<string>();
  try {
    const response = await fetch(ASN_LIST_URL, { signal: AbortSignal.timeout(10_000) });
    if (!response.ok) return set;
    for (const line of (await response.text()).split('\n')) {
      const asn = line.split(',')[0]?.trim();
      // Only all-digit fields are AS numbers: skips the header and blank lines.
      if (asn && /^\d+$/.test(asn)) set.add(asn);
    }
  } catch {
    // empty set, see above
  }
  return set;
}

/**
 * Networks register in PeeringDB to arrange peering with other engineers, so they answer honestly.
 * "Content" is what a server-rental business answers; no consumer ISP does (an ISP is NSP or
 * absent). The whole table is fetched at once (about 35k networks, 2.5 MB): the anonymous quota is
 * per client IP, so per-address lookups would hit 429 under load, which is exactly when a farm runs.
 */
async function fetchContentAsns(contact: string): Promise<Set<string>> {
  const set = new Set<string>();
  try {
    const response = await fetch(PEERINGDB_URL, {
      signal: AbortSignal.timeout(30_000),
      headers: { 'user-agent': contact },
    });
    if (!response.ok) return set;
    const body = (await response.json()) as { data?: Array<{ asn?: number; info_type?: string }> };
    for (const net of body.data ?? []) {
      if (net.asn && /^content$/i.test((net.info_type ?? '').trim())) set.add(String(net.asn));
    }
  } catch {
    // empty set, see above
  }
  return set;
}

/** One block per line, `172.224.226.0/27,US,US-CA,Los Angeles,`; about 285k blocks, 12 MB. */
async function fetchPrivateRelay(): Promise<RangeSet> {
  try {
    const response = await fetch(PRIVATE_RELAY_URL, { signal: AbortSignal.timeout(120_000) });
    if (!response.ok) return rangeSet([]);
    return rangeSet((await response.text()).split('\n').map((line) => line.split(',')[0] ?? ''));
  } catch {
    return rangeSet([]);
  }
}

async function fetchTorExits(): Promise<Set<string>> {
  const set = new Set<string>();
  try {
    const response = await fetch(TOR_EXITS_URL, { signal: AbortSignal.timeout(30_000) });
    if (!response.ok) return set;
    for (const line of (await response.text()).split('\n')) {
      const ip = normalizeIp(line);
      if (ip) set.add(ip);
    }
  } catch {
    // empty set, see above
  }
  return set;
}
