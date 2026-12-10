import { isIPv4, isIPv6 } from 'node:net';

/**
 * The address written one way only: IPv4 as-is, an IPv4-mapped IPv6 address (`::ffff:1.2.3.4`,
 * what a dual-stack Node socket reports for a v4 peer) as the IPv4 address it carries, and any
 * other IPv6 address lowercased. Null for anything that is not an IP address.
 */
export function normalizeIp(ip: string): string | null {
  const trimmed = ip.trim();
  if (isIPv4(trimmed)) return trimmed;
  if (!isIPv6(trimmed)) return null;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed);
  if (mapped?.[1] && isIPv4(mapped[1])) return mapped[1];
  return trimmed.toLowerCase();
}

/** An IPv6 address as its eight groups, each four hex digits, or null when it does not parse. */
export function expandIpv6(ip: string): string[] | null {
  if (!isIPv6(ip)) return null;
  let text = ip.toLowerCase();
  // A dotted IPv4 tail (`::ffff:1.2.3.4`, `64:ff9b::1.2.3.4`) is two groups written in decimal.
  const tail = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  if (tail) {
    const [a, b, c, d] = tail.slice(1).map(Number) as [number, number, number, number];
    const hex = (hi: number, lo: number) => ((hi << 8) | lo).toString(16);
    text = `${text.slice(0, tail.index)}${hex(a, b)}:${hex(c, d)}`;
  }
  const [head = '', rest] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = rest ? rest.split(':') : [];
  const fill = rest === undefined ? [] : Array<string>(8 - left.length - right.length).fill('0');
  const groups = [...left, ...fill, ...right];
  return groups.length === 8 ? groups.map((group) => group.padStart(4, '0')) : null;
}

/**
 * The block an address belongs to: the /24 for IPv4, the /48 for IPv6.
 *
 * Those are the sizes providers hand out. One address is too narrow (a farm gets a block and uses
 * neighbours), and a /16 sweeps in whole ISPs and punishes everyone behind a regional carrier.
 * Equal blocks give equal keys however the address was written (`2001:db8::1` and
 * `2001:0db8:0:0::7` share `2001:db8:0::/48`). Null for anything that is not an IP address.
 */
export function subnetKey(ip: string): string | null {
  const address = normalizeIp(ip);
  if (!address) return null;
  if (isIPv4(address)) return `${address.split('.').slice(0, 3).join('.')}.0/24`;
  const groups = expandIpv6(address);
  if (!groups) return null;
  const short = groups.slice(0, 3).map((group) => group.replace(/^0+(?=.)/, ''));
  return `${short.join(':')}::/48`;
}

/**
 * The name Team Cymru's DNS whois answers the origin AS on: octets reversed under
 * `origin.asn.cymru.com` for IPv4, all 32 nibbles reversed under `origin6.asn.cymru.com` for IPv6.
 */
export function cymruOriginName(ip: string): string | null {
  const address = normalizeIp(ip);
  if (!address) return null;
  if (isIPv4(address)) return `${address.split('.').reverse().join('.')}.origin.asn.cymru.com`;
  const groups = expandIpv6(address);
  if (!groups) return null;
  return `${[...groups.join('')].reverse().join('.')}.origin6.asn.cymru.com`;
}
