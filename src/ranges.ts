import { isIPv4 } from 'node:net';
import { expandIpv6, normalizeIp } from './address.js';

/** A set of CIDR blocks, searched in log time: sorted, merged start/end pairs per family. */
export interface RangeSet {
  has(ip: string): boolean;
  readonly size: number;
}

function toNumber(ip: string): bigint | null {
  if (isIPv4(ip)) return ip.split('.').reduce((n, octet) => (n << 8n) | BigInt(octet), 0n);
  const groups = expandIpv6(ip);
  return groups ? BigInt(`0x${groups.join('')}`) : null;
}

function merged(pairs: [bigint, bigint][]): { starts: bigint[]; ends: bigint[] } {
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const starts: bigint[] = [];
  const ends: bigint[] = [];
  for (const [start, end] of pairs) {
    const last = ends.length - 1;
    if (last >= 0 && start <= ends[last]! + 1n) {
      if (end > ends[last]!) ends[last] = end;
    } else {
      starts.push(start);
      ends.push(end);
    }
  }
  return { starts, ends };
}

function inRanges({ starts, ends }: { starts: bigint[]; ends: bigint[] }, n: bigint): boolean {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid]! > n) hi = mid - 1;
    else if (ends[mid]! < n) lo = mid + 1;
    else return true;
  }
  return false;
}

/** Blocks written `1.2.3.0/24` or `2a02:26f7::/48`; a bare address is its own block. Bad lines are skipped. */
export function rangeSet(cidrs: Iterable<string>): RangeSet {
  const v4: [bigint, bigint][] = [];
  const v6: [bigint, bigint][] = [];
  for (const cidr of cidrs) {
    const [address = '', prefixText] = cidr.trim().split('/');
    const ip = normalizeIp(address);
    if (!ip) continue;
    const bits = isIPv4(ip) ? 32 : 128;
    const prefix = prefixText === undefined ? bits : Number(prefixText);
    const start = toNumber(ip);
    if (start === null || !Number.isInteger(prefix) || prefix < 0 || prefix > bits) continue;
    const host = (1n << BigInt(bits - prefix)) - 1n;
    const base = start & ~host;
    (bits === 32 ? v4 : v6).push([base, base | host]);
  }
  const four = merged(v4);
  const six = merged(v6);
  return {
    size: four.starts.length + six.starts.length,
    has(ip) {
      const address = normalizeIp(ip);
      const n = address ? toNumber(address) : null;
      if (n === null || address === null) return false;
      return inRanges(isIPv4(address) ? four : six, n);
    },
  };
}
