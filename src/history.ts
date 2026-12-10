import { normalizeIp, subnetKey } from './address.js';
import type { EventHistory } from './score.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

export interface MemoryHistory extends EventHistory {
  /** Count one event from this address, after scoring it. */
  record(ip: string): void;
}

/**
 * An `EventHistory` kept in this process's memory, for one server without a database. Counts are
 * lost on restart and not shared between processes; anything larger should count in its own store.
 */
export function memoryHistory(now: () => number = Date.now): MemoryHistory {
  const events: { at: number; ip: string; subnet: string | null }[] = [];
  const since = (ms: number) => {
    const cutoff = now() - ms;
    while (events.length && events[0]!.at < now() - DAY_MS) events.shift();
    return events.filter((event) => event.at >= cutoff);
  };
  return {
    record(ip) {
      const address = normalizeIp(ip) ?? ip;
      events.push({ at: now(), ip: address, subnet: subnetKey(address) });
    },
    async fromIp(ip) {
      const address = normalizeIp(ip) ?? ip;
      return since(DAY_MS).filter((event) => event.ip === address).length;
    },
    async fromSubnet(subnet) {
      return since(DAY_MS).filter((event) => event.subnet === subnet).length;
    },
    async lastHour() {
      return since(HOUR_MS).length;
    },
  };
}
