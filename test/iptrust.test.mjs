import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createIpTrust, memoryHistory, normalizeIp, subnetKey } from '../src/index.ts';
import { rangeSet } from '../src/ranges.ts';

const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36';
const HOME = { number: '7922', name: 'COMCAST-7922, US', country: 'US' };
const CLOUD = { number: '16509', name: 'AMAZON-02, US', country: 'US' };

/** No network: every lookup answers from the arguments. */
function offline({
  asn = HOME,
  ptr = null,
  rdap = false,
  hosting = [],
  eyeball = [],
  content = [],
  relay = false,
  tor = false,
} = {}) {
  return {
    asn: async () => asn,
    ptr: async () => ptr,
    rdapHost: async () => rdap,
    hostingAsns: async () => new Set(hosting),
    eyeballAsns: async () => new Set(eyeball),
    contentAsns: async () => new Set(content),
    privateRelay: async () => relay,
    torExit: async () => tor,
  };
}

const visit = (extra = {}) => ({
  ip: '73.12.34.56',
  userAgent: BROWSER,
  acceptLanguage: 'en-US',
  timezone: 'America/Chicago',
  ...extra,
});

test('a home browser scores nothing', async () => {
  const verdict = await createIpTrust({ lookups: offline() }).score(visit());
  assert.equal(verdict.score, 0);
  assert.equal(verdict.risky, false);
  assert.deepEqual(verdict.signals, []);
});

test('a listed hosting network is risky on its own', async () => {
  const trust = createIpTrust({ lookups: offline({ asn: CLOUD, hosting: ['16509'] }) });
  const verdict = await trust.score(visit());
  assert.equal(verdict.risky, true);
  assert.match(verdict.signals[0], /hosting network \(AS16509/);
});

test('a carrier with measured users beats the hosting list', async () => {
  const carrier = { number: '29465', name: 'VCG-AS, NG', country: 'NG' };
  const trust = createIpTrust({
    lookups: offline({ asn: carrier, hosting: ['29465'], eyeball: ['29465'] }),
  });
  assert.equal((await trust.score(visit({ timezone: 'Africa/Lagos' }))).score, 0);
});

test('a hosting word in the AS name counts without a list', async () => {
  const gcp = { number: '396982', name: 'GOOGLE-CLOUD-PLATFORM, US', country: 'US' };
  assert.equal(
    (await createIpTrust({ lookups: offline({ asn: gcp }) }).score(visit())).risky,
    true,
  );
});

test('the registry check reads the block even under a carrier', async () => {
  const trust = createIpTrust({ lookups: offline({ eyeball: ['7922'], rdap: true }) });
  assert.match((await trust.score(visit())).signals.join(), /registry names this block/);
});

test('a single weak sign stays under the threshold', async () => {
  const trust = createIpTrust({ lookups: offline({ ptr: 'vps-12.example.net' }) });
  const verdict = await trust.score(visit());
  assert.equal(verdict.score, 3);
  assert.equal(verdict.risky, false);
});

test('a script without browser headers is risky', async () => {
  const trust = createIpTrust({ lookups: offline() });
  const verdict = await trust.score({ ip: '73.12.34.56', userAgent: 'python-requests/2.32' });
  assert.equal(verdict.score, 5);
  assert.equal(verdict.risky, true);
});

test('timezone on another continent and a throwaway inbox add up', async () => {
  const trust = createIpTrust({ lookups: offline(), disposableDomains: ['burner.test'] });
  const verdict = await trust.score(visit({ timezone: 'Asia/Jakarta', email: 'x@Burner.test' }));
  assert.equal(verdict.score, 6);
  assert.equal(verdict.risky, true);
});

test('the threshold is the caller’s', async () => {
  const trust = createIpTrust({ lookups: offline({ ptr: 'vps-12.example.net' }), threshold: 3 });
  assert.equal(trust.threshold, 3);
  assert.equal((await trust.score(visit())).risky, true);
});

test('a farm spread over one block is caught by the memory history', async () => {
  let clock = 0;
  const history = memoryHistory(() => clock);
  const trust = createIpTrust({ lookups: offline(), history });
  for (let i = 1; i <= 5; i++) history.record(`73.12.34.${i}`);
  const verdict = await trust.score(visit({ ip: '73.12.34.99' }));
  assert.equal(verdict.risky, true);
  assert.match(verdict.signals.join(), /5 events from 73\.12\.34\.0\/24/);
  clock += 25 * 60 * 60 * 1000;
  assert.equal((await trust.score(visit({ ip: '73.12.34.99' }))).score, 0);
});

test('a repeat address counts less than a spread block', async () => {
  const history = memoryHistory();
  const trust = createIpTrust({ lookups: offline(), history });
  history.record('73.12.34.56');
  const verdict = await trust.score(visit());
  assert.deepEqual(verdict.signals, ['1 prior event from this IP in 24h (+2)']);
  assert.equal(verdict.score, 2);
});

test('IPv6 addresses normalise and share a /48 however they are written', () => {
  assert.equal(normalizeIp('::FFFF:1.2.3.4'), '1.2.3.4');
  assert.equal(normalizeIp('not an ip'), null);
  assert.equal(subnetKey('2001:db8::1'), '2001:db8:0::/48');
  assert.equal(subnetKey('2001:0DB8:0:0::7'), '2001:db8:0::/48');
  assert.equal(subnetKey('1.2.3.4'), '1.2.3.0/24');
});

test('a Private Relay exit is not read as its CDN or its crowd', async () => {
  const cloudflare = { number: '13335', name: 'CLOUDFLARENET, US', country: 'US' };
  const history = memoryHistory();
  for (let i = 0; i < 6; i++) history.record('104.28.1.1');
  const lookups = offline({
    asn: cloudflare,
    content: ['13335'],
    ptr: 'cloud.example',
    relay: true,
  });
  const verdict = await createIpTrust({ lookups, history }).score(visit({ ip: '104.28.1.1' }));
  assert.equal(verdict.score, 0);
  assert.deepEqual(verdict.signals, ['iCloud Private Relay exit (+0)']);
  assert.equal(verdict.asn?.number, '13335');
});

test('a relay exit still answers for its headers', async () => {
  const trust = createIpTrust({ lookups: offline({ relay: true }) });
  assert.equal((await trust.score({ ip: '104.28.1.1' })).risky, true);
});

test('a Tor exit is risky on its own, even on a home network', async () => {
  const verdict = await createIpTrust({ lookups: offline({ tor: true }) }).score(visit());
  assert.equal(verdict.risky, true);
  assert.deepEqual(verdict.signals, ['Tor exit (+5)']);
});

test('range sets match inside blocks only, in both families', () => {
  const set = rangeSet([
    '172.224.226.0/27',
    '172.224.226.32/27',
    '2a02:26f7:d148:8a86::/64',
    '9.9.9.9',
    'junk',
    '10.0.0.0/33',
  ]);
  assert.equal(set.size, 3);
  assert.equal(set.has('172.224.226.0'), true);
  assert.equal(set.has('172.224.226.63'), true);
  assert.equal(set.has('172.224.226.64'), false);
  assert.equal(set.has('::ffff:172.224.226.5'), true);
  assert.equal(set.has('2a02:26f7:d148:8a86:ffff:ffff:ffff:ffff'), true);
  assert.equal(set.has('2a02:26f7:d148:8a87::'), false);
  assert.equal(set.has('9.9.9.9'), true);
  assert.equal(set.has('9.9.9.10'), false);
  assert.equal(set.has('not an ip'), false);
});

test('a known home ISP is never scored as hosting', async () => {
  const wnet = { number: '52465', name: 'AS52465 - WNet Internet y Hosting, AR', country: 'AR' };
  const trust = createIpTrust({
    lookups: offline({ asn: wnet, hosting: ['52465'], rdap: true, ptr: 'host.hosting.example' }),
  });
  const verdict = await trust.score(visit({ timezone: 'America/Argentina/Buenos_Aires' }));
  assert.equal(verdict.score, 0);
  assert.equal(verdict.signals[0], 'home ISP (AS52465 - WNet Internet y Hosting, AR) (+0)');
});

test('homeAsns adds a caller-known home ISP', async () => {
  const isp = { number: '64500', name: 'SMALL-HOSTING-AND-FIBER', country: 'US' };
  const lookups = offline({ asn: isp });
  assert.equal((await createIpTrust({ lookups }).score(visit())).risky, true);
  assert.equal((await createIpTrust({ lookups, homeAsns: ['64500'] }).score(visit())).score, 0);
});

test('headers: false scores a headerless login on its network alone', async () => {
  const login = { ip: '73.12.34.56' };
  assert.equal((await createIpTrust({ lookups: offline() }).score(login)).score, 5);
  const game = createIpTrust({ lookups: offline(), headers: false });
  assert.equal((await game.score(login)).score, 0);
  const vps = createIpTrust({
    lookups: offline({ asn: CLOUD, hosting: ['16509'] }),
    headers: false,
  });
  assert.equal((await vps.score(login)).risky, true);
});

test('a network name that starts with its number is not repeated', async () => {
  const named = { number: '64501', name: 'AS64501 - Example Hosting, US', country: 'US' };
  const verdict = await createIpTrust({ lookups: offline({ asn: named }) }).score(visit());
  assert.match(verdict.signals[0], /^hosting network \(AS64501 - Example Hosting, US\)/);
});
