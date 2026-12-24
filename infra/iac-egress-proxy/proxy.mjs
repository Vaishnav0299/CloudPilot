// Egress proxy for the IaC plan runner. It is the only way out of the runner's internal Docker
// network: HTTPS tunnels (CONNECT) to an exact list of hosts on port 443, and nothing else.
import { lookup } from 'node:dns/promises';
import { createServer } from 'node:http';
import { BlockList, connect, isIP } from 'node:net';
import { pathToFileURL } from 'node:url';

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const notPublic = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) notPublic.addSubnet(net, bits, 'ipv4');
// Ranges inside 2000::/3 that are reserved or can embed an IPv4 address.
for (const [net, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]) {
  notPublic.addSubnet(net, bits, 'ipv6');
}
const globalIpv6 = new BlockList();
globalIpv6.addSubnet('2000::', 3, 'ipv6');

export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) return !notPublic.check(address, 'ipv4');
  if (family === 6) return globalIpv6.check(address, 'ipv6') && !notPublic.check(address, 'ipv6');
  return false;
}

export function parseAllowedHosts(raw) {
  const hosts = (raw ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (hosts.length === 0) throw new Error('EGRESS_ALLOWED_HOSTS must list at least one host');
  for (const host of hosts) if (!HOST.test(host)) throw new Error(`Invalid egress host: ${host}`);
  return new Set(hosts);
}

/** `resolve` and `dial` can be replaced in tests. */
export function createEgressProxy({
  allowedHosts,
  resolve = async (host) => (await lookup(host, { all: true })).map((a) => a.address),
  dial = (address) => connect({ host: address, port: 443 }),
  log = (entry) => console.log(JSON.stringify(entry)),
  connectTimeoutMs = 10_000,
  idleTimeoutMs = 60_000,
}) {
  const server = createServer((req, res) => {
    // Plain HTTP proxying would expose credentials, so only tunnels are supported.
    log({ decision: 'denied', reason: 'method' });
    res.writeHead(405, { Connection: 'close' }).end();
  });
  server.maxConnections = 256;
  server.headersTimeout = 10_000;

  server.on('connect', async (req, client, head) => {
    client.on('error', () => client.destroy());
    const deny = (status, reason, host) => {
      log({ decision: 'denied', reason, ...(host ? { host } : {}) });
      client.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
    };
    const target = /^([^:]+):(\d{1,5})$/.exec(req.url ?? '');
    const host = target?.[1].toLowerCase();
    // Only names from the list are ever logged; anything else could carry smuggled data.
    if (!host || !allowedHosts.has(host)) return deny('403 Forbidden', 'host');
    if (target[2] !== '443') return deny('403 Forbidden', 'port', host);

    let addresses;
    try {
      addresses = await resolve(host);
    } catch {
      return deny('502 Bad Gateway', 'dns', host);
    }
    // One private address refuses them all, and the checked address is the one dialled, so a changed
    // DNS answer cannot redirect the tunnel into the internal network.
    if (addresses.length === 0 || !addresses.every(isPublicAddress)) {
      return deny('403 Forbidden', 'address', host);
    }
    if (client.destroyed) return;

    const upstream = dial(addresses[0]);
    client.on('close', () => upstream.destroy());
    upstream.setTimeout(connectTimeoutMs, () => upstream.destroy(new Error('timeout')));
    let connected = false;
    upstream.on('error', () => {
      if (connected) client.destroy();
      else deny('502 Bad Gateway', 'upstream', host);
    });
    upstream.on('close', () => client.end());
    upstream.once('connect', () => {
      connected = true;
      upstream.setTimeout(idleTimeoutMs);
      log({ decision: 'allowed', host });
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstream.write(head);
      client.pipe(upstream).pipe(client);
    });
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const allowedHosts = parseAllowedHosts(process.env.EGRESS_ALLOWED_HOSTS);
  const port = Number(process.env.EGRESS_PORT ?? 3128);
  const server = createEgressProxy({ allowedHosts });
  server.listen(port, process.env.EGRESS_BIND ?? '0.0.0.0', () => {
    console.log(JSON.stringify({ listening: port, allowedHosts: [...allowedHosts] }));
  });
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => process.exit(0));
}
