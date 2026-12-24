// Run with: node --test infra/iac-egress-proxy/
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect, createServer } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { createEgressProxy, isPublicAddress, parseAllowedHosts } from './proxy.mjs';

const listen = async (server) => {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
};

describe('egress proxy over real sockets', () => {
  const dialled = [];
  const logs = [];
  const answers = {
    'api.example.com': ['93.184.216.34'],
    'internal.example.com': ['10.0.0.5'],
    'mixed.example.com': ['93.184.216.34', '169.254.169.254'],
    'down.example.com': ['93.184.216.35'],
  };
  let echo;
  let echoPort;
  let proxy;
  let proxyPort;

  before(async () => {
    echo = createServer((s) => s.on('data', (d) => s.write(`echo:${d}`)).on('error', () => {}));
    echoPort = await listen(echo);
    proxy = createEgressProxy({
      allowedHosts: parseAllowedHosts(`${Object.keys(answers).join(',')},missing.example.com`),
      resolve: async (host) => {
        if (!answers[host]) throw new Error('ENOTFOUND');
        return answers[host];
      },
      // Stands in for the public internet: the public test address leads to the local echo server.
      dial: (address) => {
        dialled.push(address);
        return connect(address === '93.184.216.34' ? echoPort : 1, '127.0.0.1');
      },
      log: (entry) => logs.push(entry),
    });
    proxyPort = await listen(proxy);
  });
  after(() => {
    proxy.close();
    echo.close();
  });

  async function send(request, then) {
    const socket = connect(proxyPort, '127.0.0.1');
    socket.setEncoding('utf8');
    let text = '';
    socket.on('data', (d) => (text += d));
    socket.write(request);
    if (then) {
      while (!text.includes('\r\n\r\n')) await once(socket, 'data');
      socket.write(then);
      while (!text.includes('echo:')) await once(socket, 'data');
      socket.end();
    } else await once(socket, 'close');
    return text;
  }
  const tunnel = (target, then) => send(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`, then);

  it('tunnels to an allowed host', async () => {
    const text = await tunnel('API.example.com:443', 'hello');
    assert.match(text, /^HTTP\/1\.1 200 /);
    assert.match(text, /echo:hello$/);
    assert.deepEqual(dialled, ['93.184.216.34']);
  });

  it('refuses everything else without opening a connection', async () => {
    dialled.length = 0;
    for (const target of [
      'evil.example.org:443',
      'sub.api.example.com:443',
      'api.example.com.evil.org:443',
      'api.example.com:80',
      'api.example.com:22',
      '93.184.216.34:443',
      '169.254.169.254:443',
      '[::1]:443',
      'internal.example.com:443',
      'mixed.example.com:443',
    ]) {
      assert.match(await tunnel(target), /^HTTP\/1\.1 403 /, target);
    }
    assert.match(await tunnel('missing.example.com:443'), /^HTTP\/1\.1 502 /);
    assert.match(
      await send('GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n'),
      /^HTTP\/1\.1 405 /,
    );
    assert.deepEqual(dialled, []);
  });

  it('reports an unreachable host and never logs names outside the list', async () => {
    assert.match(await tunnel('down.example.com:443'), /^HTTP\/1\.1 502 /);
    await tunnel('smuggled-data.evil.org:443');
    assert.ok(logs.some((l) => l.reason === 'upstream'));
    assert.ok(!JSON.stringify(logs).includes('smuggled'));
  });
});

it('treats only globally routable addresses as public', () => {
  for (const a of ['93.184.216.34', '1.1.1.1', '2606:4700::1111']) assert.equal(isPublicAddress(a), true, a);
  for (const a of [
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.17.0.1', '192.168.1.1',
    '224.0.0.1', '255.255.255.255', '::', '::1', '::ffff:10.0.0.1', '::ffff:1.1.1.1', '64:ff9b::a00:1',
    'fe80::1', 'fd00:ec2::254', '2002:a00:1::', '2001:db8::1', 'example.com', '',
  ]) assert.equal(isPublicAddress(a), false, a);
});

it('requires a list of exact host names', () => {
  assert.deepEqual([...parseAllowedHosts(' Api.Example.com ,b.example.com')], ['api.example.com', 'b.example.com']);
  for (const bad of [undefined, '', '*.example.com', 'localhost', '10.0.0.1', 'https://a.example.com', 'a..b.com']) {
    assert.throws(() => parseAllowedHosts(bad), undefined, String(bad));
  }
});
