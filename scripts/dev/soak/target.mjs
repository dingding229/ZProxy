// Internal soak test target server (zero external traffic):
// - HTTP :8080 (/small 4KiB, /stream 32KiB/s for 30s, /healthz)
// - UDP DNS :5353 (responds to any A query with 10.99.0.1)
// - SOCKS5 :1088 (no-auth TCP CONNECT, relays any target to 127.0.0.1:8080 for E2 routing soak)
import http from 'node:http';
import dgram from 'node:dgram';
import net from 'node:net';

const SMALL_BODY = Buffer.alloc(4096, 0x7a); // 4 KiB 'z'
const STREAM_CHUNK = Buffer.alloc(8192, 0x73); // 8 KiB 's'

// 1. HTTP Server :8080
const httpSrv = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (req.url && req.url.startsWith('/stream')) {
    const maxChunks = 120; // 30s @ 4 chunks/s (32 KiB/s)
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(maxChunks * STREAM_CHUNK.length),
      'Cache-Control': 'no-store',
    });
    let sent = 0;
    const timer = setInterval(() => {
      if (res.writableEnded || res.destroyed) {
        clearInterval(timer);
        return;
      }
      if (sent >= maxChunks) {
        clearInterval(timer);
        res.end();
        return;
      }
      sent++;
      res.write(STREAM_CHUNK);
    }, 250);
    req.on('close', () => clearInterval(timer));
    return;
  }
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(SMALL_BODY.length),
  });
  res.end(SMALL_BODY);
});
httpSrv.keepAliveTimeout = 5000;
httpSrv.listen(8080, '0.0.0.0', () => console.log('soak-target http :8080 ready'));

// 2. UDP DNS Server :5353
const dnsSrv = dgram.createSocket('udp4');
dnsSrv.on('message', (msg, rinfo) => {
  if (msg.length < 12) return;
  // Find end of QNAME
  let idx = 12;
  while (idx < msg.length && msg[idx] !== 0) {
    idx += msg[idx] + 1;
  }
  idx += 5; // null byte + QTYPE(2) + QCLASS(2)
  if (idx > msg.length) return;

  const question = msg.subarray(12, idx);
  const header = Buffer.alloc(12);
  msg.copy(header, 0, 0, 2); // Transaction ID
  header.writeUInt16BE(0x8180, 2); // Standard query response, no error
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(1, 6); // ANCOUNT
  header.writeUInt16BE(0, 8); // NSCOUNT
  header.writeUInt16BE(0, 10); // ARCOUNT

  // Answer: pointer to offset 12 (0xc00c), TYPE A(1), CLASS IN(1), TTL 60, RDLENGTH 4, 10.99.0.1
  const answer = Buffer.from([
    0xc0, 0x0c,
    0x00, 0x01,
    0x00, 0x01,
    0x00, 0x00, 0x00, 0x3c,
    0x00, 0x04,
    10, 99, 0, 1,
  ]);
  const resp = Buffer.concat([header, question, answer]);
  dnsSrv.send(resp, rinfo.port, rinfo.address);
});
dnsSrv.bind(5353, '0.0.0.0', () => console.log('soak-target dns :5353 ready'));

// 3. Minimal SOCKS5 TCP Server :1088 (no-auth, relays to local HTTP :8080)
const socksSrv = net.createServer((client) => {
  client.setTimeout(15000);
  client.on('timeout', () => client.destroy());
  client.on('error', () => client.destroy());

  let state = 0;
  let buf = Buffer.alloc(0);

  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (state === 0) {
      if (buf.length < 2) return;
      const nmethods = buf[1];
      if (buf.length < 2 + nmethods) return;
      buf = buf.subarray(2 + nmethods);
      client.write(Buffer.from([0x05, 0x00])); // no-auth
      state = 1;
    }
    if (state === 1) {
      if (buf.length < 4) return;
      const atyp = buf[3];
      let need = 4;
      if (atyp === 1) need += 4 + 2;
      else if (atyp === 3) {
        if (buf.length < 5) return;
        need += 1 + buf[4] + 2;
      } else if (atyp === 4) need += 16 + 2;
      else {
        client.destroy();
        return;
      }
      if (buf.length < need) return;
      const rest = buf.subarray(need);
      client.removeListener('data', onData);
      state = 2;

      const up = net.connect(8080, '127.0.0.1', () => {
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90]));
        if (rest.length > 0) up.write(rest);
        client.pipe(up);
        up.pipe(client);
      });
      up.on('error', () => client.destroy());
      client.on('close', () => up.destroy());
    }
  };
  client.on('data', onData);
});
socksSrv.listen(1088, '0.0.0.0', () => console.log('soak-target socks5 :1088 ready'));
