// Continuous internal soak load generator for ZProxy S2.
// Drives short TCP, long streaming TCP, UDP DNS, TCP forward, and E2 routing traffic
// across all configured channels and exposes /metrics on :9100.
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';

const cfgPath = process.argv[2] || '/cfg/load.json';
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));

const stats = {
  total_ok: 0,
  total_err: 0,
  interval_ok: 0,
  interval_err: 0,
  by_channel: {},
};

function ensureChan(name) {
  if (!stats.by_channel[name]) {
    stats.by_channel[name] = { ok: 0, err: 0, i_ok: 0, i_err: 0, last_err: '' };
  }
  return stats.by_channel[name];
}

function recordOk(name) {
  stats.total_ok++;
  stats.interval_ok++;
  const c = ensureChan(name);
  c.ok++;
  c.i_ok++;
}

function recordErr(name, err) {
  stats.total_err++;
  stats.interval_err++;
  const c = ensureChan(name);
  c.err++;
  c.i_err++;
  c.last_err = String(err && err.message ? err.message : err);
}

// Perform a SOCKS5 TCP CONNECT and return connected net.Socket
function socks5Connect(proxyHost, proxyPort, user, pass, dstHost, dstPort, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, proxyHost);
    let done = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.removeListener('data', onData);
      if (err) {
        sock.destroy();
        reject(err);
      } else {
        resolve(sock);
      }
    };
    const timer = setTimeout(() => finish(new Error('socks5 connect timeout')), timeoutMs);
    sock.on('error', (e) => finish(e));
    sock.on('close', () => finish(new Error('socks5 closed early')));

    let stage = 0;
    let buf = Buffer.alloc(0);

    sock.on('connect', () => {
      if (user) {
        sock.write(Buffer.from([0x05, 0x01, 0x02])); // user/pass auth
      } else {
        sock.write(Buffer.from([0x05, 0x01, 0x00])); // no-auth
      }
    });

    const sendConnect = () => {
      const hBuf = Buffer.from(dstHost, 'utf8');
      const req = Buffer.alloc(4 + 1 + hBuf.length + 2);
      req[0] = 0x05;
      req[1] = 0x01; // CONNECT
      req[2] = 0x00;
      req[3] = 0x03; // DOMAIN
      req[4] = hBuf.length;
      hBuf.copy(req, 5);
      req.writeUInt16BE(dstPort, 5 + hBuf.length);
      sock.write(req);
      stage = 2;
    };

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        const ver = buf[0], method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05 || (user && method !== 0x02) || (!user && method !== 0x00)) {
          return finish(new Error(`socks5 auth method rejected: ${method}`));
        }
        if (user) {
          const uBuf = Buffer.from(user, 'utf8');
          const pBuf = Buffer.from(pass || '', 'utf8');
          const auth = Buffer.alloc(3 + uBuf.length + pBuf.length);
          auth[0] = 0x01;
          auth[1] = uBuf.length;
          uBuf.copy(auth, 2);
          auth[2 + uBuf.length] = pBuf.length;
          pBuf.copy(auth, 3 + uBuf.length);
          sock.write(auth);
          stage = 1;
        } else {
          sendConnect();
        }
      }
      if (stage === 1) {
        if (buf.length < 2) return;
        const st = buf[1];
        buf = buf.subarray(2);
        if (st !== 0x00) return finish(new Error(`socks5 auth failed: ${st}`));
        sendConnect();
      }
      if (stage === 2) {
        if (buf.length < 4) return;
        const rep = buf[1], atyp = buf[3];
        let need = 4;
        if (atyp === 1) need += 6;
        else if (atyp === 3) {
          if (buf.length < 5) return;
          need += 1 + buf[4] + 2;
        } else if (atyp === 4) need += 18;
        else return finish(new Error(`socks5 bad atyp ${atyp}`));
        if (buf.length < need) return;
        if (rep !== 0x00) return finish(new Error(`socks5 connect rep=${rep}`));
        finish(null);
      }
    };
    sock.on('data', onData);
  });
}

// Single HTTP GET over an established TCP socket
function httpGetOverSocket(sock, hostHeader, path, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    let totalBytes = 0;
    let statusOk = false;
    let headerEnd = -1;
    let contentLength = -1;
    let headBuf = Buffer.alloc(0);
    let done = false;

    const finish = (err, bytes) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      if (err) reject(err);
      else resolve(bytes);
    };

    const timer = setTimeout(() => finish(new Error(`http read timeout bytes=${totalBytes} cl=${contentLength}`)), timeoutMs);

    sock.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (headerEnd === -1) {
        headBuf = Buffer.concat([headBuf, chunk]);
        const idx = headBuf.indexOf('\r\n\r\n');
        if (idx !== -1) {
          headerEnd = idx + 4;
          const headerText = headBuf.subarray(0, idx).toString('latin1');
          statusOk = headerText.startsWith('HTTP/1.1 200') || headerText.startsWith('HTTP/1.0 200');
          const m = headerText.match(/content-length:\s*(\d+)/i);
          if (m) contentLength = parseInt(m[1], 10);
          headBuf = Buffer.alloc(0);
        }
      }
      if (headerEnd !== -1 && contentLength >= 0 && totalBytes >= headerEnd + contentLength) {
        if (statusOk) finish(null, totalBytes);
        else finish(new Error(`bad http status bytes=${totalBytes}`));
      }
    });
    sock.on('error', (e) => finish(e));
    sock.on('end', () => {
      if (statusOk && totalBytes > 100) finish(null, totalBytes);
      else finish(new Error(`bad http resp statusOk=${statusOk} bytes=${totalBytes}`));
    });
    sock.write(`GET ${path} HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: close\r\n\r\n`);
  });
}

async function doShortReq(ch) {
  let sock;
  if (ch.kind === 'direct') {
    sock = await new Promise((resolve, reject) => {
      const s = net.connect(ch.port, ch.host);
      const t = setTimeout(() => { s.destroy(); reject(new Error('direct connect timeout')); }, 5000);
      s.once('connect', () => { clearTimeout(t); resolve(s); });
      s.once('error', (e) => { clearTimeout(t); s.destroy(); reject(e); });
    });
  } else {
    sock = await socks5Connect(ch.host, ch.port, ch.user, ch.pass, ch.dst_host, ch.dst_port, 5000);
  }
  await httpGetOverSocket(sock, ch.dst_host, '/small', 5000);
}

async function doLongStream(ch) {
  let sock;
  if (ch.kind === 'direct') {
    sock = await new Promise((resolve, reject) => {
      const s = net.connect(ch.port, ch.host);
      const t = setTimeout(() => { s.destroy(); reject(new Error('direct stream connect timeout')); }, 5000);
      s.once('connect', () => { clearTimeout(t); resolve(s); });
      s.once('error', (e) => { clearTimeout(t); s.destroy(); reject(e); });
    });
  } else {
    sock = await socks5Connect(ch.host, ch.port, ch.user, ch.pass, ch.dst_host, ch.dst_port, 5000);
  }
  await httpGetOverSocket(sock, ch.dst_host, '/stream', 45000);
}

// Single UDP DNS query via SOCKS5 UDP ASSOCIATE to internal DNS server (dst_ip:5353)
function doUdpDns(ch) {
  return new Promise((resolve, reject) => {
    const tcp = net.connect(ch.port, ch.host);
    let udp = null;
    let done = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (udp) { try { udp.close(); } catch {} }
      tcp.destroy();
      if (err) reject(err);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error('udp dns timeout')), 5000);
    tcp.on('error', (e) => finish(e));
    tcp.on('close', () => finish(new Error('udp assoc tcp closed')));

    let stage = 0;
    let buf = Buffer.alloc(0);

    tcp.on('connect', () => {
      if (ch.user) tcp.write(Buffer.from([0x05, 0x01, 0x02]));
      else tcp.write(Buffer.from([0x05, 0x01, 0x00]));
    });

    const sendAssoc = () => {
      tcp.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      stage = 2;
    };

    tcp.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        const m = buf[1];
        buf = buf.subarray(2);
        if (ch.user) {
          if (m !== 0x02) return finish(new Error(`udp auth method ${m}`));
          const u = Buffer.from(ch.user), p = Buffer.from(ch.pass || '');
          const a = Buffer.alloc(3 + u.length + p.length);
          a[0] = 1; a[1] = u.length; u.copy(a, 2);
          a[2 + u.length] = p.length; p.copy(a, 3 + u.length);
          tcp.write(a);
          stage = 1;
        } else {
          if (m !== 0x00) return finish(new Error(`udp auth method ${m}`));
          sendAssoc();
        }
      }
      if (stage === 1) {
        if (buf.length < 2) return;
        const st = buf[1];
        buf = buf.subarray(2);
        if (st !== 0) return finish(new Error(`udp auth failed ${st}`));
        sendAssoc();
      }
      if (stage === 2) {
        if (buf.length < 10) return;
        if (buf[1] !== 0) return finish(new Error(`udp assoc rep=${buf[1]}`));
        const atyp = buf[3];
        let relayPort;
        if (atyp === 1) relayPort = buf.readUInt16BE(8);
        else if (atyp === 4) {
          if (buf.length < 22) return;
          relayPort = buf.readUInt16BE(20);
        } else return finish(new Error(`udp assoc atyp=${atyp}`));
        stage = 3;

        udp = dgram.createSocket('udp4');
        const txid = (Math.random() * 65535) | 0;
        const dnsQ = Buffer.from([
          (txid >> 8) & 0xff, txid & 0xff,
          0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          4, 115, 111, 97, 107, 8, 105, 110, 116, 101, 114, 110, 97, 108, 0,
          0x00, 0x01, 0x00, 0x01,
        ]);
        const ipParts = ch.dns_ip.split('.').map((x) => parseInt(x, 10));
        const hdr = Buffer.from([0, 0, 0, 1, ipParts[0], ipParts[1], ipParts[2], ipParts[3], (ch.dns_port >> 8) & 0xff, ch.dns_port & 0xff]);
        udp.on('error', (e) => finish(e));
        udp.on('message', (msg) => {
          const a = msg[3];
          const off = a === 1 ? 10 : (a === 4 ? 22 : 7 + msg[4]);
          const resp = msg.subarray(off);
          if (resp.length >= 12 && resp.readUInt16BE(0) === txid && (resp.readUInt16BE(2) & 0x8000) !== 0 && resp.readUInt16BE(6) >= 1) {
            finish(null);
          } else {
            finish(new Error('invalid dns response'));
          }
        });
        udp.send(Buffer.concat([hdr, dnsQ]), relayPort, ch.host);
      }
    });
  });
}

// Start workers for each channel
for (const ch of cfg.channels) {
  ensureChan(ch.name);

  // Short connection workers (target ~6 req/s per channel)
  const shortRps = ch.short_rps || 6;
  const intervalMs = Math.max(50, Math.floor(1000 / shortRps));
  let inFlight = 0;
  setInterval(() => {
    if (inFlight >= 16) return;
    inFlight++;
    doShortReq(ch)
      .then(() => recordOk(ch.name))
      .catch((e) => recordErr(ch.name, e))
      .finally(() => { inFlight--; });
  }, intervalMs);

  // Long streaming connections (2 per channel, reconnect on end/error)
  const longConns = ch.long_conns || 0;
  for (let i = 0; i < longConns; i++) {
    const loop = async () => {
      while (true) {
        try {
          await doLongStream(ch);
          recordOk(ch.name + ':long');
        } catch (e) {
          recordErr(ch.name + ':long', e);
          await new Promise((r) => setTimeout(r, 1000));
        }
      }
    };
    setTimeout(loop, i * 1000);
  }

  // UDP DNS workers (for socks5 & hysteria2)
  const udpRps = ch.udp_rps || 0;
  if (udpRps > 0) {
    const uMs = Math.max(100, Math.floor(1000 / udpRps));
    let uFlight = 0;
    setInterval(() => {
      if (uFlight >= 8) return;
      uFlight++;
      doUdpDns(ch)
        .then(() => recordOk(ch.name + ':udp'))
        .catch((e) => recordErr(ch.name + ':udp', e))
        .finally(() => { uFlight--; });
    }, uMs);
  }
}

// Metrics HTTP server :9100
http.createServer((req, res) => {
  const reset = req.url && req.url.includes('reset=1');
  const snap = {
    total_ok: stats.total_ok,
    total_err: stats.total_err,
    interval_ok: stats.interval_ok,
    interval_err: stats.interval_err,
    by_channel: JSON.parse(JSON.stringify(stats.by_channel)),
  };
  if (reset) {
    stats.interval_ok = 0;
    stats.interval_err = 0;
    for (const k of Object.keys(stats.by_channel)) {
      stats.by_channel[k].i_ok = 0;
      stats.by_channel[k].i_err = 0;
    }
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(snap));
}).listen(9100, '0.0.0.0', () => console.log('soak-loadgen :9100 ready, channels=' + cfg.channels.length));
