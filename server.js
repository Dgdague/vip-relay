// Minimal personal ws relay: VLESS + Trojan over WebSocket (TLS is terminated by the host).
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const UUID = (process.env.UUID || '').toLowerCase();
const PASSWORD = process.env.PASSWORD || '';
const WSPATH = process.env.WSPATH || '/ws';
const PORT = parseInt(process.env.PORT || '8080', 10);
if (!UUID && !PASSWORD) { console.error('Set UUID and/or PASSWORD'); process.exit(1); }
const uuidBuf = UUID ? Buffer.from(UUID.replace(/-/g, ''), 'hex') : null;
const trojanHash = PASSWORD ? crypto.createHash('sha224').update(PASSWORD).digest('hex') : null;

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok');
});
const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', (req, sock, head) => {
  if ((req.url || '').split('?')[0] !== WSPATH) { sock.destroy(); return; }
  wss.handleUpgrade(req, sock, head, (ws) => handle(ws));
});

function readAddr(buf, off, atyp, vless) {
  // vless: 1=ipv4 2=domain 3=ipv6 ; trojan(socks5): 1=ipv4 3=domain 4=ipv6
  const dom = vless ? 2 : 3, v6 = vless ? 3 : 4;
  if (atyp === 1) return { host: [...buf.slice(off, off + 4)].join('.'), end: off + 4 };
  if (atyp === dom) { const l = buf[off]; return { host: buf.slice(off + 1, off + 1 + l).toString(), end: off + 1 + l }; }
  if (atyp === v6) {
    const p = []; for (let i = 0; i < 8; i++) p.push(buf.readUInt16BE(off + i * 2).toString(16));
    return { host: p.join(':'), end: off + 16 };
  }
  return null;
}

function parseVless(m) {
  if (!uuidBuf || m.length < 24 || m[0] !== 0 || !m.slice(1, 17).equals(uuidBuf)) return null;
  const al = m[17]; let o = 18 + al;
  const cmd = m[o++]; const port = m.readUInt16BE(o); o += 2;
  const a = readAddr(m, o + 1, m[o], true); if (!a) return null;
  return { cmd, port, host: a.host, data: m.slice(a.end), reply: Buffer.from([0, 0]) };
}
function parseTrojan(m) {
  if (!trojanHash || m.length < 62) return null;
  if (m.slice(0, 56).toString() !== trojanHash || m[56] !== 13 || m[57] !== 10) return null;
  const cmd = m[58]; const a = readAddr(m, 60, m[59], false); if (!a) return null;
  const port = m.readUInt16BE(a.end);
  return { cmd, port, host: a.host, data: m.slice(a.end + 4), reply: null };
}

function handle(ws) {
  let remote = null, started = false, udp = null;
  ws.on('message', (data, isBin) => {
    const m = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (!started) {
      let h = null;
      try { h = parseVless(m) || parseTrojan(m); } catch (e) { h = null; }
      if (!h) { ws.close(); return; }
      started = true;
      if (h.cmd === 1) {
        remote = net.connect(h.port, h.host, () => { if (h.data.length) remote.write(h.data); });
        let first = true;
        remote.on('data', (d) => {
          if (ws.readyState !== 1) return;
          if (first && h.reply) { ws.send(Buffer.concat([h.reply, d])); first = false; } else { ws.send(d); first = false; }
        });
        remote.on('error', () => { try { ws.close(); } catch (e) {} });
        remote.on('close', () => { try { ws.close(); } catch (e) {} });
        if (h.reply) setTimeout(() => { if (first && ws.readyState === 1) { ws.send(h.reply); first = false; } }, 0);
      } else if (h.cmd === 2 && h.reply && h.port === 53) {
        // UDP (DNS only): vless packets are 2-byte length + payload
        udp = dgram.createSocket('udp4');
        let first = true;
        const sendQ = (buf) => {
          let o = 0;
          while (o + 2 <= buf.length) {
            const l = buf.readUInt16BE(o); const q = buf.slice(o + 2, o + 2 + l); o += 2 + l;
            udp.send(q, 53, h.host);
          }
        };
        udp.on('message', (r) => {
          const len = Buffer.alloc(2); len.writeUInt16BE(r.length);
          const out = Buffer.concat([first ? h.reply : Buffer.alloc(0), len, r]); first = false;
          if (ws.readyState === 1) ws.send(out);
        });
        udp.on('error', () => { try { ws.close(); } catch (e) {} });
        sendQ(h.data);
      } else { ws.close(); }
      return;
    }
    if (remote && !remote.destroyed) remote.write(m);
    else if (udp) { let o = 0; while (o + 2 <= m.length) { const l = m.readUInt16BE(o); udp.send(m.slice(o + 2, o + 2 + l), 53, '1.1.1.1'); o += 2 + l; } }
  });
  const end = () => { try { if (remote) remote.destroy(); } catch (e) {} try { if (udp) udp.close(); } catch (e) {} };
  ws.on('close', end); ws.on('error', end);
}
server.listen(PORT, () => console.log('relay listening on', PORT));
