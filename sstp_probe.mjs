#!/usr/bin/env node
/**
 * Real SSTP + PAP + IPCP + HTTPS probe for VPN Gate relays.
 * Zero external dependencies (Node >= 18).
 * Matches EdgeTunnel's PPP auth support (PAP 0xc023 or no auth) and measures
 * end-to-end tunnel setup + HTTPS response latency.
 */

import tls from 'node:tls';
import dns from 'node:dns/promises';
import { Duplex } from 'node:stream';
import { randomUUID, randomInt, randomBytes } from 'node:crypto';

const SSTP_PATH = '/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/';
const EMPTY = Buffer.alloc(0);

const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function checksum(buf) {
  let s = 0;
  for (let i = 0; i + 1 < buf.length; i += 2) s += (buf[i] << 8) | buf[i + 1];
  if (buf.length & 1) s += buf[buf.length - 1] << 8;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (~s) & 0xffff;
}

function ipBytes(ip) {
  return Buffer.from(ip.split('.').map(Number));
}

function isNonPublicIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function buildSstpData(ppp) {
  const len = 6 + ppp.length;
  const pkt = Buffer.allocUnsafe(len);
  pkt[0] = 0x10;
  pkt[1] = 0x00;
  pkt.writeUInt16BE((len & 0x0fff) | 0x8000, 2);
  pkt[4] = 0xff;
  pkt[5] = 0x03;
  ppp.copy(pkt, 6);
  return pkt;
}

function buildPppConfig(proto, code, id, opts = []) {
  const olen = opts.reduce((a, o) => a + 2 + o.data.length, 0);
  const f = Buffer.allocUnsafe(6 + olen);
  f.writeUInt16BE(proto, 0);
  f[2] = code;
  f[3] = id & 0xff;
  f.writeUInt16BE(4 + olen, 4);
  let off = 6;
  for (const o of opts) {
    f[off] = o.type;
    f[off + 1] = 2 + o.data.length;
    o.data.copy(f, off + 2);
    off += 2 + o.data.length;
  }
  return f;
}

function parsePpp(buf) {
  let off = 0;
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0x03) off = 2;
  if (buf.length - off < 4) return null;
  const proto = u16(buf, off);
  if (proto === 0x0021) return { proto, ipPacket: buf.subarray(off + 2) };
  if (buf.length - off < 6) return null;
  return { proto, code: buf[off + 2], id: buf[off + 3], payload: buf.subarray(off + 6), raw: buf.subarray(off) };
}

function parseOpts(buf) {
  const out = [];
  for (let o = 0; o + 2 <= buf.length;) {
    const type = buf[o], len = buf[o + 1];
    if (len < 2 || o + len > buf.length) break;
    out.push({ type, data: buf.subarray(o + 2, o + len) });
    o += len;
  }
  return out;
}

class PppTcpDuplex extends Duplex {
  constructor(sendFrame, srcIp, dstIp, dstPort) {
    super();
    this.sendFrame = sendFrame;
    this.srcIp = ipBytes(srcIp);
    this.dstIp = ipBytes(dstIp);
    this.srcPort = randomInt(20000, 60000);
    this.dstPort = dstPort;
    this.seq = randomBytes(4).readUInt32BE(0);
    this.ack = 0;
    this.established = false;
    this.isClosed = false;
    this.peerFin = false;
    this.synTimer = null;
    this.onEstablished = null;
    this.onFail = null;
  }

  buildSegment(flags, payload = EMPTY) {
    const tcpLen = 20 + payload.length;
    const ipLen = 20 + tcpLen;
    const f = Buffer.allocUnsafe(2 + ipLen);
    f.writeUInt16BE(0x0021, 0);
    const ip = f.subarray(2, 22);
    ip.fill(0);
    ip[0] = 0x45;
    ip.writeUInt16BE(ipLen, 2);
    ip.writeUInt16BE(randomInt(0, 65536), 4);
    ip.writeUInt16BE(0x4000, 6);
    ip[8] = 64;
    ip[9] = 6;
    this.srcIp.copy(ip, 12);
    this.dstIp.copy(ip, 16);
    ip.writeUInt16BE(checksum(ip), 10);
    const tcp = f.subarray(22, 42);
    tcp.fill(0);
    tcp.writeUInt16BE(this.srcPort, 0);
    tcp.writeUInt16BE(this.dstPort, 2);
    tcp.writeUInt32BE(this.seq >>> 0, 4);
    tcp.writeUInt32BE(this.ack >>> 0, 8);
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp.writeUInt16BE(65535, 14);
    if (payload.length) payload.copy(f, 42);
    const pseudo = Buffer.allocUnsafe(12 + tcpLen);
    this.srcIp.copy(pseudo, 0);
    this.dstIp.copy(pseudo, 4);
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo.writeUInt16BE(tcpLen, 10);
    f.subarray(22).copy(pseudo, 12);
    tcp.writeUInt16BE(checksum(pseudo), 16);
    return f;
  }

  connect(timeoutMs) {
    return new Promise((resolve, reject) => {
      this.onEstablished = resolve;
      this.onFail = reject;
      this.synTimer = setTimeout(() => reject(new Error('TCP handshake over SSTP timed out')), timeoutMs);
      this.sendFrame(this.buildSegment(0x02));
      this.seq = (this.seq + 1) >>> 0;
    });
  }

  onIpPacket(pkt) {
    if (this.isClosed || pkt.length < 20) return;
    if ((pkt[0] >> 4) !== 4 || pkt[9] !== 6) return;
    const ihl = (pkt[0] & 0x0f) * 4;
    const totalLen = u16(pkt, 2);
    if (ihl < 20 || pkt.length < ihl || totalLen < ihl + 20) return;
    const src = pkt.subarray(12, 16);
    const dst = pkt.subarray(16, 20);
    if (!src.equals(this.dstIp) || !dst.equals(this.srcIp)) return;
    const tcp = pkt.subarray(ihl, Math.min(pkt.length, totalLen));
    const sp = u16(tcp, 0), dp = u16(tcp, 2);
    if (sp !== this.dstPort || dp !== this.srcPort) return;
    const doff = (tcp[12] >> 4) * 4;
    if (doff < 20 || tcp.length < doff) return;
    const flags = tcp[13];
    const seq = u32(tcp, 4);
    const data = tcp.subarray(doff);

    if (flags & 0x04) {
      const err = new Error('TCP RST from target');
      if (this.synTimer) { clearTimeout(this.synTimer); this.synTimer = null; this.onFail?.(err); }
      this.destroy(err);
      return;
    }

    if (!this.established) {
      if ((flags & 0x12) === 0x12) {
        this.ack = (seq + 1) >>> 0;
        this.established = true;
        clearTimeout(this.synTimer);
        this.synTimer = null;
        this.sendFrame(this.buildSegment(0x10));
        this.onEstablished?.();
      }
      return;
    }

    if (data.length > 0) {
      if (seq === this.ack) {
        this.ack = (this.ack + data.length) >>> 0;
        this.push(data);
        this.sendFrame(this.buildSegment(0x10));
      } else {
        this.sendFrame(this.buildSegment(0x10));
      }
    }

    if ((flags & 0x01) && !this.peerFin) {
      const endSeq = (seq + data.length) >>> 0;
      if (endSeq === this.ack) {
        this.ack = (this.ack + 1) >>> 0;
        this.peerFin = true;
        this.sendFrame(this.buildSegment(0x10));
        this.push(null);
      }
    }
  }

  _read() {}

  _write(chunk, encoding, cb) {
    if (this.isClosed) return cb(new Error('stream closed'));
    try {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
      for (let off = 0; off < buf.length; off += 1360) {
        const slice = buf.subarray(off, Math.min(off + 1360, buf.length));
        this.sendFrame(this.buildSegment(0x18, slice));
        this.seq = (this.seq + slice.length) >>> 0;
      }
      cb();
    } catch (e) {
      cb(e);
    }
  }

  _final(cb) {
    if (!this.isClosed && this.established) {
      try {
        this.sendFrame(this.buildSegment(0x11));
        this.seq = (this.seq + 1) >>> 0;
      } catch {}
    }
    cb();
  }

  _destroy(err, cb) {
    this.isClosed = true;
    if (this.synTimer) { clearTimeout(this.synTimer); this.synTimer = null; }
    cb(err);
  }
}

async function probeOne(node, targetHost, targetIp, targetPort, targetPath, timeoutMs) {
  const started = Date.now();
  const leftMs = () => Math.max(100, timeoutMs - (Date.now() - started));
  let sock = null;
  let pppStream = null;
  let innerTls = null;

  const cleanup = () => {
    try { innerTls?.destroy(); } catch {}
    try { pppStream?.destroy(); } catch {}
    try { sock?.destroy(); } catch {}
  };

  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error('probe timeout')); }, timeoutMs);
    const done = (err, val) => { clearTimeout(timer); cleanup(); err ? reject(err) : resolve(val); };

    sock = tls.connect({
      host: node.ip || node.host,
      port: node.port,
      servername: node.host,
      rejectUnauthorized: false,
    });
    sock.once('error', (e) => done(e));
    sock.once('secureConnect', () => {
      const displayHost = node.host.includes(':') ? `[${node.host}]` : node.host;
      const httpReq = Buffer.from(
        `SSTP_DUPLEX_POST ${SSTP_PATH} HTTP/1.1\r\n` +
        `Host: ${Number(node.port) === 443 ? displayHost : `${displayHost}:${node.port}`}\r\n` +
        `Content-Length: 18446744073709551615\r\n` +
        `SSTPCORRELATIONID: {${randomUUID()}}\r\n\r\n`
      );
      const connReq = Buffer.alloc(14);
      connReq[0] = 0x10;
      connReq[1] = 0x01;
      connReq.writeUInt16BE(14 | 0x8000, 2);
      connReq.writeUInt16BE(1, 4);
      connReq.writeUInt16BE(1, 6);
      connReq[9] = 1;
      connReq.writeUInt16BE(6, 10);
      connReq.writeUInt16BE(1, 12);

      let pppId = 1;
      const mru = Buffer.allocUnsafe(2);
      mru.writeUInt16BE(1500, 0);
      const initLcp = buildSstpData(buildPppConfig(0xc021, 1, pppId++, [{ type: 1, data: mru }]));
      sock.write(Buffer.concat([httpReq, connReq, initLcp]));

      let buf = EMPTY;
      let httpDone = false;
      let localLcpAcked = false, peerLcpAcked = false, papRequired = false, papSent = false, papDone = false;
      let ipcpStarted = false, ipcpDone = false, sourceIp = null;

      const sendFrame = (ppp) => { if (sock && !sock.destroyed) sock.write(buildSstpData(ppp)); };

      const maybePap = () => {
        if (!localLcpAcked || !peerLcpAcked || !papRequired || papSent) return;
        const u = Buffer.from(node.username || 'vpn', 'utf8');
        const p = Buffer.from(node.password || 'vpn', 'utf8');
        const plen = 6 + u.length + p.length;
        const f = Buffer.allocUnsafe(2 + plen);
        f.writeUInt16BE(0xc023, 0);
        f[2] = 1;
        f[3] = (pppId++) & 0xff;
        f.writeUInt16BE(plen, 4);
        f[6] = u.length;
        u.copy(f, 7);
        f[7 + u.length] = p.length;
        p.copy(f, 8 + u.length);
        sendFrame(f);
        papSent = true;
      };

      const maybeIpcp = () => {
        if (!localLcpAcked || !peerLcpAcked || ipcpStarted || (papRequired && !papDone)) return;
        sendFrame(buildPppConfig(0x8021, 1, pppId++, [{ type: 3, data: Buffer.alloc(4) }]));
        ipcpStarted = true;
      };

      const startInnerHttps = () => {
        pppStream = new PppTcpDuplex(sendFrame, sourceIp, targetIp, targetPort);
        pppStream.connect(leftMs()).then(() => {
          innerTls = tls.connect({
            socket: pppStream,
            servername: targetHost,
            rejectUnauthorized: true,
          });
          let rbuf = '';
          innerTls.once('error', (e) => done(e));
          innerTls.once('secureConnect', () => {
            innerTls.write(
              `GET ${targetPath} HTTP/1.1\r\nHost: ${targetHost}\r\nUser-Agent: sstp-probe/1.0\r\nConnection: close\r\n\r\n`
            );
          });
          innerTls.on('data', (chunk) => {
            rbuf += chunk.toString('latin1');
            const nl = rbuf.indexOf('\r\n');
            if (nl >= 0) {
              const status = rbuf.slice(0, nl);
              const m = status.match(/^HTTP\/\d(?:\.\d)?\s+(\d+)/i);
              if (m && ['200', '204', '301', '302'].includes(m[1])) {
                done(null, { ms: Date.now() - started, code: Number(m[1]) });
              } else {
                done(new Error(`bad HTTP status: ${status}`));
              }
            }
          });
        }).catch((e) => done(e));
      };

      sock.on('data', (chunk) => {
        buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
        if (!httpDone) {
          const hend = buf.indexOf('\r\n\r\n');
          if (hend < 0) return;
          const head = buf.subarray(0, hend).toString('latin1');
          buf = buf.subarray(hend + 4);
          const first = head.split('\r\n')[0] || '';
          if (!/HTTP\/\d(?:\.\d)?\s+2\d\d/i.test(first)) {
            return done(new Error(`SSTP HTTP ${first}`));
          }
          httpDone = true;
        }
        while (buf.length >= 4) {
          const plen = u16(buf, 2) & 0x0fff;
          if (plen < 4) return done(new Error('invalid SSTP packet length'));
          if (buf.length < plen) break;
          const isCtrl = (buf[1] & 1) !== 0;
          const body = buf.subarray(4, plen);
          buf = buf.subarray(plen);
          if (isCtrl) continue;
          const ppp = parsePpp(body);
          if (!ppp) continue;

          if (ppp.proto === 0x0021) {
            pppStream?.onIpPacket(ppp.ipPacket);
            continue;
          }
          if (ppp.proto === 0xc021 && ppp.code === 9) {
            const reply = Buffer.from(ppp.raw);
            reply[2] = 10;
            sendFrame(reply);
            continue;
          }
          if (!ipcpDone) {
            if (ppp.proto === 0xc021) {
              if (ppp.code === 1) {
                const authOpt = parseOpts(ppp.payload).find((o) => o.type === 3);
                if (authOpt && authOpt.data.length >= 2) {
                  const ap = u16(authOpt.data, 0);
                  if (ap !== 0xc023) {
                    return done(new Error(`unsupported PPP auth 0x${ap.toString(16)}`));
                  }
                  papRequired = true;
                }
                const ack = Buffer.from(ppp.raw);
                ack[2] = 2;
                sendFrame(ack);
                peerLcpAcked = true;
                maybePap();
                maybeIpcp();
              } else if (ppp.code === 2) {
                localLcpAcked = true;
                maybePap();
                maybeIpcp();
              }
            } else if (ppp.proto === 0xc023) {
              if (ppp.code === 2) {
                papDone = true;
                maybeIpcp();
              } else if (ppp.code === 3) {
                return done(new Error('PAP auth failed'));
              }
            } else if (ppp.proto === 0x8021) {
              if (ppp.code === 1) {
                const ack = Buffer.from(ppp.raw);
                ack[2] = 2;
                sendFrame(ack);
                maybeIpcp();
              } else if (ppp.code === 3) {
                const opt = parseOpts(ppp.payload).find((o) => o.type === 3);
                if (opt && opt.data.length === 4) {
                  sourceIp = [...opt.data].join('.');
                  sendFrame(buildPppConfig(0x8021, 1, pppId++, [{ type: 3, data: opt.data }]));
                  ipcpStarted = true;
                }
              } else if (ppp.code === 2) {
                const opt = parseOpts(ppp.payload).find((o) => o.type === 3);
                if (opt && opt.data.length === 4) sourceIp = [...opt.data].join('.');
                if (!sourceIp) return done(new Error('no IPv4 assigned'));
                ipcpDone = true;
                startInnerHttps();
              }
            }
          }
        }
      });
      sock.once('close', () => {
        if (!ipcpDone || !pppStream) done(new Error('SSTP socket closed'));
      });
    });
  });
}

async function main() {
  const raw = await new Promise((res) => {
    let d = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => d += c);
    process.stdin.on('end', () => res(d));
  });
  const input = JSON.parse(raw);
  const nodes = input.nodes || [];
  const concurrency = Math.max(1, input.concurrency || 24);
  const timeoutMs = input.timeoutMs || 3500;
  const targetHost = input.targetHost || 'www.gstatic.com';
  const targetPort = input.targetPort || 443;
  const targetPath = input.targetPath || '/generate_204';
  const ips = await dns.resolve4(targetHost);
  const targetIp = ips.find((ip) => !isNonPublicIpv4(ip));
  if (!targetIp) {
    throw new Error(`targetHost ${targetHost} resolved to non-public IP: ${ips.join(',')}`);
  }

  const results = new Array(nodes.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, nodes.length) }, async () => {
    while (idx < nodes.length) {
      const i = idx++;
      const n = nodes[i];
      try {
        const r = await probeOne(n, targetHost, targetIp, targetPort, targetPath, timeoutMs);
        results[i] = { host: n.host, port: n.port, success: true, tunnel_ms: r.ms, error: null };
      } catch (e) {
        results[i] = { host: n.host, port: n.port, success: false, tunnel_ms: null, error: String(e?.message || e) };
      }
    }
  });
  await Promise.all(workers);
  process.stdout.write(JSON.stringify({ targetIp, results }) + '\n');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
