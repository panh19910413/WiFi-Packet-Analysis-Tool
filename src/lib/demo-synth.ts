// ============ demo 场景共享合成内核（供各场景组 chunk 复用）============
// 注意：本文件是纯内核，不得 import demo-library（demo-library 动态 import 场景组，场景组 import 本文件）
import type { FrameStatus } from '@/types/pcap';

/** 帧构造器输入：fc!=undefined 为管理帧；否则为 LLC/SNAP+IPv4+TCP/UDP 数据帧 */
export interface DemoFrameInput {
  fc?: number;
  dir?: 'ul' | 'dl';
  sta: string;
  ap: string;
  retry?: boolean;
  order?: boolean;
  tcpFlags?: number;
  seq?: number;
  ack?: number;
  window?: number;
  srcIP?: string;
  dstIP?: string;
  sport?: number;
  dport?: number;
  udp?: boolean;
  payload?: Uint8Array | number;
  mgmtBody?: number[];
}

const macBytes = (mac: string) => mac.split(':').map((h) => parseInt(h, 16));
const enc = new TextEncoder();

export function buildFrame(o: DemoFrameInput): Uint8Array {
  if (o.fc !== undefined) {
    const d = new Uint8Array(24 + (o.mgmtBody?.length ?? 0));
    d[0] = o.fc; d[1] = 0;
    d[2] = 0x3c; d[3] = 0x00;
    const a1 = o.ap === 'ff:ff:ff:ff:ff:ff' && o.dir === 'ul' ? o.ap : o.dir === 'dl' ? o.sta : o.ap;
    const a2 = o.dir === 'dl' ? o.ap : o.sta;
    macBytes(a1).forEach((b, i) => (d[4 + i] = b));
    macBytes(a2).forEach((b, i) => (d[10 + i] = b));
    macBytes(o.ap === 'ff:ff:ff:ff:ff:ff' ? o.sta : o.ap).forEach((b, i) => (d[16 + i] = b));
    o.mgmtBody?.forEach((b, i) => (d[24 + i] = b));
    return d;
  }
  const pl = o.payload !== undefined ? (typeof o.payload === 'number' ? new Uint8Array(Math.max(0, o.payload)) : o.payload) : new Uint8Array(40);
  const l4 = o.udp ? 8 : 20;
  const d = new Uint8Array(24 + 8 + 20 + l4 + pl.length);
  d[0] = 0x08; d[1] = (o.dir === 'ul' ? 0x01 : 0x02) | (o.retry ? 0x08 : 0) | (o.order ? 0x80 : 0);
  d[2] = 0x3c; d[3] = 0x01;
  const a1 = o.dir === 'ul' ? o.ap : o.sta, a2 = o.dir === 'ul' ? o.sta : o.ap;
  macBytes(a1).forEach((b, i) => (d[4 + i] = b));
  macBytes(a2).forEach((b, i) => (d[10 + i] = b));
  macBytes(o.ap).forEach((b, i) => (d[16 + i] = b));
  d[24] = 0xaa; d[25] = 0xaa; d[26] = 0x03; d[29] = 0x00;
  d[30] = 0x08; d[31] = 0x00;
  const ip = 32;
  const total = 20 + l4 + pl.length;
  d[ip] = 0x45; d[ip + 2] = total >> 8; d[ip + 3] = total & 0xff;
  d[ip + 6] = 0x40; d[ip + 8] = 64; d[ip + 9] = o.udp ? 17 : 6;
  (o.srcIP ?? '192.168.1.50').split('.').forEach((s, i) => (d[ip + 12 + i] = +s));
  (o.dstIP ?? '10.0.0.5').split('.').forEach((s, i) => (d[ip + 16 + i] = +s));
  const l4o = ip + 20;
  const sp = o.sport ?? 51234, dp = o.dport ?? 443;
  d[l4o] = sp >> 8; d[l4o + 1] = sp & 0xff; d[l4o + 2] = dp >> 8; d[l4o + 3] = dp & 0xff;
  if (o.udp) {
    const ul = 8 + pl.length;
    d[l4o + 4] = ul >> 8; d[l4o + 5] = ul & 0xff;
  } else {
    const sv = o.seq ?? 1000, av = o.ack ?? 1000;
    d[l4o + 4] = sv >> 24; d[l4o + 5] = sv >> 16; d[l4o + 6] = sv >> 8; d[l4o + 7] = sv;
    d[l4o + 8] = av >> 24; d[l4o + 9] = av >> 16; d[l4o + 10] = av >> 8; d[l4o + 11] = av;
    d[l4o + 12] = 0x50; d[l4o + 13] = o.tcpFlags ?? 0x18;
    const w = o.window ?? 65535;
    d[l4o + 14] = w >> 8; d[l4o + 15] = w & 0xff;
  }
  d.set(pl, l4o + l4);
  return d;
}

export function assemble(frames: Array<{ f: DemoFrameInput; dt: number }>): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt } of frames) {
    t += dt;
    const data = buildFrame(f);
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(t), true);
    hv.setUint32(4, Math.floor((t % 1) * 1e6), true);
    hv.setUint32(8, data.length, true);
    hv.setUint32(12, data.length, true);
    parts.push(h, data);
  }
  const buf = new Uint8Array(24 + parts.reduce((s, p) => s + p.length, 0));
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 0, true); // linktype 0
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

// ---------- 应用层报文片段 ----------
export function dnsQuery(name: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1);
  return new Uint8Array(q);
}
export function dnsResponse(name: string, ip: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 4, 64, ...ip.split('.').map(Number));
  return new Uint8Array(q);
}
export function dhcpDiscover(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 1; m[1] = 6; m[2] = 5;
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 1; m[243] = 255;
  return m;
}
export function dhcpNak(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 2; m[1] = 6; m[2] = 5;
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 6; m[243] = 255;
  return m;
}
export function httpReq(path: string, host: string): Uint8Array {
  return enc.encode(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DemoSTA/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`);
}
export function httpResp(code: number, reason: string): Uint8Array {
  return enc.encode(`HTTP/1.1 ${code} ${reason}\r\nContent-Length: 0\r\nServer: nginx\r\n\r\n`);
}
export function tlsClientHello(sni: string): Uint8Array {
  const sniB = [...sni].map((c) => c.charCodeAt(0));
  const ext = [0, 0, 0, sniB.length + 5, 0, sniB.length + 3, 0, sniB.length, ...sniB];
  const hs = [1, 0, 0, 40 + ext.length, 3, 3, ...new Array(32).fill(7), 0, 0, 0, ...ext, 0, 0];
  const rec = [22, 3, 1, (hs.length >> 8) & 0xff, hs.length & 0xff, ...hs];
  return new Uint8Array(rec);
}
export function beaconBody(ssid: string, channel: number): number[] {
  const b: number[] = [...new Array(8).fill(0), 0x64, 0, 0x00, 0x21, 0, 0];
  b.push(0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0)));
  b.push(1, 8, 0x82, 0x84, 0x8c, 0x96, 0x24, 0x30, 0x48, 0x60);
  b.push(3, 1, channel);
  return b;
}
export function assocReqBody(ssid: string): number[] {
  return [0x31, 0x00, 0x2c, 0x01, 0x00, 0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0))];
}
export function assocRespBody(status: number): number[] {
  return [0x31, 0x04, 0x2c, 0x01, status & 0xff, (status >> 8) & 0xff];
}
export function deauthBody(reason: number): number[] {
  return [reason & 0xff, (reason >> 8) & 0xff];
}

// ---------- 场景公共终端常量 ----------
export const STA1 = 'A4:83:E7:2B:1C:9F', STA2 = 'D0:C5:D3:F1:88:2A', AP = '9C:2F:71:A4:5D:0B';
export const GW = '10.0.0.5';
export type FSeq = Array<{ f: DemoFrameInput; dt: number }>;

export function normalTraffic(n: number, base: number, dt = 0.2): FSeq {
  const out: FSeq = [];
  for (let i = 0; i < n; i++) {
    const up = i % 2 === 0;
    out.push({
      dt,
      f: {
        dir: up ? 'ul' : 'dl', sta: i % 3 ? STA1 : STA2, ap: AP,
        srcIP: up ? `192.168.1.${10 + (i % 3)}` : GW, dstIP: up ? GW : `192.168.1.${10 + (i % 3)}`,
        sport: 51000 + i, dport: base + (i % 4), payload: 80 + ((i * 53) % 300),
        seq: 1000 + i * 1460, ack: 2000 + i * 512,
      },
    });
  }
  return out;
}

// ---------- 6GHz 辅助 ----------
const f6 = (ch: number) => 5950 + ch * 5;
function rtWrap(ch: number, sigDbm: number, body: Uint8Array): Uint8Array {
  const it = new Uint8Array(14);
  const iv = new DataView(it.buffer);
  iv.setUint8(0, 0); iv.setUint8(1, 0);
  iv.setUint16(2, 14, true);
  iv.setUint32(4, (1 << 5) | (1 << 11), true);
  iv.setInt8(8, sigDbm);
  iv.setUint16(10, f6(ch) & 0xffff, true);
  iv.setUint16(12, 0x140, true);
  const out = new Uint8Array(it.length + body.length);
  out.set(it, 0); out.set(body, it.length);
  return out;
}
export const AP6 = 'F4:CE:22:6B:01:E7', STA6A = '88:A4:C2:5F:11:D3', STA6B = '3C:5A:B7:9D:44:E1';
export function frame6(o: DemoFrameInput, ch: number, sig = -48): Uint8Array {
  return rtWrap(ch, sig, buildFrame(o));
}
export function assemble6(frames: FSeq, ch: number): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt } of frames) {
    t += dt;
    const data = frame6(f, ch);
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(t), true);
    hv.setUint32(4, Math.floor((t % 1) * 1e6), true);
    hv.setUint32(8, data.length, true);
    hv.setUint32(12, data.length, true);
    parts.push(h, data);
  }
  const buf = new Uint8Array(24 + parts.reduce((s, p) => s + p.length, 0));
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 127, true);
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

/** 场景组导出契约：id → 合成函数 */
export type ScenarioBuilders = Record<string, () => ArrayBuffer>;
export type StatusSet = Set<FrameStatus>;
