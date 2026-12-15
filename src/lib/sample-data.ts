// ============ 内置演示 pcap（合成经典 pcap 二进制）============
import type { AnalysisSummary } from '@/types/pcap';
import { analyzePcap } from './pcap-parser';

const macBytes = (mac: string) => mac.split(':').map((h) => parseInt(h, 16));

function frame80211(opts: {
  dir: 'ul' | 'dl'; sta: string; ap: string; ts: number; len: number;
  retry?: boolean; status?: string[]; tcpFlags?: number; srcIP?: string; dstIP?: string;
  port?: number; payload?: number;
}): Uint8Array {
  const { dir, sta, ap, len } = opts;
  const fc0 = 0x08, fc1 = dir === 'ul' ? 0x01 : 0x02; // type=data + ToDS/FromDS
  const retryBit = opts.retry ? 0x08 : 0x00;
  const d = new Uint8Array(24 + 8 + Math.max(0, opts.payload ?? 40));
  d[0] = fc0; d[1] = fc1 | retryBit;
  d[2] = 0x3c; d[3] = 0x01; // duration
  const a1 = dir === 'ul' ? ap : sta, a2 = dir === 'ul' ? sta : ap, a3 = ap;
  macBytes(a1).forEach((b, i) => (d[4 + i] = b));
  macBytes(a2).forEach((b, i) => (d[10 + i] = b));
  macBytes(a3).forEach((b, i) => (d[16 + i] = b));
  // LLC/SNAP
  d[24] = 0xaa; d[25] = 0xaa; d[26] = 0x03; d[27] = 0x00; d[28] = 0x00; d[29] = 0x00;
  d[30] = 0x08; d[31] = 0x00; // IPv4
  const ip = 32;
  d[ip] = 0x45; d[ip + 2] = (d.length - ip) >> 8; d[ip + 3] = (d.length - ip) & 0xff;
  d[ip + 6] = 0x40; // no frag default
  d[ip + 8] = 64; d[ip + 9] = 6; // TTL, TCP
  (opts.srcIP ?? '192.168.1.50').split('.').forEach((s, i) => (d[ip + 12 + i] = +s));
  (opts.dstIP ?? '10.0.0.5').split('.').forEach((s, i) => (d[ip + 16 + i] = +s));
  const tcp = ip + 20;
  const sp = opts.port ?? 443, dp = opts.port ? 51234 : 443;
  d[tcp] = sp >> 8; d[tcp + 1] = sp & 0xff; d[tcp + 2] = dp >> 8; d[tcp + 3] = dp & 0xff;
  d[tcp + 12] = 0x50; d[tcp + 13] = opts.tcpFlags ?? 0x18; // ACK+PSH
  d[tcp + 14] = 0xff; d[tcp + 15] = 0xff; // window
  return d;
}

export function buildSamplePcap(): ArrayBuffer {
  const STAS = ['A4:83:E7:2B:1C:9F', 'D0:C5:D3:F1:88:2A', 'F8:E4:3A:12:B7:6E'];
  const AP = '9C:2F:71:A4:5D:0B';
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 120;
  const push = (data: Uint8Array, ts: number) => {
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(ts), true);
    hv.setUint32(4, Math.floor((ts % 1) * 1e6), true);
    hv.setUint32(8, data.length, true); hv.setUint32(12, data.length + 40, true);
    parts.push(h, data);
  };
  for (let n = 0; n < 260; n++) {
    t += 0.15 + Math.random() * 0.4;
    const sta = STAS[n % 3];
    const dir = n % 2 ? 'ul' : 'dl';
    const anomaly = n % 17 === 0;
    const f = frame80211({
      dir: dir as 'ul' | 'dl', sta, ap: AP, ts: t, len: 200,
      retry: anomaly, tcpFlags: n % 23 === 0 ? 0x04 : 0x18,
      srcIP: dir === 'ul' ? '192.168.1.' + (10 + (n % 3)) : '10.0.0.5',
      dstIP: dir === 'ul' ? '10.0.0.5' : '192.168.1.' + (10 + (n % 3)),
      payload: 60 + ((n * 37) % 400),
    });
    if (anomaly) { f[1] |= 0x08; } // retry bit
    push(f, t);
    // Deauth burst for STA2 around frame 120
    if (n === 120 || n === 121) {
      const de = new Uint8Array(24 + 2);
      de[0] = 0xc0; de[1] = 0x00; // subtype 12 deauth
      macBytes(STAS[1]).forEach((b, i) => (de[4 + i] = b));
      macBytes(AP).forEach((b, i) => (de[10 + i] = b));
      macBytes(AP).forEach((b, i) => (de[16 + i] = b));
      de[24] = 0x02; // reason 2
      push(de, t + 0.01);
    }
  }
  const total = 24 + parts.reduce((s, p) => s + p.length, 0);
  const buf = new Uint8Array(total);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 0, true); // linktype 0 = 802.11
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

export function loadSample(): AnalysisSummary {
  const buf = buildSamplePcap();
  return analyzePcap(buf, 'demo_office_5g.pcap', buf.byteLength);
}
