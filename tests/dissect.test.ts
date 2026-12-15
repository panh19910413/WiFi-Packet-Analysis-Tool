// ============ 协议树解码器白盒回归：dissect.ts（LLC/SNAP、IPv4/TCP/UDP、DNS、TLS、LRU）============
// 输入用最小合成帧字节，断言协议链 layers 与关键字段；同时覆盖 ensureDissect 的 LRU 淘汰。
import { describe, expect, it } from 'vitest';
import { dissectFrame, ensureDissect } from '../src/lib/dissect';
import type { PcapFrame } from '../src/types/pcap';

const base = (o: Partial<PcapFrame>): PcapFrame => ({
  index: 1, offset: 0, capturedLen: 0, originalLen: 0, tsMs: Date.UTC(2026, 0, 1, 12, 0, 0),
  linktype: 0, status: [], ...o,
}) as PcapFrame;

/** 802.11 数据帧头（toDS，24B）+ LLC/SNAP(8B) + L3 payload */
function dataFrame(l3: number[], et: number, extra: Partial<PcapFrame> = {}): [PcapFrame, Uint8Array] {
  const hdr = [0x08, 0x01, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // A1 bcast
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // A2 STA
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // A3 BSSID
    0x30, 0x00];                        // seq
  const snap = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, (et >> 8) & 0xff, et & 0xff];
  const bytes = new Uint8Array([...hdr, ...snap, ...l3]);
  const f = base({ fcType: 2, subtype: 0, linktype: 0, capturedLen: bytes.length, originalLen: bytes.length, addr1: 'FF:FF:FF:FF:FF:FF', addr2: 'AA:BB:CC:DD:EE:FF', addr3: '11:22:33:44:55:66', dir: 'ul', staMac: 'AA:BB:CC:DD:EE:FF', apMac: '11:22:33:44:55:66', ...extra });
  return [f, bytes];
}

const ipv4 = (proto: number, payload: number[]): number[] => {
  const total = 20 + payload.length;
  const h = [0x45, 0x00, total >> 8, total & 0xff, 0x00, 0x01, 0x00, 0x00, 64, proto, 0, 0,
    192, 168, 1, 100, 192, 168, 1, 1];
  return [...h, ...payload];
};
const udp = (sp: number, dp: number, payload: number[]): number[] => {
  const len = 8 + payload.length;
  return [sp >> 8, sp & 0xff, dp >> 8, dp & 0xff, len >> 8, len & 0xff, 0, 0, ...payload];
};
const tcp = (sp: number, dp: number, flags: number, payload: number[] = []): number[] => {
  const off = 5 << 4;
  return [sp >> 8, sp & 0xff, dp >> 8, dp & 0xff, 0, 0, 0, 1, 0, 0, 0, 0, off, flags, 0xff, 0xff, 0, 0, 0, 0, ...payload];
};
const dnsQuery = (name: string): number[] => {
  const q: number[] = [0x1a, 0x2b, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
  for (const part of name.split('.')) { q.push(part.length); for (const c of part) q.push(c.charCodeAt(0)); }
  q.push(0, 0, 1, 0, 1);
  return q;
};

describe('dissectFrame 协议链', () => {
  it('IPv4 + UDP + DNS 查询：识别层与域名', () => {
    const [f, b] = dataFrame(ipv4(17, udp(52311, 53, dnsQuery('example.com'))), 0x0800);
    const r = dissectFrame(f, b);
    console.log('[dissect-regress] layers =', r.layers.join(' > '));
    expect(r.layers).toContain('IPv4');
    expect(r.layers).toContain('UDP');
    expect(r.layers).toContain('DNS');
    expect(r.fields.some((x) => x.value.includes('192.168.1.100'))).toBe(true);
    expect(r.fields.some((x) => x.value.includes('example.com'))).toBe(true);
  });
  it('IPv4 + TCP HTTP 请求：识别 HTTP 方法与 Host', () => {
    const http = Array.from('GET /index.html HTTP/1.1\r\nHost: test.local\r\n\r\n', (c) => c.charCodeAt(0));
    const [f, b] = dataFrame(ipv4(6, tcp(41000, 80, 0x18, http)), 0x0800);
    const r = dissectFrame(f, b);
    expect(r.layers).toContain('TCP');
    expect(r.layers.some((l) => /^HTTP/.test(l))).toBe(true); // 实现为 'HTTP Request'/'HTTP Response'
    expect(r.fields.some((x) => x.value.includes('GET'))).toBe(true);
  });
  it('TLS Alert 记录：识别握手失败告警', () => {
    // record[0]=0x15 → dissectApp TLS 分支；level=2 fatal desc=40 handshake failure
    const rec = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    const [f, b] = dataFrame(ipv4(6, tcp(41000, 443, 0x18, rec)), 0x0800);
    const r = dissectFrame(f, b);
    console.log('[dissect-regress] tls alert layers =', r.layers.join(' > '));
    expect(r.layers.some((l) => /TLS/i.test(l))).toBe(true);
    expect(r.fields.some((x) => x.value.includes('Alert!'))).toBe(true);
    expect(r.fields.some((x) => x.value.includes('握手失败'))).toBe(true);
  });
  it('管理帧 Beacon：SSID 与 reason 字段呈现', () => {
    const f = base({ fcType: 0, subtype: 8, ssid: 'TestWiFi', statusReason: undefined, linktype: 0, capturedLen: 100, originalLen: 100, addr1: 'FF:FF:FF:FF:FF:FF', addr2: '11:22:33:44:55:66', addr3: '11:22:33:44:55:66' });
    const bytes = new Uint8Array(64); // 头部字段走 f 元数据即可
    const r = dissectFrame(f, bytes);
    expect(r.layers.some((l) => l.includes('Beacon') || l.includes('Management'))).toBe(true);
    expect(r.fields.some((x) => x.name === 'SSID' && x.value === 'TestWiFi')).toBe(true);
  });
  it('radiotap(linktype 127)：按 it_len 跳过后解析 802.11', () => {
    const rt = [0x00, 0x00, 0x08, 0x00, 0, 0, 0, 0]; // it_len=8
    const body = [0x08, 0x02, 0x00, 0x00, ...new Array(20).fill(0)]; // QoS Data toDS
    const [f, ] = dataFrame([], 0x0800, { linktype: 127 });
    const full = new Uint8Array([...rt, ...body]);
    f.capturedLen = full.length;
    const r = dissectFrame(f, full);
    expect(r.layers[0]).toBe('Radio Packet');
    expect(r.layers.some((l) => l.includes('802.11'))).toBe(true);
  });
});

describe('ensureDissect 缓存与 LRU', () => {
  it('懒解码缓存命中，不重复计算', () => {
    const [f, b] = dataFrame(ipv4(17, udp(1, 2, [1, 2, 3])), 0x0800);
    let reads = 0;
    const reader = () => { reads++; return b; };
    const r1 = ensureDissect(f, reader);
    const r2 = ensureDissect(f, reader);
    expect(r1).not.toBeNull();
    expect(r2).toBe(r1); // 同一对象 → 命中缓存
    expect(reads).toBe(1);
  });
  it('超过上限时淘汰最旧一半（内存治理生效）', () => {
    const [f0, b] = dataFrame(ipv4(17, udp(1, 2, [1, 2, 3])), 0x0800);
    const reader = () => b;
    const frames: PcapFrame[] = [];
    for (let i = 0; i < 4100; i++) {
      const f = { ...f0, index: i + 1 };
      frames.push(f);
      ensureDissect(f, reader);
    }
    // DISSECT_MAX=4000：首批应已被清 dissect 引用
    expect(frames[0].dissect).toBeUndefined();
    expect(frames[frames.length - 1].dissect).toBeDefined();
    console.log('[dissect-regress] LRU evicted oldest frame:', frames[0].dissect === undefined);
  });
});
