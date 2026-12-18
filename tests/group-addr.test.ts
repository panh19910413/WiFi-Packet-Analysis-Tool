import { describe, it, expect } from 'vitest';
import { parsePcap, isGroupMac } from '../src/lib/pcap-parser';
import { detectTargetGroups } from '../src/lib/target-group';

const mac = (s: string) => s.split(':').map((h) => parseInt(h, 16));

/** 构造一个无 radiotap（linktype 0）的 pcap，帧由调用方给出 */
function buildPcap(frames: number[][]): ArrayBuffer {
  const total = 24 + frames.reduce((n, f) => n + 16 + f.length, 0);
  const buf = new Uint8Array(total);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 0, true); // linktype 0 = 802.11 裸帧
  let p = 24;
  frames.forEach((f, i) => {
    dv.setUint32(p, 1700000000 + i, true);
    dv.setUint32(p + 4, 0, true);
    dv.setUint32(p + 8, f.length, true);
    dv.setUint32(p + 12, f.length, true);
    buf.set(f, p + 16);
    p += 16 + f.length;
  });
  return buf.buffer;
}

/** 下行数据帧（fromDS）：addr1=RA addr2=TA(AP) addr3=SA */
function dlFrame(ra: string, ta: string, sa: string): number[] {
  return [
    0x08, 0x02, // fc: type=2 data, fromDS
    0, 0,
    ...mac(ra), ...mac(ta), ...mac(sa),
    0x10, 0x00, // seq
    0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1,
    0x1f, 0x90, 0x00, 0x35, 0x00, 0x14, 0, 0,
  ];
}

/** 上行数据帧（toDS）：addr1=BSSID addr2=STA addr3=DA */
function ulFrame(bssid: string, sta: string, da: string): number[] {
  return [
    0x08, 0x01, // fc: type=2 data, toDS
    0, 0,
    ...mac(bssid), ...mac(sta), ...mac(da),
    0x10, 0x00,
    0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1,
    0x1f, 0x90, 0x00, 0x35, 0x00, 0x14, 0, 0,
  ];
}

const AP = '9C:2F:71:A4:5D:0B';
const STA1 = '00:11:D9:0F:59:56';
const STA2 = '00:11:D9:0F:59:C2';
const BCAST = 'FF:FF:FF:FF:FF:FF';
const MDNS = '01:00:5E:00:00:FB';

describe('isGroupMac', () => {
  it('识别广播与 IPv4 组播地址', () => {
    expect(isGroupMac(BCAST)).toBe(true);
    expect(isGroupMac(MDNS)).toBe(true);
    expect(isGroupMac('33:33:00:00:00:01')).toBe(true); // IPv6 组播
  });
  it('单播地址不算组播', () => {
    expect(isGroupMac(AP)).toBe(false);
    expect(isGroupMac(STA1)).toBe(false);
    expect(isGroupMac(undefined)).toBe(false);
  });
});

describe('下行帧广播/组播地址归属', () => {
  it('RA 为广播时不再把广播地址当成 STA', () => {
    const buf = buildPcap([dlFrame(BCAST, AP, STA1)]);
    const { frames } = parsePcap(buf);
    expect(frames).toHaveLength(1);
    const f = frames[0];
    expect(f.dir).toBe('dl');
    expect(f.apMac).toBe(AP);
    expect(f.staMac).toBe(STA1); // 归属取 addr3（源地址）
    expect(f.groupAddr).toBe(BCAST);
  });

  it('RA 为 IPv4 组播（mDNS）时归属取 addr3', () => {
    const buf = buildPcap([dlFrame(MDNS, AP, STA2)]);
    const { frames } = parsePcap(buf);
    expect(frames[0].staMac).toBe(STA2);
    expect(frames[0].groupAddr).toBe(MDNS);
  });

  it('RA 与 addr3 都是组播时无 STA 归属', () => {
    const buf = buildPcap([dlFrame(BCAST, AP, MDNS)]);
    const { frames } = parsePcap(buf);
    expect(frames[0].staMac).toBeUndefined();
    expect(frames[0].apMac).toBe(AP);
  });

  it('RA 为单播时行为不变', () => {
    const buf = buildPcap([dlFrame(STA1, AP, 'AA:BB:CC:DD:EE:01')]);
    const { frames } = parsePcap(buf);
    expect(frames[0].staMac).toBe(STA1);
    expect(frames[0].groupAddr).toBeUndefined();
  });
});

describe('上行帧 DA 为广播/组播时不再造出伪 AP', () => {
  it('上行 ARP 广播帧的 AP 归属取 addr1(BSSID)', () => {
    const buf = buildPcap([ulFrame(AP, STA1, BCAST)]);
    const { frames } = parsePcap(buf);
    expect(frames[0].dir).toBe('ul');
    expect(frames[0].staMac).toBe(STA1);
    expect(frames[0].apMac).toBe(AP);
    expect(frames[0].groupAddr).toBe(BCAST);
  });
});

describe('目标组 STA 计数不再被广播/组播污染', () => {
  it('4 个真实 STA + 广播/组播下行帧，STA 数仍为 4', () => {
    const stas = [STA1, STA2, '00:11:D9:0F:59:FA', '1C:C8:C1:53:82:D2'];
    const frames: number[][] = [];
    for (const s of stas) {
      frames.push(ulFrame(AP, s, '10.0.0.1'));
      frames.push(dlFrame(s, AP, '10.0.0.1'));
    }
    // 广播 + mDNS 下行帧：旧实现会各造出一个伪 STA
    frames.push(dlFrame(BCAST, AP, STA1));
    frames.push(dlFrame(MDNS, AP, STA2));
    // 上行广播帧（ARP/mDNS）：旧实现会把广播 DA 当成 BSSID，造出伪 AP
    frames.push(ulFrame(AP, STA1, BCAST));
    frames.push(ulFrame(AP, STA2, MDNS));

    const { frames: parsed } = parsePcap(buildPcap(frames));
    const groups = detectTargetGroups(parsed);
    expect(groups).toHaveLength(1);
    expect(groups[0].bssid).toBe(AP);
    expect(groups[0].stas).toHaveLength(4);
    expect(groups[0].stas.map((s) => s.mac).sort()).toEqual([...stas].sort());
  });
});
