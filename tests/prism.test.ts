import { describe, it, expect } from 'vitest';
import { parsePcap, analyzePcap } from '@/lib/pcap-parser';

// Prism 封装（LINKTYPE_PRISM_HEADER = 119）真实存在于 Cisco/Aironet 等嗅探抓包里：
// 头部长度由 offset 4 的 msglen 字段给出，802.11 帧紧随其后。
// 旧实现只识别 147，导致整批 Prism 抓包解析出 0 帧（实测 voip_roaming_session 4567 帧全丢）。

const STA = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const AP = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
const DA = [0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];

function prismHeader(msglen: number): Uint8Array {
  const h = new Uint8Array(msglen);
  h[0] = 0x44; // version
  h[4] = msglen & 0xff;
  h[5] = (msglen >> 8) & 0xff;
  return h;
}

/** toDS 上行数据帧：addr1=BSSID(AP) addr2=SA(STA) addr3=DA */
function ulFrame(): Uint8Array {
  const f = new Uint8Array(24 + 8);
  f[0] = 0x08; // 版本 0 / type 2 / subtype 0
  f[1] = 0x01; // toDS
  f.set(AP, 4); f.set(STA, 10); f.set(DA, 16);
  f[24] = 0xaa; f[25] = 0xaa; f[26] = 0x03; f[27] = 0x00; f[28] = 0x00; f[29] = 0x00; f[30] = 0x08; f[31] = 0x00;
  return f;
}

function buildPcap(msglen: number, count: number): ArrayBuffer {
  const parts: Uint8Array[] = [];
  const hdr = new Uint8Array(24);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 119, true); // LINKTYPE_PRISM_HEADER
  parts.push(hdr);
  for (let i = 0; i < count; i++) {
    const body = ulFrame();
    const pkt = new Uint8Array(prismHeader(msglen).length + body.length);
    pkt.set(prismHeader(msglen), 0);
    pkt.set(body, msglen);
    const ph = new Uint8Array(16);
    const pdv = new DataView(ph.buffer);
    pdv.setUint32(0, 1700000000 + i, true);
    pdv.setUint32(8, pkt.length, true);
    pdv.setUint32(12, pkt.length, true);
    parts.push(ph, pkt);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out.buffer as ArrayBuffer;
}

describe('Prism 封装解析', () => {
  it('linktype 119 按 msglen 跳头并解出 802.11 地址', () => {
    const { frames, linktype } = parsePcap(buildPcap(144, 4));
    expect(linktype).toBe(119);
    expect(frames.length).toBe(4);
    for (const f of frames) {
      expect(f.fcType).toBe(2);
      expect(f.apMac).toBe('66:77:88:99:AA:BB');
      expect(f.staMac).toBe('00:11:22:33:44:55');
      expect(f.dir).toBe('ul');
    }
  });

  it('msglen 非 144 时同样按实际头长对齐', () => {
    const { frames } = parsePcap(buildPcap(120, 3));
    expect(frames.length).toBe(3);
    expect(frames[0].apMac).toBe('66:77:88:99:AA:BB');
    expect(frames[0].staMac).toBe('00:11:22:33:44:55');
  });

  it('Prism 抓包能聚合出 STA-AP 流（不再 0 流）', () => {
    const s = analyzePcap(buildPcap(144, 6), 'prism.pcap', 1000);
    expect(s.totalFrames).toBe(6);
    expect(s.flows.length).toBe(1);
    expect(s.flows[0].frames.length).toBe(6);
  });
});
