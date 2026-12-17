import { describe, it, expect } from 'vitest';
import { parsePcap } from '../src/lib/pcap-parser';

const mac = (s: string) => s.split(':').map((h) => parseInt(h, 16));

/** 构造 802.11 管理帧（Beacon / Probe Response），带 SSID + DS 信道 + RSN IE */
function buildMgmtPcap(subtype: number, ssid: string, channel: number): ArrayBuffer {
  const ssidBytes = Array.from(new TextEncoder().encode(ssid));
  const ies: number[] = [
    0, ssidBytes.length, ...ssidBytes, // SSID IE
    3, 1, channel, // DS Parameter Set
    48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x80, 0x00, // RSN IE（MFPC）
  ];
  const hdr: number[] = [
    subtype << 4, 0x00, // fc: type=0 mgmt（bit2-3=0），subtype 占 bit4-7
    0, 0,
    ...mac('ff:ff:ff:ff:ff:ff'), // addr1 = DA
    ...mac('46:db:d2:f5:fe:06'), // addr2 = BSSID
    ...mac('46:db:d2:f5:fe:06'), // addr3
    0x10, 0x00, // seq
    0, 0, 0, 0, 0, 0, 0, 0, // timestamp
    0x64, 0x00, // beacon interval
    0x11, 0x04, // capability
    ...ies,
  ];
  const frame = new Uint8Array(hdr);
  const pcap = new Uint8Array(24 + 16 + frame.length);
  const dv = new DataView(pcap.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 105, true); // linktype 105 = 802.11（无 radiotap）
  dv.setUint32(24, 1700000000, true);
  dv.setUint32(32, frame.length, true);
  dv.setUint32(36, frame.length, true);
  pcap.set(frame, 40);
  return pcap.buffer;
}

describe('Probe Response 与 Beacon 的 SSID 提取', () => {
  it('Probe Response 能提取 SSID、信道与 PMF 能力', () => {
    const { frames } = parsePcap(buildMgmtPcap(5, 'Yealink-071514-5G', 48));
    const f = frames[0];
    expect(f.subtype).toBe(5);
    expect(f.ssid).toBe('Yealink-071514-5G');
    expect(f.channel).toBe(48);
    expect(f.pmfCapable).toBe(true);
  });

  it('Beacon 在 SSID 之后仍能解析 DS 信道与 RSN', () => {
    const { frames } = parsePcap(buildMgmtPcap(8, 'Yealink-071514-5G', 48));
    const f = frames[0];
    expect(f.subtype).toBe(8);
    expect(f.ssid).toBe('Yealink-071514-5G');
    expect(f.channel).toBe(48);
    expect(f.pmfCapable).toBe(true);
  });

  it('SSID IE 长度为 0 时标记隐藏网络', () => {
    const { frames } = parsePcap(buildMgmtPcap(5, '', 36));
    const f = frames[0];
    expect(f.ssid).toBeUndefined();
    expect(f.hiddenSsid).toBe(true);
  });
});
