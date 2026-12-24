import { describe, it, expect } from 'vitest';
import { parsePcap } from '../src/lib/pcap-parser';

/** 构造带 Radiotap 的 802.11 QoS 数据帧，验证字段偏移与有符号解析 */
function buildRadiotapPcap(): ArrayBuffer {
  // bit14 = RX flags：FCS 错误标记实际由这里解析，原构造漏了该位，FCS 用例永远不成立
  const present = (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 11) | (1 << 14);
  const rt: number[] = [0, 0, 0, 0, present & 0xff, (present >> 8) & 0xff, (present >> 16) & 0xff, (present >> 24) & 0xff];
  rt.push(108); // bit2 Rate: 108*0.5 = 54Mbps
  while (rt.length % 2) rt.push(0);
  rt.push(5180 & 0xff, (5180 >> 8) & 0xff, 0xa0, 0x00); // bit3 Channel: freq=5180(ch36) + flags
  rt.push(212); // bit5 Signal: i8 = -44
  rt.push(161); // bit6 Noise: i8 = -95
  while (rt.length % 2) rt.push(0);
  rt.push(0); // bit11 Antenna(u8)
  while (rt.length % 2) rt.push(0);
  rt.push(0x40, 0x00); // bit14 RX flags(u16) bit6 = FCS bad
  const itLen = rt.length;
  rt[2] = itLen & 0xff; rt[3] = (itLen >> 8) & 0xff;

  const mac = (s: string) => s.split(':').map((h) => parseInt(h, 16));
  const hdr: number[] = [
    0x88, 0x01, // fc: type=2 data, subtype=8 QoS, toDS
    0, 0,
    ...mac('46:db:d2:f5:fe:06'), // addr1 = BSSID
    ...mac('aa:bb:cc:dd:ee:ff'), // addr2 = STA
    ...mac('46:db:d2:f5:fe:06'), // addr3
    0x10, 0x00, // seq
    0x00, 0x00, // QoS control
    0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, // LLC/SNAP + IPv4
    0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1,
    0x1f, 0x90, 0x00, 0x35, 0x00, 0x14, 0, 0, // UDP 8080 -> 53
  ];
  const frame = new Uint8Array([...rt, ...hdr]);
  const pcap = new Uint8Array(24 + 16 + frame.length);
  const dv = new DataView(pcap.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 127, true); // linktype 127 = radiotap
  dv.setUint32(24, 1700000000, true);
  dv.setUint32(32, frame.length, true);
  dv.setUint32(36, frame.length, true);
  pcap.set(frame, 40);
  return pcap.buffer;
}

describe('Radiotap 字段解析修复', () => {
  const { frames } = parsePcap(buildRadiotapPcap());
  const f = frames[0];

  it('Channel 按 4 字节解析，频点与信道正确', () => {
    expect(f.channelFreqMHz).toBe(5180);
    expect(f.channel).toBe(36);
    expect(f.band).toBe('5G');
  });

  it('Signal/Noise 按有符号 i8 解析', () => {
    expect(f.signalDbmHint).toBe(-44);
    expect(f.noiseDbm).toBe(-95);
  });

  it('Rate 按 500kbps 单位换算为 kbps', () => {
    // 原始字节 108 = 54Mbps = 54000kbps；旧实现写成 raw/2，空口时长会放大 1000 倍
    expect(f.rateKbps).toBe(54000);
  });

  it('RX flags bit6 标记 FCS 错误', () => {
    expect(f.fcsError).toBe(true);
  });

  it('QoS 数据帧头部长度正确，L3 解析不被错位', () => {
    expect(f.fcType).toBe(2);
    expect(f.subtype).toBe(8);
    expect(f.dir).toBe('ul');
    expect(f.srcIP).toBe('192.168.1.10');
    expect(f.dstIP).toBe('192.168.1.1');
    expect(f.srcPort).toBe(8080);
    expect(f.dstPort).toBe(53);
  });
});
