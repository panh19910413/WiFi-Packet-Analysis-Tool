import { describe, it, expect } from 'vitest';
import { parsePcap } from '../src/lib/pcap-parser';

/**
 * 真实设备抓包的 Radiotap 常带 2~3 个 present word（Ext 位串成链），
 * 且字段只由第一个 word 描述。旧实现固定从 offset 8 开始解析字段，
 * 起点直接落进扩展 present word 里，信道/RSSI/速率整体错位。
 */
function buildThreeWordPcap(): ArrayBuffer {
  const EXT = 1 << 31;
  const w0 = ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | EXT) >>> 0; // TSFT+Flags+Rate+Channel+Signal，且链继续
  const w1 = EXT >>> 0; // 第二个 word：只有 Ext 位，无字段
  const w2 = 0; // 链尾
  const rt: number[] = [0, 0, 0, 0];
  for (const w of [w0, w1, w2]) rt.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  // TSFT(u64)：字段起点 16 已满足 8 字节对齐
  rt.push(1, 0, 0, 0, 0, 0, 0, 0);
  rt.push(0x00); // Flags
  rt.push(108); // Rate = 108 × 500kbps = 54Mbps
  rt.push(5180 & 0xff, (5180 >> 8) & 0xff, 0xa0, 0x00); // Channel: 频点 5180 + flags
  rt.push(212); // Signal i8 = -44
  const itLen = rt.length;
  rt[2] = itLen & 0xff;
  rt[3] = (itLen >> 8) & 0xff;

  const mac = (s: string) => s.split(':').map((h) => parseInt(h, 16));
  const hdr: number[] = [
    0x88, 0x01, 0, 0,
    ...mac('46:db:d2:f5:fe:06'),
    ...mac('aa:bb:cc:dd:ee:ff'),
    ...mac('46:db:d2:f5:fe:06'),
    0x10, 0x00, 0x00, 0x00,
  ];
  const data = new Uint8Array([...rt, ...hdr]);
  // 第二帧：纯 ACK（type=1/subtype=13），802.11 头只有 10 字节
  const ack = new Uint8Array([...rt, 0xd4, 0x00, 0x00, 0x00, ...mac('46:db:d2:f5:fe:06')]);

  const pcap = new Uint8Array(24 + 16 + data.length + 16 + ack.length);
  const dv = new DataView(pcap.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 127, true);
  dv.setUint32(24, 1700000000, true);
  dv.setUint32(28, 0, true);
  dv.setUint32(32, data.length, true);
  dv.setUint32(36, data.length, true);
  pcap.set(data, 40);
  const o2 = 40 + data.length;
  dv.setUint32(o2, 1700000000, true);
  dv.setUint32(o2 + 4, 500000, true);
  dv.setUint32(o2 + 8, ack.length, true);
  dv.setUint32(o2 + 12, ack.length, true);
  pcap.set(ack, o2 + 16);
  return pcap.buffer;
}

describe('Radiotap 多 present word 与 ACK 控制帧', () => {
  const { frames } = parsePcap(buildThreeWordPcap());
  const data = frames[0];
  const ack = frames[1];

  it('三个 present word 时字段仍按正确起点解析', () => {
    expect(data.channelFreqMHz).toBe(5180);
    expect(data.channel).toBe(36);
    expect(data.signalDbmHint).toBe(-44);
    expect(data.rateKbps).toBe(54000);
  });

  it('TSFT 按 8 字节跳过，后续字段不错位', () => {
    expect(data.flags).toBe(0);
    expect(data.fcsError).toBeFalsy();
    expect(data.fcType).toBe(2);
  });

  it('ACK 控制帧不再被长度过滤丢弃', () => {
    expect(ack).toBeDefined();
    expect(ack.fcType).toBe(1);
    expect(ack.subtype).toBe(13);
    expect(ack.addr1).toBe('46:DB:D2:F5:FE:06');
    // 控制帧无 A2/A3，不能凭空造出地址
    expect(ack.addr2).toBeUndefined();
    expect(ack.addr3).toBeUndefined();
    // 控制帧不参与 DS 方向判定，避免产生「以 STA 为 BSSID」的伪 AP
    expect(ack.dir).toBe('unknown');
    expect(ack.apMac).toBeUndefined();
    expect(ack.signalDbmHint).toBe(-44);
  });
});
