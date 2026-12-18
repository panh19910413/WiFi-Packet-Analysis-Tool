// ============ 经典 pcap 的字节序 × 时间戳精度四种组合 ============
// 真实抓包可能来自 32/64 位机器或非 x86 采集端，也可能是 tcpdump -j 选的纳秒精度：
// 微秒 LE(0xa1b2c3d4) / 微秒 BE(0xd4c3b2a1) / 纳秒 LE(0xa1b23c4d) / 纳秒 BE(0x4d3cb2a1)。
// 漏一种就是「魔数不匹配，文件打不开」或「时间线放大 1000 倍」，这里四种全锁住。
import { describe, expect, it } from 'vitest';
import { parsePcap } from '@/lib/pcap-parser';
import { scanPcapIndex } from '@/lib/pcap-index';
import { buildSubPcapFromSegments } from '@/lib/pcap-export';

/** 84 字节 Ethernet 帧，绝对时间 10s（= 10_000 us / 10_000_000 ns） */
const FRAME = (() => {
  const b = new Uint8Array(84);
  b.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0);
  b.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 6);
  b.set([0x08, 0x00], 12);
  b[14] = 0x45;
  return b;
})();

const w32 = (v: number, le: boolean) =>
  le
    ? [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]
    : [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const w16 = (v: number, le: boolean) => (le ? [v & 0xff, (v >>> 8) & 0xff] : [(v >>> 8) & 0xff, v & 0xff]);

/** 构造经典 pcap：magicBytes 决定精度与字节序；tsFrac 为秒以下的小数部分计数 */
function buildPcap(opts: {
  magicBytes: number[];
  le: boolean;
  tsSec: number;
  tsFrac: number;
  frames: number;
}): Uint8Array {
  const { magicBytes, le, tsSec, tsFrac } = opts;
  const out: number[] = [
    ...magicBytes,
    ...w16(2, le), ...w16(4, le), ...w32(0, le), ...w32(0, le),
    ...w32(65535, le), ...w32(1, le), // snaplen, LINKTYPE_ETHERNET
  ];
  for (let i = 0; i < opts.frames; i++) {
    out.push(...w32(tsSec + i, le), ...w32(tsFrac, le), ...w32(FRAME.length, le), ...w32(FRAME.length, le));
    out.push(...Array.from(FRAME));
  }
  return new Uint8Array(out);
}

const toBuf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
const handleOf = (b: Uint8Array) => ({ getFile: async () => new File([toBuf(b)], 'x.pcap') });

/** 四种组合：魔数字节、字节序、每秒计数、名称 */
const VARIANTS = [
  { name: '微秒 小端', magicBytes: [0xd4, 0xc3, 0xb2, 0xa1], le: true, perSec: 1e6, tsFrac: 500_000 },
  { name: '微秒 大端', magicBytes: [0xa1, 0xb2, 0xc3, 0xd4], le: false, perSec: 1e6, tsFrac: 500_000 },
  { name: '纳秒 小端', magicBytes: [0x4d, 0x3c, 0xb2, 0xa1], le: true, perSec: 1e9, tsFrac: 500_000_000 },
  { name: '纳秒 大端', magicBytes: [0xa1, 0xb2, 0x3c, 0x4d], le: false, perSec: 1e9, tsFrac: 500_000_000 },
];

describe.each(VARIANTS)('经典 pcap · $name', (v) => {
  const bytes = buildPcap({ magicBytes: v.magicBytes, le: v.le, tsSec: 10, tsFrac: v.tsFrac, frames: 3 });

  it('内存解析：linktype=1、帧数正确、时间戳按精度换算', () => {
    const r = parsePcap(toBuf(bytes));
    expect(r.linktype).toBe(1);
    expect(r.frames.length).toBe(3);
    // 10s + 0.5s = 10500 ms（纳秒若按微秒算会变成 10s+500000s，明显错）
    expect(r.frames.map((f) => f.tsMs)).toEqual([10_500, 11_500, 12_500]);
    expect(r.frames[0].offset).toBe(24);
  });

  it('流式索引：同口径解析，帧偏移与时间戳一致', async () => {
    const r = await scanPcapIndex(handleOf(bytes) as never);
    expect(r.linktype).toBe(1);
    expect(r.frames.length).toBe(3);
    expect(r.frames.map((f) => f.tsMs)).toEqual([10_500, 11_500, 12_500]);
    expect(r.frames.map((f) => f.offset)).toEqual([24, 24 + 16 + 84, 24 + 2 * (16 + 84)]);
  });
});

describe('纳秒精度必须给出提示', () => {
  it('纳秒 pcap 解析时带出精度警告，微秒不打扰用户', () => {
    const ns = parsePcap(toBuf(buildPcap({ magicBytes: [0x4d, 0x3c, 0xb2, 0xa1], le: true, tsSec: 1, tsFrac: 0, frames: 1 })));
    expect(ns.warnings.some((w) => w.includes('纳秒'))).toBe(true);
    const us = parsePcap(toBuf(buildPcap({ magicBytes: [0xd4, 0xc3, 0xb2, 0xa1], le: true, tsSec: 1, tsFrac: 0, frames: 1 })));
    expect(us.warnings.some((w) => w.includes('纳秒'))).toBe(false);
  });
});

describe('pcapng 源导出为经典 pcap（容器自洽）', () => {
  it('导出文件是合法经典 pcap，帧体取自 EPB 数据区而非整块拷贝', async () => {
    // 最小 pcapng：SHB(28) + IDB(20) + EPB(28 + 84 + 4)
    const frame = Array.from(FRAME);
    const shb = [...w32(0x0a0d0d0a, true), ...w32(28, true), ...w32(0x1a2b3c4d, true), ...w16(1, true), ...w16(0, true), ...w32(0xffffffff, true), ...w32(0xffffffff, true), ...w32(28, true)];
    const idb = [...w32(1, true), ...w32(20, true), ...w16(1, true), ...w16(0, true), ...w32(65535, true), ...w32(20, true)];
    const epbTotal = 28 + 84 + 4;
    const tsUnits = 10_500_000; // 默认微秒精度 → 10.5s
    const epb = [
      ...w32(6, true), ...w32(epbTotal, true), ...w32(0, true),
      ...w32(0, true), ...w32(tsUnits, true), ...w32(84, true), ...w32(84, true),
      ...frame, ...w32(epbTotal, true),
    ];
    const ng = new Uint8Array([...shb, ...idb, ...epb]);
    const parsed = parsePcap(toBuf(ng));
    expect(parsed.frames.length).toBe(1);
    expect(parsed.frames[0].offset).toBe(48); // SHB 28 + IDB 20

    const blob = buildSubPcapFromSegments(toBuf(ng), 1, parsed.frames, 0);
    expect(blob.size).toBe(24 + 16 + 84);
    const out = new DataView(await blob.arrayBuffer());
    expect(out.getUint32(0, true)).toBe(0xa1b2c3d4); // 不是 EPB 块类型 6
    expect(out.getUint32(24, true)).toBe(10);
    expect(out.getUint32(28, true)).toBe(500_000);
    expect(out.getUint32(32, true)).toBe(84);
    expect(out.getUint8(40)).toBe(0xff); // 帧体首字节来自 EPB 数据区
    // 导出物应能被自家解析器原样读回
    const back = parsePcap(out.buffer);
    expect(back.frames.length).toBe(1);
    expect(back.frames[0].tsMs).toBe(10_500);
  });
});

describe('导出侧固定小端 + 微秒（自洽性）', () => {
  it('子 pcap 全局头恒为 0xa1b2c3d4 小端，时间戳按微秒写', async () => {
    const src = buildPcap({ magicBytes: [0xa1, 0xb2, 0xc3, 0xd4], le: false, tsSec: 10, tsFrac: 500_000, frames: 1 });
    const buf = toBuf(src);
    const parsed = parsePcap(buf);
    // 传入大端源文件的帧，导出的应是标准小端微秒文件
    const blob = buildSubPcapFromSegments(buf, 1, parsed.frames, 0);
    expect(blob.size).toBe(24 + 16 + 84);
    return blob.arrayBuffer().then((ab) => {
      const dv = new DataView(ab);
      expect(dv.getUint32(0, true)).toBe(0xa1b2c3d4);
      expect(dv.getUint16(4, true)).toBe(2);
      expect(dv.getUint16(6, true)).toBe(4);
      expect(dv.getUint32(24, true)).toBe(10); // 秒
      expect(dv.getUint32(28, true)).toBe(500_000); // 微秒
      expect(dv.getUint32(32, true)).toBe(84); // capLen
    });
  });
});
