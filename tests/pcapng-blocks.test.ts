// ============ pcapng 块解析：SHB 魔数/字节序/未知块/选项偏移/carry 续扫 ============
// 「遇到未知 pcapng 块类型，停止扫描」的根因是 6 处口径错误：
// SHB 魔数写成 0x1a0d0d0a、块类型恒按小端读、白名单外直接中断、BOM 判定写反、
// IDB option 起点 +20（规范 +16）、carry 续扫起点重复读整块。
// 这里用手工构造的 pcapng 字节流锁住这 6 条，避免回归。
import { describe, expect, it } from 'vitest';
import { parsePcap } from '@/lib/pcap-parser';
import { scanPcapIndex } from '@/lib/pcap-index';

const SHB = 0x0a0d0d0a;
const IDB = 0x00000001;
const EPB = 0x00000006;
const NRB = 0x00000004;
/** 秒 → 默认微秒精度下的时间戳计数 */
const usec = (sec: number) => sec * 1e6;

/** 84 字节链路层帧（linktype=1，Ethernet II + 填充），不带 radiotap */
function ethFrame(): Uint8Array {
  const b = new Uint8Array(84);
  b.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0);
  b.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 6);
  b.set([0x08, 0x00], 12); // IPv4
  b[14] = 0x45;
  return b;
}

const w32 = (v: number, le: boolean) =>
  le
    ? [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]
    : [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const w16 = (v: number, le: boolean) => (le ? [v & 0xff, (v >>> 8) & 0xff] : [(v >>> 8) & 0xff, v & 0xff]);

/** SHB：类型字段字节序中立，byte-order magic 恒按小端书写 */
function shb(le: boolean): number[] {
  return [
    ...w32(SHB, le), ...w32(28, le), ...w32(0x1a2b3c4d, le), ...w16(1, le), ...w16(0, le),
    ...w32(0xffffffff, le), ...w32(0xffffffff, le), ...w32(28, le),
  ];
}

/** IDB：linktype + 保留 + snaplen，可选附 if_tsresol 选项（code=9） */
function idb(le: boolean, tsresol?: number): number[] {
  const opt = tsresol === undefined ? [] : [9, 0, 1, 0, tsresol, 0, 0, 0, 0, 0, 1, 0];
  const total = 16 + opt.length + 4;
  return [
    ...w32(IDB, le), ...w32(total, le), ...w16(1, le), ...w16(0, le), ...w32(65535, le),
    ...opt, ...w32(total, le),
  ];
}

/** EPB：interface 0 + 64 位时间戳（原始计数）+ 长度 + 帧体 + 尾长 */
function epb(le: boolean, tsUnits: number, data: Uint8Array): number[] {
  const pad = (4 - (data.length % 4)) % 4;
  // 块长 = 头 28（类型/长度/ifid/ts_hi/ts_lo/cap/orig）+ 帧体 + 填充 + 尾长 4
  const total = 28 + data.length + pad + 4;
  const hi = Math.floor(tsUnits / 4294967296);
  const lo = tsUnits % 4294967296;
  return [
    ...w32(EPB, le), ...w32(total, le), ...w32(0, le),
    ...w32(hi, le), ...w32(lo, le), ...w32(data.length, le), ...w32(data.length, le),
    ...Array.from(data), ...new Array(pad).fill(0), ...w32(total, le),
  ];
}

/** NRB（名称解析块）：本项目不解析，但必须整块跳过而不是中断 */
function nrb(le: boolean): number[] {
  // 块长 = 头 8 + record(type 2 + len 2 + value 4) + 尾长 4
  const total = 20;
  return [...w32(NRB, le), ...w32(total, le), ...w32(0, le), ...w32(1, le), ...w32(total, le)];
}

const toBuf = (bytes: number[]): ArrayBuffer => new Uint8Array(bytes).buffer as ArrayBuffer;

/** 最小 FSA 句柄（File 自带 size，可被 scanPcapIndex 切片） */
function handleOf(bytes: number[]): { getFile(): Promise<File> } {
  return { getFile: async () => new File([new Uint8Array(bytes).buffer as ArrayBuffer], 'x.pcapng') };
}

describe('parsePcap（内存）pcapng 块解析', () => {
  it('小端 pcapng：SHB 魔数正确识别，EPB 解出帧', () => {
    const r = parsePcap(toBuf([...shb(true), ...idb(true), ...epb(true, usec(100), ethFrame())]));
    expect(r.frames.length).toBe(1);
    expect(r.linktype).toBe(1);
    expect(r.frames[0].tsMs).toBe(100_000);
  });

  it('大端 pcapng：块类型与长度按节字节序读，帧不被漏掉', () => {
    const body = ethFrame();
    const r = parsePcap(toBuf([...shb(false), ...idb(false), ...epb(false, usec(42), body), ...epb(false, usec(43), body)]));
    expect(r.frames.length).toBe(2);
    expect(r.frames.map((f) => f.tsMs)).toEqual([42_000, 43_000]);
  });

  it('未知块类型 NRB 整块跳过，后续 EPB 继续解析', () => {
    const r = parsePcap(toBuf([...shb(true), ...idb(true), ...nrb(true), ...epb(true, usec(7), ethFrame())]));
    expect(r.frames.length).toBe(1);
    expect(r.frames[0].tsMs).toBe(7_000);
    expect(r.warnings.some((w) => w.includes('未识别块类型'))).toBe(true);
  });

  it('IDB option 自 +16 起：if_tsresol=9（纳秒）被正确读到', () => {
    // tsresol=9 → ifTsRes=1e-9；时间戳计数 1e9 表示 1 秒
    const r = parsePcap(toBuf([...shb(true), ...idb(true, 9), ...epb(true, 1e9, ethFrame())]));
    expect(r.frames.length).toBe(1);
    expect(r.frames[0].tsMs).toBe(1000);
  });

  it('IDB option 起点若是 +20 会读到错位数据：验证 tsresol 不被误读成 0', () => {
    // 无 option 的 IDB：+20 起落在块尾长度字段上，纳秒精度会污染时间戳（放大 1000 倍）
    const r = parsePcap(toBuf([...shb(true), ...idb(true), ...epb(true, usec(3), ethFrame())]));
    expect(r.frames[0].tsMs).toBe(3_000);
  });
});

describe('scanPcapIndex（流式）pcapng 块解析', () => {
  it('流式链路同样支持大端文件与未知块跳过', async () => {
    const bytes = [...shb(false), ...idb(false), ...nrb(false), ...epb(false, usec(5), ethFrame())];
    const r = await scanPcapIndex(handleOf(bytes) as never);
    expect(r.frames.length).toBe(1);
    expect(r.frames[0].tsMs).toBe(5_000);
    expect(r.warnings.some((w) => w.includes('未识别块类型'))).toBe(true);
  });

  it('chunk 边界落在块中间：carry 续扫不丢帧也不重复计数', async () => {
    const one = epb(true, usec(10), ethFrame());
    const head = [...shb(true), ...idb(true)];
    const bytes = [...head, ...one, ...one, ...one];
    const chunkSize = head.length + one.length + Math.floor(one.length / 2);
    const r = await scanPcapIndex(handleOf(bytes) as never, undefined, undefined, undefined, chunkSize);
    expect(r.frames.length).toBe(3);
    expect(r.frames.map((f) => f.index)).toEqual([1, 2, 3]);
    expect(r.frames.map((f) => f.offset)).toEqual([
      head.length,
      head.length + one.length,
      head.length + 2 * one.length,
    ]);
  });

  it('单个块大于 chunk 时整块单独读入（巨型块分支）', async () => {
    const head = [...shb(true), ...idb(true)];
    const r = await scanPcapIndex(handleOf([...head, ...epb(true, usec(11), ethFrame())]) as never, undefined, undefined, undefined, 40);
    expect(r.frames.length).toBe(1);
    expect(r.frames[0].tsMs).toBe(11_000);
    expect(r.frames[0].offset).toBe(head.length);
  });

  it('流式模式 IDB 纳秒精度与内存模式同口径', async () => {
    const bytes = [...shb(true), ...idb(true, 9), ...epb(true, 1e9, ethFrame())];
    const r = await scanPcapIndex(handleOf(bytes) as never);
    expect(r.frames[0].tsMs).toBe(1000);
  });
});
