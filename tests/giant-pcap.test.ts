// ============ 几十 GB 虚拟 pcap 合成器 + 流式扫描链路回归 ============
// 沙箱大文件测试常规方案：不写真实磁盘，用「虚拟 FileSystemFileHandle」按需生成帧字节，
// 让 scanPcapIndex / makeAsyncFrameReader / readRawRange 全链路在 GiB 级逻辑大小下跑通。
import { describe, expect, it } from 'vitest';
import {
  GIANT_ANCHOR_FRAMES,
  GIANT_FRAME_BYTES,
  GIANT_RADIOTAP_BYTES,
  GIANT_RECORD_BYTES,
  giantFrameBytes,
  giantFrameCount,
  giantSlice,
  makeGiantPcapHandle,
} from '@/lib/giant-pcap-synth';
import { MAX_INDEX_FRAMES, makeAsyncFrameReader, readRawRange, scanPcapIndex } from '@/lib/pcap-index';

const MiB = 1024 * 1024;
const toI8 = (v: number) => (v << 24) >> 24;

describe('giant-pcap-synth 虚拟合成器', () => {
  it('global header 为经典 pcap LE magic，linktype=127', () => {
    const gh = giantSlice(0, 24);
    const dv = new DataView(gh.buffer);
    expect(dv.getUint32(0, true)).toBe(0xa1b2c3d4);
    expect(dv.getUint16(20, true)).toBe(127);
  });

  it('Radiotap 头按标准位序排布：it_len=13 / present=0x28 / Channel@8 / dBm Signal@12', () => {
    const b = giantFrameBytes(0);
    // present=0x28 → 只有 bit3(Channel: u16 freq + u16 flags) 与 bit5(dBm Ant Signal: i8)
    expect(b[2]).toBe(GIANT_RADIOTAP_BYTES);
    expect(b[2]).toBe(13);
    expect(b[4]).toBe(0x28);
    expect(b[5]).toBe(0);
    expect(b[8] | (b[9] << 8)).toBe(2412); // 信道 1 的中心频点
    expect(b[10] | (b[11] << 8)).toBe(0);  // channel flags
    expect(toI8(b[12])).toBe(-55);         // 合法 dBm 值域
    // 弱信号锚点必须是 -95，否则弱信号诊断永远命中不了合成样本
    expect(toI8(giantFrameBytes(GIANT_ANCHOR_FRAMES[2])[12])).toBe(-95);
    // 802.11 部分紧接在 it_len 之后：首个字节是 Beacon 的 Frame Control 低字节
    expect(b[GIANT_RADIOTAP_BYTES]).toBe(0x80);
  });

  it('record header 与帧体拼接自洽：capLen 等于实际帧长且可还原完整帧', () => {
    const rec = giantSlice(24, 24 + GIANT_RECORD_BYTES);
    const dv = new DataView(rec.buffer);
    expect(dv.getUint32(8, true)).toBe(GIANT_FRAME_BYTES);
    expect(dv.getUint32(12, true)).toBe(GIANT_FRAME_BYTES);
    // 帧体部分应与 giantFrameBytes(0) 完全一致
    const body = rec.subarray(16);
    const ref = giantFrameBytes(0).subarray(0, GIANT_FRAME_BYTES);
    expect(body.length).toBe(GIANT_FRAME_BYTES);
    expect(Array.from(body)).toEqual(Array.from(ref));
  });

  it('跨记录边界切片仍返回连续正确字节', () => {
    // 从第 1 帧中部读到第 3 帧开头
    const start = 24 + GIANT_RECORD_BYTES + 40;
    const end = 24 + 3 * GIANT_RECORD_BYTES - 10;
    const a = giantSlice(start, end);
    const b = Buffer.concat([Buffer.from(giantSlice(start, end))]);
    expect(a.length).toBe(end - start);
    // 与逐段拼接结果一致（确定性纯函数）
    const c = Buffer.concat([
      Buffer.from(giantSlice(start, 24 + 2 * GIANT_RECORD_BYTES)),
      Buffer.from(giantSlice(24 + 2 * GIANT_RECORD_BYTES, end)),
    ]);
    expect(Buffer.compare(b, c)).toBe(0);
  });

  it('超出 totalSize 的区间被裁剪，空洞区返回零', () => {
    const size = 24 + 5 * GIANT_RECORD_BYTES;
    const tail = giantSlice(size - 10, size + 100, size);
    expect(tail.length).toBe(10);
    const beyond = giantSlice(size + 10, size + 50, size);
    expect(beyond.length).toBe(0);
  });
});

describe('scanPcapIndex 虚拟句柄流式扫描', () => {
  it('小虚拟文件（~1MiB）全量索引，帧数与元数据正确', async () => {
    const frames = Math.floor((MiB - 24) / GIANT_RECORD_BYTES);
    const size = 24 + frames * GIANT_RECORD_BYTES;
    const handle = makeGiantPcapHandle(size);
    const r = await scanPcapIndex(handle as never);
    expect(r.linktype).toBe(127);
    expect(r.fileSize).toBe(size);
    expect(r.truncated).toBe(false);
    expect(r.frames.length).toBe(frames);
    expect(giantFrameCount(size)).toBe(frames);
    const f0 = r.frames[0];
    expect(f0.offset).toBe(24);
    expect(f0.capturedLen).toBe(GIANT_FRAME_BYTES);
    expect(f0.index).toBe(1); // 解析器 index 从 1 起（与 pcap-parser decodeFrame 口径一致）
    // Radiotap 字段必须真正被解析出来：错位时这里的信道/频点/信号全是 undefined
    expect(f0.channel).toBe(1);
    expect(f0.channelFreqMHz).toBe(2412);
    expect(f0.band).toBe('2.4G');
    expect(f0.signalDbmHint).toBe(-55);
    // Beacon 帧应解析出 SSID
    const beacon = r.frames.find((f) => f.ssid === 'GBTESTAP01');
    expect(beacon).toBeTruthy();
  }, 30000);

  it('超过索引预算时诚实截断并给出警告（小预算快速回归）', async () => {
    // 完整跑 MAX_INDEX_FRAMES(3000万) 需数十分钟，不适合 CI；
    // 用 maxFrames 参数把预算降为 5000 帧，验证同一截断分支与「索引预算」警告文案契约。
    const budget = 5_000;
    const n = budget + 100;
    const size = 24 + n * GIANT_RECORD_BYTES;
    const handle = makeGiantPcapHandle(size);
    const r = await scanPcapIndex(handle as never, undefined, undefined, budget);
    expect(r.truncated).toBe(true);
    expect(r.frames.length).toBe(budget);
    expect(r.warnings.some((w) => w.includes('索引预算'))).toBe(true);
    expect(MAX_INDEX_FRAMES).toBeGreaterThan(budget);
  }, 60000);

  it('AbortSignal 取消扫描抛出 AbortError', async () => {
    const handle = makeGiantPcapHandle(24 + 100_000 * GIANT_RECORD_BYTES);
    const ac = new AbortController();
    ac.abort();
    await expect(scanPcapIndex(handle as never, undefined, ac.signal)).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('makeAsyncFrameReader 按 offset 回读帧字节与合成器一致', async () => {
    const size = 24 + 1000 * GIANT_RECORD_BYTES;
    const handle = makeGiantPcapHandle(size);
    const r = await scanPcapIndex(handle as never);
    const reader = makeAsyncFrameReader(handle as never);
    const target = r.frames[500];
    const bytes = await reader(target);
    expect(bytes).toBeTruthy();
    expect(Array.from(bytes!)).toEqual(Array.from(giantFrameBytes(500)));
  }, 30000);

  it('readRawRange 连续区间读取长度正确', async () => {
    const size = 24 + 1000 * GIANT_RECORD_BYTES;
    const handle = makeGiantPcapHandle(size);
    const raw = await readRawRange(handle as never, 24, 24 + 10 * GIANT_RECORD_BYTES);
    expect(raw.length).toBe(10 * GIANT_RECORD_BYTES);
  });
});
