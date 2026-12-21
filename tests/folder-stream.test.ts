// ============ 超大文件夹流式载入：分文件帧预算 + 逐文件分块索引 ============
// 复现审计限制：13 个文件 / 34.76GB 的目录，旧实现按「从第一个文件开始数到 500 万帧就停」，
// 只覆盖到前 3 个文件（约 9.1GB），后面 10 个文件一帧都没进来，时间轴与异常表只剩开头一段。
import { describe, expect, it } from 'vitest';
import { allocateFrameBudget, loadPcapFolderStreaming, pickFolderFiles, FOLDER_FRAME_BUDGET } from '../src/lib/folder-stream';
import { hasStreamFolder, hasSourceBytes, isStreamingSession, type SourceFile } from '../src/lib/multi-file';

/** 构造一份最小经典 pcap：n 帧，每帧体 20 字节（以太网头 + 填充），起始时间可指定 */
function makePcap(n: number, startSec: number): ArrayBuffer {
  const body = 20;
  const buf = new ArrayBuffer(24 + n * (16 + body));
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 1, true);
  let p = 24;
  for (let i = 0; i < n; i++) {
    dv.setUint32(p, startSec + Math.floor(i / 10), true);
    dv.setUint32(p + 4, (i % 10) * 100_000, true);
    dv.setUint32(p + 8, body, true);
    dv.setUint32(p + 12, body, true);
    u8[p + 16] = 0xaa; u8[p + 17] = 0xaa; // LLC/SNAP 前缀，避免被当成畸形帧
    p += 16 + body;
  }
  return buf;
}

function fileOf(name: string, n: number, startSec: number, pad = 0): File {
  const base = makePcap(n, startSec);
  // pad 用来模拟「体积大但帧少」的巨型文件：尾部补零不影响解析（解析在最后一帧后停止）
  const bytes = pad ? new Uint8Array(base.byteLength + pad) : new Uint8Array(base);
  bytes.set(new Uint8Array(base));
  return new File([bytes], name);
}

describe('allocateFrameBudget 分文件配额', () => {
  it('13 个文件每个都分到额度，不会出现「后面文件 0 帧」', () => {
    const sizes = Array.from({ length: 13 }, (_, i) => (i < 3 ? 3.3e9 : 2.8e9));
    const q = allocateFrameBudget(sizes, FOLDER_FRAME_BUDGET);
    expect(q).toHaveLength(13);
    expect(Math.min(...q)).toBeGreaterThan(0);
    // 总和不超过预算
    expect(q.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(FOLDER_FRAME_BUDGET);
  });

  it('额度按文件大小加权，总体积大的文件分到更多帧', () => {
    const q = allocateFrameBudget([100, 100, 10_000], 1_000_000, 1000);
    expect(q[2]).toBeGreaterThan(q[0]);
    expect(q[0]).toBeGreaterThanOrEqual(1000);
  });

  it('文件数多到保底额度放不下时退化为均分，仍然每个文件都有帧', () => {
    const q = allocateFrameBudget(Array.from({ length: 40 }, () => 1e9), 800, 20_000);
    expect(q).toHaveLength(40);
    expect(Math.min(...q)).toBeGreaterThan(0);
  });

  it('空列表返回空数组', () => {
    expect(allocateFrameBudget([], 100)).toEqual([]);
  });
});

describe('pickFolderFiles 目录筛选', () => {
  it('只保留抓包扩展名，并按名称自然序排列（含子目录同前缀）', () => {
    const files = [
      new File([new Uint8Array(1)], 'capture_10.pcap'),
      new File([new Uint8Array(1)], 'capture_2.pcap'),
      new File([new Uint8Array(1)], 'notes.txt'),
      new File([new Uint8Array(1)], 'big.pcapng'),
    ];
    expect(pickFolderFiles(files).map((f) => f.name)).toEqual(['big.pcapng', 'capture_2.pcap', 'capture_10.pcap']);
  });
});

describe('loadPcapFolderStreaming 全目录覆盖', () => {
  it('3 个文件 / 预算很小时，每个文件都有帧（旧实现在这里只有第 1 个文件）', async () => {
    const files = [
      fileOf('a.pcap', 30, 1_700_000_000),
      fileOf('b.pcap', 30, 1_700_000_100),
      fileOf('c.pcap', 30, 1_700_000_200),
    ];
    const r = await loadPcapFolderStreaming(files, undefined, undefined, 12);
    const withFrames = r.summary.sources!.filter((s) => s.frames > 0);
    expect(withFrames).toHaveLength(3);
    expect(r.covered).toBe(3);
    // 帧号连续且从 1 起，时间线按 tsMs 归并
    expect(r.summary.frames[0].index).toBe(1);
    expect(r.summary.frames.at(-1)!.index).toBe(r.summary.frames.length);
    expect(r.summary.captureStart).toBeLessThan(r.summary.captureEnd);
  });

  it('源文件只保留 File 引用，不持有内存字节（流式源标记正确）', async () => {
    const files = [fileOf('a.pcap', 5, 1_700_000_000), fileOf('b.pcap', 5, 1_700_000_010)];
    const r = await loadPcapFolderStreaming(files, undefined, undefined, 1000);
    expect(r.sources).toHaveLength(2);
    for (const s of r.sources) {
      expect(s.file).toBeInstanceOf(File);
      expect(hasSourceBytes(s)).toBe(false);
    }
    expect(hasStreamFolder(r.sources)).toBe(true);
  });

  it('帧数超配额的文件被点名，且 warnings 写明全目录覆盖与分文件预算', async () => {
    const files = [fileOf('a.pcap', 40, 1_700_000_000), fileOf('b.pcap', 40, 1_700_000_100)];
    const r = await loadPcapFolderStreaming(files, undefined, undefined, 10);
    expect(r.truncatedFiles.length).toBeGreaterThan(0);
    const text = r.summary.warnings.join('\n');
    expect(text).toContain('按文件分配');
    expect(text).toContain('已覆盖 2/2 个文件');
  });

  it('目录里没有抓包文件时明确报错，不产出空会话', async () => {
    await expect(loadPcapFolderStreaming([new File([new Uint8Array(4)], 'a.txt')])).rejects.toThrow(/没有 .pcap/);
  });
});

describe('isStreamingSession 流式会话判定', () => {
  const streamSrc = (): SourceFile => ({
    id: 's1', name: 's1.pcap', size: 8,
    bytes: new ArrayBuffer(0),
    file: new File([new Uint8Array(8)], 's1.pcap'),
  });
  const memSrc = (): SourceFile => ({ id: 'm1', name: 'm1.pcap', size: 8, bytes: new ArrayBuffer(8) });

  it('内存单文件会话不是流式（协议树可同步解码）', () => {
    expect(isStreamingSession({ source: new ArrayBuffer(16), sourceFiles: [] })).toBe(false);
  });

  it('单文件句柄会话是流式', () => {
    expect(isStreamingSession({ source: null, fileHandle: {}, sourceFiles: [] })).toBe(true);
  });

  it('超大文件夹（无内存字节的 File 源）是流式——检查器与导出条据此走异步切片', () => {
    expect(isStreamingSession({ source: null, sourceFiles: [streamSrc()] })).toBe(true);
  });

  it('小文件夹（持有内存字节）不是流式，避免多走一次异步读', () => {
    expect(isStreamingSession({ source: null, sourceFiles: [memSrc()] })).toBe(false);
  });
});
