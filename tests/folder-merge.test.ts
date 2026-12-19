// ============ 真实多文件目录 → 时间线拼接回归 ============
// 这里不碰内置演示场景：先按 pcap 二进制格式写出两个真实抓包文件到磁盘临时目录，
// 再从磁盘读回 File 对象交给 loadPcapFolder，验证「目录内抓包能被列出 → 按时间顺序归并
// → 帧数/流数统计正确」这条完整链路。
// 关键点：文件名顺序与时间顺序故意相反（a_second 时间更晚），只有真的按 tsMs 归并才能通过。
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { File } from 'node:buffer';
import { loadPcapFolder } from '../src/lib/multi-file';

const mac = (s: string) => s.split(':').map((h) => parseInt(h, 16));
const STA = '00:11:22:33:44:55';
const AP = '46:DB:D2:F5:FE:06'; // 解析器输出的 MAC 统一大写
const BASE_MS = 1_700_000_000_000; // 2023-11-14T22:13:20Z

/** 写一个 linktype 105（802.11 裸帧）的 pcap，帧时间由 tsMs 指定 */
function buildPcap(frames: Array<{ tsMs: number; bytes: number[] }>): Uint8Array {
  const total = 24 + frames.reduce((n, f) => n + 16 + f.bytes.length, 0);
  const buf = new Uint8Array(total);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 105, true);
  let p = 24;
  for (const f of frames) {
    dv.setUint32(p, Math.floor(f.tsMs / 1000), true);
    dv.setUint32(p + 4, (f.tsMs % 1000) * 1000, true);
    dv.setUint32(p + 8, f.bytes.length, true);
    dv.setUint32(p + 12, f.bytes.length, true);
    buf.set(f.bytes, p + 16);
    p += 16 + f.bytes.length;
  }
  return buf;
}

/** Beacon：addr1=广播 addr2=addr3=BSSID，带 SSID IE（用于验证跨文件回填 SSID） */
function beaconFrame(ssid: string): number[] {
  const s = Array.from(new TextEncoder().encode(ssid));
  return [
    0x80, 0x00, 0, 0,
    ...mac('ff:ff:ff:ff:ff:ff'), ...mac(AP), ...mac(AP),
    0x10, 0x00,
    0, 0, 0, 0, 0, 0, 0, 0, // timestamp
    0x64, 0x00, // beacon interval
    0x11, 0x04, // capability
    0, s.length, ...s, // SSID IE
    3, 1, 48, // DS 信道
  ];
}

let seq = 0;
/** 数据帧：toDS 上行 addr1=BSSID addr2=STA；下行 addr2=AP addr1=STA */
function dataFrame(up: boolean): number[] {
  const hdr = up
    ? [0x08, 0x01, 0, 0, ...mac(AP), ...mac(STA), ...mac('aa:bb:cc:dd:ee:01')]
    : [0x08, 0x02, 0, 0, ...mac(STA), ...mac(AP), ...mac('aa:bb:cc:dd:ee:02')];
  seq = (seq + 1) % 4096;
  return [
    ...hdr,
    (seq & 0x0f) << 4, seq >> 4, // seq control（各帧不同，避免被判重传）
    0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, // LLC/SNAP
    0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1, // IPv4/UDP
    0x1f, 0x90, 0x00, 0x35, 0x00, 0x14, 0, 0,
  ];
}

let dir = '';

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'packetscope-folder-'));
  // 文件名顺序（a_second 在前）与时间顺序相反：先按名字排序再解析的话断言必挂
  const second = buildPcap([
    { tsMs: BASE_MS + 1000, bytes: dataFrame(false) },
    { tsMs: BASE_MS + 1001, bytes: dataFrame(true) },
    { tsMs: BASE_MS + 1002, bytes: dataFrame(false) },
  ]);
  const first = buildPcap([
    { tsMs: BASE_MS, bytes: beaconFrame('Lab-5G') },
    { tsMs: BASE_MS + 10, bytes: dataFrame(true) },
    { tsMs: BASE_MS + 11, bytes: dataFrame(false) },
    { tsMs: BASE_MS + 12, bytes: dataFrame(true) },
  ]);
  await writeFile(join(dir, 'a_second.pcap'), second);
  await writeFile(join(dir, 'z_first.pcap'), first);
  await writeFile(join(dir, 'notes.txt'), 'not a capture');
  // 子目录 + 子目录内混入非抓包文件：目录选择框递归枚举时同样要按扩展名过滤
  const sub = join(dir, 'sub');
  await mkdir(sub, { recursive: true });
  const nested = buildPcap([
    { tsMs: BASE_MS + 5000, bytes: dataFrame(true) },
    { tsMs: BASE_MS + 5001, bytes: dataFrame(false) },
    { tsMs: BASE_MS + 5002, bytes: dataFrame(true) },
  ]);
  await writeFile(join(sub, 'z_nested.pcap'), nested);
  await writeFile(join(sub, 'readme.md'), '# not a capture');
});

afterAll(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
});

/** 按真实目录读取（只含顶层文件）：readdir 列出 → readFile 读回 → 包成 File（与 input 一致） */
async function filesInDir(path: string): Promise<File[]> {
  const out: File[] = [];
  for (const ent of await readdir(path, { withFileTypes: true })) {
    if (!ent.isFile()) continue; // 子目录交给 filesRecursive，这里只取顶层文件
    const bytes = await readFile(join(path, ent.name));
    out.push(new File([bytes], ent.name));
  }
  return out;
}

/**
 * 递归收集（含子目录），并写入 webkitRelativePath —— input 回退通道与目录选择框都是这个形态：
 * 「目录名/子目录/x.pcap」，上层据此推导目录名、并按扩展名过滤非抓包文件。
 */
async function filesRecursive(path: string, rel = ''): Promise<File[]> {
  const out: File[] = [];
  for (const ent of await readdir(path, { withFileTypes: true })) {
    const abs = join(path, ent.name);
    const relPath = rel ? `${rel}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      out.push(...(await filesRecursive(abs, relPath)));
      continue;
    }
    const f = new File([await readFile(abs)], ent.name);
    Object.defineProperty(f, 'webkitRelativePath', { value: `captures/${relPath}` });
    out.push(f);
  }
  return out;
}

describe('loadPcapFolder', () => {
  it('目录内抓包全部被列出，非抓包文件被忽略', async () => {
    const files = await filesInDir(dir);
    expect(files.map((f) => f.name).sort()).toEqual(['a_second.pcap', 'notes.txt', 'z_first.pcap']);
    const { sources } = await loadPcapFolder(files);
    expect(sources.map((s) => s.name)).toEqual(['a_second.pcap', 'z_first.pcap']);
  });

  it('按时间线而非文件名归并：更早的 z_first 帧排在全局第 1 位', async () => {
    const { summary } = await loadPcapFolder(await filesInDir(dir));
    const { frames } = summary;
    expect(frames).toHaveLength(7);
    expect(frames.map((f) => f.index)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    for (let i = 1; i < frames.length; i++) expect(frames[i].tsMs).toBeGreaterThanOrEqual(frames[i - 1].tsMs);
    expect(frames[0].sourceFileId).toBe('src_1_z_first.pcap');
    expect(frames[6].sourceFileId).toBe('src_0_a_second.pcap');
  });

  it('源文件区间记录正确，帧数与文件内帧数一致', async () => {
    const { summary } = await loadPcapFolder(await filesInDir(dir));
    const byName = new Map((summary.sources ?? []).map((s) => [s.name, s]));
    const first = byName.get('z_first.pcap')!;
    const second = byName.get('a_second.pcap')!;
    expect(first.frames).toBe(4);
    expect(second.frames).toBe(3);
    // z_first 的时间段在前，但全局 index 区间是 1..4；a_second 是 5..7
    expect([first.firstIndex, first.lastIndex]).toEqual([1, 4]);
    expect([second.firstIndex, second.lastIndex]).toEqual([5, 7]);
    expect(first.startMs).toBeLessThan(second.startMs);
  });

  it('跨文件聚合出 STA↔AP 流，上下行计数与 SSID 回填正确', async () => {
    const { summary } = await loadPcapFolder(await filesInDir(dir));
    expect(summary.flows).toHaveLength(1);
    const flow = summary.flows[0];
    expect(flow.id).toBe(`${STA}>${AP}`);
    expect(flow.frames).toHaveLength(6); // 7 帧去掉 Beacon（无 STA）
    expect(flow.upFrames).toBe(3);
    expect(flow.downFrames).toBe(3);
    // SSID 只出现在另一个文件的 Beacon 上，必须按 BSSID 回填
    expect(flow.ssid).toBe('Lab-5G');
    expect(summary.captureStart).toBe(BASE_MS);
    expect(summary.warnings.some((w) => w.includes('2 个抓包按时间线拼接'))).toBe(true);
  });

  it('子目录里的抓包同样被收进来，子目录内非抓包文件被忽略', async () => {
    const files = await filesRecursive(dir);
    // 收集层拿到的是目录里的全部文件（含 txt/md），扩展名过滤由 loadPcapFolder 负责
    expect(files.map((f) => f.name).sort()).toEqual([
      'a_second.pcap',
      'notes.txt',
      'readme.md',
      'z_first.pcap',
      'z_nested.pcap',
    ]);
    const { summary, sources } = await loadPcapFolder(files);
    // 顶层 notes.txt、子目录 readme.md 都必须被扩展名过滤掉
    expect(sources.map((s) => s.name)).toEqual(['a_second.pcap', 'z_first.pcap', 'z_nested.pcap']);
    // 4 + 3 + 3：子目录里的 3 帧按时间（更晚）排到全局末尾
    expect(summary.frames).toHaveLength(10);
    expect(summary.frames[9].sourceFileId).toContain('z_nested.pcap');
    expect(summary.sources?.map((s) => s.name)).toContain('z_nested.pcap');
    const flow = summary.flows[0];
    expect(flow.frames).toHaveLength(9); // 10 帧去掉 Beacon
    expect(flow.upFrames).toBe(5);
    expect(flow.downFrames).toBe(4);
    expect(flow.ssid).toBe('Lab-5G');
  });

  it('目录里没有抓包文件时抛出可读错误（由 UI 提示，不静默）', async () => {
    const onlyTxt = [new File(['x'], 'notes.txt')];
    await expect(loadPcapFolder(onlyTxt)).rejects.toThrow(/没有 \.pcap/);
  });
});
