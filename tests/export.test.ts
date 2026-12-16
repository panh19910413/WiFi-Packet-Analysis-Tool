// ============ 导出链路白盒回归：pcap-export.ts（子 pcap 重建 + ZIP store 打包）============
import { describe, expect, it } from 'vitest';
import { buildSubPcapFromSegments, ZipBuilder } from '../src/lib/pcap-export';
import { parsePcap } from '../src/lib/pcap-parser';
import { buildDemoPcap } from '../src/lib/demo-library';

async function loadDemo(id: string) {
  const buf = (await buildDemoPcap(id))!;
  const { frames, linktype } = parsePcap(buf);
  return { buf, frames, linktype };
}

/** 生产链路同款：ZipBuilder 逐条追加后 finalize */
async function zipOf(entries: { name: string; data: Uint8Array }[]): Promise<Blob> {
  const zb = new ZipBuilder();
  for (const e of entries) zb.addSync(e.name, e.data);
  return zb.finalize();
}

describe('buildSubPcapFromSegments 上下文帧导出', () => {
  it('导出的子 pcap 可被解析器重新读回且帧数一致', async () => {
    const { buf, frames, linktype } = await loadDemo('deauth-flood');
    const subset = frames.slice(0, 10);
    const blob = buildSubPcapFromSegments(buf, linktype, subset, 0);
    const out = await blob.arrayBuffer();
    const re = parsePcap(out);
    expect(re.frames.length).toBe(subset.length);
    expect(re.linktype).toBe(linktype);
    // 时间戳单调不减、长度字段保真
    for (let i = 0; i < subset.length; i++) {
      expect(re.frames[i].capturedLen).toBe(subset[i].capturedLen);
      expect(re.frames[i].originalLen).toBe(subset[i].originalLen);
    }
    expect(re.frames.every((f, i) => i === 0 || f.tsMs >= re.frames[i - 1].tsMs)).toBe(true);
  });

  it('空帧列表仍产出合法 24 字节全局头', async () => {
    const { buf, linktype } = await loadDemo('deauth-flood');
    const blob = buildSubPcapFromSegments(buf, linktype, [], 0);
    const out = new DataView(await blob.arrayBuffer());
    expect(out.getUint32(0, true)).toBe(0xa1b2c3d4);
    expect(out.getUint32(16, true)).toBe(65535);
    expect(out.getUint32(20, true)).toBe(linktype);
  });

  it('base 偏移生效：流式会话按区间起点重建时帧内容仍正确', async () => {
    const { buf, frames, linktype } = await loadDemo('deauth-flood');
    const subset = frames.slice(2, 6);
    const base = subset[0].offset;
    const blob = buildSubPcapFromSegments(buf, linktype, subset, base);
    const re = parsePcap(await blob.arrayBuffer());
    expect(re.frames.length).toBe(subset.length);
    for (let i = 0; i < subset.length; i++) {
      expect(re.frames[i].capturedLen).toBe(subset[i].capturedLen);
    }
  });
});

describe('ZipBuilder store 模式打包', () => {
  it('ZIP 结构完整：本地头/中央目录/EOCD 数量与 CRC 一致', async () => {
    const a = new TextEncoder().encode('hello packetscope');
    const b = new TextEncoder().encode('第二份内容-中文文件名');
    const blob = await zipOf([
      { name: 'a.txt', data: a },
      { name: 'dir/中文.txt', data: b },
    ]);
    const u8 = new Uint8Array(await blob.arrayBuffer());
    const dv = new DataView(u8.buffer);
    // EOCD 必须在末尾且条目数正确
    expect(dv.getUint32(u8.length - 22, true)).toBe(0x06054b50);
    expect(dv.getUint16(u8.length - 12, true)).toBe(2);
    // 两个本地文件头签名
    expect(dv.getUint32(0, true)).toBe(0x04034b50);
    // 手工遍历：local header 尺寸 = 30 + nameLen，压缩尺寸须等于原长（store）
    let p = 0; const names: string[] = [];
    for (let i = 0; i < 2; i++) {
      expect(dv.getUint32(p, true)).toBe(0x04034b50);
      const nameLen = dv.getUint16(p + 26, true);
      const compSize = dv.getUint32(p + 18, true);
      expect(dv.getUint16(p + 8, true)).toBe(0); // method = store
      names.push(new TextDecoder().decode(u8.subarray(p + 30, p + 30 + nameLen)));
      p += 30 + nameLen + compSize;
    }
    expect(dv.getUint32(p, true)).toBe(0x02014b50); // 中央目录紧随其后
    expect(names).toEqual(['a.txt', 'dir/中文.txt']);
  });

  it('CRC32 与 Node zlib 参考实现一致', async () => {
    const zlib = require('zlib') as typeof import('zlib') & { crc32?: (b: Uint8Array) => number };
    const data = new TextEncoder().encode('The quick brown fox');
    const blob = await zipOf([{ name: 'x.txt', data }]);
    const u8 = new Uint8Array(await blob.arrayBuffer());
    const stored = new DataView(u8.buffer).getUint32(14, true);
    if (typeof zlib.crc32 === 'function') {
      expect(stored).toBe(zlib.crc32(data) >>> 0);
    } else {
      // 无 zlib.crc32 时退化为公开已知值（"The quick brown fox" CRC32 = 0xdd8f5ad3）
      expect(stored).toBe(0xdd8f5ad3);
    }
  });
});
