// ============ bytesToHexDump / hexPreview / fmtOffset 纯函数单测 ============
// 这三者是帧详情视图的字节出口，行偏移、截断标注、ASCII 可打印区间一旦错位，
// 人工对照 Wireshark 就会读错行，所以按边界逐项断言。
import { describe, expect, it } from 'vitest';
import { bytesToHexDump, fmtOffset, hexPreview } from '@/lib/hexdump';

describe('bytesToHexDump', () => {
  it('空输入返回空结果', () => {
    expect(bytesToHexDump(null)).toEqual({ rows: [], total: 0, truncated: 0 });
    expect(bytesToHexDump(new Uint8Array([]))).toEqual({ rows: [], total: 0, truncated: 0 });
  });

  it('16 字节一行，偏移从 0 递增', () => {
    const b = Uint8Array.from(Array.from({ length: 40 }, (_, i) => i));
    const r = bytesToHexDump(b);
    expect(r.total).toBe(40);
    expect(r.truncated).toBe(0);
    expect(r.rows.map((x) => x.offset)).toEqual([0, 16, 32]);
    // 首行 16 个字节：00..0f
    expect(r.rows[0].hex).toBe('00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F');
    // 末行只有 8 字节（40-32）
    expect(r.rows[2].hex.split(' ').filter(Boolean)).toHaveLength(8);
  });

  it('前后半列之间留一个额外空格', () => {
    const b = new Uint8Array(16).fill(0xab);
    const row = bytesToHexDump(b).rows[0];
    // 第 8 与第 9 字节之间是双空格
    expect(row.hex).toContain('AB AB  AB');
  });

  it('maxBytes 截断并报告剩余量', () => {
    const b = new Uint8Array(100).fill(0x41); // 'A'
    const r = bytesToHexDump(b, { maxBytes: 20 });
    expect(r.total).toBe(100);
    expect(r.truncated).toBe(80);
    expect(r.rows).toHaveLength(2);
    expect(r.rows[0].ascii).toBe('AAAAAAAAAAAAAAAA');
  });

  it('不可打印字符以「.」占位，可打印 ASCII 原样保留', () => {
    const b = new Uint8Array([0x20, 0x7e, 0x00, 0xff, 0x41]);
    const r = bytesToHexDump(b);
    expect(r.rows[0].ascii).toBe(' ~..A');
  });

  it('自定义 rowBytes 生效', () => {
    const b = Uint8Array.from([1, 2, 3, 4, 5, 6]);
    const r = bytesToHexDump(b, { rowBytes: 2 });
    expect(r.rows.map((x) => x.offset)).toEqual([0, 2, 4]);
    expect(r.rows[0].hex).toBe('01 02');
  });
});

describe('hexPreview', () => {
  it('取前 n 字节并以空格分隔，超出加省略号', () => {
    const b = Uint8Array.from(Array.from({ length: 60 }, (_, i) => i & 0xff));
    const p = hexPreview(b, 4);
    expect(p).toBe('00 01 02 03 …');
  });

  it('不足 n 字节时不加省略号', () => {
    expect(hexPreview(new Uint8Array([0xde, 0xad]), 48)).toBe('DE AD');
    expect(hexPreview(null)).toBe('');
  });
});

describe('fmtOffset', () => {
  it('补齐 8 位大写十六进制', () => {
    expect(fmtOffset(0)).toBe('00000000');
    expect(fmtOffset(255)).toBe('000000FF');
    expect(fmtOffset(0x1a2b3c)).toBe('001A2B3C');
  });
});
