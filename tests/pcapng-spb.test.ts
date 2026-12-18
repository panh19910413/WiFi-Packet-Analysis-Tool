// ============ pcapng SPB（Simple Packet Block）回归 ============
// SPB 是 pcapng 里没有时间戳的最简块（type 3）。旧实现只认 SHB/IDB/EPB，
// 整块被当作「未识别块类型」跳过 —— 用这类工具（部分嵌入式/tcpdump -w 变体）导出的
// 抓包会解析出 0 帧、页面上什么都不显示。此用例固定块结构，防止再次退化。
import { describe, expect, it } from 'vitest';
import { parsePcap } from '../src/lib/pcap-parser';

/** 24B 802.11 数据帧（toDS，非 QoS）：FC=0x0108，用于验证 SPB 数据被正确解码 */
function dataFrame(): Uint8Array {
  const d = new Uint8Array(24);
  d[0] = 0x08; d[1] = 0x01;
  d[2] = 0x3c; d[3] = 0x01;
  // addr1=BSSID, addr2=SA, addr3=DA
  [0xa4, 0x83, 0xe7, 0x2b, 0x1c, 0x9f].forEach((b, i) => (d[4 + i] = b));
  [0x9c, 0x2f, 0x71, 0xa4, 0x5d, 0x0b].forEach((b, i) => (d[10 + i] = b));
  [0x00, 0x11, 0x22, 0x33, 0x44, 0x55].forEach((b, i) => (d[16 + i] = b));
  return d;
}

/** SHB + IDB + SPB（linktype 0 = 裸 802.11） */
function buildSpbPcapng(frame: Uint8Array): ArrayBuffer {
  const pad = (4 - (frame.length % 4)) % 4;
  const spbBody = 12 + frame.length + pad + 4;
  const shb = 28, idb = 20;
  const out = new Uint8Array(shb + idb + spbBody);
  const dv = new DataView(out.buffer);
  let o = 0;
  // SHB
  dv.setUint32(0, 0x0a0d0d0a, true); dv.setUint32(4, shb, true);
  dv.setUint32(8, 0x1a2b3c4d, true); // BOM：小端
  dv.setUint16(12, 1, true); dv.setUint16(14, 0, true);
  dv.setUint32(16, 0xffffffff, true); dv.setUint32(20, 0xffffffff, true);
  dv.setUint32(24, shb, true);
  o = shb;
  // IDB
  dv.setUint32(o, 1, true); dv.setUint32(o + 4, idb, true);
  dv.setUint16(o + 8, 0, true); // linktype 0
  dv.setUint16(o + 10, 0, true);
  dv.setUint32(o + 12, 262144, true);
  dv.setUint32(o + 16, idb, true);
  o += idb;
  // SPB：type(4) total(4) origLen(4) data(含对齐填充) total(4)
  dv.setUint32(o, 3, true); dv.setUint32(o + 4, spbBody, true);
  dv.setUint32(o + 8, frame.length, true);
  out.set(frame, o + 12);
  dv.setUint32(o + 12 + frame.length + pad, spbBody, true);
  return out.buffer;
}

describe('pcapng SPB 处理', () => {
  it('SPB 内的帧被解出，而不是整块跳过', () => {
    const buf = buildSpbPcapng(dataFrame());
    const r = parsePcap(buf);
    console.log('[spb-regress] frames =', r.frames.length, 'linktype =', r.linktype, 'warnings =', r.warnings.join(' | '));
    expect(r.frames.length).toBe(1);
    expect(r.frames[0].fcType).toBe(2); // 数据帧
    expect(r.frames[0].staMac).toBe('9C:2F:71:A4:5D:0B');
    expect(r.frames[0].apMac).toBe('A4:83:E7:2B:1C:9F');
    // 必须提示过时间戳缺失，而不是静默伪造时间
    expect(r.warnings.some((w) => w.includes('SPB'))).toBe(true);
  });

  it('SPB 后跟 EPB 时两种块都能解析（块长推进正确）', () => {
    const frame = dataFrame();
    const spbBuf = buildSpbPcapng(frame);
    const base = new Uint8Array(spbBuf);
    // 追加一个 EPB：type 6, total 28+24+4=56
    const epbTotal = 8 + 20 + frame.length + 4;
    const out = new Uint8Array(base.length + epbTotal);
    out.set(base);
    const dv = new DataView(out.buffer);
    const o = base.length;
    dv.setUint32(o, 6, true); dv.setUint32(o + 4, epbTotal, true);
    dv.setUint32(o + 8, 0, true); // interface id
    dv.setUint32(o + 12, 1, true); dv.setUint32(o + 16, 500000, true); // ts
    dv.setUint32(o + 20, frame.length, true); dv.setUint32(o + 24, frame.length, true);
    out.set(frame, o + 28);
    dv.setUint32(o + 28 + frame.length, epbTotal, true);
    const r = parsePcap(out.buffer);
    console.log('[spb-regress] SPB+EPB frames =', r.frames.length);
    expect(r.frames.length).toBe(2);
    expect(r.frames[1].tsMs).toBeGreaterThan(0); // EPB 的帧带真实时间戳
  });
});
