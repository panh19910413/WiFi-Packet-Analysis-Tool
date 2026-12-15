// ============ 上下文帧窗口 → 小 pcap 备份文件导出 ============
import type { PcapFrame } from '@/types/pcap';

/** 从原始 buffer 中按帧列表重建一个合法的经典 pcap 文件 */
export function buildSubPcap(
  source: ArrayBuffer,
  linktype: number,
  frames: PcapFrame[],
): Blob {
  const src = new DataView(source);
  const u8 = new Uint8Array(source);
  // 估算总大小
  let total = 24;
  for (const f of frames) total += 16 + f.capturedLen;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  // global header (little endian, usec)
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setInt32(8, 0, true); dv.setUint32(12, 0, true);
  dv.setUint32(16, 65535, true); dv.setUint32(20, linktype, true);
  let p = 24;
  for (const f of frames) {
    const isNg = (f as unknown as { _ngDataOff?: number })._ngDataOff !== undefined;
    if (isNg) {
      // pcapng EPB：直接拷贝原块（含块尾），保留链路层信息
      const blkLen = (f as unknown as { _ngBlockLen: number })._ngBlockLen;
      out.set(u8.subarray(f.offset, f.offset + blkLen), p);
      p += blkLen;
    } else {
      const sec = Math.floor(f.tsMs / 1000);
      const usec = (f.tsMs % 1000) * 1000;
      dv.setUint32(p, sec, true); dv.setUint32(p + 4, usec, true);
      dv.setUint32(p + 8, f.capturedLen, true); dv.setUint32(p + 12, f.originalLen, true);
      p += 16;
      out.set(u8.subarray(f.offset + 16, f.offset + 16 + f.capturedLen), p);
      p += f.capturedLen;
    }
  }
  return new Blob([out.subarray(0, p)], { type: 'application/vnd.tcpdump.pcap' });
}

export function downloadBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

/** 打包多个异常点上下文为 ZIP（store 模式，无需依赖库） */
export function buildZip(entries: { name: string; data: ArrayBufferView }[]): Blob {
  const enc = new TextEncoder();
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  const central: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;
  for (const e of entries) {
    const src = new Uint8Array(e.data.buffer, e.data.byteOffset, e.data.byteLength);
    const bytes = new Uint8Array(src.length);
    bytes.set(src);
    const nameBytes = enc.encode(e.name);
    const crc = crc32(bytes);
    const local = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true); lv.setUint16(8, 0, true); // store
    lv.setUint32(14, crc, true);
    lv.setUint32(18, bytes.length, true); lv.setUint32(22, bytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);
    chunks.push(local, bytes);
    const cen = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cen.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(10, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, bytes.length, true); cv.setUint32(24, bytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cen.set(nameBytes, 46);
    central.push(cen);
    offset += local.length + bytes.length;
  }
  const centralSize = central.reduce((s, c) => s + c.length, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true); ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true); ev.setUint32(16, offset, true);
  return new Blob([...chunks, ...central, end], { type: 'application/zip' });
}

let CRC_TABLE: Uint32Array | null = null;
function crc32(data: Uint8Array): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
