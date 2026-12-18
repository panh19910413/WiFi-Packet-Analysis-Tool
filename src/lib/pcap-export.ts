// ============ 上下文帧窗口 → 小 pcap 备份文件导出 ============
import type { PcapFrame } from '@/types/pcap';

/**
 * 分段版构建器：frames 的 offset 为绝对文件偏移，base 为本段数据在 source 中的起始绝对偏移。
 * 流式模式下调用方先 readRawRange 读出连续区间，再以 base=区间起点传入。
 */
export function buildSubPcapFromSegments(
  source: ArrayBuffer,
  linktype: number,
  frames: PcapFrame[],
  base = 0,
  withHeader = true,
): Blob {
  const u8 = new Uint8Array(source);
  // 估算总大小
  let total = withHeader ? 24 : 0;
  for (const f of frames) total += 16 + f.capturedLen;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  if (withHeader) {
    // global header 恒为小端 + 微秒：导出文件自带自己的字节序，绝不沿用源文件
    // （大端源 / 纳秒源若直接拷贝记录头，时间戳会整体错乱）
    dv.setUint32(0, 0xa1b2c3d4, true);
    dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
    dv.setInt32(8, 0, true); dv.setUint32(12, 0, true);
    dv.setUint32(16, 65535, true); dv.setUint32(20, linktype, true);
  }
  let p = withHeader ? 24 : 0;
  for (const f of frames) {
    // 记录头一律按导出侧口径（小端 + 微秒）重写，帧体按数据区绝对偏移取原始字节。
    // pcapng 源此前是整块拷贝 EPB（块类型/长度/字节序都是 pcapng 的），
    // 塞进经典 pcap 容器后文件结构非法，Wireshark 打不开。
    const sec = Math.floor(f.tsMs / 1000);
    const usec = (f.tsMs % 1000) * 1000;
    dv.setUint32(p, sec, true); dv.setUint32(p + 4, usec, true);
    dv.setUint32(p + 8, f.capturedLen, true); dv.setUint32(p + 12, f.originalLen, true);
    const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
    const rel = ngOff !== undefined ? ngOff - base : f.offset - base + 16;
    out.set(u8.subarray(rel, rel + f.capturedLen), p + 16);
    p += 16 + f.capturedLen;
  }
  if (import.meta.env.DEV) console.log('[pcap-export] 写出经典 pcap：linktype=' + linktype + ' 帧数=' + frames.length + ' 字节=' + p + '（LE + 微秒）');
  return new Blob([out.subarray(0, p)], { type: 'application/vnd.tcpdump.pcap' });
}

export function downloadBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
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

/**
 * 流式 ZIP 构建器：add() 逐条追加（内部即时算 CRC 并释放单帧字节），
 * 大 PCAP 全量备份时避免所有条目字节同时驻留内存。
 */
export class ZipBuilder {
  private enc = new TextEncoder();
  private parts: Blob[] = [];
  private central: Uint8Array<ArrayBuffer>[] = [];
  private offset = 0;
  private count = 0;

  async add(name: string, blob: Blob): Promise<void> {
    this.addSync(name, new Uint8Array(await blob.arrayBuffer()));
  }

  /** 同步追加一条（调用方保证 bytes 为独立拷贝或可安全读取） */
  addSync(name: string, bytes: Uint8Array): void {
    const nameBytes = this.enc.encode(name);
    const crc = crc32(bytes);
    const local = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true); lv.setUint16(8, 0, true); // store
    lv.setUint32(14, crc, true);
    lv.setUint32(18, bytes.length, true); lv.setUint32(22, bytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);
    this.parts.push(new Blob([local]), new Blob([bytes.slice().buffer as ArrayBuffer]));
    const cen = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cen.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(10, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, bytes.length, true); cv.setUint32(24, bytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, this.offset, true);
    cen.set(nameBytes, 46);
    this.central.push(cen);
    this.offset += local.length + bytes.length;
    this.count++;
  }

  finalize(): Blob {
    const centralBlob = new Blob(this.central);
    const end = new Uint8Array(22);
    const ev = new DataView(end.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, this.count, true); ev.setUint16(10, this.count, true);
    ev.setUint32(12, centralBlob.size, true); ev.setUint32(16, this.offset, true);
    return new Blob([...this.parts, centralBlob, end], { type: 'application/zip' });
  }
}
