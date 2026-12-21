// ============ 几十 GB 级 pcap 虚拟化合成器（沙箱测试方案）============
// 常规做法：稀疏文件 / 虚拟句柄。本模块用「虚拟 FileSystemFileHandle」实现零磁盘占用的
// GB 级样本：帧字节由 (index, offset) 纯函数即时生成，扫描器照常分块读、按需读盘照常切片，
// 但底层没有任何真实文件。仅用于压测与验收，不进入生产数据链路。


const GiB = 1024 * 1024 * 1024;

/**
 * Radiotap 头长度按 present 位实际给出的字段算：present=0x28 只置 bit3(Channel, u16 freq + u16 flags)
 * 与 bit5(dBm Ant Signal, i8)，8 + 4 + 1 = 13，且字段按各自 align 自然排在 12。
 * 旧实现声明 it_len=12、present 置 0x48（多了 bit6 dBm Ant Noise）却把信号写在 offset 10，
 * 解析器按位序对齐后整帧错位，信道与信号强度全部读不出来，弱信号/信道统计失真。
 */
export const GIANT_RADIOTAP_BYTES = 13;
/** 802.11 帧体长度（不含 Radiotap） */
export const GIANT_DOT11_BYTES = 72;
/** 每帧固定总长：radiotap(13) + 802.11 body(72) */
export const GIANT_FRAME_BYTES = GIANT_RADIOTAP_BYTES + GIANT_DOT11_BYTES;
export const GIANT_RECORD_BYTES = 16 + GIANT_FRAME_BYTES;
/** 默认虚拟大小：30 GiB（约 3.84 亿帧，超出 MAX_INDEX_FRAMES → 同时验证截断路径） */
export const GIANT_DEFAULT_SIZE = 30 * GiB;
/** 演示性异常注入位置（帧号）：deauth / beacon丢失 / 弱信号簇 */
export const GIANT_ANCHOR_FRAMES = [50_000, 1_200_000, 8_000_000] as const;

const macBytes = (m: string, d: Uint8Array, o: number) => {
  m.split(':').forEach((h, i) => (d[o + i] = parseInt(h, 16)));
};

/** 帧体内容（相对 802.11 起点）：kind: 0=Beacon 1=Data 2=QoS-Data 3=Deauth */
function frameKind(i: number): 0 | 1 | 2 | 3 {
  if (i === GIANT_ANCHOR_FRAMES[1]) return 3; // deauth 锚点
  const k = i % 100;
  if (k < 15) return 0;
  return k % 3 === 0 ? 2 : 1;
}

/** 纯函数：按帧号生成 802.11 部分（72 字节，不含 Radiotap） */
function dot11Bytes(i: number): Uint8Array {
  const d = new Uint8Array(GIANT_DOT11_BYTES);
  const kind = frameKind(i);
  if (kind === 0) {
    d[0] = 0x80; d[1] = 0x00; // Beacon
    macBytes('ff:ff:ff:ff:ff:ff', d, 4);
    macBytes('9a:bc:de:01:02:03', d, 10);
    macBytes('ff:ff:ff:ff:ff:ff', d, 16);
    d[22] = ((i & 0xfff) << 4) & 0xff; d[23] = (i & 0xfff) >> 4;
    // Beacon body：timestamp u64 @24..31 / interval u16 @32 / capability u16 @34
    const t = i * 3;
    d[24] = t & 0xff; d[25] = (t >>> 8) & 0xff; d[26] = (t >>> 16) & 0xff; d[27] = (t >>> 24) & 0xff;
    d[32] = 100; d[33] = 0; d[34] = 0x31; d[35] = 0x01;
    // IE 区：id=0 len=10 SSID（位置与旧实现一致，避免改动展示口径）
    d[48] = 0; d[49] = 10;
    for (let j = 0; j < 10; j++) d[50 + j] = 'GBTESTAP01'.charCodeAt(j);
  } else if (kind === 3) {
    d[0] = 0xc0; d[1] = 0x00; // Deauth
    macBytes('3c:22:fb:9a:11:22', d, 4);
    macBytes('9a:bc:de:01:02:03', d, 10);
    macBytes('9a:bc:de:01:02:03', d, 16);
    d[22] = ((i & 0xfff) << 4) & 0xff; d[23] = (i & 0xfff) >> 4;
    d[24] = 1; d[25] = 0; // reason: unspecified
  } else {
    d[0] = 0x88; d[1] = kind === 2 ? 0x8d : 0x08;
    macBytes('9a:bc:de:01:02:03', d, 4);
    macBytes('3c:22:fb:9a:11:22', d, 10);
    macBytes('9a:bc:de:01:02:03', d, 16);
    d[22] = ((i & 0xfff) << 4) & 0xff; d[23] = (i & 0xfff) >> 4;
    const hdr = kind === 2 ? 26 : 24; // 24B 头 + QoS Control 2B
    d[hdr] = 0xaa; d[hdr + 1] = 0xaa; d[hdr + 6] = 0x08; d[hdr + 7] = 0x00;
    for (let j = hdr + 8; j < d.length; j++) d[j] = (j * 7 + i) & 0xff;
  }
  return d;
}

/** 纯函数：按帧号生成该帧完整字节（含 radiotap），保证任意 offset 读取可复现 */
export function giantFrameBytes(i: number): Uint8Array {
  const b = new Uint8Array(GIANT_FRAME_BYTES);
  // radiotap: it_len=13 present=0x28 → bit3 Channel(u16@8 freq + u16@10 flags) + bit5 dBm AntSignal(i8@12)
  b[2] = GIANT_RADIOTAP_BYTES;
  b[4] = 0x28; b[5] = 0x00;
  b[8] = 2412 & 0xff; b[9] = 2412 >> 8; // channel freq = 2412 MHz（信道 1，0x096C）
  b[10] = 0; b[11] = 0;     // channel flags
  b[12] = (i === GIANT_ANCHOR_FRAMES[2] ? -95 : -55) & 0xff; // dBm Ant Signal（合法 dBm 值域）
  b.set(dot11Bytes(i), GIANT_RADIOTAP_BYTES);
  return b;
}

/** 第 i 帧的 record header（16B，小端） */
function giantRecordHeader(i: number): Uint8Array {
  const h = new Uint8Array(16);
  const dv = new DataView(h.buffer);
  const tsMs = 1_700_000_000_000 + i * 3;
  dv.setUint32(0, Math.floor(tsMs / 1000), true);
  dv.setUint32(4, (tsMs % 1000) * 1000, true);
  dv.setUint32(8, GIANT_FRAME_BYTES, true);
  dv.setUint32(12, GIANT_FRAME_BYTES, true);
  return h;
}

/** 单条记录完整字节 = record header(16) + 帧体(85)，供测试与 reader 复用 */
export function giantRecordBytes(i: number): Uint8Array {
  const r = new Uint8Array(GIANT_RECORD_BYTES);
  r.set(giantRecordHeader(i), 0);
  r.set(giantFrameBytes(i), 16);
  return r;
}

/** 虚拟文件区间读取：header(24B) + N×记录；空洞区返回零 */
export function giantSlice(start: number, end: number, totalSize = GIANT_DEFAULT_SIZE): Uint8Array {
  const hi = Math.min(end, totalSize);
  const out = new Uint8Array(Math.max(0, hi - start));
  if (hi <= start) return out;
  let p = start;
  while (p < hi) {
    if (p < 24) {
      // global header
      const gh = new Uint8Array(24);
      const dv = new DataView(gh.buffer);
      dv.setUint32(0, 0xa1b2c3d4, true); dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
      dv.setUint32(16, 65535, true); dv.setUint16(20, 127, true);
      const n = Math.min(24 - p, hi - p);
      out.set(gh.subarray(p, p + n), p - start);
      p += n;
      continue;
    }
    const rel = p - 24;
    const idx = Math.floor(rel / GIANT_RECORD_BYTES);
    const inRec = rel % GIANT_RECORD_BYTES;
    const recEnd = 24 + (idx + 1) * GIANT_RECORD_BYTES;
    const n = Math.min(recEnd - p, hi - p);
    // 整条记录（record header + 帧体）一次生成，按段内偏移切片拷贝
    out.set(giantRecordBytes(idx).subarray(inRec, inRec + n), p - start);
    p += n;
  }
  return out;
}

/** 虚拟 FileSystemFileHandle：getFile() 返回带 size 的对象，slice().arrayBuffer() 走合成器 */
export function makeGiantPcapHandle(totalSize = GIANT_DEFAULT_SIZE): { getFile: () => Promise<File> } {
  const file = {
    name: `virtual_${Math.round(totalSize / GiB)}gb.pcap`,
    size: totalSize,
    type: 'application/vnd.tcpdump.pcap',
    // File.slice 支持负数与越界参数，必须归一化后再交给合成器
    slice: (begin?: number, end?: number) => {
      const b = Math.max(0, begin ?? 0);
      const e = end === undefined ? totalSize : Math.min(Math.max(0, end), totalSize);
      return {
        arrayBuffer: async () => giantSlice(b, e, totalSize).buffer as ArrayBuffer,
      };
    },
  };
  return { getFile: async () => file as unknown as File };
}

/** 供单测断言：虚拟帧数 */
export const giantFrameCount = (totalSize = GIANT_DEFAULT_SIZE) =>
  Math.floor((totalSize - 24) / GIANT_RECORD_BYTES);
