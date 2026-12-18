// ============ 数十 GB 级 pcap 流式索引：FileHandle 分块扫描 + 按需读盘 ============
// 设计要点：
// 1) 不把整个文件读进内存 —— 通过 File System Access API 句柄顺序分块读（32MB/块）。
// 2) 每帧只保留轻量元数据（PcapFrame = offset/len 记录），payload 常驻磁盘；
//    查看协议树 / 解密 / 导出时再按 offset 区间回磁盘取原始字节。
// 3) chunk 尾部出现半截帧（record header 或 data 不完整）时停止在本块推进，
//    把残余字节 carry-over 到下一块头部继续解析，保证跨块帧不丢。
//    **carry 与其绝对偏移必须成对推进**：下一块从 carryStart + carry.length 续读。
//    若只把读盘位置推进到残帧起点，下一轮又把整块连同残字节读一遍，残字节被重复解析。
// 4) pcapng 的块类型与块长度都跟随节字节序（SHB 的 byte-order magic = 0x1A2B3C4D 判定），
//    未识别的块（NRB/ISB/自定义）按块长整块跳过，绝不因此中断整份扫描。
// 5) 支持 AbortSignal 取消；超过 MAX_INDEX_FRAMES 时停止索引并在 warnings 标注，
//    避免上亿帧场景下元数据数组本身 OOM（诚实截断而非假装无限）。
import type { PcapFrame } from '@/types/pcap';
import { decodeFrame, type FrameExt } from './pcap-parser';

/** 每次从磁盘读取的块大小（32MB，兼顾顺序读吞吐与峰值内存） */
export const CHUNK_SIZE = 32 * 1024 * 1024;
/** 索引帧数预算：超出后停止扫描（约 3000 万帧 ≈ 数 GB 元数据上限） */
export const MAX_INDEX_FRAMES = 30_000_000;
/** 进入流式模式的文件大小阈值：≤512MB 仍走整内存旧链路（体验不变、demo 不受影响） */
export const STREAM_THRESHOLD = 512 * 1024 * 1024;

/** pcapng 块类型：SHB / IDB / EPB（其余类型按块长跳过） */
const NG_SHB = 0x0a0d0d0a;
const NG_IDB = 0x00000001;
const NG_EPB = 0x00000006;
const NG_SPB = 0x00000003;
/** SHB 的 byte-order magic（按小端读出的规范值，说明本节是小端） */
const NG_BOM_LE = 0x1a2b3c4d;

/** File System Access API 最小类型面（避免依赖完整 TS DOM 库版本差异） */
export interface FsaFileHandle {
  getFile(): Promise<File>;
}

export interface ScanProgress {
  bytesRead: number;
  totalBytes: number;
  frames: number;
}

export interface ScanResult {
  frames: PcapFrame[];
  linktype: number;
  fileSize: number;
  /** 因帧数预算被截断时为 true（后续帧未索引） */
  truncated: boolean;
  warnings: string[];
}

/** 是否支持大文件流式打开（Chrome/Edge 系） */
export function supportsStreaming(): boolean {
  return typeof window !== 'undefined' && 'showOpenFilePicker' in window;
}

/** 弹出系统文件选择框拿句柄；用户取消返回 null，不支持的浏览器抛错由调用方降级 */
export async function pickLargePcapFile(): Promise<{ handle: FsaFileHandle; name: string; size: number } | null> {
  if (!supportsStreaming()) throw new Error('当前浏览器不支持文件系统流式读取');
  const picker = (window as unknown as {
    showOpenFilePicker: (opts: unknown) => Promise<FsaFileHandle[]>;
  }).showOpenFilePicker;
  try {
    const [handle] = await picker({
      multiple: false,
      types: [{ description: '抓包文件', accept: { 'application/vnd.tcpdump.pcap': ['.pcap', '.pcapng', '.cap', '.dmp'] } }],
    });
    const file = await handle.getFile();
    return { handle, name: file.name, size: file.size };
  } catch (e) {
    // AbortError = 用户主动取消，不算失败
    if (e instanceof DOMException && e.name === 'AbortError') return null;
    throw e;
  }
}

/** 按帧异步读取器：从磁盘切该帧字节。pcap 跳 16B record header；pcapng 用 _ngDataOff 定位数据区 */
export function makeAsyncFrameReader(handle: FsaFileHandle): (f: PcapFrame) => Promise<Uint8Array | null> {
  let cachedFile: File | null = null;
  return async (f) => {
    try {
      if (!cachedFile) cachedFile = await handle.getFile();
      const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
      const start = ngOff !== undefined ? ngOff : f.offset + 16;
      const blob = cachedFile.slice(start, start + f.capturedLen);
      return new Uint8Array(await blob.arrayBuffer());
    } catch (e) {
      console.warn('[pcap-index] read frame failed', f.index, e);
      return null;
    }
  };
}

/** 连续帧原始字节段（含各帧 16B record header）——批量导出上下文窗口时一次读盘 */
export async function readRawRange(handle: FsaFileHandle, start: number, end: number): Promise<Uint8Array> {
  const file = await handle.getFile();
  const blob = file.slice(start, Math.min(end, file.size));
  return new Uint8Array(await blob.arrayBuffer());
}

/**
 * 主入口：分块扫描 pcap/pcapng，产出帧索引。
 * 复用 pcap-parser 的 decodeFrame 做单帧头字段解析（Radiotap/802.11/L3-L4 全量提取），
 * 因此 flows/anomalies/utilization 等下游检测逻辑无需感知流式模式。
 * chunkSize 仅供测试注入小分块以覆盖跨块 carry 分支，正常调用保持默认 32MB。
 */
export async function scanPcapIndex(
  handle: FsaFileHandle,
  onProgress?: (p: ScanProgress) => void,
  signal?: AbortSignal,
  maxFrames: number = MAX_INDEX_FRAMES,
  chunkSize: number = CHUNK_SIZE,
): Promise<ScanResult> {
  const file = await handle.getFile();
  const size = file.size;
  const warnings: string[] = [];
  const frames: FrameExt[] = [];
  if (size < 24) throw new Error('文件过小，不是有效的 pcap/pcapng');

  // ---- 全局头：先读前 64KB 判定格式 ----
  const headBuf = new Uint8Array(await file.slice(0, Math.min(65536, size)).arrayBuffer());
  const headDv = new DataView(headBuf.buffer);
  const magic = headDv.getUint32(0, true);

  let mode: 'pcap' | 'pcapng';
  let le = true;
  let linktype = 1;
  let pos: number;
  /** 经典 pcap 时间戳最小单位：微秒(1e6) 或纳秒(1e9)，由魔数决定 */
  let tsUnit = 1e6;

  // 经典 pcap 有微秒/纳秒两种精度，魔数不同且各自有大端变体：
  // 0xa1b2c3d4(us LE) / 0xd4c3b2a1(us BE) / 0xa1b23c4d(ns LE) / 0x4d3cb2a1(ns BE)
  if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
    mode = 'pcap';
    le = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d;
    if (magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
      tsUnit = 1e9;
      warnings.push('pcap 采用纳秒时间戳精度，已按 ns 换算');
    }
    if (import.meta.env.DEV) console.log('[pcap-index] pcap 魔数=0x' + magic.toString(16), '字节序=' + (le ? 'LE' : 'BE'), '时间戳=' + (tsUnit === 1e9 ? 'ns' : 'us'));
    // 同 pcap-parser：network 是 32 位字段，只取低 16 位做 LINKTYPE；
    // 按 16 位读大端文件会得到 0（大端 u32(1) 的字节为 00 00 00 01）。
    linktype = headDv.getUint32(20, le) & 0xffff;
    if (import.meta.env.DEV) console.log('[pcap-index] pcap linktype=' + linktype + '（network 字段取低 16 位）');
    pos = 24;
  } else if (magic === NG_SHB) {
    mode = 'pcapng';
    pos = 0; // pcapng 从第一个块开始扫
  } else {
    throw new Error('不是有效的 pcap/pcapng 文件（魔数不匹配）');
  }

  // ---- 分块扫描 ----
  let idx = 1;
  let byteOrder = true; // true = 小端；pcapng 由 SHB 的 byte-order magic 决定
  let ifTsRes = 1e-6;
  let truncated = false;
  const unknownBlocks = new Set<number>();

  let carry = new Uint8Array(0); // 上块尾部的半截帧/块字节
  let carryStart = 0;            // carry 首字节的绝对文件偏移
  let readFrom = pos;            // 下一次读盘的绝对起点

  outer: while (readFrom < size) {
    if (signal?.aborted) throw new DOMException('扫描已取消', 'AbortError');
    const chunk = new Uint8Array(await file.slice(readFrom, readFrom + chunkSize).arrayBuffer());
    if (chunk.length === 0 && carry.length === 0) break;
    const buf = carry.length ? concatU8(carry, chunk) : chunk;
    /** buf[0] 的绝对文件偏移（carry 存在时不是本次读盘起点） */
    const bufStart = carry.length ? carryStart : readFrom;
    carry = new Uint8Array(0);
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    let p = 0;

    if (mode === 'pcap') {
      while (p + 16 <= buf.length) {
        const capLen = dv.getUint32(p + 8, le);
        const origLen = dv.getUint32(p + 12, le);
        if (capLen > CHUNK_SIZE) {
          warnings.push(`跳过异常长度帧 #${idx}（capLen=${capLen}），其后数据不可靠`);
          break outer;
        }
        if (p + 16 + capLen > buf.length) {
          // 帧体跨块：残余 carry 到下一块，续读起点 = 残帧绝对偏移 + 残字节数
          if (bufStart + p + 16 + capLen > size) break outer; // 文件尾本就残缺
          carryStart = bufStart + p;
          carry = buf.subarray(p).slice(); // slice 拷贝脱离 chunk 引用
          break;
        }
        const tsSec = dv.getUint32(p, le);
        const tsUsec = dv.getUint32(p + 4, le);
        const data = buf.subarray(p + 16, p + 16 + capLen);
        const f = decodeFrame(data, origLen, idx, tsSec + tsUsec / tsUnit, linktype, capLen < origLen);
        f.offset = bufStart + p; // 绝对文件偏移（record header 起点）
        frames.push(f);
        idx++;
        p += 16 + capLen;
        if (frames.length >= maxFrames) { truncated = true; break outer; }
      }
      readFrom = carry.length ? carryStart + carry.length : bufStart + buf.length;
    } else {
      // ---- pcapng：块类型/长度都跟随节字节序，块可跨 chunk ----
      while (p + 12 <= buf.length) {
        // 首个 SHB 的块长度也要按本节字节序读：先由 BOM 定字节序，再读长度
        const bt = dv.getUint32(p, byteOrder);
        if (bt === NG_SHB) byteOrder = dv.getUint32(p + 8, true) === NG_BOM_LE;
        const total = dv.getUint32(p + 4, byteOrder);
        if (total < 12) { warnings.push('pcapng 块长度非法，停止扫描'); break outer; }
        if (p + total > buf.length) {
          // 块跨 chunk：残余 carry 到下一块续扫
          if (bufStart + p + total > size) break outer; // 文件尾本就残缺
          if (total > chunkSize) {
            // 巨型块（超 chunk）：单独整块读入处理，随后跳过该块
            const abs = bufStart + p;
            const one = new Uint8Array(await file.slice(abs, Math.min(abs + total, size)).arrayBuffer());
            if (one.length < total) break outer;
            handleNgBlock(one, 0, total, () => idx++, linktype, ifTsRes, byteOrder, frames, abs);
            readFrom = abs + total;
            continue outer;
          }
          carryStart = bufStart + p;
          carry = buf.subarray(p).slice();
          break;
        }
        // 未识别的块（NRB/ISB/DSB/自定义）：按块长整块跳过，不中断整份扫描
        if (bt !== NG_SHB && bt !== NG_IDB && bt !== NG_EPB && bt !== NG_SPB) {
          if (!unknownBlocks.has(bt)) {
            unknownBlocks.add(bt);
            warnings.push(`跳过 pcapng 未识别块类型 0x${bt.toString(16)}（按块长跳过，不影响后续解析）`);
          }
          p += total;
          continue;
        }
        const consumed = handleNgBlock(buf, p, total, () => idx++, linktype, ifTsRes, byteOrder, frames, bufStart + p);
        if (consumed.linktype !== undefined) linktype = consumed.linktype;
        if (consumed.ifTsRes !== undefined) ifTsRes = consumed.ifTsRes;
        if (consumed.byteOrder !== undefined) byteOrder = consumed.byteOrder;
        p += total;
        if (frames.length >= maxFrames) { truncated = true; break outer; }
      }
      readFrom = carry.length ? carryStart + carry.length : bufStart + buf.length;
    }

    onProgress?.({ bytesRead: Math.min(readFrom, size), totalBytes: size, frames: frames.length });
    // 让出主线程，保持进度条与取消响应
    await new Promise((r) => setTimeout(r, 0));
  }

  if (truncated) warnings.push(`帧数超过索引预算 ${MAX_INDEX_FRAMES.toLocaleString()}，仅索引前 ${frames.length.toLocaleString()} 帧`);
  warnings.push('大文件流式模式：原始数据常驻磁盘，查看/导出时按需读取');
  return { frames: frames as PcapFrame[], linktype, fileSize: size, truncated, warnings };
}

/** 处理一个 pcapng 块（buf 内 [p, p+total)）；返回块解析导致的链接层/时间戳精度/字节序更新 */
function handleNgBlock(
  buf: Uint8Array,
  p: number,
  total: number,
  nextIdx: () => number,
  linktype: number,
  ifTsRes: number,
  byteOrder: boolean,
  frames: FrameExt[],
  absBlockStart: number,
): { linktype?: number; ifTsRes?: number; byteOrder?: boolean } {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const bt = dv.getUint32(p, byteOrder);
  if (bt === NG_SHB) {
    // SHB：byte-order magic 恒按小端读，读到 0x1A2B3C4D 才是小端节
    return { byteOrder: dv.getUint32(p + 8, true) === NG_BOM_LE };
  }
  if (bt === NG_IDB) {
    // IDB：块头(8) + linktype(2) + 保留(2) + snaplen(4) → option 从 p+16 起
    const lt = dv.getUint16(p + 8, byteOrder);
    let q = p + 16;
    const end = p + total - 4;
    let tsRes: number | undefined;
    while (q + 4 <= end) {
      const code = dv.getUint16(q, byteOrder);
      const len = dv.getUint16(q + 2, byteOrder);
      if (code === 9 && len === 1) {
        const v = buf[q + 4] & 0x7f;
        tsRes = Math.pow(10, -v);
      }
      if (code === 0) break;
      q += 4 + len + ((4 - (len % 4)) % 4);
    }
    return { linktype: lt, ifTsRes: tsRes };
  }
  if (bt === NG_SPB) {
    // SPB（Simple Packet Block）：块头(8) + orig_len(4) + data（4B 对齐填充）+ 尾部 total(4)
    // 该块不带时间戳字段，沿用上一帧时间；不处理会让整个块被当作未识别类型跳过、丢帧
    const origLen = dv.getUint32(p + 8, byteOrder);
    const relData = 12;
    const capLen = Math.min(origLen, total - 16);
    if (capLen <= 0 || p + relData + capLen > buf.length) return {};
    const ts = frames.length ? frames[frames.length - 1].tsMs / 1000 : 0;
    const data = buf.subarray(p + relData, p + relData + capLen);
    const f = decodeFrame(data, origLen, nextIdx(), ts, linktype, capLen < origLen);
    f.offset = absBlockStart;
    f._ngBlockLen = total;
    f._ngDataOff = absBlockStart + relData;
    frames.push(f);
    return {};
  }
  if (bt === NG_EPB) {
    // EPB：interface_id(4) ts_hi(4) ts_lo(4) cap_len(4) orig_len(4) data...
    const tsHi = dv.getUint32(p + 12, byteOrder);
    const tsLo = dv.getUint32(p + 16, byteOrder);
    const capLen = dv.getUint32(p + 20, byteOrder);
    const origLen = dv.getUint32(p + 24, byteOrder);
    const relData = 28; // 数据区相对块起点偏移
    if (p + relData + capLen > buf.length) return {};
    const ts = (tsHi * 4294967296 + tsLo) * ifTsRes;
    const data = buf.subarray(p + relData, p + relData + capLen);
    const f = decodeFrame(data, origLen, nextIdx(), ts, linktype, capLen < origLen);
    f.offset = absBlockStart; // 块起点（buildSubPcap 原块拷贝需要）
    f._ngBlockLen = total;
    f._ngDataOff = absBlockStart + relData; // 数据区绝对偏移（reader 直接定位）
    frames.push(f);
  }
  return {};
}

function concatU8(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a); out.set(b, a.length);
  return out;
}
