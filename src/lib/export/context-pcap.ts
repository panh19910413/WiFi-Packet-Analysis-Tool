/**
 * 上下文窗口导出：把异常点前后 N 帧重新封装成标准 pcap，供 Wireshark 复核。
 * 批量导出时在浏览器内手写 ZIP（store 模式，无压缩），不引入第三方依赖。
 */
import type { AnomalyPoint, WifiFrame } from "../types";

const PCAP_MAGIC = 0xa1b2c3d4;
const PCAP_VERSION_MAJOR = 2;
const PCAP_VERSION_MINOR = 4;
const SNAPLEN = 262144;
const LINKTYPE_IEEE802_11_RADIOTAP = 127;

function writeU32(view: DataView, offset: number, value: number) {
  view.setUint32(offset, value >>> 0, true);
}

function writeU16(view: DataView, offset: number, value: number) {
  view.setUint16(offset, value & 0xffff, true);
}

/** 生成 pcap 全局头（24 字节） */
function buildGlobalHeader(): Uint8Array {
  const header = new Uint8Array(24);
  const view = new DataView(header.buffer);
  writeU32(view, 0, PCAP_MAGIC);
  writeU16(view, 4, PCAP_VERSION_MAJOR);
  writeU16(view, 6, PCAP_VERSION_MINOR);
  writeU32(view, 8, 0);
  writeU32(view, 12, 0);
  writeU32(view, 16, SNAPLEN);
  writeU32(view, 20, LINKTYPE_IEEE802_11_RADIOTAP);
  return header;
}

/** 生成单帧记录头（16 字节） */
function buildRecordHeader(ts: number, caplen: number, wireLen: number): Uint8Array {
  const header = new Uint8Array(16);
  const view = new DataView(header.buffer);
  const sec = Math.floor(ts);
  const usec = Math.max(0, Math.min(999999, Math.round((ts - sec) * 1_000_000)));
  writeU32(view, 0, sec);
  writeU32(view, 4, usec);
  writeU32(view, 8, caplen);
  writeU32(view, 12, wireLen);
  return header;
}

function frameBytes(frame: WifiFrame): Uint8Array {
  if (frame.bytes && frame.bytes.length > 0) return frame.bytes;
  // 兜底：无原始字节时构造一个最小 Radiotap 头，保证文件结构合法
  const fallback = new Uint8Array(8);
  fallback[0] = 0;
  fallback[2] = 8;
  return fallback;
}

/** 取中心帧前后 radius 帧（含中心帧），按文件顺序返回 */
export function sliceContext(frames: WifiFrame[], centerIndex: number, radius: number): WifiFrame[] {
  if (!frames || frames.length === 0) return [];
  const safeRadius = Math.max(1, Math.min(200, Math.round(radius) || 1));
  let center = frames.findIndex((f) => f.index === centerIndex);
  if (center < 0) center = 0;
  const start = Math.max(0, center - safeRadius);
  const end = Math.min(frames.length, center + safeRadius + 1);
  return frames.slice(start, end);
}

/** 把一组帧封装为 pcap Blob */
export function buildPcapBlob(frames: WifiFrame[]): Blob {
  const parts: BlobPart[] = [buildGlobalHeader() as unknown as BlobPart];
  for (const frame of frames) {
    const payload = frameBytes(frame);
    const caplen = payload.length;
    const wireLen = Math.max(caplen, frame.wireLen || caplen);
    parts.push(buildRecordHeader(frame.ts, caplen, wireLen) as unknown as BlobPart);
    parts.push(payload as unknown as BlobPart);
  }
  return new Blob(parts, { type: "application/vnd.tcpdump.pcap" });
}

/** 导出单个异常点的上下文窗口 pcap */
export function buildContextPcap(frames: WifiFrame[], centerIndex: number, radius: number): Blob {
  return buildPcapBlob(sliceContext(frames, centerIndex, radius));
}

/* --------------------------------- ZIP ---------------------------------- */

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

interface ZipEntry {
  name: string;
  data: Uint8Array;
}

function dosDateTime(date: Date): { time: number; date: number } {
  const time = ((date.getHours() & 0x1f) << 11) | ((date.getMinutes() & 0x3f) << 5) | ((date.getSeconds() / 2) & 0x1f);
  const day = (((date.getFullYear() - 1980) & 0x7f) << 9) | (((date.getMonth() + 1) & 0x0f) << 5) | (date.getDate() & 0x1f);
  return { time, date: day };
}

function buildZip(entries: ZipEntry[]): Blob {
  const encoder = new TextEncoder();
  const now = dosDateTime(new Date());
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.name);
    const crc = crc32(entry.data);
    const size = entry.data.length;

    const local = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, now.time, true);
    lv.setUint16(12, now.date, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, size, true);
    lv.setUint32(22, size, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    local.set(nameBytes, 30);

    const central = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, now.time, true);
    cv.setUint16(14, now.date, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, size, true);
    cv.setUint32(24, size, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    central.set(nameBytes, 46);

    localParts.push(local, entry.data);
    centralParts.push(central);
    offset += local.length + size;
  }

  const centralSize = centralParts.reduce((sum, part) => sum + part.length, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  return new Blob([...localParts, ...centralParts, end] as unknown as BlobPart[], { type: "application/zip" });
}

function safeSegment(value: string): string {
  return value.replace(/[^\w.-]+/g, "_").replace(/_+/g, "_").slice(0, 48) || "item";
}

/** 批量导出：每个异常点一个 pcap，打包为 ZIP */
export async function buildContextsZip(frames: WifiFrame[], anomalies: AnomalyPoint[], radius: number): Promise<Blob> {
  const entries: ZipEntry[] = [];
  const used = new Set<string>();
  for (const anomaly of anomalies) {
    const window = sliceContext(frames, anomaly.frameIndex, radius);
    if (window.length === 0) continue;
    const blob = buildPcapBlob(window);
    const data = new Uint8Array(await blob.arrayBuffer());
    let name = `${String(anomaly.frameIndex).padStart(6, "0")}_${safeSegment(anomaly.kind)}.pcap`;
    let suffix = 1;
    while (used.has(name)) {
      name = `${String(anomaly.frameIndex).padStart(6, "0")}_${safeSegment(anomaly.kind)}_${suffix}.pcap`;
      suffix += 1;
    }
    used.add(name);
    entries.push({ name, data });
  }
  if (entries.length === 0) throw new Error("没有可导出的上下文窗口");
  return buildZip(entries);
}
