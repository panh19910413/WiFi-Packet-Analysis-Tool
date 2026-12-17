/**
 * 生成一份可直接下载的演示 pcap（Radiotap + 802.11）。
 * 用途：没有抓包文件时先拿到样例，再用「导入 .pcap」走完整解析链路验证。
 *
 * 导出：buildDemoPcap(): Promise<Blob>
 */
import { buildDemoParseResult } from "../demo";

const LINKTYPE_RADIOTAP = 127;
/** 最小 Radiotap 头：version 0 / len 8 / present 0 */
const RADIOTAP_HEADER = new Uint8Array([0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);

function writeU32(view: DataView, offset: number, value: number) {
  view.setUint32(offset, value >>> 0, true);
}

export async function buildDemoPcap(): Promise<Blob> {
  const result = await buildDemoParseResult();
  const frames = result.frames;

  const chunks: Uint8Array[] = [];
  const global = new Uint8Array(24);
  const gv = new DataView(global.buffer);
  writeU32(gv, 0, 0xa1b2c3d4);
  gv.setUint16(4, 2, true);
  gv.setUint16(6, 4, true);
  writeU32(gv, 8, 0);
  writeU32(gv, 12, 0);
  writeU32(gv, 16, 65535);
  writeU32(gv, 20, LINKTYPE_RADIOTAP);
  chunks.push(global);

  for (const frame of frames) {
    const payload = frame.bytes;
    const inclLen = RADIOTAP_HEADER.length + payload.length;
    const record = new Uint8Array(16 + inclLen);
    const rv = new DataView(record.buffer);
    const sec = Math.floor(frame.ts);
    const usec = Math.round((frame.ts - sec) * 1_000_000);
    writeU32(rv, 0, sec);
    writeU32(rv, 4, usec);
    writeU32(rv, 8, inclLen);
    writeU32(rv, 12, inclLen);
    record.set(RADIOTAP_HEADER, 16);
    record.set(payload, 16 + RADIOTAP_HEADER.length);
    chunks.push(record);
  }

  return new Blob(chunks as BlobPart[], { type: "application/vnd.tcpdump.pcap" });
}
