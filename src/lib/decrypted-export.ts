// ============ 解密明文 → Ethernet pcap：把已解密帧的明文 MSDU 重封装为链路类型 1 的小 pcap ============
// 定位：排障交付物。加密抓包经 WPA2 解密后，把明文层单独导出，可直接用 Wireshark/tshark 复核业务报文，
// 无需携带密钥与空口头。仅处理 decrypted=true 且能重新解出明文的帧；流式会话按需读盘。
import type { PcapFrame } from '@/types/pcap';
import { getFrameBytes } from './pcap-parser';
import { ccmpParamsOf, getCachedTk } from './ccmp-run';
import { ccmpDecrypt, macToBytes } from './wpa-crypto';
import type { AppState } from './analysis-store';

export interface DecryptedExportResult { blob: Blob; count: number }

/** 单帧原始字节 → 明文 MSDU（含 LLC/SNAP）；TK 未缓存或 MIC 校验失败返回 null */
function plainOf(f: PcapFrame, bytes: Uint8Array | null): Uint8Array | null {
  if (!bytes || !f.staMac || !f.apMac) return null;
  const tk = getCachedTk(f.staMac, f.apMac);
  if (!tk) return null;
  // 头解析统一走 ccmp-run.ccmpParamsOf：CCMP 的 AAD 需要 FC/A1/A2/A3/SC/A4/TID 全套字段，
  // 本文件不再自己算头长与 A2，避免「四地址 + QoS + HT Control + 帧尾 FCS」在导出侧与解密侧出现两套口径。
  const params = ccmpParamsOf(bytes, f.linktype, f.flags ?? 0);
  if (!params) return null;
  // KeyID≠0 是 GTK 加密帧，成对 TK 解不开
  if (params.keyId !== 0) return null;
  try {
    return ccmpDecrypt(tk, params.hdr, params.pn, params.body);
  } catch (e) {
    if (import.meta.env.DEV) console.warn('[decrypted-export] 帧解密抛错，跳过', f.index, e);
    return null;
  }
}

/** LLC/SNAP 明文 MSDU → Ethernet II 帧；无法还原 MAC/EtherType 时返回 null */
function wrapEthernet(msdu: Uint8Array, f: PcapFrame): Uint8Array | null {
  if (msdu.length < 10 || msdu[0] !== 0xaa || msdu[1] !== 0xaa) return null;
  const dst = f.dir === 'ul' ? f.apMac : f.staMac;
  const src = f.dir === 'ul' ? f.staMac : f.apMac;
  if (!dst || !src) return null;
  const eth = new Uint8Array(14 + msdu.length - 8);
  eth.set(macToBytes(dst), 0);
  eth.set(macToBytes(src), 6);
  eth[12] = msdu[6]; eth[13] = msdu[7];
  eth.set(msdu.subarray(8), 14);
  return eth;
}

/** 构建解密明文 pcap（linktype=1 Ethernet）。无可导出帧时返回 null */
export async function buildDecryptedPcap(state: AppState): Promise<DecryptedExportResult | null> {
  if (!state.summary) return null;
  const list = state.frames.filter((f) => f.decrypted).sort((a, b) => a.index - b.index);
  if (!list.length) return null;
  let readBytes: ((f: PcapFrame) => Promise<Uint8Array | null>) | null = null;
  if (state.source) {
    const src = state.source;
    readBytes = async (f) => getFrameBytes(src, f);
  } else if (state.fileHandle) {
    const m = await import('./pcap-index');
    const fh = state.fileHandle;
    readBytes = async (f) => {
      const isNg = (f as unknown as { _ngDataOff?: number })._ngDataOff !== undefined;
      const end = isNg
        ? f.offset + ((f as unknown as { _ngBlockLen?: number })._ngBlockLen ?? f.capturedLen + 40)
        : f.offset + 16 + f.capturedLen;
      const raw = await m.readRawRange(fh, f.offset, end);
      return raw.length ? new Uint8Array(raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength) as ArrayBuffer) : null;
    };
  } else if (state.sourceFiles.length) {
    // 多文件会话：小文件夹用内存字节，超大目录按 sourceFileId 切片现读（与解密侧同一套路由）
    const m = await import('./multi-file');
    readBytes = m.hasStreamFolder(state.sourceFiles)
      ? m.makeMultiFileAsyncReader(state.sourceFiles)
      : async (f) => m.makeMultiFileReader(state.sourceFiles)(f);
  }
  if (!readBytes) return null;
  const parts: { tsMs: number; eth: Uint8Array }[] = [];
  for (const f of list) {
    const msdu = plainOf(f, await readBytes(f));
    if (!msdu) continue;
    const eth = wrapEthernet(msdu, f);
    if (eth) parts.push({ tsMs: f.tsMs, eth });
  }
  if (!parts.length) return null;
  let total = 24;
  for (const p of parts) total += 16 + p.eth.length;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setInt32(8, 0, true); dv.setUint32(12, 0, true);
  dv.setUint32(16, 65535, true); dv.setUint32(20, 1, true); // LINKTYPE_ETHERNET
  let q = 24;
  for (const p of parts) {
    dv.setUint32(q, Math.floor(p.tsMs / 1000), true);
    dv.setUint32(q + 4, (p.tsMs % 1000) * 1000, true);
    dv.setUint32(q + 8, p.eth.length, true); dv.setUint32(q + 12, p.eth.length, true);
    out.set(p.eth, q + 16);
    q += 16 + p.eth.length;
  }
  if (import.meta.env.DEV) {
    console.log(`[decrypted-export] 已解密帧 ${list.length}，可导出 ${parts.length} 帧（linktype=1）`);
  }
  return { blob: new Blob([out.slice().buffer as ArrayBuffer], { type: 'application/vnd.tcpdump.pcap' }), count: parts.length };
}
