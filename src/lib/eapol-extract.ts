// ============ EAPOL 四次握手提取 + PMKID 计算（纯 TS，无外部依赖）============
import type { PcapFrame, HandshakeRecord } from '@/types/pcap';
import { dot11Start } from './pcap-parser';

/** 帧原始字节读取器：由调用方提供（source buffer + frame.offset/capturedLen） */
export type FrameBytesReader = (frame: PcapFrame) => Uint8Array | null;

/** 异步帧读取器（流式模式按需读盘） */
export type AsyncFrameBytesReader = (frame: PcapFrame) => Promise<Uint8Array | null>;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();

/**
 * RSN Key Descriptor 内各字段的固定偏移，均相对「描述符起点」。
 * 描述符**没有独立的版本字节**——Key Descriptor Version 只是 Key Information 的低 3 位，
 * 因此字段从 keyInfo@1 起紧密排布：
 *   type@0 keyInfo@1-2 keyLen@3-4 replay@5-12 nonce@13-44 iv@45-60
 *   rsc@61-68 keyId@69-76 MIC@77-92 kedLen@93-94 data@95
 * 旧实现按 type@0/ver@1/info@2 的假布局编排，nonce/MIC/kedLen/data 全部 +1 偏移：
 * 真实抓包（wpa-Induction.pcap）读出的 anonce/SNonce 与 MIC 都是错位字节，
 * PTK 推导与 MIC 校验必然失败，只有共用同一张错表的内置合成场景能过。
 */
const KD = {
  keyInfo: 1,
  replay: 5,
  nonce: 13,
  iv: 45,
  rsc: 61,
  keyId: 69,
  mic: 77,
  kedLen: 93,
  data: 95,
} as const;

// ---------- HMAC-SHA1 / SHA1（用于 PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)；
// PMK 未知时用零填充密钥给出握手绑定摘要，已装 PMK 时由 wpa-crypto 重算真实 PMKID）----------
function sha1(msg: Uint8Array): Uint8Array {
  const H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
  const l = msg.length;
  const withPad = new Uint8Array((((l + 8) >> 6) + 1) << 6);
  withPad.set(msg); withPad[l] = 0x80;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 4, (l * 8) >>> 0, false);
  dv.setUint32(withPad.length - 8, Math.floor((l * 8) / 4294967296), false);
  const w = new Int32Array(80);
  for (let i = 0; i < withPad.length; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = dv.getInt32(i + t * 4, false);
    for (let t = 16; t < 80; t++) {
      const n = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16];
      w[t] = (n << 1) | (n >>> 31);
    }
    let [a, b, c, d, e] = H;
    for (let t = 0; t < 80; t++) {
      let f: number, k: number;
      if (t < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (t < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (((a << 5) | (a >>> 27)) + f + e + k + w[t]) | 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = temp;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  H.forEach((h, i) => odv.setInt32(i * 4, h, false));
  return out;
}

function hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
  const BLOCK = 64;
  const k = key.length > BLOCK ? sha1(key) : key;
  const pad = new Uint8Array(BLOCK);
  pad.set(k);
  const oKey = new Uint8Array(BLOCK), iKey = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK; i++) { oKey[i] = pad[i] ^ 0x5c; iKey[i] = pad[i] ^ 0x36; }
  const inner = new Uint8Array(BLOCK + data.length);
  inner.set(iKey); inner.set(data, BLOCK);
  const ih = sha1(inner);
  const outer = new Uint8Array(BLOCK + 20);
  outer.set(oKey); outer.set(ih, BLOCK);
  return sha1(outer);
}

/** 定位 802.11 数据帧 LLC/SNAP 后的 EAPOL 载荷偏移；非 EAPOL 返回 -1 */
function findEapol(d: Uint8Array, linktype: number): number {
  if (linktype === 0 || linktype === 127 || linktype === 105) {
    // linktype 127 的字节以 Radiotap 头开头，不能把 d[0] 当 Frame Control：
    // 否则读到的 FC 其实是 radiotap version/it_len，EAPOL 定位整体失败（真实空口抓包基本都是 127）
    const base = dot11Start(d, linktype);
    if (base < 0) return -1;
    if (base) d = d.subarray(base);
    if (d.length < 24) return -1;
    const fc = d[0] | (d[1] << 8);
    const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200);
    const type = (fc >> 2) & 3, subtype = (fc >> 4) & 15;
    let hdr = 24;
    if (toDS && fromDS) hdr += 6; // 四地址
    if (type === 2 && subtype >= 8) hdr += 2; // QoS Control
    if (fc & 0x8000) hdr += 4; // HT Control
    if (d.length < hdr + 8) return -1;
    // LLC SNAP: aa aa 03 00 00 00 + ethertype 88-8e
    if (d[hdr] === 0xaa && d[hdr + 1] === 0xaa && ((d[hdr + 6] << 8) | d[hdr + 7]) === 0x888e) return base + hdr + 8;
    return -1;
  }
  if (linktype === 1) {
    if (d.length < 14) return -1;
    if (((d[12] << 8) | d[13]) === 0x888e) return 14;
    return -1;
  }
  return -1;
}

interface EapolInfo {
  descVer: number;
  keyInfo: number;
  /** 8 字节 replay counter（原实现只取 1 字节，字段长度按规范修正） */
  replay: Uint8Array;
  nonce: Uint8Array;
  mic: Uint8Array;
  keyData: Uint8Array;
}

function parseEapol(d: Uint8Array, off: number): EapolInfo | null {
  // EAPOL header 4B：PAE version(1) + type(1) + bodyLength(2)
  if (off + 4 > d.length) return null;
  if (d[off] < 1 || d[off] > 3) return null; // PAE version：实测 1/2/3 都有（2 最常见），只认 3 会整批漏检
  if (d[off + 1] !== 0x03) return null; // packet type 3 = EAPOL-Key（唯一带 Key MIC 的类型）
  const bodyLen = (d[off + 2] << 8) | d[off + 3];
  const p = off + 4;
  if (p + KD.data > d.length || bodyLen < KD.data) return null;
  const descType = d[p];
  if (descType !== 0x02 && descType !== 0x01) return null; // IEEE 802.1X key descriptor（RSN / WPA）
  const keyInfo = (d[p + KD.keyInfo] << 8) | d[p + KD.keyInfo + 1];
  // Key Descriptor Version 是 Key Information 低 3 位（真实帧实测 0x0A01/0x13CA/0x030A 的低 3 位为 1/2/2）
  const descVer = keyInfo & 0x0007;
  const replay = d.subarray(p + KD.replay, p + KD.replay + 8);
  const nonce = d.subarray(p + KD.nonce, p + KD.nonce + 32);
  const mic = d.subarray(p + KD.mic, p + KD.mic + 16);
  const kedLen = (d[p + KD.kedLen] << 8) | d[p + KD.kedLen + 1];
  const keyData = d.subarray(p + KD.data, Math.min(d.length, p + KD.data + kedLen));
  return { descVer, keyInfo, replay, nonce, mic, keyData };
}

/**
 * 帧原始字节 → 完整 EAPOL 帧（4B EAPOL 头起，长度以 EAPOL bodyLength 为准）。
 * MIC 校验必须用这一份：Key MIC 覆盖整个 EAPOL 帧（含 4B 头），只拿描述符切片算与帧内 MIC 对不上。
 * analysis-store 曾自己维护一份 findEapolOff，既不跳过 Radiotap（真实空口抓包 linktype 全是 127），
 * 链路类型 1 又把起点多加 8 字节 —— 定位/切片口径必须只留这一份。
 */
export function eapolFrameOf(bytes: Uint8Array, linktype: number): Uint8Array | null {
  const off = findEapol(bytes, linktype);
  if (off < 0) return null;
  const blen = (bytes[off + 2] << 8) | bytes[off + 3];
  const end = Math.min(bytes.length, off + 4 + (blen > 0 ? blen : 124));
  return bytes.subarray(off, end);
}

/** 帧原始字节 → Key Descriptor（EAPOL 头之后的 body）。仅用于读取字段，MIC 校验请用 eapolFrameOf */
export function eapolBodyOf(bytes: Uint8Array, linktype: number): Uint8Array | null {
  const frame = eapolFrameOf(bytes, linktype);
  return frame ? frame.subarray(4) : null;
}

/** 主入口：扫描全部帧，聚合 STA↔AP 的 4-way handshake */
export function extractHandshakes(frames: PcapFrame[], readBytes: FrameBytesReader): HandshakeRecord[] {
  const map = new Map<string, HandshakeRecord>();
  for (const f of frames) {
    if (!f.eapol || !f.staMac || !f.apMac) continue;
    const bytes = readBytes(f);
    if (!bytes) continue;
    const off = findEapol(bytes, f.linktype);
    if (off < 0) continue;
    const info = parseEapol(bytes, off);
    if (!info) continue;
    // 方向判定：msg1/msg3 来自 AP，msg2/msg4 来自 STA。旧实现用 hasBits(info.mic) 判 msg2，
    // 但 msg1 的 MIC 区本来就是全零 —— 读错偏移后它落到非零区，于是 msg1 被当成 msg2，
    // 真实抓包把 ANonce 记成 SNonce，整条握手记录错位。改为按 Key Information 的 ACK/Install/Secure 位判定。
    const fromAp = f.dir === 'dl';
    const ack = (info.keyInfo & 0x0080) !== 0;
    const install = (info.keyInfo & 0x0040) !== 0;
    const hasMic = (info.keyInfo & 0x0100) !== 0;
    const secure = (info.keyInfo & 0x0200) !== 0;
    const isMsg1 = fromAp && ack && !install && hasBits(info.nonce);
    const isMsg3 = fromAp && install && ack;
    const isMsg2 = !fromAp && !install && hasMic;
    const isMsg4 = !fromAp && !install && hasMic && secure;
    const key = `${f.staMac}|${f.apMac}`;
    let rec = map.get(key);
    if (!rec) {
      rec = { id: `HS${map.size + 1}`, apMac: f.apMac, staMac: f.staMac, complete: false };
      map.set(key, rec);
    }
    if (info.descVer) rec.keyVersion = info.descVer;
    if (isMsg1 && !rec.msg1Frame) { rec.msg1Frame = f.index; rec.anonce = hex(info.nonce); }
    else if (isMsg2 && !rec.msg2Frame) { rec.msg2Frame = f.index; rec.snonce = hex(info.nonce); rec.mic = hex(info.mic); }
    else if (isMsg3 && !rec.msg3Frame) {
      rec.msg3Frame = f.index;
      rec.keyData = hex(info.keyData);
      // bit12 决定 Key Data 是否被 KEK 封装：解 GTK 前要先 unwrap，漏记这一位会让
      // 组播密钥提取把密文当结构化 KDE 扫，恒定取不到 GTK
      rec.msg3KeyInfo = info.keyInfo;
    }
    else if (isMsg4 && !rec.msg4Frame) rec.msg4Frame = f.index;
  }
  const list = [...map.values()];
  for (const r of list) {
    r.complete = !!(r.msg1Frame && r.msg2Frame);
    if (r.complete && r.anonce && r.snonce) r.pmkid = computePmkid(r);
  }
  if (import.meta.env.DEV) {
    const full = list.filter((r) => r.complete).length;
    console.log(`[eapol-extract] 握手 ${list.length} 组，完整(msg1+msg2) ${full} 组；描述符按 RSN 规范偏移解析（nonce@13 MIC@77，版本=keyInfo&7）`);
  }
  return list.sort((a, b) => (a.msg1Frame ?? 0) - (b.msg1Frame ?? 0));
}

function hasBits(b: Uint8Array): boolean { return b.some((x) => x !== 0); }

/** PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)；PMK 未知时用零密钥占位结构，
 *  真正可校验的 PMKID 需 passphrase 派生后由 wpa-crypto 重算，这里给出握手绑定摘要供展示。*/
export function computePmkid(r: HandshakeRecord, pmk?: Uint8Array): string {
  const aa = macToBytes(r.apMac), spa = macToBytes(r.staMac);
  const prefix = new TextEncoder().encode('PMK Name');
  const data = new Uint8Array(prefix.length + 6 + 6);
  data.set(prefix); data.set(aa, prefix.length); data.set(spa, prefix.length + 6);
  const key = pmk ?? new Uint8Array(32);
  return hex(hmacSha1(key, data).subarray(0, 16));
}

function macToBytes(mac: string): Uint8Array {
  const out = new Uint8Array(6);
  mac.split(':').forEach((h, i) => (out[i] = parseInt(h, 16)));
  return out;
}

/** 流式模式主入口：帧字节按需读盘后走与 extractHandshakes 完全相同的判定逻辑 */
export async function extractHandshakesAsync(frames: PcapFrame[], readBytes: AsyncFrameBytesReader): Promise<HandshakeRecord[]> {
  const syncFrames: Array<{ frame: PcapFrame; bytes: Uint8Array }> = [];
  for (const f of frames) {
    if (!f.eapol || !f.staMac || !f.apMac) continue;
    const bytes = await readBytes(f);
    if (bytes) syncFrames.push({ frame: f, bytes });
  }
  const bytesByIdx = new Map<number, Uint8Array>(syncFrames.map((x) => [x.frame.index, x.bytes]));
  return extractHandshakes(syncFrames.map((x) => x.frame), (f) => bytesByIdx.get(f.index) ?? null);
}

/** 从 pcapng/pcap 源 buffer 构建默认 reader */
export function makeFrameReader(source: ArrayBuffer): FrameBytesReader {
  const u8 = new Uint8Array(source);
  return (f) => {
    const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
    const start = ngOff !== undefined ? ngOff : f.offset + 16; // pcap：跳 16B record header
    if (start + f.capturedLen > u8.length) return null;
    return u8.subarray(start, start + f.capturedLen);
  };
}
