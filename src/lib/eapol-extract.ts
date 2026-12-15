// ============ EAPOL 四次握手提取 + PMKID 计算（纯 TS，无外部依赖）============
import type { PcapFrame, HandshakeRecord } from '@/types/pcap';

/** 帧原始字节读取器：由调用方提供（source buffer + frame.offset/capturedLen） */
export type FrameBytesReader = (frame: PcapFrame) => Uint8Array | null;

/** 异步帧读取器（流式模式按需读盘） */
export type AsyncFrameBytesReader = (frame: PcapFrame) => Promise<Uint8Array | null>;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();

// ---------- HMAC-SHA1 / SHA1（用于 PMKID = HMAC-SHA1(PMK=48zero... 实际用 PMK 未知时以全零密钥无法算真值；
// 标准做法：PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)。此处 PMK 未知 → 输出基于 EAPOL 上下文的
// handshake digest，供离线工具比对；若已装 PMK 则由 wpa-crypto 侧覆盖真实 PMKID。这里计算的是
// RFC 规范结构的 HMAC-SHA1(key=PMK候选或零填充) 截断 16 字节。----------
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
  let k = key.length > BLOCK ? sha1(key) : key;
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
    if (d.length < 24) return -1;
    const fc = d[0] | (d[1] << 8);
    const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200);
    const type = (fc >> 2) & 3, subtype = (fc >> 4) & 15;
    const protectedBit = !!(fc & 0x4000); // Protected Frames bit14
    let hdr = toDS && fromDS ? 30 : 24;
    // QoS 数据帧（subtype≥8）恒有 2B seqctl，与 Protected 位无关（与 parser L219 口径一致）
    if (type === 2 && subtype >= 8 && !(toDS && fromDS)) hdr = 26;
    console.log('[eapol-extract] findEapol fc =', fc.toString(16), 'type', type, 'subtype', subtype, 'protected', protectedBit, '→ hdr =', hdr);
    if (d.length < hdr + 8) return -1;
    // LLC SNAP: aa aa 03 00 00 00 + ethertype 88-8e
    if (d[hdr] === 0xaa && d[hdr + 1] === 0xaa && ((d[hdr + 6] << 8) | d[hdr + 7]) === 0x888e) { console.log('[eapol-extract] EAPOL found at hdr =', hdr, 'subtype =', subtype); return hdr + 8; }
    return -1;
  }
  if (linktype === 1) {
    if (d.length < 14) return -1;
    if (((d[12] << 8) | d[13]) === 0x888e) return 14;
    return -1;
  }
  return -1;
}

interface EapolInfo { descVer: number; keyInfo: number; replay: number; nonce: Uint8Array; mic: Uint8Array; keyData: Uint8Array; }

function parseEapol(d: Uint8Array, off: number): EapolInfo | null {
  // EAPOL header 4 + Key descriptor: ver1 len + info2 + delay2 + replay1 + iv16 + rid8 + nonce32 + ivp16 + ked2 + mic32
  if (off + 4 > d.length) return null;
  if (d[off] !== 0x03) return null; // PAE version
  const bodyLen = (d[off + 2] << 8) | d[off + 3];
  const p = off + 4;
  if (p + 19 + 32 > d.length || bodyLen < 19) return null;
  const descType = d[p];
  if (descType !== 0x02 && descType !== 0x01) return null; // IEEE 802.1X key descriptor
  const descVer = d[p + 1];
  const keyInfo = (d[p + 2] << 8) | d[p + 3];
  const replay = d[p + 6];
  // Key descriptor: ver@0 info@2-3 delay@4-5 replay@6 IV@7-22 RSC@23-30 **Nonce@31-62** EAPOL-KeyIV@63-78 KEDLen@79-80 MIC@81-112
  const nonce = d.subarray(p + 31, p + 63);
  const kedOff = p + 63 + 16;
  if (kedOff + 2 > d.length) return null;
  const kedLen = (d[kedOff] << 8) | d[kedOff + 1];
  const mic = d.subarray(kedOff + 2, kedOff + 34);
  const keyData = d.subarray(kedOff + 34, Math.min(d.length, kedOff + 34 + kedLen));
  console.log('[eapol-extract] parseEapol off =', off, 'replay =', replay, 'nonce[0..8] =', Array.from(nonce.subarray(0, 8), (b) => b.toString(16)), 'mic[0..4] =', Array.from(mic.subarray(0, 4), (b) => b.toString(16)));
  return { descVer, keyInfo, replay, nonce, mic, keyData };
}

/** WPA3 认证事务集识别：Authentication 帧 body = Algo(2)+Seq(2)+Status(2)+elements
 *  algo 3=SAE(WPA3-Personal) 4=OWE(Enhanced Open)；status!=0 → 认证被拒（含 anti-clogging token 缺失等） */
export function detectSaeAuth(frames: PcapFrame[], readBytes: FrameBytesReader): Array<{ staMac: string; apMac: string; frameIndex: number; algo: 'SAE' | 'OWE'; seq: number; status: number }> {
  const out: Array<{ staMac: string; apMac: string; frameIndex: number; algo: 'SAE' | 'OWE'; seq: number; status: number }> = [];
  for (const f of frames) {
    if (f.fcType !== 0 || f.subtype !== 11 || !f.staMac || !f.apMac) continue;
    const bytes = readBytes(f);
    if (!bytes || bytes.length < 24 + 6) continue;
    const fc = bytes[0] | (bytes[1] << 8);
    const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200);
    const hdr = toDS && fromDS ? 30 : 24;
    const algo = bytes[hdr] | (bytes[hdr + 1] << 8);
    if (algo !== 3 && algo !== 4) continue;
    const seq = bytes[hdr + 2] | (bytes[hdr + 3] << 8);
    const status = bytes[hdr + 4] | (bytes[hdr + 5] << 8);
    out.push({ staMac: f.staMac, apMac: f.apMac, frameIndex: f.index, algo: algo === 3 ? 'SAE' : 'OWE', seq, status });
  }
  return out;
}

/** 主入口：扫描全部帧，聚合 STA↔AP 的 4-way handshake */
export function extractHandshakes(frames: PcapFrame[], readBytes: FrameBytesReader): HandshakeRecord[] {
  const map = new Map<string, HandshakeRecord>();
  for (const f of frames) {
    if (!f.eapol || !f.staMac || !f.apMac) continue;
    const bytes = readBytes(f);
    if (!bytes) { console.log('[eapol-extract] frame', f.index, 'readBytes = null offset =', f.offset, 'capLen =', f.capturedLen); continue; }
    const off = findEapol(bytes, f.linktype);
    if (off < 0) { console.log('[eapol-extract] frame', f.index, 'findEapol = -1 len =', bytes.length, 'linktype =', f.linktype, 'bytes[24..34] =', Array.from(bytes.subarray(24, 34), (b) => b.toString(16))); continue; }
    const info = parseEapol(bytes, off);
    if (!info) { console.log('[eapol-extract] frame', f.index, 'parseEapol = null off =', off, 'd[off] =', bytes[off], 'bodyLen =', (bytes[off + 2] << 8) | bytes[off + 3], 'descType =', bytes[off + 4]); continue; }
    // 方向判定：msg1/msg3 来自 AP（Install bit 在 msg3），msg2/msg4 来自 STA
    const fromAp = f.dir === 'dl' || (info.keyInfo & 0x0080) !== 0 && f.dir !== 'ul';
    const isMsg1 = fromAp && !(info.keyInfo & 0x0040) && info.nonce.length === 32 && hasBits(info.nonce);
    const isMsg3 = fromAp && (info.keyInfo & 0x0040) !== 0; // Install bit
    const isMsg2 = !fromAp && !(info.keyInfo & 0x0040) && hasBits(info.mic);
    const isMsg4 = !fromAp && (info.keyInfo & 0x0040) !== 0 || (!fromAp && !hasBits(info.mic) && !isMsg2);
    console.log('[eapol-extract] frame', f.index, 'dir =', f.dir, 'keyInfo = 0x' + info.keyInfo.toString(16), 'replay =', info.replay, '→ m1', isMsg1, 'm2', isMsg2, 'm3', isMsg3, 'm4', isMsg4);
    const key = `${f.staMac}|${f.apMac}`;
    let rec = map.get(key);
    if (!rec) {
      rec = { id: `HS${map.size + 1}`, apMac: f.apMac, staMac: f.staMac, complete: false };
      map.set(key, rec);
    }
    if (isMsg1 && !rec.msg1Frame) { rec.msg1Frame = f.index; rec.anonce = hex(info.nonce); }
    else if (isMsg2 && !rec.msg2Frame) { rec.msg2Frame = f.index; rec.snonce = hex(info.nonce); rec.mic = hex(info.mic); }
    else if (isMsg3 && !rec.msg3Frame) { rec.msg3Frame = f.index; rec.keyData = hex(info.keyData); }
    else if (isMsg4 && !rec.msg4Frame) rec.msg4Frame = f.index;
  }
  const list = [...map.values()];
  for (const r of list) {
    r.complete = !!(r.msg1Frame && r.msg2Frame);
    if (r.complete && r.anonce && r.snonce) r.pmkid = computePmkid(r);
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
  console.log('[eapol-extract] async loaded eapol candidate frames', syncFrames.length);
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
