// ============ WPA2-PSK / CCMP 纯 TypeScript 密码学实现（无外部依赖）============
// 提供：SHA1、HMAC-SHA1、PBKDF2-SHA1(4096)、PRF-X、PTK 推导、MIC 校验、
//       AES-128、CCMP(AES-CTR + CBC-MAC) 数据帧解密。
//
// 规范依据：
// - PRF-X：IEEE 802.11-2016 12.7.1.2，HMAC-SHA1(K, A || 0x00 || B || i)，i 为单字节从 0 递增
// - EAPOL-Key 描述符：IEEE 802.1X-2010 / WPA2 RSN key descriptor（描述符内 MIC@77..92，覆盖整个 EAPOL 帧）
// - CCMP：IEEE 802.11-2016 12.5.3 + RFC 3610（nonce = Priority|A2|PN，AAD = FC|A1|A2|SC[|A4]）

// ---------------- SHA1 ----------------
function sha1(msg: Uint8Array): Uint8Array {
  const H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
  const ml = msg.length;
  const bitLen = ml * 8;
  const padLen = (((ml + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[ml] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 4, bitLen >>> 0);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 4294967296));
  const w = new Int32Array(80);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4);
    for (let i = 16; i < 80; i++) {
      const t = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (t << 1) | (t >>> 31);
    }
    let [a, b, c, d, e] = H;
    for (let i = 0; i < 80; i++) {
      let f: number, k: number;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0;
    H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  H.forEach((h, i) => odv.setInt32(i * 4, h));
  return out;
}

function hmacSha1(key: Uint8Array, data: Uint8Array): Uint8Array {
  const B = 64;
  let k = key;
  if (k.length > B) k = sha1(k);
  const ipad = new Uint8Array(B), opad = new Uint8Array(B);
  for (let i = 0; i < B; i++) { ipad[i] = (k[i] ?? 0) ^ 0x36; opad[i] = (k[i] ?? 0) ^ 0x5c; }
  const inner = new Uint8Array(B + data.length);
  inner.set(ipad); inner.set(data, B);
  const ih = sha1(inner);
  const outer = new Uint8Array(B + 20);
  outer.set(opad); outer.set(ih, B);
  return sha1(outer);
}

/** PBKDF2-HMAC-SHA1，WPA-PSK 固定 4096 轮 */
export function pbkdf2Sha1(pass: Uint8Array, salt: Uint8Array, iters = 4096, dkLen = 32): Uint8Array {
  const hLen = 20;
  const blocks = Math.ceil(dkLen / hLen);
  const out = new Uint8Array(blocks * hLen);
  // U1 = PRF(P, S || INT(i))；Uc = PRF(P, Uc-1)；T_i = U1 ^ U2 ^ ... ^ Uc
  for (let b = 1; b <= blocks; b++) {
    let u = hmacSha1(pass, concat(salt, be32(b)));
    const acc = new Uint8Array(hLen); acc.set(u);
    for (let r = 2; r <= iters; r++) {
      u = hmacSha1(pass, u);
      for (let i = 0; i < hLen; i++) acc[i] ^= u[i];
    }
    out.set(acc.subarray(0, Math.min(hLen, dkLen - (b - 1) * hLen)), (b - 1) * hLen);
  }
  return out.subarray(0, dkLen);
}

/** PMK = PBKDF2(passphrase, ssid, 4096, 32) */
export function derivePmk(passphrase: string, ssid: string): Uint8Array {
  return pbkdf2Sha1(utf8(passphrase), utf8(ssid), 4096, 32);
}

// ---------------- PRF-X (IEEE 802.11-2016 12.7.1.2) ----------------
/**
 * PRF-X(K, A, B) = HMAC-SHA1(K, A || 0x00 || B || i)，i 为单字节计数器，从 0 开始。
 * 原实现写成 A || B || be32(1) 且每个块都用同一个 be32(1)，两项都不符合规范：
 * 缺 A/B 之间的 0x00 分隔符、索引不是单字节且不递增 —— 推导出的 PTK 与真实 AP 必然对不上。
 */
export function prfX(key: Uint8Array, label: Uint8Array, data: Uint8Array, bits: number): Uint8Array {
  const len = Math.ceil(bits / 8);
  const out = new Uint8Array(len);
  const base = concat(label, Uint8Array.of(0), data);
  let filled = 0;
  for (let i = 0; filled < len; i++) {
    const block = hmacSha1(key, concat(base, Uint8Array.of(i & 0xff)));
    out.set(block.subarray(0, Math.min(20, len - filled)), filled);
    filled += 20;
  }
  return out;
}

/**
 * PTK = PRF-X(PMK, "Pairwise key expansion", Min(A,S)||Max(A,S)||Min(AN,SN)||Max(AN,SN), 384)
 * 返回 { kck(16), kek(16), tk(16), ... }
 */
export function derivePtk(pmk: Uint8Array, apMac: Uint8Array, staMac: Uint8Array, anonce: Uint8Array, snonce: Uint8Array): Uint8Array {
  const macA = cmp(apMac, staMac) < 0 ? apMac : staMac;
  const macB = cmp(apMac, staMac) < 0 ? staMac : apMac;
  const nA = cmp(anonce, snonce) < 0 ? anonce : snonce;
  const nB = cmp(anonce, snonce) < 0 ? snonce : anonce;
  const data = concat(concat(macA, macB), concat(nA, nB));
  return prfX(pmk, utf8('Pairwise key expansion'), data, 384);
}

/**
 * RSN Key Descriptor 布局（相对描述符起点）。**描述符没有独立的版本字节**——Key Descriptor Version
 * 只是 Key Information 的低 3 位，所以字段从 keyInfo@1 起紧密排布：
 *   type@0 keyInfo@1-2 keyLen@3-4 replay@5-12 nonce@13-44 iv@45-60
 *   rsc@61-68 keyId@69-76 **MIC@77-92** kedLen@93-94 data@95
 * 旧实现按「type@0 ver@1 info@2」的假布局编排，nonce/MIC/kedLen/data 全部 +1 偏移，
 * 真实抓包读出的 nonce 与 MIC 都是错位字节（内置合成场景因共用同一张错表而自洽通过）。
 */
export const EAPOL_HEADER_LEN = 4;
export const EAPOL_MIC_OFFSET = 77;
export const EAPOL_MIC_LEN = 16;

/** Key Descriptor Version（Key Information 低 3 位）：1=TKIP(HMAC-MD5) 2=CCMP(HMAC-SHA1) 3=AES-CMAC */
export function eapolKeyVersion(eapolFrame: Uint8Array): number {
  if (eapolFrame.length < EAPOL_HEADER_LEN + 3) return -1;
  const hi = eapolFrame[EAPOL_HEADER_LEN + 1], lo = eapolFrame[EAPOL_HEADER_LEN + 2];
  // 实测真实帧 Key Information = 0x010a / 0x13ca / 0x030a，低 3 位均为 2（CCMP）
  return ((hi << 8) | lo) & 0x0007;
}

/**
 * EAPOL-Key MIC 校验。eapolFrame 必须是「EAPOL 头起」的完整帧（含 4B 头 + Key Descriptor）。
 * MIC 覆盖整个 EAPOL 帧，只拿描述符切片去算与帧内 MIC 永远对不上（wpa-Induction.pcap msg2 实测）。
 * 摘要算法按 Key Descriptor Version 分派：v2（WPA2-CCMP，真实抓包绝大多数）= HMAC-SHA1-128；
 * v1（WPA-TKIP）= HMAC-MD5-128；v3（802.11w AES-CMAC）暂不支持。
 * 旧实现固定 HMAC-MD5，只对 TKIP 成立，所有 CCMP 抓包都会「握手能提出来、MIC 恒不过」。
 */
export function verifyEapolMic(kck: Uint8Array, eapolFrame: Uint8Array): boolean {
  const computed = computeEapolMic(kck, eapolFrame);
  if (!computed) return false;
  const micAt = EAPOL_HEADER_LEN + EAPOL_MIC_OFFSET;
  return eqBytes(computed, eapolFrame.slice(micAt, micAt + EAPOL_MIC_LEN));
}

/** 计算 EAPOL-Key 应携带的 Key MIC（MIC 区置零后按版本选摘要，取前 16B）；版本不支持返回 null */
export function computeEapolMic(kck: Uint8Array, eapolFrame: Uint8Array): Uint8Array | null {
  if (eapolFrame.length < EAPOL_HEADER_LEN + EAPOL_MIC_OFFSET + EAPOL_MIC_LEN) return null;
  const ver = eapolKeyVersion(eapolFrame);
  if (ver !== 1 && ver !== 2) return null;
  const zeroed = new Uint8Array(eapolFrame.length);
  zeroed.set(eapolFrame);
  const micAt = EAPOL_HEADER_LEN + EAPOL_MIC_OFFSET;
  zeroed.fill(0, micAt, micAt + EAPOL_MIC_LEN);
  return ver === 2 ? hmacSha1(kck, zeroed).slice(0, 16) : md5Trunc16(kck, zeroed);
}

/** PMKID = first16(HMAC_SHA1(PMK, "PMK Name"||AA||SPA)) */
export function computePmkid(pmk: Uint8Array, aa: Uint8Array, spa: Uint8Array): Uint8Array {
  const h = hmacSha1(pmk, concat(utf8('PMK Name'), concat(aa, spa)));
  return h.slice(0, 16);
}

// ---------------- MD5（仅用于 EAPOL MIC）----------------
function md5Trunc16(key: Uint8Array, data: Uint8Array): Uint8Array {
  // RFC2104 HMAC-MD5，取前 16 字节
  const B = 64;
  const k = key.length > B ? md5Raw(key) : key;
  const ipad = new Uint8Array(B), opad = new Uint8Array(B);
  for (let i = 0; i < B; i++) { ipad[i] = (k[i] ?? 0) ^ 0x36; opad[i] = (k[i] ?? 0) ^ 0x5c; }
  const inner = md5Raw(concat(ipad, data));
  return md5Raw(concat(opad, inner)).slice(0, 16);
}

const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
const MD5_K = new Int32Array(64).map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0);
function md5Raw(msg: Uint8Array): Uint8Array {
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const ml = msg.length, bitLen = ml * 8;
  const padLen = (((ml + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(padLen); buf.set(msg); buf[ml] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLen >>> 0, true);
  dv.setUint32(padLen - 4, Math.floor(bitLen / 4294967296), true);
  for (let off = 0; off < padLen; off += 64) {
    const M = new Int32Array(16);
    for (let i = 0; i < 16; i++) M[i] = dv.getInt32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F: number, g: number;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
      else { F = C ^ (B | ~D); g = (7 * i) & 15; }
      F = (F + A + MD5_K[i] + M[g]) | 0;
      A = D; D = C; C = B;
      B = (B + ((F << MD5_S[i]) | (F >>> (32 - MD5_S[i])))) | 0;
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
  }
  const out = new Uint8Array(16); const o = new DataView(out.buffer);
  o.setInt32(0, a0, true); o.setInt32(4, b0, true); o.setInt32(8, c0, true); o.setInt32(12, d0, true);
  return out;
}

// ---------------- AES-128 ----------------
/** FIPS-197 标准 S-box。原实现用程序生成，生成算法错误导致 256 项里只有 2 种取值（254 个 0），AES 完全不可用。 */
const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

function xtime(x: number): number { return ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff; }

/** 轮密钥 176 字节（11 组 × 16B） */
function aesExpandKey(key: Uint8Array): Uint8Array {
  const w = new Uint8Array(176);
  w.set(key.subarray(0, 16));
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      const tmp = t0;
      t0 = SBOX[t1] ^ rcon;
      t1 = SBOX[t2];
      t2 = SBOX[t3];
      t3 = SBOX[tmp];
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

// state 按列主序：s[4*c + r]
function aesEncryptBlock(rk: Uint8Array, input: Uint8Array, off: number): Uint8Array {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = input[off + i];
  const addRoundKey = (round: number) => { for (let i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i]; };
  addRoundKey(0);
  const t = new Uint8Array(16);
  for (let round = 1; round <= 10; round++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    // ShiftRows：第 r 行循环左移 r 列
    for (let r = 1; r < 4; r++) {
      for (let c = 0; c < 4; c++) t[4 * c + r] = s[4 * ((c + r) & 3) + r];
    }
    for (let r = 1; r < 4; r++) for (let c = 0; c < 4; c++) s[4 * c + r] = t[4 * c + r];
    if (round !== 10) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        const all = a0 ^ a1 ^ a2 ^ a3;
        s[4 * c] = a0 ^ all ^ xtime(a0 ^ a1);
        s[4 * c + 1] = a1 ^ all ^ xtime(a1 ^ a2);
        s[4 * c + 2] = a2 ^ all ^ xtime(a2 ^ a3);
        s[4 * c + 3] = a3 ^ all ^ xtime(a3 ^ a0);
      }
    }
    addRoundKey(round);
  }
  return s;
}

// ---------------- CCMP (IEEE 802.11-2016 12.5.3 + RFC 3610) ----------------
/** CCMP 用到的 802.11 头字段（构造 AAD 与非额外所需的全部输入） */
export interface CcmpHeader {
  /** 2B Frame Control（原始字节序，函数内部清 Protected 位） */
  fc: Uint8Array;
  /** 6B addr1 */
  a1: Uint8Array;
  /** 6B addr2（= TA） */
  a2: Uint8Array;
  /** 6B addr3 —— AAD 必须包含它，漏掉会让 CBC-MAC 输入整体错位，真实抓包全部认证失败 */
  a3: Uint8Array;
  /** 2B Sequence Control */
  sc: Uint8Array;
  /** 6B addr4；四地址帧才有 */
  a4?: Uint8Array;
  /** QoS TID（0..15）；非 QoS 帧为 0 */
  tid: number;
}

/**
 * CCMP nonce（13B）= Priority(1) || A2(6) || PN(6)
 * PN 在 nonce 里是 PN5..PN0（高位在前），调用方传入的 pn 必须已按此顺序排好；
 * CCMP 头里的存储顺序是 PN0 在前，两者相反 —— 直接照抄会让真实设备抓包全部解不开。
 */
function ccmpNonce(hdr: CcmpHeader, pn: Uint8Array): Uint8Array {
  const n = new Uint8Array(13);
  n[0] = hdr.tid & 0x0f;
  n.set(hdr.a2.subarray(0, 6), 1);
  n.set(pn.subarray(0, 6), 7);
  return n;
}

/**
 * CCMP AAD = FC || A1 || A2 || A3 || SC(序号+分片清零) [|| A4]
 * - A3 必须参与（非四地址帧 22B，四地址帧 28B）；漏掉 A3 会让 AAD 少 6 字节、CBC-MAC 整体错位。
 * - SC 位于 AAD 末尾，四地址帧里 A3 在前、SC 在后，不要把两者顺序写反。
 * - FC 只清 Retry(bit11) / PwrMgmt(bit12) / MoreData(bit13)，Protected(bit14) 保留；
 *   实测真实抓包用 0xC7 掩码能通过 ICV，清掉 Protected 位则全部失败。
 */
function ccmpAad(hdr: CcmpHeader): Uint8Array {
  const len = hdr.a4 ? 28 : 22;
  const aad = new Uint8Array(len);
  aad[0] = hdr.fc[0];
  aad[1] = hdr.fc[1] & 0xc7;
  aad.set(hdr.a1.subarray(0, 6), 2);
  aad.set(hdr.a2.subarray(0, 6), 8);
  aad.set(hdr.a3.subarray(0, 6), 14);
  // SC：Sequence Number 与 Fragment Number 一并置 0
  aad[len - 2] = 0;
  aad[len - 1] = 0;
  if (hdr.a4) aad.set(hdr.a4.subarray(0, 6), 20);
  return aad;
}

/** B0 块：flags(0x59 = Adata|M'=3(M=8)|L'=1(L=2)) || nonce13 || msgLen(2B 大端) */
function ccmB0(nonce: Uint8Array, msgLen: number): Uint8Array {
  const b = new Uint8Array(16);
  b[0] = 0x59;
  b.set(nonce, 1);
  b[14] = (msgLen >> 8) & 0xff;
  b[15] = msgLen & 0xff;
  return b;
}

/**
 * CBC-MAC over B0 || (aadLen(2B)||AAD) || payload，返回 16B MIC 中间值。
 * 注意：CCM 的 MIC 不是 CBC-MAC 末值本身，还要 XOR 上 counter=0 的密钥流块 S_0（= E(K, A_0)）。
 * 漏掉这一步时 CTR 密文完全正确、ICV 却全错，真实设备抓包 100% 认证失败；
 * 用 pycryptodome/OpenSSL 的 aes-128-ccm 做过独立比对确认必须保留。
 */
function ccmCbcMac(rk: Uint8Array, nonce: Uint8Array, aad: Uint8Array, payload: Uint8Array): Uint8Array {
  let x = aesEncryptBlock(rk, ccmB0(nonce, payload.length), 0);
  const aadBlocks = new Uint8Array(2 + aad.length + ((16 - ((2 + aad.length) % 16)) % 16));
  aadBlocks[0] = (aad.length >> 8) & 0xff;
  aadBlocks[1] = aad.length & 0xff;
  aadBlocks.set(aad, 2);
  const xorRun = (data: Uint8Array, start: number, end: number) => {
    const blk = new Uint8Array(16);
    for (let i = start; i < end; i++) blk[i - start] = data[i];
    for (let i = 0; i < 16; i++) x[i] ^= blk[i];
    x = aesEncryptBlock(rk, x, 0);
  };
  for (let i = 0; i < aadBlocks.length; i += 16) xorRun(aadBlocks, i, Math.min(i + 16, aadBlocks.length));
  for (let i = 0; i < payload.length; i += 16) xorRun(payload, i, Math.min(i + 16, payload.length));
  // S_0 = E(K, A_0)，A_0 与 CTR 块同构但 counter 固定为 0；MIC = X_{n+1} XOR S_0
  const a0 = new Uint8Array(16);
  a0[0] = 0x01;
  a0.set(nonce.subarray(0, 13), 1);
  const s0 = aesEncryptBlock(rk, a0, 0);
  for (let i = 0; i < 16; i++) x[i] ^= s0[i];
  return x;
}

/** AES-CTR：A_i = flags(0x01) || nonce13 || counter(2B 大端)，counter 从 1 起 */
function ccmCtr(rk: Uint8Array, nonce: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  const ctr = new Uint8Array(16);
  ctr[0] = 0x01;
  ctr.set(nonce, 1);
  for (let i = 0, blk = 1; i < input.length; i += 16, blk++) {
    ctr[14] = (blk >> 8) & 0xff;
    ctr[15] = blk & 0xff;
    const ks = aesEncryptBlock(rk, ctr, 0);
    for (let j = 0; j < Math.min(16, input.length - i); j++) out[i + j] = input[i + j] ^ ks[j];
  }
  return out;
}

/**
 * 解密一个 CCMP 数据帧的 MSDU。
 * @param tk 16 字节 Temporal Key
 * @param hdr 802.11 头字段（FC/A1/A2/SC/A4/TID）
 * @param pn 6 字节 Packet Number
 * @param body 密文 + 8B ICV
 * @returns 明文 MSDU（含 LLC/SNAP），MIC 不符或参数非法返回 null
 */
export function ccmpDecrypt(tk: Uint8Array, hdr: CcmpHeader, pn: Uint8Array, body: Uint8Array): Uint8Array | null {
  if (pn.length !== 6 || body.length < 8) return null;
  const ct = body.subarray(0, body.length - 8);
  const icv = body.subarray(body.length - 8);
  const rk = aesExpandKey(tk);
  const nonce = ccmpNonce(hdr, pn);
  const pt = ccmCtr(rk, nonce, ct);
  const mac = ccmCbcMac(rk, nonce, ccmpAad(hdr), pt);
  if (!eqBytes(mac.subarray(0, 8), icv)) return null;
  return pt;
}

/**
 * CCMP 加密（与 ccmpDecrypt 严格互逆）：返回 密文+8B ICV。仅供测试/演示合成使用。
 * @param pn 必须是 nonce 顺序 PN5..PN0（与 ccmpDecrypt 同口径）；CCMP 头里的 PN0 在前，
 * 写帧时要自行倒序，否则合成帧自己解不开。
 */
export function ccmpEncrypt(tk: Uint8Array, hdr: CcmpHeader, pn: Uint8Array, plain: Uint8Array): Uint8Array {
  if (pn.length !== 6) throw new Error('ccmpEncrypt: pn must be 6 bytes');
  const rk = aesExpandKey(tk);
  const nonce = ccmpNonce(hdr, pn);
  const ct = ccmCtr(rk, nonce, plain);
  const mac = ccmCbcMac(rk, nonce, ccmpAad(hdr), plain);
  const out = new Uint8Array(ct.length + 8);
  out.set(ct);
  out.set(mac.subarray(0, 8), ct.length);
  return out;
}

// ---------------- 工具 ----------------
export function utf8(s: string): Uint8Array { return new TextEncoder().encode(s); }
export function hexToBytes(h: string): Uint8Array {
  const clean = h.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
export function bytesToHex(b: Uint8Array): string { return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase(); }
export function macToBytes(mac: string): Uint8Array { return hexToBytes(mac.replace(/:/g, '')); }
function concat(...arrs: Uint8Array[]): Uint8Array {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
function be32(n: number): Uint8Array { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; }
function eqBytes(a: Uint8Array, b: Uint8Array): boolean { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
function cmp(a: Uint8Array, b: Uint8Array): number { for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i]; return a.length - b.length; }

// ---------------- AES 解密方向（AES Key Wrap 解封需要；CCMP 只用得到加密方向）----------------
// 逆 SBOX 由正 SBOX 反查生成：再维护一份 256 项硬编码表，两份不同步时解封会静默失败。
const INVSBOX = (() => {
  const t = new Uint8Array(256);
  for (let i = 0; i < 256; i++) t[SBOX[i]] = i;
  return t;
})();

/** GF(2^8) 乘法，模多项式 x^8+x^4+x^3+x+1（0x11b） */
function gmul(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

/** 轮密钥展开（对外暴露给 keyunwrap；与内部 aesExpandKey 同一实现，避免两份展开逻辑漂移） */
export function aesExpandKeyForUnwrap(key: Uint8Array): Uint8Array {
  return aesExpandKey(key);
}

/** AES-128 单块解密，state 与加密方向同序（s[4*c + r]，列主序） */
export function aesDecryptBlock(rk: Uint8Array, input: Uint8Array): Uint8Array {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = input[i];
  for (let i = 0; i < 16; i++) s[i] ^= rk[160 + i];
  const t = new Uint8Array(16);
  for (let round = 9; round >= 0; round--) {
    // InvShiftRows：第 r 行循环右移 r 列
    for (let r = 1; r < 4; r++) {
      for (let c = 0; c < 4; c++) t[4 * ((c + r) & 3) + r] = s[4 * c + r];
    }
    for (let r = 1; r < 4; r++) for (let c = 0; c < 4; c++) s[4 * c + r] = t[4 * c + r];
    for (let i = 0; i < 16; i++) s[i] = INVSBOX[s[i]];
    for (let i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
    if (round !== 0) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        s[4 * c]     = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        s[4 * c + 1] = gmul(a0, 9)  ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        s[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9)  ^ gmul(a2, 14) ^ gmul(a3, 11);
        s[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9)  ^ gmul(a3, 14);
      }
    }
  }
  return s;
}
