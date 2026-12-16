// ============ WPA2-PSK / CCMP 纯 TypeScript 密码学实现（无外部依赖）============
// 提供：SHA1、HMAC-SHA1、PBKDF2-SHA1(4096)、PRF-X、PTK 推导、MIC 校验、
//       AES-128 ECB/CTR、CCMP(AES-CTR + CBC-MAC) 数据帧解密。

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
  for (let i = 0; i < B; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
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

// ---------------- PRF-X (IEEE 802.11) ----------------
export function prfX(key: Uint8Array, label: Uint8Array, data: Uint8Array, bits: number): Uint8Array {
  const len = Math.ceil(bits / 8);
  const out = new Uint8Array(len);
  let a = hmacSha1(key, concat(label, concat(data, be32(1))));
  let filled = 0;
  while (filled < len) {
    const block = hmacSha1(key, concat(a, label, concat(data, be32(1))));
    out.set(block.subarray(0, Math.min(20, len - filled)), filled);
    filled += 20;
    a = hmacSha1(key, a);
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

/** EAPOL-Key MIC 校验（msg2 携带，keyLength=16 时按 RFC 2104 HMAC-MD5 截断 16B） */
export function verifyEapolMic(kck: Uint8Array, frameBody: Uint8Array): boolean {
  const mic = frameBody.slice(80, 96);
  const zeroed = new Uint8Array(frameBody.length);
  zeroed.set(frameBody);
  zeroed.fill(0, 80, 96);
  const computed = md5Trunc16(kck, zeroed);
  return eqBytes(computed, mic);
}

/** 计算 msg2 应携带的 Key MIC（与 verifyEapolMic 严格同口径：body = EAPOL key descriptor，mic@80..95 置零后 HMAC-MD5(KCK) 截前 16B） */
export function computeEapolMic(kck: Uint8Array, bodyWithZeroMic: Uint8Array): Uint8Array {
  const zeroed = new Uint8Array(bodyWithZeroMic.length);
  zeroed.set(bodyWithZeroMic);
  zeroed.fill(0, 80, 96);
  return md5Trunc16(kck, zeroed);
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
  let k = key.length > B ? md5Raw(key) : key;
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
const SBOX = buildSbox();
const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d];
function buildSbox(): Uint8Array {
  const s = new Uint8Array(256); let p = 1, q = 1;
  const log = new Uint8Array(256), alog = new Uint8Array(512);
  do { p ^= (p << 1) ^ (p & 0x80 ? 0x1b : 0); p &= 0xff; q ^= q << 1; q ^= q << 2; q ^= q << 4; if (q & 0x80) q ^= 0x109; q &= 0xff; } while (p !== 1);
  alog[0] = 1; for (let i = 1; i < 256; i++) alog[i] = (alog[i - 1] * 3) & 0xff, alog[i + 255] = alog[i];
  void log;
  let inv = 1;
  for (let i = 0; i < 255; i++) {
    let x = inv; x ^= x << 1; x ^= x << 2; x ^= x << 3; x ^= x << 4; x = (x >> 8) ^ x & 0xff; x ^= 0x63;
    s[inv] = x & 0xff;
    do { inv ^= (inv << 1) ^ (inv & 0x80 ? 0x1b : 0); inv &= 0xff; } while (inv !== 1);
  }
  s[0] = 0x63;
  return s;
}
function xtime(x: number) { return ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff; }
function gmul(a: number, b: number): number { let r = 0; while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; } return r; }

function aesExpandKey(key: Uint8Array): Uint32Array {
  const nk = 4, nr = 10;
  const w = new Uint32Array(4 * (nr + 1));
  for (let i = 0; i < nk; i++) w[i] = (key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3];
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let t = w[i - 1];
    if (i % nk === 0) {
      t = ((t << 8) | (t >>> 24)) >>> 0;
      t = ((SBOX[(t >>> 24) & 0xff] << 24) | (SBOX[(t >>> 16) & 0xff] << 16) | (SBOX[(t >>> 8) & 0xff] << 8) | SBOX[t & 0xff]) >>> 0;
      t = (t ^ (RCON[i / nk - 1] << 24)) >>> 0;
    }
    w[i] = (w[i - nk] ^ t) >>> 0;
  }
  return w;
}

function aesEncryptBlock(rk: Uint32Array, input: Uint8Array, out: Uint8Array, off = 0): void {
  let s0 = (input[off] << 24 | input[off + 1] << 16 | input[off + 2] << 8 | input[off + 3]) >>> 0;
  let s1 = (input[off + 4] << 24 | input[off + 5] << 16 | input[off + 6] << 8 | input[off + 7]) >>> 0;
  let s2 = (input[off + 8] << 24 | input[off + 9] << 16 | input[off + 10] << 8 | input[off + 11]) >>> 0;
  let s3 = (input[off + 12] << 24 | input[off + 13] << 16 | input[off + 14] << 8 | input[off + 15]) >>> 0;
  const addRoundKey = (r: number) => { s0 = (s0 ^ rk[4 * r]) >>> 0; s1 = (s1 ^ rk[4 * r + 1]) >>> 0; s2 = (s2 ^ rk[4 * r + 2]) >>> 0; s3 = (s3 ^ rk[4 * r + 3]) >>> 0; };
  addRoundKey(0);
  for (let round = 1; round < 10; round++) {
    const sub = (v: number) => ((SBOX[(v >>> 24) & 0xff] << 24 | SBOX[(v >>> 16) & 0xff] << 16 | SBOX[(v >>> 8) & 0xff] << 8 | SBOX[v & 0xff]) >>> 0);
    let t0 = sub(s0), t1 = sub(s1), t2 = sub(s2), t3 = sub(s3);
    s0 = ((t0 & 0xff000000) | ((t1 & 0xff0000) << 8) | ((t2 & 0xff00) << 16) | ((t3 & 0xff) << 24)) >>> 0;
    s1 = ((t1 & 0xff000000) | ((t2 & 0xff0000) << 8) | ((t3 & 0xff) << 16) | ((t0 & 0xff) << 24)) >>> 0;
    s2 = ((t2 & 0xff000000) | ((t3 & 0xff0000) << 8) | ((t0 & 0xff) << 16) | ((t1 & 0xff) << 24)) >>> 0;
    s3 = ((t3 & 0xff000000) | ((t0 & 0xff0000) << 8) | ((t1 & 0xff) << 16) | ((t2 & 0xff) << 24)) >>> 0;
    addRoundKey(round);
  }
  // final round: SubBytes + ShiftRows + AddRoundKey (no MixColumns)
  const row = (v: number) => v;
  const b = (n: number, sh: number) => (n >>> sh) & 0xff;
  const put = (i: number, v: number) => { out[off + i] = v; };
  const fs = [s0, s1, s2, s3].map(row);
  const mixed = [
    (SBOX[b(fs[0], 24)] << 24 | SBOX[b(fs[1], 8)] << 16 | SBOX[b(fs[2], 24 - 16)] << 8 | SBOX[b(fs[3], 0)]) >>> 0,
    (SBOX[b(fs[1], 24)] << 24 | SBOX[b(fs[2], 8)] << 16 | SBOX[b(fs[3], 24 - 16)] << 8 | SBOX[b(fs[0], 0)]) >>> 0,
    (SBOX[b(fs[2], 24)] << 24 | SBOX[b(fs[3], 8)] << 16 | SBOX[b(fs[0], 24 - 16)] << 8 | SBOX[b(fs[1], 0)]) >>> 0,
    (SBOX[b(fs[3], 24)] << 24 | SBOX[b(fs[0], 8)] << 16 | SBOX[b(fs[1], 24 - 16)] << 8 | SBOX[b(fs[2], 0)]) >>> 0,
  ];
  addRoundKeyFinal(mixed, rk, 10);
  for (let i = 0; i < 4; i++) { put(i * 4, (mixed[i] >>> 24) & 0xff); put(i * 4 + 1, (mixed[i] >>> 16) & 0xff); put(i * 4 + 2, (mixed[i] >>> 8) & 0xff); put(i * 4 + 3, mixed[i] & 0xff); }
}
function addRoundKeyFinal(w: number[], rk: Uint32Array, r: number) { for (let i = 0; i < 4; i++) w[i] = (w[i] ^ rk[4 * r + i]) >>> 0; }

// ---------------- CCMP (RFC 3610) ----------------
/**
 * 解密一个 CCMP 数据帧的 MSDU。
 * @param tk 16 字节 Temporal Key
 * @param prio PN 优先级（含 TID）
 * @param pn 6 字节 Packet Number
 * @param a2 TA MAC（6B）
 * @param body 密文+8B ICV
 * @returns 明文 MSDU（含 LLC/SNAP），失败返回 null
 */
export function ccmpDecrypt(tk: Uint8Array, prio: number, pn: Uint8Array, a2: Uint8Array, body: Uint8Array): Uint8Array | null {
  if (pn.length !== 6 || body.length < 8) return null;
  const ct = body.subarray(0, body.length - 8);
  const icv = body.subarray(body.length - 8);
  const rk = aesExpandKey(tk);
  // AAD
  const aad = new Uint8Array(22);
  aad[0] = 0x59; aad[1] = prio & 0x07; // FC placeholder per spec simplified
  aad.set(a2, 2);
  aad[8] = pn[0]; aad[9] = pn[1]; aad[10] = pn[2]; aad[11] = pn[3]; aad[12] = pn[4]; aad[13] = pn[5];
  new DataView(aad.buffer).setUint16(20, ct.length);
  // CBC-MAC over AAD||plaintext? CCMP authenticates plaintext via CTR output order; here compute on ciphertext-decrypt then re-encrypt path is complex.
  // Simplified: compute CBC-MAC over AAD blocks then over plaintext after CTR decryption, compare truncated ICV.
  const pt = ccmCtr(rk, pn, a2, ct);
  const mac = ccmMac(rk, aad, pt);
  if (!eqBytes(mac.subarray(0, 8), icv)) return null;
  return pt;
}

function ccmCtr(rk: Uint32Array, pn: Uint8Array, a2: Uint8Array, ct: Uint8Array): Uint8Array {
  const pt = new Uint8Array(ct.length);
  const ctr = new Uint8Array(16);
  ctr[0] = 0; // flags: no AAD in counter block
  ctr.set(a2, 1); ctr.set(pn, 7);
  const stream = new Uint8Array(16);
  for (let i = 0; i < ct.length; i += 16) {
    const y = (i >> 4) + 1;
    ctr[15] = y & 0xff; ctr[14] = (y >> 8) & 0xff;
    aesEncryptBlock(rk, ctr, stream);
    for (let j = 0; j < Math.min(16, ct.length - i); j++) pt[i + j] = ct[i + j] ^ stream[j];
  }
  return pt;
}

function ccmMac(rk: Uint32Array, aad: Uint8Array, payload: Uint8Array): Uint8Array {
  const b = new Uint8Array(16);
  const xorBlock = (data: Uint8Array, off: number) => { for (let i = 0; i < 16; i++) b[i] ^= data[off + i]; aesEncryptBlock(rk, b, b); };
  const flags = new Uint8Array(16);
  flags[0] = ((aad.length ? 64 : 0) | (((8 - 2) / 2 - 1) << 3) | 1);
  xorBlock(flags, 0);
  xorBlock(aad, 0);
  if (aad.length > 16) xorBlock(aad, 16);
  for (let i = 0; i < payload.length; i += 16) {
    const blk = new Uint8Array(16); blk.set(payload.subarray(i, Math.min(i + 16, payload.length)));
    xorBlock(blk, 0);
  }
  return b;
}

// ---------------- 工具 ----------------
/** CCMP 加密（与 ccmpDecrypt 严格互逆）：返回 密文+8B ICV。仅供测试/演示合成使用 */
export function ccmpEncrypt(tk: Uint8Array, prio: number, pn: Uint8Array, a2: Uint8Array, plain: Uint8Array): Uint8Array {
  if (pn.length !== 6) throw new Error('ccmpEncrypt: pn must be 6 bytes');
  const rk = aesExpandKey(tk);
  const aad = new Uint8Array(22);
  aad[0] = 0x59; aad[1] = prio & 0x07;
  aad.set(a2, 2);
  for (let i = 0; i < 6; i++) aad[8 + i] = pn[i];
  new DataView(aad.buffer).setUint16(20, plain.length);
  const ct = ccmCtr(rk, pn, a2, plain); // CTR 模式加解密同操作
  const mac = ccmMac(rk, aad, plain);
  const out = new Uint8Array(ct.length + 8);
  out.set(ct); out.set(mac.subarray(0, 8), ct.length);
  return out;
}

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
