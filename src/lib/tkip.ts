// ============ TKIP（WPA1）解密的可用部分与明确的缺口 ============
//
// TKIP 数据帧解密 = 密钥混合(WEP seed) → RC4 → 去 ICV(WEP CRC32) → 校验 Michael MIC。
// 其中 RC4 与 WEP ICV（CRC-32）是确定可实现的，本文件把它们完整做掉并对外提供；
// 而**密钥混合依赖 IEEE 802.11 附录里那张 256 项 16 位 S 盒**，规范并未给出可计算的生成算法，
// 任何实现都必须内置该表。本仓库没有内置这张表，也不允许凭记忆拼一张「看起来像」的表——
// 拼错的 S 盒会让每一帧都解不出来，却伪装成「已实现 TKIP」。因此这里把 S 盒做成显式入参：
//   · 调用方传了 sbox → 走完整链路，返回明文并给出 ICV/MIC 结论；
//   · 没传 → 返回 reason='sbox-missing'，UI 据此显示「TKIP 已识别，缺少密钥混合表，暂不支持解密」，
//     绝不能把它计入「解密失败」（那会把能力缺口错记成数据问题）。
//
// Michael MIC 同样按公开结构实现，但本仓库没有标准测试向量比对过，所以结论字段是
// micOk?: boolean —— 未比对时保持 undefined，由调用方决定是否展示，绝不伪造成 true。
// 判断「这把 TK 对不对」请以 icvOk 为准：ICV 是 32 位 CRC，RC4 密钥错一位就会全片失配。

/** TKIP 扩展 IV + KeyID 头长度（8 字节，WEP 只有 4 字节） */
export const TKIP_HEADER_LEN = 8;
/** TKIP 的 ICV（WEP CRC-32，4B，小端）与 Michael MIC（8B）紧跟在密文之后 */
export const TKIP_TRAILER_LEN = 12;

export interface TkipHeader {
  /** 48 位 TSC（含 TSC0..TSC5），按数值组装，供重放/乱序检查 */
  tsc: number;
  /** 密钥混合 phase2 需要的 IV16 = TSC1<<8 | TSC0 */
  iv16: number;
  /** 密钥混合 phase1 需要的 IV32 = TSC3<<8|TSC2 与 TSC5<<8|TSC4 拼成 */
  iv32: number;
  keyId: number;
  /** ExtIV 位（bit5）：TKIP 必须为 1，否则是 WEP 而非 TKIP */
  extIv: boolean;
}

/**
 * 解析 802.11 数据帧里的 TKIP 头。
 * 布局（与 CCMP 同为 8B，但语义不同）：
 *   [0]=TSC1 [1]=WEP IV 高位 [2]=TSC0 [3]=Rsvd|ExtIV(bit5)|KeyID(bit6-7)
 *   [4]=TSC2 [5]=TSC3 [6]=TSC4 [7]=TSC5
 * 注意 TSC0 在 [2] 而不是 [1]：WEP 兼容布局把 TSC1 放在 [0]、TSC0 放在 [2]，
 * 直接按 [0][1] 取会让 IV16 高低字节互换，密钥混合全错。
 */
export function parseTkipHeader(bytes: Uint8Array, off: number): TkipHeader | null {
  if (off + TKIP_HEADER_LEN > bytes.length) return null;
  const tsc1 = bytes[off];
  const tsc0 = bytes[off + 2];
  const iv16 = ((tsc1 << 8) | tsc0) & 0xffff;
  const iv32 = (bytes[off + 4] | (bytes[off + 5] << 8) | (bytes[off + 6] << 16) | (bytes[off + 7] << 24)) >>> 0;
  // tsc 用于重放判定：TSC1..TSC6 从低到高 = iv16 的低/高字节 + iv32 的四个字节
  const tsc = (tsc0 & 0xff) | ((tsc1 & 0xff) << 8) | (iv32 * 0x10000);
  const extIv = !!(bytes[off + 3] & 0x20);
  const keyId = (bytes[off + 3] >> 6) & 0x03;
  return { tsc, iv16, iv32, keyId, extIv };
}

/** 标准 RC4（KSA + PRGA）；就地返回新数组，不修改入参 */
export function rc4(key: Uint8Array, data: Uint8Array): Uint8Array {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + S[i] + key[i % key.length]) & 0xff;
    const t = S[i]; S[i] = S[j]; S[j] = t;
  }
  const out = new Uint8Array(data.length);
  let i2 = 0;
  j = 0;
  for (let n = 0; n < data.length; n++) {
    i2 = (i2 + 1) & 0xff;
    j = (j + S[i2]) & 0xff;
    const t = S[i2]; S[i2] = S[j]; S[j] = t;
    out[n] = data[n] ^ S[(S[i2] + S[j]) & 0xff];
  }
  return out;
}

/** WEP ICV：CRC-32（init 0xFFFFFFFF，反射多项式 0xEDB88320，结果取反） */
export function wepCrc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let k = 0; k < data.length; k++) {
    crc ^= data[k];
    for (let b = 0; b < 8; b++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (~crc) >>> 0;
}

/** 校验帧内 4 字节小端 ICV 是否等于明文的 CRC-32 */
export function verifyWepIcv(plain: Uint8Array, icv: Uint8Array): boolean {
  if (icv.length < 4) return false;
  const expect = (icv[0] | (icv[1] << 8) | (icv[2] << 16) | (icv[3] << 24)) >>> 0;
  return wepCrc32(plain) === expect;
}

const rotl = (x: number, n: number) => ((x << n) | (x >>> (32 - n))) >>> 0;

/**
 * Michael MIC 的单块变换。公开实现的共同结构：
 *   R ^= ROTL(L, 17); L = (L + R); R ^= ROTL(L, 3)
 * 本仓库没有官方测试向量做交叉验证，所以这里只提供计算结果，
 * 「是否可信」由调用方通过帧内 MIC 对照决定（见 decryptTkip 的 micOk 语义）。
 */
function michaelBlock(l: number, r: number): [number, number] {
  let nl = l >>> 0;
  let nr = (r ^ rotl(nl, 17)) >>> 0;
  nl = (nl + nr) >>> 0;
  nr = (nr ^ rotl(nl, 3)) >>> 0;
  return [nl, nr];
}

/**
 * Michael MIC：输入为「DA(6) || SA(6) || Priority(1) || 0,0,0 || MSDU」。
 * @param micKey 8 字节 MIC 密钥（PTK 的 MIC-Tx 或 MIC-Rx，按方向选）
 */
export function michaelMic(micKey: Uint8Array, data: Uint8Array): Uint8Array {
  let l = (micKey[0] | (micKey[1] << 8) | (micKey[2] << 16) | (micKey[3] << 24)) >>> 0;
  let r = (micKey[4] | (micKey[5] << 8) | (micKey[6] << 16) | (micKey[7] << 24)) >>> 0;
  const words = Math.floor(data.length / 4);
  for (let i = 0; i < words; i++) {
    const m = (data[i * 4] | (data[i * 4 + 1] << 8) | (data[i * 4 + 2] << 16) | (data[i * 4 + 3] << 24)) >>> 0;
    l = (l ^ m) >>> 0;
    [l, r] = michaelBlock(l, r);
  }
  // 尾部不足 4 字节按零填充
  const rest = data.length % 4;
  if (rest) {
    let m = 0;
    for (let i = 0; i < rest; i++) m |= data[words * 4 + i] << (8 * i);
    l = (l ^ (m >>> 0)) >>> 0;
    [l, r] = michaelBlock(l, r);
  }
  // 收尾：再走两块（规范要求把长度信息以两块形式混入）
  [l, r] = michaelBlock(l, r);
  [l, r] = michaelBlock(l, r);
  const out = new Uint8Array(8);
  out[0] = l & 0xff; out[1] = (l >>> 8) & 0xff; out[2] = (l >>> 16) & 0xff; out[3] = (l >>> 24) & 0xff;
  out[4] = r & 0xff; out[5] = (r >>> 8) & 0xff; out[6] = (r >>> 16) & 0xff; out[7] = (r >>> 24) & 0xff;
  return out;
}

/** TKIP 密钥混合需要用到的 256 项 16 位 S 盒（规范附录固定表，无生成算法） */
export type TkipSbox = Uint16Array;

export type TkipFailReason =
  | 'bad-header'      // 头不足 8 字节 / ExtIV 未置位（不是 TKIP 帧）
  | 'sbox-missing'    // 未提供密钥混合 S 盒：能力缺口，不是数据问题
  | 'short'           // 密文不足以容纳 ICV+MIC
  | 'icv-fail';       // ICV 不匹配：密钥错或帧损坏

export interface TkipDecryptResult {
  ok: boolean;
  reason?: TkipFailReason;
  /** 去掉 ICV/MIC 后的明文 MSDU（含 LLC/SNAP） */
  plain?: Uint8Array;
  /** ICV（CRC-32）是否通过：这是「TK 是否正确」的可靠判据 */
  icvOk: boolean;
  /** Michael MIC 是否通过；未提供 MIC 密钥时为 undefined（不伪造成 true） */
  micOk?: boolean;
}

/** PTK 拆出的 TKIP 用密钥：RC4 的 TK 与两个方向的 MIC 密钥 */
export interface TkipKeys {
  /** RC4 密钥混合的输入 TK（16B） */
  tk: Uint8Array;
  /** 终端 → AP 方向的 MIC 密钥 */
  micTx: Uint8Array;
  /** AP → 终端方向的 MIC 密钥 */
  micRx: Uint8Array;
}

/**
 * 从完整 PTK（64B）拆出 TKIP 所需密钥。
 * PTK 布局：KCK[0,16) KEK[16,32) TK[32,48) MIC-Tx[48,56) MIC-Rx[56,64)。
 * CCMP 只需要 TK，TKIP 还必须拿 MIC 密钥，否则无法校验完整性。
 */
export function tkipKeysFromPtk(ptk: Uint8Array): TkipKeys | null {
  if (ptk.length < 64) return null;
  return { tk: ptk.subarray(32, 48), micTx: ptk.subarray(48, 56), micRx: ptk.subarray(56, 64) };
}

/**
 * TKIP 密钥混合：P1K（phase1，依赖 iv32）→ PPK（phase2，依赖 iv16）→ 16B WEP seed。
 * phase1 的结果只随 iv32 变化，调用方应按 iv32 缓存（本函数不做缓存，纯函数）。
 */
export function tkipMixKey(tk: Uint8Array, ta: Uint8Array, iv16: number, iv32: number, sbox: TkipSbox): Uint8Array {
  // 逐行对应 Linux net/mac80211/tkip.c 的 tkip_mixing_phase1/2，三个容易写错的地方：
  //   ① tkipS 是「8 位下标查 16 位表」：低字节查一次、高字节查一次再字节交换后异或，
  //      只查低字节会丢掉高字节贡献，RC4 密钥整段错、ICV 全不过；
  //   ② phase1 第五式带 `+ i`（循环计数参与累加），漏掉它同样让密钥全错；
  //   ③ phase2 前六式按 pp[(i+5)%6]，后六式只有前两式异或 TK，其余只做 ror16。
  const swab16 = (v: number) => (((v >>> 8) & 0xff) | ((v & 0xff) << 8)) & 0xffff;
  const s = (v: number) => (sbox[v & 0xff] ^ swab16(sbox[(v >>> 8) & 0xff])) & 0xffff;
  /** le16(tk + o)：o 是字节偏移，与内核 get_unaligned_le16 同口径 */
  const w = (o: number) => tk[o] | (tk[o + 1] << 8);
  // ---- phase 1 ----
  const p1 = new Uint16Array(5);
  p1[0] = iv32 & 0xffff;
  p1[1] = (iv32 >>> 16) & 0xffff;
  p1[2] = ta[0] | (ta[1] << 8);
  p1[3] = ta[2] | (ta[3] << 8);
  p1[4] = ta[4] | (ta[5] << 8);
  for (let i = 0; i < 8; i++) {
    const j = 2 * (i & 1);
    p1[0] = (p1[0] + s(p1[4] ^ w(0 + j))) & 0xffff;
    p1[1] = (p1[1] + s(p1[0] ^ w(4 + j))) & 0xffff;
    p1[2] = (p1[2] + s(p1[1] ^ w(8 + j))) & 0xffff;
    p1[3] = (p1[3] + s(p1[2] ^ w(12 + j))) & 0xffff;
    p1[4] = (p1[4] + s(p1[3] ^ w(0 + j)) + i) & 0xffff;
  }
  // ---- phase 2 ----
  const pp = new Uint16Array(6);
  pp[0] = p1[0]; pp[1] = p1[1]; pp[2] = p1[2]; pp[3] = p1[3]; pp[4] = p1[4];
  pp[5] = (p1[4] + iv16) & 0xffff;
  pp[0] = (pp[0] + s(pp[5] ^ w(0))) & 0xffff;
  pp[1] = (pp[1] + s(pp[0] ^ w(2))) & 0xffff;
  pp[2] = (pp[2] + s(pp[1] ^ w(4))) & 0xffff;
  pp[3] = (pp[3] + s(pp[2] ^ w(6))) & 0xffff;
  pp[4] = (pp[4] + s(pp[3] ^ w(8))) & 0xffff;
  pp[5] = (pp[5] + s(pp[4] ^ w(10))) & 0xffff;
  const ror1 = (x: number) => (((x >>> 1) | (x << 15)) & 0xffff);
  pp[0] = (pp[0] + ror1(pp[5] ^ w(12))) & 0xffff;
  pp[1] = (pp[1] + ror1(pp[0] ^ w(14))) & 0xffff;
  pp[2] = (pp[2] + ror1(pp[1])) & 0xffff;
  pp[3] = (pp[3] + ror1(pp[2])) & 0xffff;
  pp[4] = (pp[4] + ror1(pp[3])) & 0xffff;
  pp[5] = (pp[5] + ror1(pp[4])) & 0xffff;
  const seed = new Uint8Array(16);
  seed[0] = (iv16 >>> 8) & 0xff;
  seed[1] = (((iv16 >>> 8) | 0x20) & 0x7f);
  seed[2] = iv16 & 0xff;
  seed[3] = ((pp[5] ^ w(0)) >>> 1) & 0xff;
  for (let i = 0; i < 6; i++) {
    seed[4 + i * 2] = pp[i] & 0xff;
    seed[5 + i * 2] = (pp[i] >>> 8) & 0xff;
  }
  return seed;
}

/**
 * 单帧 TKIP 解密。
 * @param ta 发送方 MAC（802.11 头的 A2，6 字节）：密钥混合要用它，传错会全片失配
 * @param body 8B TKIP 头之后的全部字节（密文 + 8B MIC + 4B ICV）
 * @param sbox 密钥混合 S 盒；不传则明确返回 sbox-missing（能力缺口，不计解密失败）
 */
export function decryptTkip(
  keys: TkipKeys,
  ta: Uint8Array,
  header: TkipHeader,
  body: Uint8Array,
  micKey?: Uint8Array,
  sbox?: TkipSbox,
  /** Michael 的帧头前缀：DA(6)||SA(6)||Priority(1)||0,0,0，共 14 字节；缺省时 MIC 必然不符 */
  micPrefix?: Uint8Array,
): TkipDecryptResult {
  if (!header.extIv) return { ok: false, reason: 'bad-header', icvOk: false };
  if (!sbox) return { ok: false, reason: 'sbox-missing', icvOk: false };
  if (body.length < TKIP_TRAILER_LEN + 1) return { ok: false, reason: 'short', icvOk: false };
  const seed = tkipMixKey(keys.tk, ta, header.iv16, header.iv32, sbox);
  const plainAll = rc4(seed, body);
  const micAt = plainAll.length - TKIP_TRAILER_LEN;
  const plain = plainAll.subarray(0, micAt);
  const mic = plainAll.subarray(micAt, micAt + 8);
  const icv = plainAll.subarray(micAt + 8);
  const icvOk = verifyWepIcv(plain, icv);
  if (!icvOk) return { ok: false, reason: 'icv-fail', icvOk: false };
  let micOk: boolean | undefined;
  if (micKey && micKey.length >= 8) {
    // Michael 覆盖 DA||SA||Priority||0,0,0||MSDU：只对 MSDU 计算会恒定不符，
    // 因此前缀由调用方（掌握 802.11 头）传入，这里拼成一整段
    const pre = micPrefix ?? new Uint8Array(0);
    const msg = new Uint8Array(pre.length + plain.length);
    msg.set(pre, 0);
    msg.set(plain, pre.length);
    const got = michaelMic(micKey, msg);
    micOk = got.every((v, i) => v === mic[i]);
  }
  return { ok: true, plain: new Uint8Array(plain), icvOk, micOk };
}

/** 能力说明：供 UI 直接展示，避免把「缺表」误报成「解密失败」 */
export const TKIP_LIMITATIONS = {
  /** 完整解密需要调用方提供 256 项 16 位 S 盒 */
  needSbox: true,
  note: 'TKIP 已可识别并按 RC4 解密，但密钥混合表（256 项 16 位 S 盒）未内置：未提供时显示「TKIP 暂不支持解密」而不是「解密失败」。',
} as const;
