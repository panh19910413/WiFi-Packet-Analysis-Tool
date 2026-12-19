// ============ CCMP 批量解密执行器：把已安装 PTK 应用到加密数据帧（同步/流式双模式）============
import type { PcapFrame, HandshakeRecord } from '@/types/pcap';
import { dot11Start, getFrameBytes } from './pcap-parser';
import { ccmpDecrypt, derivePtk, hexToBytes, macToBytes, type CcmpHeader } from './wpa-crypto';

interface InstalledPair { staMac: string; apMac: string; via: 'passphrase' | 'pmk' }

/**
 * 对 frames 就地标注 decrypted / decSummary / decHex / decAscii。
 * 需要 source buffer + 握手记录（anonce/snonce）+ PMK 派生链。
 * 由于 PMK 不持久化，这里通过重新推导：调用方在 withKeys 阶段把 TK 缓存进模块级表。
 */
const tkCache = new Map<string, Uint8Array>(); // sta|ap → TK(16B)

export function cacheTemporalKey(staMac: string, apMac: string, pmk: Uint8Array, hs: HandshakeRecord): void {
  if (!hs.anonce || !hs.snonce) return;
  const ptk = derivePtk(pmk, macToBytes(apMac), macToBytes(staMac), hexToBytes(hs.anonce), hexToBytes(hs.snonce));
  tkCache.set(`${staMac}|${apMac}`, ptk.subarray(32, 48));
}

export function clearTkCache(): void { tkCache.clear(); }

/** 读取已缓存的 TK（解密会话内 cacheTemporalKey 之后可用）；未命中返回 null */
export function getCachedTk(staMac: string, apMac: string): Uint8Array | null {
  return tkCache.get(`${staMac}|${apMac}`) ?? null;
}

/** 单帧 CCMP 参数：802.11 头字段 + PN + CCMP 头偏移 + 密文区（解密与明文导出共用同一套解析口径） */
export interface CcmpFrameParams {
  hdr: CcmpHeader;
  /** PN，已按 nonce 要求的 PN5..PN0 顺序排好 */
  pn: Uint8Array;
  /** CCMP 头（8B）在原始帧内的偏移 */
  ccmpOff: number;
  /** 密文 + 8B ICV（已按 Radiotap FCS 标志剥离帧尾 4 字节） */
  body: Uint8Array;
  /** CCMP 头里的 Key ID：0=组播密钥配对的单播 TK，1..3=组播/管理帧的 GTK */
  keyId: number;
}

/** Radiotap Flags 字段 bit4（F_FCS）：置位表示帧尾带 4 字节 FCS，必须先剥掉再解密 */
const RT_FLAG_FCS = 0x10;

/**
 * 从原始 802.11 帧解析 CCMP 所需的全部字段。
 * CCMP 的 AAD 需要 FC/A1/A2/A3/SC/A4，nonce 需要 TID 与 A2 —— 只传一个 A2 无法构造出能通过
 * MIC 校验的输入，所以统一在这里按规范解析，decrypted-export 复用同一份实现。
 * @param radiotapFlags 调用方传入的 PcapFrame.flags（Radiotap Flags 位图），用于判断是否剥离 FCS
 */
export function ccmpParamsOf(bytes: Uint8Array, linktype = 0, radiotapFlags = 0): CcmpFrameParams | null {
  // linktype 127 的帧字节以 Radiotap 头开头：不先跳过，d[0] 会被当成 Frame Control，
  // 读到的 A1/A2/SC 全是介质头字段，CCMP 的 nonce/AAD 整体错位，MIC 必然不过。
  const base = dot11Start(bytes, linktype);
  if (base < 0) return null;
  if (base) bytes = bytes.subarray(base);
  if (bytes.length < 24 + 8 + 8) return null;
  // 802.11 FC 16 位小端：type@bit2-3、subtype@bit4-7 都在低字节；flags（toDS/fromDS/Order）在高字节
  const ftype = (bytes[0] >> 2) & 3;
  if (ftype !== 2) return null;
  const subtype = (bytes[0] >> 4) & 0x0f;
  const toDS = !!(bytes[1] & 0x01);
  const fromDS = !!(bytes[1] & 0x02);
  const order = !!(bytes[1] & 0x80);
  // 兼容旧合成帧：曾把 QoS subtype 写进 FC 高字节低 4 位（规范位置是低字节高 4 位）。
  // 不识别会让 CCMP 头少算 2 字节、整帧解密错位，因此这里按 QoS 兜底。
  const legacyQos = subtype === 0 && (bytes[1] & 0x08) !== 0;
  const qos = subtype >= 8 || legacyQos;
  let ccmpOff = 24;
  if (toDS && fromDS) ccmpOff += 6; // A4
  const qosOff = ccmpOff;
  if (qos) ccmpOff += 2; // QoS Control
  if (qos && order) ccmpOff += 4; // HT Control
  if (bytes.length < ccmpOff + 8 + 8) return null;
  const tid = qos && bytes.length > qosOff + 1 ? bytes[qosOff] & 0x0f : 0;
  // 帧尾 4B FCS 不属于 MSDU：不剥掉会让 ICV 错位 4 字节、CBC-MAC 长度也差 4，认证必然失败
  const end = radiotapFlags & RT_FLAG_FCS ? bytes.length - 4 : bytes.length;
  if (end < ccmpOff + 8 + 8) return null;
  const hdr: CcmpHeader = {
    fc: Uint8Array.of(bytes[0], bytes[1]),
    a1: bytes.slice(4, 10),
    a2: bytes.slice(10, 16),
    a3: bytes.slice(16, 22),
    sc: bytes.slice(22, 24),
    a4: toDS && fromDS ? bytes.slice(24, 30) : undefined,
    tid,
  };
  // CCMP 头 8B 存储顺序：PN0 PN1 | Rsvd | KeyID(bit6-7)+ExtIV(bit5) | PN2 PN3 PN4 PN5
  // nonce 需要 PN5..PN0（高位在前），所以这里直接按 nonce 顺序输出，避免调用方再反转一次。
  const pn = Uint8Array.of(
    bytes[ccmpOff + 7], bytes[ccmpOff + 6], bytes[ccmpOff + 5],
    bytes[ccmpOff + 4], bytes[ccmpOff + 1], bytes[ccmpOff],
  );
  const keyId = (bytes[ccmpOff + 3] >> 6) & 0x03;
  return { hdr, pn, ccmpOff: base + ccmpOff, body: bytes.subarray(ccmpOff + 8, end), keyId };
}

/** 单帧解密核心：给定帧原始字节与 TK，就地标注解密结果；返回是否成功（同步/异步路径共用） */
function decryptOneFrame(f: PcapFrame, bytes: Uint8Array, pairs: InstalledPair[]): boolean {
  if (bytes.length < 32) return false;
  const params = ccmpParamsOf(bytes, f.linktype, f.flags ?? 0);
  if (!params) return false;
  // KeyID≠0 是 GTK 加密的组播/管理帧：用成对 TK 必然认证失败，直接跳过而非计为「解密失败」
  if (params.keyId !== 0) return false;
  const tk = tkCache.get(`${f.staMac}|${f.apMac}`);
  if (!tk) return false;
  const pt = ccmpDecryptSafe(tk, params.hdr, params.pn, params.body);
  if (!pt) return false;
  f.decrypted = true;
  // 必须拷贝：wpa-crypto 的 CTR 输出缓冲在后续帧解密时被复用，直接引用会被覆写
  summarizePlain(f, new Uint8Array(pt));
  return true;
}

/** 是否为可尝试解密的候选帧（EAPOL 握手帧虽置 Protected 位但载荷是明文 SNAP，不参与数据解密） */
function isCandidate(f: PcapFrame, pairs: InstalledPair[]): boolean {
  // 已解密的帧不再尝试：否则每轮都会把同一批帧重新「解出」并计入 added，
  // 分片泵（added > 0 就继续）在存在解不开的帧时永不收敛。换密钥时
  // analysis-store 会统一把 decrypted 清回 false，重解链路不受影响。
  if (f.decrypted) return false;
  if (!f.encrypted || f.eapol || f.fcType !== 2 || !f.staMac || !f.apMac) return false;
  return pairs.some((p) => p.staMac === f.staMac && p.apMac === f.apMac);
}

/** 主入口（内存模式）：返回成功解密的帧数（limit>0 时本轮最多解密 limit 帧，供分片调度） */
export function ccmpDecryptFrames(frames: PcapFrame[], source: ArrayBuffer, pairs: InstalledPair[], limit = 0): number {
  let n = 0;
  let candidates = 0;
  let groupSkipped = 0;
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!isCandidate(f, pairs)) continue;
    candidates++;
    const bytes = getFrameBytes(source, f);
    if (!bytes) continue;
    const probe = ccmpParamsOf(bytes, f.linktype, f.flags ?? 0);
    if (probe && probe.keyId !== 0) groupSkipped++;
    if (decryptOneFrame(f, bytes, pairs)) n++;
  }
  if (import.meta.env.DEV) {
    console.log(`[ccmp-run] 内存模式：TK ${tkCache.size} 组，候选 ${candidates} 帧，解密成功 ${n} 帧，GTK 帧跳过 ${groupSkipped} 帧`);
  }
  return n;
}

/** 多文件会话批量解密：帧字节按 sourceFileId 从各自源文件切出，与内存模式同一套判定/解密 */
export function ccmpDecryptFramesViaReader(
  frames: PcapFrame[],
  readFrame: (f: PcapFrame) => Uint8Array | null,
  pairs: InstalledPair[],
  limit = 0,
): number {
  let n = 0;
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!isCandidate(f, pairs)) continue;
    const bytes = readFrame(f);
    if (!bytes) continue;
    if (decryptOneFrame(f, bytes, pairs)) n++;
  }
  if (import.meta.env.DEV) console.log(`[ccmp-run] 多文件模式：本轮解密 ${n} 帧`);
  return n;
}

/** 流式模式批量解密：帧字节按需读盘；本批帧对象就地标注，计数经返回值回传（reducer 侧合并） */
export async function ccmpDecryptFramesAsync(
  frames: PcapFrame[],
  readFrame: (f: PcapFrame) => Promise<Uint8Array | null>,
  pairs: InstalledPair[],
  limit = 0,
): Promise<{ added: number; done: number }> {
  let n = 0;
  let scanned = 0;
  let groupSkipped = 0;
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!isCandidate(f, pairs)) continue;
    scanned++;
    const bytes = await readFrame(f);
    if (!bytes) continue;
    const probe = ccmpParamsOf(bytes, f.linktype, f.flags ?? 0);
    if (probe && probe.keyId !== 0) groupSkipped++;
    if (decryptOneFrame(f, bytes, pairs)) n++;
  }
  const done = frames.filter((f) => f.decrypted).length;
  if (import.meta.env.DEV) {
    console.log(`[ccmp-run] 流式模式：扫描 ${scanned} 帧，本轮解密 ${n} 帧，累计 ${done} 帧，GTK 帧跳过 ${groupSkipped} 帧`);
  }
  return { added: n, done };
}

// 复用 wpa-crypto 的 CCMP（内部 AES-CTR + CBC-MAC），MIC 不符或参数非法时返回 null
function ccmpDecryptSafe(tk: Uint8Array, hdr: CcmpHeader, pn: Uint8Array, body: Uint8Array): Uint8Array | null {
  try { return ccmpDecrypt(tk, hdr, pn, body); } catch { return null; }
}

function summarizePlain(f: PcapFrame, pt: Uint8Array): void {
  // pt = LLC/SNAP(8) + L3；EtherType 位于 SNAP 头 +6..7（非 +12..13）
  let et = -1;
  if (pt.length >= 8 && pt[0] === 0xaa && pt[1] === 0xaa) et = (pt[6] << 8) | pt[7];
  const l3 = new Uint8Array(pt.subarray(8)); // 拷贝：避免与后续帧解密共享输出缓冲被覆写
  f.decHex = Array.from(l3.subarray(0, Math.min(96, l3.length)), (x) => x.toString(16).padStart(2, '0')).join(' ');
  f.decAscii = Array.from(l3.subarray(0, Math.min(256, l3.length)), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('');
  if (et === 0x0800 && l3.length >= 20) {
    const proto = l3[9];
    const sip = `${l3[12]}.${l3[13]}.${l3[14]}.${l3[15]}`;
    const dip = `${l3[16]}.${l3[17]}.${l3[18]}.${l3[19]}`;
    f.srcIP = sip; f.dstIP = dip; f.ipProto = proto;
    if (proto === 6 && l3.length >= 40) {
      f.srcPort = (l3[20] << 8) | l3[21]; f.dstPort = (l3[22] << 8) | l3[23];
      f.tcpFlags = l3[33];
      f.serviceHint = `TCP · ${portName(f.dstPort ?? f.srcPort)}`;
      // 明文含 HTTP 特征串时提升为 HTTP 会话摘要；decAscii 仅截前 64B，需扫描完整 l3
      const asciiAll = Array.from(l3, (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('');
      const isHttp = (f.dstPort === 80 || f.srcPort === 80) && /HTTP\/1\.[01]/.test(asciiAll);
      f.decSummary = isHttp ? `HTTP ${asciiAll.match(/GET \S+|POST \S+/)?.[0] ?? ''} ${sip}:${f.srcPort} → ${dip}:${f.dstPort}`.trim() : `IPv4 TCP ${sip}:${f.srcPort} → ${dip}:${f.dstPort}`;
    } else if (proto === 17 && l3.length >= 28) {
      f.srcPort = (l3[20] << 8) | l3[21]; f.dstPort = (l3[22] << 8) | l3[23];
      f.serviceHint = `UDP · ${portName(f.dstPort ?? f.srcPort)}`;
      f.decSummary = `IPv4 UDP ${sip}:${f.srcPort} → ${dip}:${f.dstPort}`;
    } else if (proto === 1) {
      f.icmpType = l3[20];
      f.decSummary = `ICMP type ${l3[20]} ${sip} → ${dip}`;
      f.serviceHint = 'ICMP';
    } else {
      f.decSummary = `IPv4 proto ${proto} ${sip} → ${dip}`;
    }
  } else if (et === 0x0806) {
    const spa = `${l3[14]}.${l3[15]}.${l3[16]}.${l3[17]}`;
    const tpa = `${l3[24]}.${l3[25]}.${l3[26]}.${l3[27]}`;
    f.decSummary = `ARP who-has ${tpa} tell ${spa}`;
    f.serviceHint = 'ARP';
  } else {
    f.decSummary = et >= 0 ? `EtherType 0x${et.toString(16)}` : `明文 ${pt.length}B`;
  }
}

function portName(p?: number): string {
  const map: Record<number, string> = { 80: 'HTTP', 443: 'HTTPS', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 123: 'NTP', 3389: 'RDP', 22: 'SSH' };
  return map[p ?? 0] ?? String(p ?? '?');
}
