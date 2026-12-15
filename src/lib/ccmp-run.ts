// ============ CCMP 批量解密执行器：把已安装 PTK 应用到加密数据帧（同步/流式双模式）============
import type { PcapFrame } from '@/types/pcap';
import { getFrameBytes } from './pcap-parser';
import { derivePtk, hexToBytes, macToBytes, bytesToHex } from './wpa-crypto';
import type { HandshakeRecord } from '@/types/pcap';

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

/** 单帧解密核心：给定帧原始字节与 TK，就地标注解密结果；返回是否成功（同步/异步路径共用） */
function decryptOneFrame(f: PcapFrame, bytes: Uint8Array, pairs: InstalledPair[]): boolean {
  const tk = tkCache.get(`${f.staMac}|${f.apMac}`);
  if (!tk) return false;
  if (bytes.length < 32) return false;
  const fc = bytes[0] | (bytes[1] << 8);
  // 小端 wire：byte0=FC低字节(type+flags) byte1=FC高字节(subtype)，subtype 在 byte1 低 4 位
  const ftype = (bytes[0] >> 2) & 3, fsub = bytes[1] & 0xf;
  // CCMP header 偏移：四地址 30 > QoS(subtype≥8) 26 > 常规 24（与 parser/dissect SNAP_HDRS 口径一致）
  const hdr = (fc & 0x0100) && (fc & 0x0200) ? 30 : ftype === 2 && fsub >= 8 ? 26 : 24;
  console.log('[ccmp-run] frame', f.index, 'bytes[0..2] =', bytes[0]?.toString(16), bytes[1]?.toString(16), 'ftype/fsub =', ftype, fsub, 'hdr =', hdr);
  // CCMP header 8 字节：PN0..PN3, keyID(2), PN4,PN5
  const ccmpOff = hdr;
  if (bytes.length < ccmpOff + 8 + 8) return false;
  const pn = new Uint8Array([bytes[ccmpOff], bytes[ccmpOff + 1], bytes[ccmpOff + 4], bytes[ccmpOff + 5], bytes[ccmpOff + 6], bytes[ccmpOff + 7]]);
  const prio = (bytes[ccmpOff + 2] & 0x0f) >> 1;
  const body = bytes.subarray(ccmpOff + 8);
  const ta = macToBytes(f.dir === 'ul' ? f.staMac! : f.apMac!);
  const pt = ccmpDecryptSafe(tk, prio, pn, ta, body);
  console.log('[ccmp-run] frame', f.index, 'hdr =', hdr, 'pn =', pn.join(','), 'prio =', prio, 'MIC', pt ? 'PASS' : 'FAIL');
  if (!pt) return false;
  f.decrypted = true;
  // 必须拷贝：wpa-crypto 的 CTR 输出缓冲在后续帧解密时被复用，直接引用会被覆写
  summarizePlain(f, new Uint8Array(pt));
  return true;
}

/** 是否为可尝试解密的候选帧（EAPOL 握手帧虽置 Protected 位但载荷是明文 SNAP，不参与数据解密） */
function isCandidate(f: PcapFrame, pairs: InstalledPair[]): boolean {
  if (!f.encrypted || f.eapol || f.fcType !== 2 || !f.staMac || !f.apMac) {
    if (f.encrypted && f.fcType === 2) console.log('[ccmp-run] skip frame', f.index, 'eapol =', !!f.eapol);
    return false;
  }
  return pairs.some((p) => p.staMac === f.staMac && p.apMac === f.apMac);
}

/** 主入口（内存模式）：返回成功解密的帧数（limit>0 时本轮最多解密 limit 帧，供分片调度） */
export function ccmpDecryptFrames(frames: PcapFrame[], source: ArrayBuffer, pairs: InstalledPair[], limit = 0): number {
  let n = 0;
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!isCandidate(f, pairs)) continue;
    const bytes = getFrameBytes(source, f);
    if (!bytes) continue;
    if (decryptOneFrame(f, bytes, pairs)) n++;
  }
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
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!isCandidate(f, pairs)) continue;
    scanned++;
    const bytes = await readFrame(f);
    if (!bytes) continue;
    if (decryptOneFrame(f, bytes, pairs)) n++;
  }
  const done = frames.filter((f) => f.decrypted).length;
  console.info('[ccmp-run] async batch', { added: n, scanned, done });
  return { added: n, done };
}

// 复用 wpa-crypto 的 CCMP（内部 AES-CTR + CBC-MAC），失败时返回 null
import { ccmpDecrypt } from './wpa-crypto';
function ccmpDecryptSafe(tk: Uint8Array, prio: number, pn: Uint8Array, a2: Uint8Array, body: Uint8Array): Uint8Array | null {
  try { return ccmpDecrypt(tk, prio, pn, a2, body); } catch { return null; }
}

function summarizePlain(f: PcapFrame, pt: Uint8Array): void {
  // pt = LLC/SNAP(8) + L3；EtherType 位于 SNAP 头 +6..7（非 +12..13）
  let et = -1;
  if (pt.length >= 8 && pt[0] === 0xaa && pt[1] === 0xaa) et = (pt[6] << 8) | pt[7];
  const l3 = new Uint8Array(pt.subarray(8)); // 拷贝：避免与后续帧解密共享输出缓冲被覆写
  f.decHex = Array.from(l3.subarray(0, Math.min(96, l3.length)), (x) => x.toString(16).padStart(2, '0')).join(' ');
  f.decAscii = Array.from(l3.subarray(0, Math.min(256, l3.length)), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('');
  console.log('[ccmp-run] summarizePlain et =', et.toString(16), 'ptLen =', pt.length, 'l3Len =', l3.length, 'proto =', l3[9], 'spRaw =', l3[20], l3[21], 'dpRaw =', l3[22], l3[23], 'ascii =', JSON.stringify(f.decAscii.slice(0, 24)));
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
      console.log('[ccmp-run] tcp branch sp =', f.srcPort, 'dp =', f.dstPort, 'isHttp =', isHttp, 'summary =', f.decSummary);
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
