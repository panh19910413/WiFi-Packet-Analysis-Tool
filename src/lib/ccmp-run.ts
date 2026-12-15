// ============ CCMP 批量解密执行器：把已安装 PTK 应用到加密数据帧 ============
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

/** 主入口：返回成功解密的帧数（limit>0 时本轮最多解密 limit 帧，供分片调度） */
export function ccmpDecryptFrames(frames: PcapFrame[], source: ArrayBuffer, pairs: InstalledPair[], limit = 0): number {
  let n = 0;
  for (const f of frames) {
    if (limit > 0 && n >= limit) break;
    if (!f.encrypted || f.fcType !== 2 || !f.staMac || !f.apMac) continue;
    const ok = pairs.some((p) => p.staMac === f.staMac && p.apMac === f.apMac);
    if (!ok) continue;
    const tk = tkCache.get(`${f.staMac}|${f.apMac}`);
    if (!tk) continue;
    const bytes = getFrameBytes(source, f);
    if (!bytes || bytes.length < 32) continue;
    const fc = bytes[0] | (bytes[1] << 8);
    const hdr = (fc & 0x0100) && (fc & 0x0200) ? 30 : 24;
    // CCMP header 8 字节：ext IV(6) + extIV(2)? 实际 802.11 CCMP: PN0..PN3, keyID(2), PN4,PN5
    const ccmpOff = hdr;
    if (bytes.length < ccmpOff + 8 + 8) continue;
    const pn = new Uint8Array([bytes[ccmpOff], bytes[ccmpOff + 1], bytes[ccmpOff + 4], bytes[ccmpOff + 5], bytes[ccmpOff + 6], bytes[ccmpOff + 7]]);
    const prio = (bytes[ccmpOff + 3] & 0x0f) >> 1;
    const body = bytes.subarray(ccmpOff + 8);
    const ta = macToBytes(f.dir === 'ul' ? f.staMac : f.apMac);
    const pt = ccmpDecryptSafe(tk, prio, pn, ta, body);
    if (pt) {
      f.decrypted = true;
      n++;
      summarizePlain(f, pt);
    }
  }
  return n;
}

// 复用 wpa-crypto 的 CCMP（内部 AES-CTR + CBC-MAC），失败时返回 null
import { ccmpDecrypt } from './wpa-crypto';
function ccmpDecryptSafe(tk: Uint8Array, prio: number, pn: Uint8Array, a2: Uint8Array, body: Uint8Array): Uint8Array | null {
  try { return ccmpDecrypt(tk, prio, pn, a2, body); } catch { return null; }
}

function summarizePlain(f: PcapFrame, pt: Uint8Array): void {
  // pt = LLC/SNAP(8) + L3
  let et = -1;
  if (pt.length >= 14 && pt[0] === 0xaa && pt[1] === 0xaa) et = (pt[12] << 8) | pt[13];
  const l3 = pt.subarray(14);
  const hexAll = Array.from(l3.subarray(0, Math.min(96, l3.length)), (x) => x.toString(16).padStart(2, '0')).join(' ');
  f.decHex = hexAll;
  f.decAscii = Array.from(l3.subarray(0, Math.min(64, l3.length)), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('');
  if (et === 0x0800 && l3.length >= 20) {
    const proto = l3[9];
    const sip = `${l3[12]}.${l3[13]}.${l3[14]}.${l3[15]}`;
    const dip = `${l3[16]}.${l3[17]}.${l3[18]}.${l3[19]}`;
    f.srcIP = sip; f.dstIP = dip; f.ipProto = proto;
    if (proto === 6 && l3.length >= 40) {
      f.srcPort = (l3[20] << 8) | l3[21]; f.dstPort = (l3[22] << 8) | l3[23];
      f.tcpFlags = l3[33];
      f.serviceHint = `TCP · ${portName(f.dstPort ?? f.srcPort)}`;
      f.decSummary = `IPv4 TCP ${sip}:${f.srcPort} → ${dip}:${f.dstPort}`;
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
