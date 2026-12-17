// ============ 纯前端 pcap / pcapng 解析引擎 ============
import type { PcapFrame, StaApFlow, AnalysisSummary } from '@/types/pcap';
import { detectAnomalies } from './diagnostics';

const MAC = (b: Uint8Array, o: number) =>
  Array.from(b.slice(o, o + 6), (x) => x.toString(16).padStart(2, '0')).join(':').toUpperCase();

/** 读取某帧的原始字节（跳过 pcap record header；pcapng EPB 直接定位数据区） */
export function getFrameBytes(source: ArrayBuffer, f: PcapFrame): Uint8Array | null {
  const u8 = new Uint8Array(source);
  const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
  const start = ngOff !== undefined ? ngOff : f.offset + 16;
  if (start + f.capturedLen > u8.length) return null;
  return u8.subarray(start, start + f.capturedLen);
}

const ip4 = (b: Uint8Array, o: number) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;

/** 中心频点(MHz) → 工作频段 */
export function freqToBand(mhz: number): '2.4G' | '5G' | '6G' | undefined {
  if (mhz >= 2400 && mhz <= 2500) return '2.4G';
  if (mhz >= 4910 && mhz <= 5885) return '5G';
  if (mhz >= 5950 && mhz <= 7125) return '6G'; // WiFi 6E/7 6GHz
  return undefined;
}

/** 信道号 → 中心频点(MHz) */
export function freqOfChannel(ch: number, f?: PcapFrame): number | undefined {
  if (f?.channelFreqMHz) return f.channelFreqMHz;
  if (ch === 14) return 2484;
  if (ch >= 1 && ch <= 13) return 2407 + ch * 5;
  if (ch >= 34 && ch <= 64) return 5000 + ch * 5;
  if (ch >= 100 && ch <= 233) return 5000 + ch * 5;
  if (ch >= 1 && ch <= 233) return 5950 + (ch - 1) * 5; // 6GHz UNII-5..8
  return undefined;
}

/** 频点(MHz) → 802.11 信道号 */
export function channelToFreq(mhz: number): number {
  if (mhz === 2484) return 14;
  if (mhz >= 2407 && mhz <= 2472) return (mhz - 2407) / 5;
  if (mhz >= 4910 && mhz <= 4990) return (mhz - 4000) / 5;
  if (mhz >= 5160 && mhz <= 5885) return (mhz - 5000) / 5;
  if (mhz >= 5950 && mhz <= 7115) return (mhz - 5950) / 5 + 1; // 6GHz
  return mhz; // 原样返回，UI 侧按频点显示
}

function readU16(dv: DataView, off: number, le: boolean) { return dv.getUint16(off, le); }
function readU32(dv: DataView, off: number, le: boolean) { return dv.getUint32(off, le); }

/** 解析 pcap 文件（经典格式），返回帧列表 */
export function parsePcap(buf: ArrayBuffer): { frames: PcapFrame[]; linktype: number; warnings: string[] } {
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  const warnings: string[] = [];
  const magic = readU32(dv, 0, true);
  let le: boolean;
  if (magic === 0xa1b2c3d4) le = true;
  else if (magic === 0xd4c3b2a1) le = false;
  else if (magic === 0x0a0d0d0a) return parsePcapNg(buf, warnings);
  else throw new Error('不是有效的 pcap/pcapng 文件（魔数不匹配）');

  let linktype = readU16(dv, 20, le);
  const frames: PcapFrame[] = [];
  let off = 24;
  let idx = 1;
  while (off + 16 <= buf.byteLength) {
    const tsSec = readU32(dv, off, le);
    const tsUsec = readU32(dv, off + 4, le);
    const capLen = readU32(dv, off + 8, le);
    const origLen = readU32(dv, off + 12, le);
    off += 16;
    if (off + capLen > buf.byteLength) { warnings.push('文件尾部存在不完整帧，已忽略'); break; }
    const data = u8.subarray(off, off + capLen);
    const truncated = capLen < origLen;
    const f = decodeFrame(data, origLen, idx, tsSec + tsUsec / 1e6, linktype, truncated);
    f.offset = off - 16;
    frames.push(f);
    off += capLen;
    idx++;
  }
  return { frames, linktype, warnings };
}

/** pcapng 简化解析：只处理 SHB/IDB/EPB */
function parsePcapNg(buf: ArrayBuffer, warnings: string[]): { frames: PcapFrame[]; linktype: number; warnings: string[] } {
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  const frames: PcapFrame[] = [];
  let off = 0, idx = 1, linktype = 1, byteOrder = true;
  let ifTsRes = 1e-6;
  while (off + 12 <= buf.byteLength) {
    const bt = readU32(dv, off, true);
    if (bt !== 0x0a0d0d0a && bt !== 0x1a0d0d0a && bt !== 0x00000001 && bt !== 0x00000006) break;
    const total = readU32(dv, off + 4, byteOrder);
    if (total < 12 || off + total > buf.byteLength) break;
    if (bt === 0x1a0d0d0a) { // SHB
      const bom = readU32(dv, off + 8, true);
      byteOrder = bom === 0x4d3c2b1a;
    } else if (bt === 0x00000001) { // IDB
      linktype = readU16(dv, off + 8, byteOrder);
      // 遍历 option 找 if_tsresol
      let p = off + 20;
      const end = off + total - 4;
      while (p + 4 <= end) {
        const code = readU16(dv, p, byteOrder);
        const len = readU16(dv, p + 2, byteOrder);
        if (code === 9 && len === 1) ifTsRes = Math.pow(10, -(u8[p + 4] & 0x7f));
        if (code === 0) break;
        p += 4 + len + ((4 - (len % 4)) % 4);
      }
    } else if (bt === 0x00000006) { // EPB
      const tsHi = readU32(dv, off + 12, byteOrder);
      const tsLo = readU32(dv, off + 16, byteOrder);
      const capLen = readU32(dv, off + 20, byteOrder);
      const origLen = readU32(dv, off + 24, byteOrder);
      const dataOff = off + 28;
      if (dataOff + capLen <= buf.byteLength) {
        const ts = (tsHi * 4294967296 + tsLo) * ifTsRes;
        const data = u8.subarray(dataOff, dataOff + capLen);
        const f = decodeFrame(data, origLen, idx, ts, linktype, capLen < origLen);
        f.offset = off;
        f._ngBlockLen = total;
        f._ngDataOff = dataOff;
        frames.push(f);
        idx++;
      }
    }
    off += total;
  }
  warnings.push('pcapng 按块解析，统计信息以可解析帧为准');
  return { frames, linktype, warnings };
}

interface FrameExt extends PcapFrame {
  _ngBlockLen?: number;
  _ngDataOff?: number;
}

export type { FrameExt };

/** 单帧解码（供流式索引器复用）：data 为该帧链路层完整字节 */
export function decodeFrame(data: Uint8Array, origLen: number, index: number, ts: number, linktype: number, truncated: boolean): FrameExt {
  const f: FrameExt = {
    index, offset: 0, capturedLen: data.length, originalLen: origLen,
    tsMs: Math.round(ts * 1000), linktype, status: [],
  };
  if (truncated) f.status.push('truncated');
  let payload = data;
  let lt = linktype;

  // Radiotap：按 IEEE 802.11 官方字段表顺序解析全部 present flags
  if (lt === 127) {
    if (data.length >= 8) {
      const itLen = data[2] | (data[3] << 8);
      let present = data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24);
      let p = 8;
      const ext = !!((present & (1 << 31))); // Ext 位：present 链继续
      const align = (a: number) => { while (p % a) p++; };
      const rd8 = () => (p < data.length ? data[p++] : 0);
      const rdi8 = () => { const v = rd8(); return v > 127 ? v - 256 : v; }; // 有符号 i8
      const rd16 = () => { align(2); const v = data[p] | (data[p + 1] << 8); p += 2; return v; };
      const rd32 = () => { align(4); const v = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16) | (data[p + 3] << 24); p += 4; return v; };
      for (let bit = 0; bit < 32 && p < itLen; bit++) {
        if (!(present & (1 << bit))) continue;
        switch (bit) {
          case 0: p += 8; break;                 // TSFT(u64)
          case 1: f.flags = rd8(); if (f.flags & 0x04) f.fcsError = true; break; // Flags（bit2 = FCS bad）
          case 2: f.rateKbps = rd8() / 2; break; // Rate(500kbps 单位)
          case 3: {                              // Channel：freq(u16) + flags(u16)，共 4 字节
            align(2);
            const freq = data[p] | (data[p + 1] << 8);
            p += 4;
            if (freq >= 5000) { f.channelFreqMHz = freq; f.channel = channelToFreq(freq); }
            else if (freq >= 2400) { f.channelFreqMHz = freq; f.channel = channelToFreq(freq); }
            else f.channel = freq;
            break;
          }
          case 4: rd16(); break;                 // FHSS：hop set(u8) + hop pattern(u8)
          case 5: f.signalDbmHint = rdi8(); break;// dBMAntSignal(i8)
          case 6: f.noiseDbm = rdi8(); break;    // AntNoise(i8)
          case 7: rd16(); break;                 // LockQuality(u16)
          case 8: rd16(); break;                 // TX Attenuation(u16)
          case 9: rd16(); break;                 // dB TX Attenuation(u16)
          case 10: f.signalDbmHint = rdi8(); break; // dBm TX Power(i8)
          case 11: {                             // Antenna(u8) + RX flags(u16)
            rd8();                               // Antenna
            align(2);
            const rxFlags = data[p] | (data[p + 1] << 8);
            p += 2;
            if (rxFlags & 0x0040) f.fcsError = true; // RX flags bit6 = FCS bad
            break;
          }
          case 12: rd16(); break;                // RX flags(u16)
          case 13: rd16(); break;                // TX flags(u16)
          case 14: rd8(); break;                 // RTS retries(u8)
          case 15: rd8(); break;                 // Data retries(u8)
          case 16: rd8(); break;                 // XChannel(u8)
          case 17: rd8(); break;                 // MCS：known(u8)+flags(u8)+index(u8)
          case 18: rd16(); break;                // A-MPDU status(u32)
          case 19: rd32(); break;                // VHT：known(u16)+flags(u8)+bw(u8)+mcs_nss(4B)+coding(u8)+group_id(u8)+partial_aid(u16)
          case 20: rd16(); break;                // Timestamp(u64)
          case 21: rd8(); break;                 // HE
          case 22: rd16(); break;                // HE-MU
          case 23: rd16(); break;                // HE-MU-other
          case 24: rd8(); break;                 // 0-length PSDU
          case 25: rd8(); break;                 // L-SIG
          case 26: rd16(); break;                // TLV
          case 27: rd8(); break;                 // Radiotap namespace
          case 28: rd16(); break;                // Vendor namespace
          case 29: rd8(); break;                 // Ext
        }
      }
      void ext;
      if (f.channel && f.channel >= 5000) f.channelFreqMHz = f.channel, f.channel = channelToFreq(f.channel);
      if (f.channelFreqMHz) f.band = freqToBand(f.channelFreqMHz);
      else if (f.channel) { const fq = freqOfChannel(f.channel, f); if (fq) { f.channelFreqMHz = fq; f.band = freqToBand(fq); } }
      if (itLen >= 8 && itLen <= data.length) { payload = data.subarray(itLen); lt = 0; }
      // 排查日志：Radiotap 解析结果（前 3 帧打印，确认字段偏移与有符号解析生效）
      if (index <= 3) {
        console.log('[radiotap]', {
          index, itLen, present: '0x' + (present >>> 0).toString(16),
          channel: f.channel, freqMHz: f.channelFreqMHz, band: f.band,
          signalDbm: f.signalDbmHint, noiseDbm: f.noiseDbm, rateKbps: f.rateKbps,
          payloadOff: itLen, payloadLen: payload.length,
        });
      }
    }
  }

      if (lt === 0 || lt === 105) {
        // 无 Radiotap：按信道号回退推导中心频点与频段
        if (!f.channelFreqMHz && f.channel) { const fq = freqOfChannel(f.channel); if (fq) { f.channelFreqMHz = fq; f.band = freqToBand(fq); } }
        parse80211(f, payload);
  } else if (lt === 1) {
    parseEthernet(f, payload);
  } else if (lt === 147) {
    // Prism：跳 144 字节头
    if (data.length > 144) { parse80211(f, data.subarray(144)); }
  }
  return f;
}

function parse80211(f: FrameExt, d: Uint8Array) {
  if (d.length < 24) return;
  const fc = d[0] | (d[1] << 8);
  const type = (fc >> 2) & 0x3;
  const subtype = (fc >> 4) & 0xf;
  f.fcType = type;
  f.subtype = subtype;
  f.retry = !!(fc & 0x0800);
  f.moreFrags = !!(fc & 0x0008);
  f.powerSave = !!(fc & 0x0040);
  f.encrypted = !!(fc & 0x4000); // Protected Frames bit
  if (type === 2) f.order = !!(fc & 0x8000); // QoS order 位 = A-MSDU 携带
  if (f.retry && type === 2) f.status.push('retry-bit');
  const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200);
  f.addr1 = MAC(d, 4); f.addr2 = MAC(d, 10); f.addr3 = MAC(d, 16);
  let hdr = 24;
  if (toDS && !fromDS) { f.dir = 'ul'; f.staMac = f.addr2; f.apMac = f.addr3; }
  else if (!toDS && fromDS) { f.dir = 'dl'; f.staMac = f.addr1; f.apMac = f.addr3; }
  else if (toDS && fromDS) { f.dir = 'ds'; f.addr4 = MAC(d, 24); hdr = 30; f.staMac = f.addr4; f.apMac = f.addr3; }
  else { f.dir = 'unknown'; f.staMac = f.addr2; f.apMac = f.addr1; }
  // QoS 数据帧（subtype bit3=1）在 24B 基础头后追加 2B QoS Control
  // 4 地址帧（toDS&&fromDS）基础头已是 30B，QoS 后为 32B
  if (type === 2 && (subtype & 0x8)) hdr += 2;
  if (f.fcsError) f.status.push('bad-fcs');
  if (type === 0 && (subtype === 12 || subtype === 13)) {
    f.status.push('deauth');
    if (d.length >= hdr + 2) f.statusReason = d[hdr] | (d[hdr + 1] << 8); // Reason Code
    f.serviceHint = subtype === 12 ? '802.11 Deauthenticate' : '802.11 Disassociate';
  }
  if (type === 0 && subtype === 11) {
    // Authentication：body 起为 Algorithm(2)+Seq(2)+Status(2)
    if (d.length >= hdr + 6) {
      f.authAlgo = d[hdr] | (d[hdr + 1] << 8);
      const st = d[hdr + 4] | (d[hdr + 5] << 8);
      f.statusReason = st;
      if (st !== 0) f.status.push('assoc-fail');
    }
    f.serviceHint = '802.11 Authentication';
  }
  if (type === 0 && (subtype === 0 || subtype === 1 || subtype === 2 || subtype === 3)) {
    // 0=AssocReq 1=AssocResp 2=ReassocReq 3=ReassocResp
    if (subtype === 1 || subtype === 3) {
      if (d.length >= hdr + 4) {
        const st = d[hdr + 2] | (d[hdr + 3] << 8);
        f.statusReason = st;
        if (st !== 0) f.status.push('assoc-fail');
      }
      f.serviceHint = subtype === 1 ? '802.11 Association Response' : '802.11 Reassociation Response';
    } else {
      f.serviceHint = subtype === 0 ? '802.11 Association Request' : '802.11 Reassociation Request';
    }
  }
  if (type === 0 && subtype === 4) { f.probeReq = true; f.serviceHint = '802.11 Probe Request'; }
  if (type === 0 && subtype === 5) {
    f.serviceHint = '802.11 Probe Response';
    // Probe Response 与 Beacon 的固定字段 + IE 布局一致：同样提取 SSID / DS 信道 / RSN
    // 真实抓包里 AP 的 Beacon 常被漏抓，只靠 Beacon 取 SSID 会让目标组显示「未知 SSID」
    if (d.length > hdr + 12) {
      const elems = d.subarray(hdr + 12);
      let q = 0;
      while (q + 2 <= elems.length) {
        const id = elems[q], len = elems[q + 1];
        if (q + 2 + len > elems.length) break;
        if (id === 0 && len > 0) {
          f.ssid = new TextDecoder().decode(elems.subarray(q + 2, q + 2 + len));
        }
        if (id === 0 && len === 0) f.hiddenSsid = true;
        if (id === 3 && len >= 1) f.channel = elems[q + 2];
        if (id === 48 && len >= 4) {
          const cap = elems[q + 2 + len - 2] | (elems[q + 3 + len - 2] << 8);
          f.pmfCapable = !!(cap & 0x0080);
          f.pmfRequired = !!(cap & 0x0100);
        }
        q += 2 + len;
      }
      // 排查日志：Probe Response 的 SSID/信道提取结果
      console.log('[probe-resp]', { ssid: f.ssid, channel: f.channel, hidden: f.hiddenSsid, pmf: f.pmfCapable });
    }
  }
  if (type === 0 && subtype === 13) { f.serviceHint = '802.11 Action'; }
  if (type === 0 && subtype === 6) { f.serviceHint = '802.11 PS-Poll'; } // A1=AP A2=STA，dir unknown 分支已按此映射 sta/ap
  if (type === 0 && subtype === 14) { f.actionCategory = d[hdr]; f.serviceHint = `802.11 Action · cat ${d[hdr]}`; }
  if (type === 0 && ![0, 1, 2, 3, 4, 5, 8, 11, 12, 13, 14].includes(subtype)) f.status.push('unknown-mgmt');
  if (type === 0 && subtype === 8) {
    // Beacon：提取 SSID + DS Parameter Set(channel)
    if (d.length > hdr + 12) {
      const elems = d.subarray(hdr + 12);
      let p = 0;
      while (p + 2 <= elems.length) {
        const id = elems[p], len = elems[p + 1];
        if (id === 0 && len > 0 && p + 2 + len <= elems.length) {
          f.ssid = new TextDecoder().decode(elems.subarray(p + 2, p + 2 + len));
        }
        if (id === 0 && len === 0) f.hiddenSsid = true; // 隐藏 SSID：SSID IE 长度为 0
        if (id === 3 && len >= 1) f.channel = elems[p + 2]; // DS set
        if (id === 48 && len >= 4 && p + 2 + len <= elems.length) {
          // RSN IE：ver(2)+groupCipher(4)+pairwiseCount(2)... 简化取 cap 位于固定套件布局末尾
          const cap = elems[p + 2 + len - 2] | (elems[p + 3 + len - 2] << 8);
          f.pmfCapable = !!(cap & 0x0080);
          f.pmfRequired = !!(cap & 0x0100); // MFPC + MFPR ⇒ PMF 强制（WPA3 要求）
        }
        p += 2 + len;
      }
    }
    f.serviceHint = '802.11 Beacon';
  }
  if (type === 2) {
    // LLC/SNAP: aa aa 03 + OUI(3B)=0 + EtherType(2B)，共 8 字节；L3 从 hdr+8 开始
    if (d.length >= hdr + 8 && d[hdr] === 0xaa && d[hdr + 1] === 0xaa && d[hdr + 2] === 0x03) {
      const oui = (d[hdr + 3] << 16) | (d[hdr + 4] << 8) | d[hdr + 5];
      if (oui === 0) {
        const et = (d[hdr + 6] << 8) | d[hdr + 7];
        if (et === 0x888e) f.eapol = true;
        parseL3(f, d.subarray(hdr + 8), et);
      }
    }
  }
}

function parseEthernet(f: FrameExt, d: Uint8Array) {
  if (d.length < 14) return;
  const dst = MAC(d, 0), src = MAC(d, 6);
  f.addr1 = dst; f.addr2 = src;
  let et = (d[12] << 8) | d[13];
  let p = 14;
  while (et === 0x8100 || et === 0x88a8) { // VLAN
    if (p + 4 > d.length) return;
    et = (d[p + 2] << 8) | d[p + 3];
    p += 4;
  }
  parseL3(f, d.subarray(p), et);
}

function parseL3(f: FrameExt, d: Uint8Array, et: number) {
  if (et === 0x0800 && d.length >= 20) {
    const ihl = (d[0] & 0x0f) * 4;
    const flagsFrag = (d[6] << 8) | d[7];
    const fragOff = (flagsFrag & 0x1fff) * 8;
    if (flagsFrag & 0x2000 || fragOff > 0) f.status.push('frag');
    f.ipProto = d[9];
    f.srcIP = ip4(d, 12); f.dstIP = ip4(d, 16);
    parseL4(f, d.subarray(ihl), f.ipProto);
  } else if (et === 0x86dd && d.length >= 40) {
    f.ipProto = d[6];
    f.srcIP = fmtIp6(d, 8); f.dstIP = fmtIp6(d, 24);
    parseL4(f, d.subarray(40), f.ipProto);
  } else if (et) {
    f.ethertype = et;
  }
}

function fmtIp6(d: Uint8Array, o: number) {
  const parts: string[] = [];
  for (let i = 0; i < 8; i++) parts.push(((d[o + i * 2] << 8) | d[o + i * 2 + 1]).toString(16));
  return parts.join(':');
}

function parseL4(f: FrameExt, d: Uint8Array, proto: number) {
  if (proto === 6 && d.length >= 20) {
    f.srcPort = (d[0] << 8) | d[1];
    f.dstPort = (d[2] << 8) | d[3];
    f.tcpFlags = d[13];
    const win = (d[14] << 8) | d[15];
    if (win === 0 && !(f.tcpFlags & 0x04)) f.status.push('zero-window');
    if (f.tcpFlags & 0x04) f.status.push('rst');
    const payload = d.subarray(((d[12] >> 4) & 0xf) * 4);
    classifyPayload(f, payload);
    f.serviceHint = `TCP · ${portName(f.srcPort, f.dstPort)}`;
  } else if (proto === 17 && d.length >= 8) {
    f.srcPort = (d[0] << 8) | d[1];
    f.dstPort = (d[2] << 8) | d[3];
    const payload = d.subarray(8);
    if (f.srcPort === 53 || f.dstPort === 53) {
      const name = parseDnsName(payload);
      if (name) { f.dnsName = name; f.serviceHint = 'DNS'; }
    } else if (f.srcPort === 67 || f.dstPort === 67 || f.srcPort === 68 || f.dstPort === 68) {
      f.serviceHint = 'DHCP';
    } else {
      f.serviceHint = `UDP · ${portName(f.srcPort, f.dstPort)}`;
    }
  } else if (proto === 1) {
    f.icmpType = d[0];
    f.serviceHint = `ICMP type ${d[0]}`;
  }
}

function classifyPayload(f: FrameExt, p: Uint8Array) {
  if (p.length < 5) return;
  // TLS record: 0x16/0x17 + version
  if ((p[0] === 0x16 || p[0] === 0x17 || p[0] === 0x14 || p[0] === 0x15) && p[1] === 0x03 && p[2] <= 0x04) {
    if (p[0] === 0x15) { f.status.push('tls-alert'); f.tlsVersion = 'TLS Alert'; }
    else f.tlsVersion = p[2] >= 0x03 ? 'TLS 1.2+' : 'TLS 1.0/1.1';
    if (!f.serviceHint || f.serviceHint.startsWith('TCP')) f.serviceHint = 'TCP · TLS';
  } else if (/^(GET|POST|PUT|HEAD|DELETE|HTTP\/)/.test(String.fromCharCode(...p.subarray(0, 8)))) {
    const m = String.fromCharCode(...p.subarray(0, 8)).match(/^(GET|POST|PUT|HEAD|DELETE)/);
    if (m) { f.httpMethod = m[1]; f.serviceHint = 'TCP · HTTP'; }
  }
}

function portName(a?: number, b?: number): string {
  const p = b ?? a;
  const map: Record<number, string> = { 80: 'HTTP', 443: 'HTTPS', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 123: 'NTP', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 3389: 'RDP', 22: 'SSH' };
  return map[p ?? 0] ?? String(p ?? '?');
}

function parseDnsName(p: Uint8Array): string | undefined {
  if (p.length < 13) return;
  let o = 12, labels: string[] = [];
  while (o < p.length && p[o] !== 0 && labels.length < 8) {
    const len = p[o];
    if (len > 63 || o + 1 + len > p.length) break;
    labels.push(new TextDecoder().decode(p.subarray(o + 1, o + 1 + len)));
    o += 1 + len;
  }
  return labels.length ? labels.join('.') : undefined;
}

/** 主入口：解析 + 聚合 STA-AP 流 + 异常检测（可运行于 Web Worker） */
export function analyzePcap(buf: ArrayBuffer, fileName: string, fileSize: number): AnalysisSummary {
  const { frames, linktype, warnings } = parsePcap(buf);
  // 逐帧容错：单帧统计/检测异常不中断整体分析，错误按类型聚合上报
  let skipped = 0;
  const errAgg = new Map<string, number>();
  const safe = <T,>(fn: () => T, fallback: T): T => {
    try { return fn(); } catch (e) {
      skipped++;
      const k = e instanceof Error ? e.message : String(e);
      errAgg.set(k, (errAgg.get(k) ?? 0) + 1);
      return fallback;
    }
  };
  const flowMap = new Map<string, number[]>();
  for (const f of frames) {
    safe(() => {
      if (!f.staMac || !f.apMac) return;
      if (f.fcType === 0 && f.subtype !== 8 && f.subtype !== 12 && f.subtype !== 11) return; // 只留数据帧+关键管理帧
      const key = `${f.staMac}>${f.apMac}`;
      if (!flowMap.has(key)) flowMap.set(key, []);
      flowMap.get(key)!.push(f.index);
    }, undefined);
  }
  const byIdx = new Map(frames.map((f) => [f.index, f]));
  const flows: StaApFlow[] = [];
  for (const [key, idxs] of flowMap) {
    if (idxs.length < 3) continue;
    const [staMac, apMac] = key.split('>');
    let up = 0, down = 0, bUp = 0, bDown = 0, retrans = 0, anom = 0;
    let sigSum = 0, sigN = 0;
    let ssid: string | undefined, svcCount = new Map<string, number>();
    for (const i of idxs) {
      const f = byIdx.get(i)!;
      if (f.dir === 'ul') { up++; bUp += f.originalLen; } else if (f.dir === 'dl') { down++; bDown += f.originalLen; }
      if (f.status.includes('retransmit') || f.status.includes('retry-bit')) retrans++;
      if (f.status.length) anom++;
      if (f.ssid) ssid = f.ssid;
      if (f.signalDbmHint !== undefined) { sigSum += f.signalDbmHint; sigN++; }
      if (f.serviceHint) svcCount.set(f.serviceHint, (svcCount.get(f.serviceHint) ?? 0) + 1);
    }
    const first = byIdx.get(idxs[0])!, last = byIdx.get(idxs[idxs.length - 1])!;
    const dur = last.tsMs - first.tsMs;
    const ratio = retrans / idxs.length;
    const health = Math.max(5, Math.min(100, Math.round(100 - ratio * 300 - anom * 1.5 - (sigN && sigSum / sigN < -70 ? 15 : 0))));
    let dominant: string | undefined; let best = 0;
    for (const [s, n] of svcCount) if (n > best) { best = n; dominant = s; }
    flows.push({
      id: key, staMac, apMac, ssid, frames: idxs,
      upFrames: up, downFrames: down, bytesUp: bUp, bytesDown: bDown,
      firstTs: first.tsMs, lastTs: last.tsMs, durationMs: dur,
      retransmits: retrans, anomalyCount: anom, healthScore: health,
      dominantService: dominant,
      signalAvgDbm: sigN ? Math.round(sigSum / sigN) : undefined,
    });
  }
  flows.sort((a, b) => b.frames.length - a.frames.length);
  const anomalies = safe(() => detectAnomalies(frames, flows, byIdx, buf), []);
  if (skipped) warnings.push(`已跳过 ${skipped} 个处理异常的统计单元（详见解析诊断）`);
  return {
    fileName, fileSize, linktype,
    captureStart: frames[0]?.tsMs ?? 0,
    captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies, warnings,
    skippedFrames: skipped,
    parseErrors: [...errAgg.entries()].map(([message, count]) => ({ message, count })).sort((a, b) => b.count - a.count).slice(0, 10),
  };
}

