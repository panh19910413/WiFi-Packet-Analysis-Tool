// ============ 纯前端 pcap / pcapng 解析引擎 ============
import type { PcapFrame, StaApFlow, AnalysisSummary } from '@/types/pcap';
import { detectAnomalies } from './diagnostics';
import { channelCenterMhz, freqToBand } from './channel-overlap';
import { parseRtp, rtpPayloadName } from './rtp';
import { decodeSsid } from './ssid';
import { akmName, cipherName, deriveSecurity, parseSecurityIe, type SecurityIe } from './security-profile';

const MAC = (b: Uint8Array, o: number) =>
  Array.from(b.slice(o, o + 6), (x) => x.toString(16).padStart(2, '0')).join(':').toUpperCase();

/** 广播地址 */
export const BROADCAST_MAC = 'FF:FF:FF:FF:FF:FF';

/**
 * 是否为组播/广播地址（首字节最低位 = 1）。
 * 下行帧的 addr1 是接收方，可能是广播（FF:FF:FF:FF:FF:FF）或 IPv4 组播
 * （01:00:5E:xx:xx:xx，如 mDNS 224.0.0.251）——这类地址不是 STA，
 * 若直接当作 staMac 会凭空多出「STA」，导致 AP 下 STA 数量统计虚高。
 */
export function isGroupMac(mac?: string): boolean {
  if (!mac) return false;
  const first = parseInt(mac.slice(0, 2), 16);
  return Number.isFinite(first) && (first & 0x01) === 1;
}

/** 读取某帧的原始字节（跳过 pcap record header；pcapng EPB 直接定位数据区） */
export function getFrameBytes(source: ArrayBuffer, f: PcapFrame): Uint8Array | null {
  const u8 = new Uint8Array(source);
  const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
  const start = ngOff !== undefined ? ngOff : f.offset + 16;
  if (start + f.capturedLen > u8.length) return null;
  return u8.subarray(start, start + f.capturedLen);
}

/**
 * 捕获数据内 802.11 头的起始偏移。
 * linktype 127 的帧字节以 Radiotap 头开头，直接拿 d[0] 当 Frame Control 会把
 * radiotap version / it_len 误读成 FC，EAPOL 定位与 CCMP 头偏移随之整体错位。
 * 返回 -1 表示介质头长度非法（字节不够或 it_len 越界）。
 */
export function dot11Start(d: Uint8Array, linktype: number): number {
  if (linktype !== 127) return 0;
  if (d.length < 8) return -1;
  const len = d[2] | (d[3] << 8);
  return len >= 8 && len <= d.length ? len : -1;
}

const ip4 = (b: Uint8Array, o: number) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;

/** 中心频点(MHz) → 工作频段：实现集中在 channel-overlap，解析/利用率/诊断共用同一套划分 */
export { freqToBand };

/** 信道号 → 中心频点(MHz)；换算实现集中在 channel-overlap（纯函数模块，与诊断/利用率共用） */
export function freqOfChannel(ch: number, f?: PcapFrame): number | undefined {
  return f?.channelFreqMHz ?? channelCenterMhz(ch);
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
  // 时间戳最小单位：经典 pcap 有微秒与纳秒两种精度，魔数不同（a1b2c3d4 / a1b23c4d），
  // 纳秒文件若仍按 1e-6 换算，整条时间线会放大 1000 倍，抖动/停顿结论全错。
  let tsUnit = 1e6;
  if (magic === 0xa1b2c3d4) le = true;
  else if (magic === 0xd4c3b2a1) le = false;
  else if (magic === 0xa1b23c4d) { le = true; tsUnit = 1e9; warnings.push('pcap 采用纳秒时间戳精度，已按 ns 换算'); }
  else if (magic === 0x4d3cb2a1) { le = false; tsUnit = 1e9; warnings.push('pcap 采用纳秒时间戳精度（大端），已按 ns 换算'); }
  else if (magic === 0x0a0d0d0a) return parsePcapNg(buf, warnings);
  else throw new Error('不是有效的 pcap/pcapng 文件（魔数不匹配）');

  // network 字段是 32 位（低 16 位为 LINKTYPE，高位在部分实现里放 FCS 等元信息）。
  // 大端文件里 u32(1) 的字节是 00 00 00 01，按 16 位大端读 offset 20 会得到 0，
  // 整份抓包被判成未知链路层、全部帧走不了 Ethernet/802.11 解析。
  let linktype = readU32(dv, 20, le) & 0xffff;
  if (import.meta.env.DEV) console.log('[pcap-parser] pcap 魔数=0x' + magic.toString(16), '字节序=' + (le ? 'LE' : 'BE'), '时间戳=' + (tsUnit === 1e9 ? 'ns' : 'us'), 'linktype=' + linktype);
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
    const f = decodeFrame(data, origLen, idx, tsSec + tsUsec / tsUnit, linktype, truncated);
    f.offset = off - 16;
    frames.push(f);
    off += capLen;
    idx++;
  }
  return { frames, linktype, warnings };
}

/** pcapng 简化解析：只处理 SHB/IDB/EPB，其余块按块长跳过 */
function parsePcapNg(buf: ArrayBuffer, warnings: string[]): { frames: PcapFrame[]; linktype: number; warnings: string[] } {
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);
  const frames: PcapFrame[] = [];
  let off = 0, idx = 1, linktype = 1;
  let byteOrder = true; // true = 小端：由 SHB 的 byte-order magic（0x1A2B3C4D）决定
  let ifTsRes = 1e-6;
  const unknown = new Set<number>();
  let spbSeen = false;
  while (off + 12 <= buf.byteLength) {
    // 块类型与块长度都跟随节字节序；大端文件的 IDB/EPB 按小端读会整体错位。
    // 首个 SHB 的块长度也必须按本节字节序读，所以先从 BOM 定字节序、再读长度。
    const bt = readU32(dv, off, byteOrder);
    if (bt === 0x0a0d0d0a) {
      // byte-order magic 恒按小端读：读到 0x1A2B3C4D 才是小端节
      byteOrder = readU32(dv, off + 8, true) === 0x1a2b3c4d;
    }
    const total = readU32(dv, off + 4, byteOrder);
    if (total < 12 || off + total > buf.byteLength) break;
    if (bt === 0x0a0d0d0a) { // SHB：字节序已在上方按 BOM 定好
      // 本节无其他需解析字段
    } else if (bt === 0x00000001) { // IDB
      linktype = readU16(dv, off + 8, byteOrder);
      // 遍历 option 找 if_tsresol：块头 8 + linktype 2 + 保留 2 + snaplen 4 → 从 off+16 起
      let p = off + 16;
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
    } else if (bt === 0x00000003) { // SPB（Simple Packet Block）：无时间戳
      // 块结构：type(4) totalLen(4) origLen(4) data(带 4B 对齐填充) totalLen(4)
      const origLen = readU32(dv, off + 8, byteOrder);
      const dataOff = off + 12;
      const capLen = Math.min(origLen, total - 16);
      if (capLen > 0 && dataOff + capLen <= buf.byteLength) {
        const data = u8.subarray(dataOff, dataOff + capLen);
        // SPB 规范上不带时间戳：沿用上一帧时间（首帧则 0），保证帧序与后续统计不错乱
        const ts = frames.length ? frames[frames.length - 1].tsMs / 1000 : 0;
        const f = decodeFrame(data, origLen, idx, ts, linktype, capLen < origLen);
        f.offset = off;
        f._ngBlockLen = total;
        f._ngDataOff = dataOff;
        frames.push(f);
        idx++;
        if (!spbSeen) { spbSeen = true; warnings.push('pcapng 含 SPB（Simple Packet Block）：该块不带时间戳，时间沿用上一帧'); }
      }
    } else if (!unknown.has(bt)) {
      // 未识别块（NRB/ISB/DSB/自定义）：按块长整块跳过，不中断整份扫描
      unknown.add(bt);
      warnings.push(`跳过 pcapng 未识别块类型 0x${bt.toString(16)}（按块长跳过，不影响后续解析）`);
    }
    off += total;
  }
  warnings.push('pcapng 按块解析，统计信息以可解析帧为准');
  return { frames, linktype, warnings };
}

/**
 * Beacon / Probe Response 的定长 12 字节 body：TSF(8) + Beacon Interval(2) + Capability(2)。
 * 此前整段被跳过（直接 `subarray(hdr+12)` 去读 IE），于是信标间隔、Capability 的 Privacy 位、
 * TSF 时间基准全部拿不到 —— BSS 扫描视图的「信标间隔」列与伪 AP 的「加密降级 / 低 TSF」判定
 * 都缺输入。TSF 只取低 32 位：它只用来发现「倒退」（正常硬件计时器只增不减），不做绝对时间。
 */
function parseMgmtFixed(f: FrameExt, d: Uint8Array, hdr: number): void {
  if (d.length < hdr + 12) return;
  f.tsfLo = (d[hdr] | (d[hdr + 1] << 8) | (d[hdr + 2] << 16) | (d[hdr + 3] << 24)) >>> 0;
  f.beaconIntervalTu = d[hdr + 8] | (d[hdr + 9] << 8);
  const cap = d[hdr + 10] | (d[hdr + 11] << 8);
  f.privacy = !!(cap & 0x0010);
}

/** 解析 802.11 管理帧 IE 链（Beacon / Probe Response 共用）：SSID、DS 信道、RSN 的 PMF 能力 */
function parseMgmtIes(f: FrameExt, elems: Uint8Array): void {
  let p = 0;
  // RSN/WPA IE 可能同时出现（WPA/WPA2 混合模式），保留先解析到的 RSN 优先，WPA 只作兜底
  let sec: SecurityIe | undefined;
  while (p + 2 <= elems.length) {
    const id = elems[p], len = elems[p + 1];
    if (p + 2 + len > elems.length) {
      // 匿名化抓包（Zenodo 上的数据集普遍重写 MAC/SSID）会让 length tag 与实际内容不符：
      // 这里只标记 malformed 降级，不抛错也不丢弃整帧——IE 之前的 SSID/信道仍算有效证据。
      f.malformed = true;
      break;
    }
    if (id === 0) {
      // SSID IE：长度 0、或填满 0x00 都是隐藏网络；中文 SSID 多数是 GBK。
      // 原先直接按 UTF-8 硬解，17 个 0x00 与 GBK 中文都会渲染成一串「□」，统一走 decodeSsid 回退链。
      const d = decodeSsid(elems.subarray(p + 2, p + 2 + len));
      if (d.ssid) f.ssid = d.ssid;
      if (d.hidden) f.hiddenSsid = true;
    } else if (id === 3 && len >= 1) {
      f.channel = elems[p + 2]; // DS Parameter Set
    } else if (id === 48 && len >= 4) {
      // RSN IE：capability 位于固定套件布局末尾 2 字节（MFPC bit7 / MFPR bit8）
      const cap = elems[p + 2 + len - 2] | (elems[p + 3 + len - 2] << 8);
      f.pmfCapable = !!(cap & 0x0080);
      f.pmfRequired = !!(cap & 0x0100);
      sec = parseSecurityIe(id, elems.subarray(p + 2, p + 2 + len)) ?? sec;
    } else if (id === 221) {
      // WPA1 厂商私有 IE（00:50:F2 type 1）：只有它的时候加密体制是 WPA 而不是 WPA2/WEP
      sec = parseSecurityIe(id, elems.subarray(p + 2, p + 2 + len)) ?? sec;
    }
    p += 2 + len;
  }
  if (sec) {
    f.rsnCiphers = sec.ciphers.map(cipherName);
    f.rsnAkms = sec.akms.map(akmName);
    // 套件列表本身读不完整（长度标签越界）同样只降级：已解析出的部分仍用于判定
    if (!sec.ciphers.length) f.malformed = true;
    f.security = deriveSecurity(sec, !!f.privacy);
  } else if (f.privacy !== undefined) {
    f.security = deriveSecurity(undefined, f.privacy);
  }
  if (import.meta.env.DEV) console.log('[pcap-parser] mgmt IE ssid=' + (f.ssid ?? '-') + ' hidden=' + (f.hiddenSsid ?? false) + ' ch=' + (f.channel ?? '-') + ' pmf=' + (f.pmfCapable ?? false));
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

  // Radiotap：present 是可变长链（bit31=Ext），必须先把整条链读完才能定位字段起点。
  // 旧实现固定 p=8 且只看第一个 present word：真实设备抓包常带 2~3 个 word，
  // 字段起点因此落进扩展 present word 里，信道/RSSI/速率整体错位（实测 -54dBm 被读成 -1 或 -100）。
  if (lt === 127) {
    if (data.length >= 8) {
      const itLen = data[2] | (data[3] << 8);
      const limit = itLen > 0 && itLen <= data.length ? itLen : data.length;
      const words: number[] = [];
      for (let wp = 4; wp + 4 <= limit; wp += 4) {
        const w = (data[wp] | (data[wp + 1] << 8) | (data[wp + 2] << 16) | (data[wp + 3] << 24)) >>> 0;
        words.push(w);
        if (!(w & (1 << 31))) break; // Ext 位清零即链结束
        if (words.length >= 8) break; // 防御畸形/自引用链
      }
      let p = 4 + words.length * 4;
      const align = (a: number) => { while (p % a) p++; };
      const toI8 = (v: number) => (v > 127 ? v - 256 : v); // radiotap 的 dBm 字段是有符号 i8
      const rd8 = () => (p < limit ? data[p++] : 0);
      const rd16 = () => { align(2); const v = p + 1 < limit ? data[p] | (data[p + 1] << 8) : 0; p += 2; return v; };
      const skip = (n: number, a = 1) => { align(a); p += n; };
      // 字段按「全局 bit 号」递增排列：word0 的 bit0..30，随后 word1 的 bit32.. 依次接续
      const bits: number[] = [];
      words.forEach((w, wi) => {
        for (let b = 0; b < 31; b++) if (w & (1 << b)) bits.push(wi * 32 + b);
      });
      for (const bit of bits) {
        if (p >= limit) break;
        switch (bit) {
          case 0: skip(8, 8); break;             // TSFT(u64)：旧实现只跳 4 字节，后续字段全部错位
          case 1: f.flags = rd8(); if (f.flags & 0x04) f.fcsError = true; f.ampdu = !!(f.flags & 0x01); break; // Flags（bit0=F_AGGREGATE 聚合帧，bit2=FCS bad）
          case 2: f.rateKbps = rd8() * 500; break; // Rate(500kbps 单位) → kbps；旧实现写成 /2，少算 1000 倍
          case 3: {
            // Channel 字段是 u16 频点 + u16 flags（共 4 字节）：只读 2 字节会让后续字段整体错位
            const freq = rd16();
            const cf = rd16();
            f.channel = freq;
            // flags 低 4 位是带宽编码：0/2=20MHz 1=40 3=80 4=160 5=80+80
            const bw = cf & 0x0f;
            f.chanWidthMHz = bw === 1 ? 40 : bw === 3 ? 80 : bw === 4 ? 160 : bw === 5 ? 80 : 20;
            break;
          }
          case 4: skip(2, 2); break;             // FHSS
          case 5: f.signalDbmHint = toI8(rd8()); break;// dBMAntSignal(i8)
          case 6: f.noiseDbm = toI8(rd8()); break;     // AntNoise(i8)
          case 7: f.ssiQuality = rd16(); break;  // LockQuality
          case 8: f.ssiLevel = rd16(); break;    // RSSI
          case 9: f.fcsError = (rd16() & 0x40) !== 0; break; // TX flags(u16, bit6=FCS bad)
          case 10: skip(1); break;               // dBm TX Power(i8)
          case 11: skip(1); break;               // Antenna
          case 12: f.preamble = rd8(); break;    // Preamble
          case 13: skip(1); break;               // dB AntNoise
          case 14: f.fcsError = (rd16() & 0x40) !== 0; break; // RX flags(u16, bit6=FCS bad)
          case 15: skip(2, 2); break;            // TX flags(u16)
          case 16: case 17: skip(1); break;      // RTS retries / Data retries
          case 18: skip(8, 4); break;            // XChannel
          case 19: {                             // MCS：3 字节（known / flags / index）
            const known = p < limit ? data[p] : 0;
            const fl = p + 1 < limit ? data[p + 1] : 0;
            const idx = p + 2 < limit ? data[p + 2] : 0;
            p += 3;
            if (known & 0x02) { f.mcsKnown = true; f.mcsIndex = idx & 0x1f; }
            if (known & 0x04) f.sgi = !!(fl & 0x04);
            if (known & 0x01) f.chanWidthMHz = (fl & 0x03) === 1 ? 40 : 20;
            break;
          }
          case 20: skip(8, 4); break;            // A-MPDU status
          case 21: {                             // VHT：12 字节（known u16 + flags u8 + bw u8 + mcs_nss[4] + ...）
            const known = p + 1 < limit ? data[p] | (data[p + 1] << 8) : 0;
            const vfl = p + 2 < limit ? data[p + 2] : 0;
            const bwv = p + 3 < limit ? data[p + 3] : 0;
            const m0 = p + 4 < limit ? data[p + 4] : 0;
            p += 12;
            f.vht = true;
            if (known & 0x0040) f.chanWidthMHz = [20, 40, 80, 160, 80][bwv] ?? 20;
            if (known & 0x0004) f.sgi = !!(vfl & 0x04);
            const mcs = m0 & 0x0f;
            if (mcs <= 9) { f.mcsKnown = true; f.mcsIndex = mcs; }
            break;
          }
          case 22: skip(12, 8); break;           // HE
          case 23: skip(12, 8); break;           // HE-MU
          case 24: skip(6); break;               // HE-MU-other
          case 25: skip(1); break;               // Zero-length PSDU report
          case 26: skip(4); break;               // L-SIG
          default:
            // 27+ 是 TLV / radiotap、vendor namespace 等变长字段：无法继续定位，停止解析
            p = limit;
            break;
        }
        if (p >= limit) break;
      }
      // Radiotap 的 Channel 字段存的是中心频点(MHz)，2.4G 的 2412 同样 >= 5000 之外的合法频点。
      // 旧判断只认 >=5000，2.4G 抓包会把 2412 当成信道号去反查频点，频点/频段恒为空。
      if (f.channel && f.channel >= 2400) f.channelFreqMHz = f.channel, f.channel = channelToFreq(f.channel);
      if (f.channelFreqMHz) f.band = freqToBand(f.channelFreqMHz);
      else if (f.channel) { const fq = freqOfChannel(f.channel, f); if (fq) { f.channelFreqMHz = fq; f.band = freqToBand(fq); } }
      if (itLen >= 8 && itLen <= data.length) { payload = data.subarray(itLen); lt = 0; }
    }
  }

      if (lt === 0 || lt === 105) {
        // 无 Radiotap：按信道号回退推导中心频点与频段
        if (!f.channelFreqMHz && f.channel) { const fq = freqOfChannel(f.channel); if (fq) { f.channelFreqMHz = fq; f.band = freqToBand(fq); } }
        parse80211(f, payload);
  } else if (lt === 1) {
    parseEthernet(f, payload);
  } else if (lt === 119 || lt === 147) {
    // Prism：头长度以 msglen 字段（offset 4）为准，缺省 144。
    // 真实抓包（如 Cisco/Aironet prism 嗅探）linktype 是 119（LINKTYPE_PRISM_HEADER），
    // 147 为历史误用值，保留兼容以免旧会话解析退化。
    let hl = 144;
    if (data.length >= 8) {
      const msglen = data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24);
      if (msglen >= 16 && msglen < data.length) hl = msglen;
    }
    if (data.length >= 24) parsePrismMeta(f, data, hl);
    if (data.length > hl) { parse80211(f, data.subarray(hl)); }
  }
  return f;
}

/**
 * Prism 头元数据：信道、速率、信号。
 * 两套布局在真实抓包里并存，字段码都靠实测确认：
 *   AVS 条目式（offset 24 起，每条 did(4)+status(2)+len(2)+data，字段码在 did 高 16 位）：
 *     1=hosttime 2=mactime 3=channel 4=rssi 6=signal 8=rate
 *   定长 hosttime 式：32=channel 36=rssi 44=signal 48=noise 52=rate
 * 先按 AVS 试探，读不到信道再用定长布局兜底。
 * 注意 rssi 是设备原始相对值（实测同一抓包值域 -21..42，既非 dBm 也不是 0-100 质量分），
 * 绝不能当 dBm 写进 signalDbmHint，否则弱信号诊断会全量误报；只有 signal 字段
 * 落在 -128..0 时才认定为 dBm。
 */
function parsePrismMeta(f: FrameExt, d: Uint8Array, hdrLen: number) {
  const u32 = (o: number) => (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24)) >>> 0;
  const i32 = (o: number) => { const v = u32(o); return v > 0x7fffffff ? v - 0x100000000 : v; };
  let channel: number | undefined, rate: number | undefined, signal: number | undefined, rssi: number | undefined;

  let p = 24;
  let guard = 0;
  while (p + 8 <= hdrLen && guard++ < 64) {
    const did = u32(p);
    const len = d[p + 6] | (d[p + 7] << 8);
    const code = did >>> 16;
    const body = p + 8;
    if (body + len > hdrLen) break;
    if (len === 4) {
      const v = i32(body);
      if (code === 3) channel = v;
      else if (code === 4) rssi = v;
      else if (code === 6) signal = v;
      else if (code === 8) rate = v;
    }
    if (did === 0 && len === 0) break; // 空条目视为结束（实测抓包尾部存在未对齐块）
    p = body + len;
  }
  // 定长布局兜底：信道在 offset 32。AVS 抓包此处读到的会是 did 值（远超信道范围）而被过滤。
  if (channel === undefined && hdrLen >= 40) {
    const ch = i32(32);
    if (ch > 0 && ch <= 233) channel = ch;
  }
  if (channel !== undefined) {
    if (channel >= 2400) { f.channelFreqMHz = channel; f.channel = channelToFreq(channel); }
    else if (channel > 0 && channel <= 233) {
      f.channel = channel;
      const fq = freqOfChannel(channel, f);
      if (fq) { f.channelFreqMHz = fq; f.band = freqToBand(fq); }
    }
  }
  // Prism 的 rate 与 radiotap 同为 500kbps 单位
  if (rate !== undefined && rate > 0) f.rateKbps = rate / 2;
  if (signal !== undefined && signal < 0 && signal >= -128) f.signalDbmHint = signal;
  if (rssi !== undefined && rssi >= 0 && rssi <= 100) f.ssiQuality = rssi;
}

function parse80211(f: FrameExt, d: Uint8Array) {
  // 控制帧（ACK/CTS 头只有 10 字节）此前被 `d.length < 24 → return` 整块丢弃。
  // 真实抓包里 ACK 常占一半以上帧数，全丢掉会让空口利用率严重偏低（实测应用 18.3% / 真实 63.9%）。
  if (d.length < 10) return;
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
  // 控制帧只有 A1(RA)：A2/A3 不保证存在（ACK 只有 10 字节），越界读会拿到垃圾地址
  f.addr1 = MAC(d, 4);
  if (d.length >= 16) f.addr2 = MAC(d, 10);
  if (d.length >= 22) f.addr3 = MAC(d, 16);
  // Sequence Control 固定位于 offset 22..23（四地址帧的 A4 也在其后），序号 = 高 12 位。
  // 伪 AP 常用极低/跳变的序列号，BSS 扫描判定需要它，与数据流无关，因此在这里统一取。
  if (d.length >= 24) f.seq = ((d[22] | (d[23] << 8)) >> 4) & 0x0fff;
  let hdr = 24;
  if (type === 1) {
    // 控制帧不参与 DS 方向判定：ACK 的 RA 可能是 AP 也可能是 STA，
    // 硬套数据帧地址图会造出「以 STA MAC 为 BSSID」的伪 AP。PS-Poll/BlockAck 在下方单独补地址对。
    f.dir = 'unknown';
  } else if (toDS && !fromDS) {
    // 上行：addr1=BSSID addr2=SA(STA) addr3=DA(目的地址)
    // DA 为广播/组播时（如 ARP 广播、mDNS）它不是 BSSID，AP 归属应取 addr1。
    f.dir = 'ul';
    f.staMac = f.addr2;
    f.apMac = f.addr1;
    if (isGroupMac(f.addr3)) f.groupAddr = f.addr3;
  }
  else if (!toDS && fromDS) {
    // 下行：addr1=RA(接收方) addr2=TA(AP) addr3=SA(源)
    // RA 为广播/组播时（如 mDNS 224.0.0.251、ARP 广播）它不是 STA，
    // 归属 STA 应取 addr3（源地址，即真正发起的对端）；addr3 也是组播时则无 STA 归属。
    f.dir = 'dl';
    f.apMac = f.addr2;
    const ra = f.addr1;
    if (isGroupMac(ra)) {
      f.staMac = isGroupMac(f.addr3) ? undefined : f.addr3;
      f.groupAddr = ra;
    } else {
      f.staMac = ra;
    }
  }
  else if (toDS && fromDS) { f.dir = 'ds'; f.addr4 = MAC(d, 24); hdr = 30; f.staMac = f.addr4; f.apMac = f.addr3; }
  else { f.dir = 'unknown'; f.staMac = f.addr2; f.apMac = f.addr1; }
  // 管理帧的地址图与数据帧不同：Beacon/Probe Response 的 addr1 是 DA（常为广播），
  // 发送方 AP 在 addr2、BSSID 在 addr3。若沿用 unknown 分支，广播地址会变成「AP」，
  // 真实抓包里就会出现 FF:FF:FF:FF:FF:FF 为 BSSID 的伪 AP 与伪流。
  if (type === 0 && subtype === 8) {
    f.apMac = isGroupMac(f.addr3) ? (isGroupMac(f.addr2) ? undefined : f.addr2) : f.addr3;
    f.staMac = undefined;
    f.dir = 'unknown';
  }
  if (type === 0 && subtype === 5) {
    // Probe Response：addr1=DA(STA) addr2=TA(AP) addr3=BSSID
    f.apMac = isGroupMac(f.addr3) ? (isGroupMac(f.addr2) ? undefined : f.addr2) : f.addr3;
    f.staMac = isGroupMac(f.addr1) ? undefined : f.addr1;
    f.dir = 'unknown';
  }
  // 兜底：任何情况下组播/广播地址都不能充当 STA 或 BSSID（ARP 广播、mDNS、IBSS 广播数据帧）
  if (f.staMac && isGroupMac(f.staMac)) f.staMac = undefined;
  if (f.apMac && isGroupMac(f.apMac)) f.apMac = undefined;
  // 自配对无意义：AP 自己发出的组播（如 STP BPDU 01:80:C2:00:00:00、SA=BSSID）
  // 走下行分支时 addr3(SA) 就是 BSSID，会凭空生成「AP → 自己」的流与伪 STA。
  if (f.staMac && f.apMac && f.staMac === f.apMac) f.staMac = undefined;
  if (type === 2 && subtype >= 8 && hdr !== 30) hdr = 26; // QoS：+2B seqctl（4地址帧保持 30）
  if (type === 2 && subtype >= 8) {
    // QoS Control 位于 802.11 头最后 2 字节：四地址帧在 24..25，其余在 22..23
    const qo = hdr - 2;
    if (d.length >= hdr) {
      const qc = d[qo] | (d[qo + 1] << 8);
      f.qosTid = qc & 0x0f;
      f.qosEosp = !!(qc & 0x0010);
      f.qosAckPolicy = (qc >> 5) & 0x3;
      f.qosAmsdu = !!(qc & 0x0080);
      f.qosTxopLimit = (qc >> 8) & 0xff;
    }
  }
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
  if (type === 0 && subtype === 4) {
    f.probeReq = true;
    f.serviceHint = '802.11 Probe Request';
    // Probe Request：addr1=DA(常为广播 FF:FF:FF:FF:FF:FF) addr2=SA(STA) addr3=BSSID(常为广播)
    // 旧代码把 addr3 当 BSSID，广播地址会凭空造出一个 FF:FF:FF:FF:FF:FF 的伪 BSS。
    if (isGroupMac(f.addr3)) f.apMac = undefined;
  }
  if (type === 0 && subtype === 5) {
    f.serviceHint = '802.11 Probe Response';
    // Probe Response 与 Beacon 的 IE 布局完全一致（SSID/DS/RSN）。此前只解 RSN，
    // 只在探测响应里出现的 BSS 在流列表里恒显示「ssid 缺失」。
    if (d.length > hdr + 12) { parseMgmtFixed(f, d, hdr); parseMgmtIes(f, d.subarray(hdr + 12)); }
  }
  if (type === 0 && subtype === 13) { f.serviceHint = '802.11 Action'; }
  // PS-Poll 是控制帧（type=1/subtype=10，FC=0xA4），不是管理帧 subtype 6：
  // 按 type0/subtype6 识别时真实抓包永远不命中，而规范里已废弃的管理 subtype 6
  // 反而会被错标成 PS-Poll，省电轮询相关结论全部建立在错误帧上。
  if (type === 1 && subtype === 10) {
    f.serviceHint = '802.11 PS-Poll';
    // PS-Poll 只有一个地址对：A1=AP(BSSID)、A2=STA，无 addr3
    if (!isGroupMac(f.addr1)) f.apMac = f.addr1;
    if (!isGroupMac(f.addr2)) f.staMac = f.addr2;
    f.dir = 'ul';
  }
  if (type === 1 && subtype === 9) {
    // BlockAck：addr1=RA(接收方) addr2=TA(发送方)，无 addr3。
    // 旧代码走 dir unknown 分支把 apMac=addr1、staMac=addr2，方向反了：
    // 当 AP 发 BlockAck 给 STA 时，addr1 是 STA 却被当成 AP，凭空多出以 STA MAC 为 BSSID 的伪 AP。
    f.serviceHint = '802.11 BlockAck';
    f.staMac = f.addr1;
    f.apMac = f.addr2;
    f.dir = 'dl';
  }
  if (type === 0 && subtype === 14) { f.actionCategory = d[hdr]; f.serviceHint = `802.11 Action · cat ${d[hdr]}`; }
  // subtype 10 是 Disassociation（与 12/13 的 Deauth 连坐），旧白名单漏了它：
  // 大量正常断连帧被打成 unknown-mgmt，管理帧分类统计失真。
  if (type === 0 && subtype === 10) {
    f.status.push('deauth');
    if (d.length >= hdr + 2) f.statusReason = d[hdr] | (d[hdr + 1] << 8);
    f.serviceHint = '802.11 Disassociation';
  }
  // 802.11w 管理帧保护（BIP）：Protected bit（FC bit14）置位说明该管理帧受 PMF 保护，
  // 帧体是加密载荷 + 8B MIC，subtype 本身仍在规范定义内。
  // 旧逻辑只看 subtype 白名单，保护帧体解析不出东西就退化成 unknown-mgmt，
  // 把正常的 PMF 保护帧错报成「规范外 subtype」，掩盖真正的畸形帧。
  if (type === 0 && (fc & 0x4000)) f.pmfProtected = true;
  if (type === 0 && !f.pmfProtected && ![0, 1, 2, 3, 4, 5, 8, 10, 11, 12, 13, 14].includes(subtype)) f.status.push('unknown-mgmt');
  if (type === 0 && subtype === 8) {
    // Beacon：提取 SSID + DS Parameter Set(channel)，与 Probe Response 共用一套 IE 解析。
    // 旧实现在拿到非空 SSID 后直接 break，导致 SSID 之后的 DS 信道与 RSN 永远读不到。
    if (d.length > hdr + 12) { parseMgmtFixed(f, d, hdr); parseMgmtIes(f, d.subarray(hdr + 12)); }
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
      // RTP：音频/视频实时流的载体，识别出来才能算丢包与抖动
      const rtp = parseRtp(payload);
      if (rtp) {
        f.rtpSsrc = rtp.ssrc;
        f.rtpSeq = rtp.seq;
        f.rtpTimestamp = rtp.timestamp;
        f.rtpPayloadType = rtp.payloadType;
        f.rtpMarker = rtp.marker;
        f.serviceHint = `UDP · RTP ${rtpPayloadName(rtp.payloadType)}`;
      } else {
        f.serviceHint = `UDP · ${portName(f.srcPort, f.dstPort)}`;
      }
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
  if (import.meta.env.DEV) {
    const ctl = frames.filter((f) => f.fcType === 1).length;
    const withSig = frames.filter((f) => f.signalDbmHint !== undefined).length;
    console.log(`[pcap-parser] 解析完成 frames=${frames.length} 控制帧=${ctl} 有效RSSI帧=${withSig} linktype=${linktype}`);
  }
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
  // SSID 只出现在 Beacon/Probe Response 上，而这些管理帧不属于任何 STA 流，
  // 不按 BSSID 建索引回填的话，真实抓包里每条流都会显示「ssid 缺失」。
  const bssidSsid = new Map<string, string>();
  for (const f of frames) {
    if (f.ssid && f.apMac && !bssidSsid.has(f.apMac)) bssidSsid.set(f.apMac, f.ssid);
  }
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
      id: key, staMac, apMac, ssid: ssid ?? bssidSsid.get(apMac), frames: idxs,
      upFrames: up, downFrames: down, bytesUp: bUp, bytesDown: bDown,
      firstTs: first.tsMs, lastTs: last.tsMs, durationMs: dur,
      retransmits: retrans, anomalyCount: anom, healthScore: health,
      dominantService: dominant,
      signalAvgDbm: sigN ? Math.round(sigSum / sigN) : undefined,
    });
  }
  flows.sort((a, b) => b.frames.length - a.frames.length);
  const det = safe(() => detectAnomalies(frames, flows, byIdx, buf), { points: [], total: 0, sampled: false });
  if (skipped) warnings.push(`已跳过 ${skipped} 个处理异常的统计单元（详见解析诊断）`);
  return {
    fileName, fileSize, linktype,
    captureStart: frames[0]?.tsMs ?? 0,
    captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies: det.points, anomalyTotal: det.total, anomalySampled: det.sampled, warnings,
    skippedFrames: skipped,
    parseErrors: [...errAgg.entries()].map(([message, count]) => ({ message, count })).sort((a, b) => b.count - a.count).slice(0, 10),
  };
}

