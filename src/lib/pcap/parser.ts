/**
 * pcap / pcapng 解析器：链路层（Radiotap / 以太网）→ 802.11 → LLC/SNAP → IPv4 → TCP/UDP。
 * 全部在浏览器本地完成，原始数据不出本机。
 */
import type { EapolInfo, FrameType, IpInfo, ParseResult, TcpInfo, UdpInfo, WifiFrame } from "../types";

const LINKTYPE_ETHERNET = 1;
const LINKTYPE_IEEE802_11 = 105;
const LINKTYPE_RADIOTAP = 127;
const LINKTYPE_IEEE802_11_AVS = 163;

const LINK_NAMES: Record<number, string> = {
  1: "Ethernet",
  105: "IEEE 802.11",
  127: "IEEE 802.11 + Radiotap",
  163: "IEEE 802.11 AVS",
};

const MGMT_SUBTYPES: Record<number, string> = {
  0: "Association Request",
  1: "Association Response",
  2: "Reassociation Request",
  3: "Reassociation Response",
  4: "Probe Request",
  5: "Probe Response",
  8: "Beacon",
  9: "ATIM",
  10: "Disassociation",
  11: "Authentication",
  12: "Deauthentication",
  13: "Action",
};

const CTRL_SUBTYPES: Record<number, string> = {
  4: "Probe Request",
  5: "Probe Response",
  8: "Block Ack Request",
  9: "Block Ack",
  10: "PS-Poll",
  11: "RTS",
  12: "CTS",
  13: "ACK",
  14: "CF-End",
  15: "CF-End + CF-Ack",
};

const DATA_SUBTYPES: Record<number, string> = {
  0: "Data",
  1: "Data + CF-Ack",
  2: "Data + CF-Poll",
  3: "Data + CF-Ack + CF-Poll",
  4: "Null",
  5: "CF-Ack",
  6: "CF-Poll",
  7: "CF-Ack + CF-Poll",
  8: "QoS Data",
  9: "QoS Data + CF-Ack",
  10: "QoS Data + CF-Poll",
  11: "QoS Data + CF-Ack + CF-Poll",
  12: "QoS Null",
  14: "QoS CF-Poll",
  15: "QoS CF-Ack + CF-Poll",
};

const EAPOL_ETHERTYPE = 0x888e;

function macAt(bytes: Uint8Array, offset: number): string {
  if (offset + 6 > bytes.length) return "00:00:00:00:00:00";
  return Array.from(bytes.subarray(offset, offset + 6))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(":");
}

function u16(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function u32(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
}

function u32le(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function u16le(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

/* ------------------------------- Radiotap -------------------------------- */

interface RadiotapInfo {
  headerLen: number;
  rssi: number | null;
  channel: number | null;
}

function parseRadiotap(bytes: Uint8Array): RadiotapInfo {
  if (bytes.length < 8) return { headerLen: 0, rssi: null, channel: null };
  const headerLen = u16le(bytes, 2);
  const present = u32le(bytes, 4);
  let offset = 8;
  let rssi: number | null = null;
  let channel: number | null = null;
  if (present & 0x1) {
    if (offset < headerLen) rssi = (bytes[offset] << 24) >> 24;
    offset += 1;
  }
  if (present & 0x2) offset += 1;
  if (present & 0x4) offset += 1;
  if (present & 0x8) {
    offset = (offset + 1) & ~1;
    if (offset + 4 <= headerLen) {
      const freq = u16le(bytes, offset);
      channel = freqToChannel(freq);
    }
    offset += 4;
  }
  return { headerLen: Math.min(headerLen, bytes.length), rssi, channel };
}

function freqToChannel(freq: number): number | null {
  if (freq >= 2412 && freq <= 2484) return freq === 2484 ? 14 : Math.round((freq - 2407) / 5);
  if (freq >= 5000 && freq <= 5900) return Math.round((freq - 5000) / 5);
  if (freq >= 5955 && freq <= 7115) return Math.round((freq - 5950) / 5);
  return null;
}

/* -------------------------------- 802.11 --------------------------------- */

function parseEapol(payload: Uint8Array): EapolInfo | null {
  if (payload.length < 99) return null;
  if (payload[1] !== 3) return null;
  const keyInfo = u16(payload, 5);
  const replay = u32(payload, 9);
  const nonceHex = Array.from(payload.subarray(17, 49))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const ack = (keyInfo & 0x0080) !== 0;
  const mic = (keyInfo & 0x0100) !== 0;
  const secure = (keyInfo & 0x0200) !== 0;
  let msg: 1 | 2 | 3 | 4 = 4;
  if (ack && !mic) msg = 1;
  else if (!ack && mic && !secure) msg = 2;
  else if (ack && mic) msg = 3;
  return { msg, keyInfo, replay, nonceHex };
}

function parseIpv4(bytes: Uint8Array): { ip: IpInfo; tcp: TcpInfo | null; udp: UdpInfo | null } | null {
  if (bytes.length < 20) return null;
  const version = bytes[0] >> 4;
  if (version !== 4) return null;
  const ihl = (bytes[0] & 0x0f) * 4;
  if (ihl < 20 || bytes.length < ihl) return null;
  const proto = bytes[9];
  const flagsFrag = u16(bytes, 6);
  const ip: IpInfo = {
    src: `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`,
    dst: `${bytes[16]}.${bytes[17]}.${bytes[18]}.${bytes[19]}`,
    proto,
    protoName: proto === 6 ? "TCP" : proto === 17 ? "UDP" : proto === 1 ? "ICMP" : "OTHER",
    ttl: bytes[8],
    id: u16(bytes, 4),
    totalLen: u16(bytes, 2),
    fragOffset: (flagsFrag & 0x1fff) * 8,
    moreFrag: (flagsFrag & 0x2000) !== 0,
  };
  const l4 = bytes.subarray(ihl);
  let tcp: TcpInfo | null = null;
  let udp: UdpInfo | null = null;
  if (proto === 6 && l4.length >= 20) {
    const dataOffset = (l4[12] >> 4) * 4;
    const flagsByte = l4[13];
    tcp = {
      srcPort: u16(l4, 0),
      dstPort: u16(l4, 2),
      seq: u32(l4, 4),
      ack: u32(l4, 8),
      flags: flagsByte.toString(16).padStart(2, "0"),
      syn: (flagsByte & 0x02) !== 0,
      ackFlag: (flagsByte & 0x10) !== 0,
      fin: (flagsByte & 0x01) !== 0,
      rst: (flagsByte & 0x04) !== 0,
      psh: (flagsByte & 0x08) !== 0,
      win: u16(l4, 14),
      payloadLen: Math.max(0, l4.length - dataOffset),
    };
  } else if (proto === 17 && l4.length >= 8) {
    udp = { srcPort: u16(l4, 0), dstPort: u16(l4, 2), len: u16(l4, 4) };
  }
  return { ip, tcp, udp };
}

function estimateDurationUs(wireLen: number, rssi: number | null): number {
  const rateMbps = rssi !== null && rssi < -75 ? 24 : rssi !== null && rssi < -65 ? 65 : 144;
  return Math.round((wireLen * 8) / rateMbps + 40);
}

interface FrameContext {
  index: number;
  ts: number;
  caplen: number;
  wireLen: number;
  bytes: Uint8Array;
}

function parseWifiFrame(ctx: FrameContext, linkType: number): WifiFrame | null {
  let offset = 0;
  let rssi: number | null = null;
  let channel: number | null = null;
  if (linkType === LINKTYPE_RADIOTAP) {
    const rt = parseRadiotap(ctx.bytes);
    offset = rt.headerLen;
    rssi = rt.rssi;
    channel = rt.channel;
  }
  const body = ctx.bytes.subarray(offset);
  if (body.length < 10) return null;

  const fc0 = body[0];
  const fc1 = body[1];
  const typeBits = (fc0 >> 2) & 0x3;
  const subtype = (fc0 >> 4) & 0xf;
  const toDS = (fc1 & 0x01) !== 0;
  const fromDS = (fc1 & 0x02) !== 0;
  const retry = (fc1 & 0x08) !== 0;
  const protectedFrame = (fc1 & 0x40) !== 0;
  const frameType: FrameType = typeBits === 0 ? "mgmt" : typeBits === 1 ? "ctrl" : typeBits === 2 ? "data" : "ext";
  const subtypeLabel =
    frameType === "mgmt"
      ? MGMT_SUBTYPES[subtype] ?? `Mgmt ${subtype}`
      : frameType === "ctrl"
        ? CTRL_SUBTYPES[subtype] ?? `Ctrl ${subtype}`
        : frameType === "data"
          ? DATA_SUBTYPES[subtype] ?? `Data ${subtype}`
          : `Ext ${subtype}`;

  let headerLen = 24;
  let src = "00:00:00:00:00:00";
  let dst = "00:00:00:00:00:00";
  let bssid = "00:00:00:00:00:00";
  let qos = false;
  let fragment = 0;
  let seq = 0;

  if (frameType === "ctrl") {
    headerLen = 10;
    if (subtype === 13 || subtype === 12) {
      dst = macAt(body, 4);
      src = dst;
    } else {
      dst = macAt(body, 4);
      src = macAt(body, 10);
    }
    bssid = dst;
  } else {
    dst = macAt(body, 4);
    src = macAt(body, 10);
    bssid = macAt(body, 16);
    const seqCtl = u16(body, 22);
    fragment = seqCtl & 0xf;
    seq = seqCtl >> 4;
    if (frameType === "data" && (subtype & 0x8) !== 0) {
      qos = true;
      headerLen = 26;
    }
    if (frameType === "data" && toDS && fromDS) headerLen += 6;
    if (frameType === "data" && (fc1 & 0x80) !== 0) headerLen += 4;
  }

  let ip: IpInfo | null = null;
  let tcp: TcpInfo | null = null;
  let udp: UdpInfo | null = null;
  let eapol: EapolInfo | null = null;
  let plaintext: Uint8Array | null = null;
  let note: string | null = null;

  if (frameType === "data" && !protectedFrame && body.length > headerLen + 8) {
    const payload = body.subarray(headerLen);
    const etherType = u16(payload, 6);
    if (etherType === EAPOL_ETHERTYPE) {
      eapol = parseEapol(payload.subarray(8));
      note = eapol ? `EAPOL 四次握手 msg${eapol.msg}` : "EAPOL 帧";
    } else if (etherType === 0x0800) {
      const parsed = parseIpv4(payload.subarray(8));
      if (parsed) {
        ip = parsed.ip;
        tcp = parsed.tcp;
        udp = parsed.udp;
        plaintext = payload.subarray(8);
      }
    }
  } else if (frameType === "data" && protectedFrame) {
    note = "加密数据帧（需安装密钥解密）";
  }

  return {
    index: ctx.index,
    ts: ctx.ts,
    caplen: ctx.caplen,
    wireLen: ctx.wireLen,
    truncated: ctx.wireLen > ctx.caplen,
    frameType,
    subtypeLabel,
    src,
    dst,
    bssid,
    toDS,
    fromDS,
    retry,
    protectedFrame,
    qos,
    fragment,
    seq,
    rssi,
    channel,
    durationUs: estimateDurationUs(ctx.wireLen, rssi),
    bytes: ctx.bytes,
    ip,
    tcp,
    udp,
    eapol,
    plaintext,
    decrypted: false,
    note,
  };
}

/* ------------------------------ 容器格式解析 ------------------------------ */

interface RawPacket {
  ts: number;
  caplen: number;
  wireLen: number;
  data: Uint8Array;
}

function parsePcap(buffer: ArrayBuffer): { linkType: number; packets: RawPacket[]; warnings: string[] } {
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  const magic = view.getUint32(0, false);
  let littleEndian = true;
  let nano = false;
  if (magic === 0xa1b2c3d4) littleEndian = false;
  else if (magic === 0xd4c3b2a1) littleEndian = true;
  else if (magic === 0xa1b23c4d) {
    littleEndian = false;
    nano = true;
  } else if (magic === 0x4d3cb2a1) {
    littleEndian = true;
    nano = true;
  } else {
    throw new Error("不是有效的 pcap/pcapng 文件（魔数不匹配）");
  }
  const linkType = view.getUint32(20, littleEndian);
  const packets: RawPacket[] = [];
  const warnings: string[] = [];
  let offset = 24;
  while (offset + 16 <= buffer.byteLength) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsFrac = view.getUint32(offset + 4, littleEndian);
    const caplen = view.getUint32(offset + 8, littleEndian);
    const wireLen = view.getUint32(offset + 12, littleEndian);
    offset += 16;
    if (caplen > buffer.byteLength - offset) {
      warnings.push("文件尾部存在不完整帧，已忽略");
      break;
    }
    packets.push({
      ts: tsSec + tsFrac / (nano ? 1e9 : 1e6),
      caplen,
      wireLen,
      data: bytes.subarray(offset, offset + caplen),
    });
    offset += caplen;
  }
  return { linkType, packets, warnings };
}

function parsePcapng(buffer: ArrayBuffer): { linkType: number; packets: RawPacket[]; warnings: string[] } {
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  const packets: RawPacket[] = [];
  const warnings: string[] = [];
  let linkType = LINKTYPE_RADIOTAP;
  let offset = 0;
  let tsResolution = 1e6;
  let tsOffset = 0;
  let sawSection = false;

  while (offset + 12 <= buffer.byteLength) {
    const blockType = view.getUint32(offset, true);
    const blockLen = view.getUint32(offset + 4, true);
    if (blockLen < 12 || offset + blockLen > buffer.byteLength) {
      warnings.push("按块解析，统计信息以可解析帧为准");
      break;
    }
    if (blockType === 0x0a0d0d0a) {
      sawSection = true;
      const bom = view.getUint32(offset + 8, true);
      if (bom !== 0x1a2b3c4d) warnings.push("pcapng 字节序异常，已按小端解析");
    } else if (blockType === 0x00000001) {
      linkType = view.getUint16(offset + 8, true);
      if (blockLen >= 28) {
        const ifTsResol = bytes[offset + 24];
        tsResolution = (ifTsResol & 0x80) !== 0 ? 2 ** (ifTsResol & 0x7f) : 10 ** ifTsResol;
      }
    } else if (blockType === 0x00000006) {
      const ifId = view.getUint32(offset + 8, true);
      const tsHigh = view.getUint32(offset + 12, true);
      const tsLow = view.getUint32(offset + 16, true);
      const caplen = view.getUint32(offset + 20, true);
      const wireLen = view.getUint32(offset + 24, true);
      const dataStart = offset + 28;
      if (ifId === 0 && dataStart + caplen <= offset + blockLen) {
        const rawTs = tsHigh * 4294967296 + tsLow;
        if (tsOffset === 0) tsOffset = rawTs;
        packets.push({
          ts: (rawTs - tsOffset) / tsResolution,
          caplen,
          wireLen,
          data: bytes.subarray(dataStart, dataStart + caplen),
        });
      }
    }
    offset += blockLen;
  }
  if (!sawSection) throw new Error("不是有效的 pcapng 文件（缺少 Section Header）");
  return { linkType, packets, warnings };
}

function ethernetToWifi(data: Uint8Array): Uint8Array | null {
  if (data.length < 14) return null;
  const etherType = u16(data, 12);
  if (etherType !== 0x0800 && etherType !== EAPOL_ETHERTYPE) return null;
  const header = new Uint8Array(24);
  header[0] = 0x08;
  header[1] = 0x01;
  data.subarray(6, 12).forEach((b, i) => (header[4 + i] = b));
  data.subarray(0, 6).forEach((b, i) => (header[10 + i] = b));
  data.subarray(0, 6).forEach((b, i) => (header[16 + i] = b));
  const llc = new Uint8Array([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, (etherType >> 8) & 0xff, etherType & 0xff]);
  const out = new Uint8Array(header.length + llc.length + (data.length - 14));
  out.set(header, 0);
  out.set(llc, header.length);
  out.set(data.subarray(14), header.length + llc.length);
  return out;
}

export async function parseCapture(buffer: ArrayBuffer, fileName: string): Promise<ParseResult> {
  const started = performance.now();
  if (buffer.byteLength < 24) throw new Error("文件过小，不是有效的抓包文件");
  const magic = new DataView(buffer).getUint32(0, false);
  const isNg = magic === 0x0a0d0d0a;
  const parsed = isNg ? parsePcapng(buffer) : parsePcap(buffer);
  const warnings = [...parsed.warnings];
  const frames: WifiFrame[] = [];
  let index = 0;

  for (const packet of parsed.packets) {
    index += 1;
    let data = packet.data;
    if (parsed.linkType === LINKTYPE_ETHERNET) {
      const converted = ethernetToWifi(data);
      if (!converted) continue;
      data = converted;
    } else if (parsed.linkType !== LINKTYPE_RADIOTAP && parsed.linkType !== LINKTYPE_IEEE802_11 && parsed.linkType !== LINKTYPE_IEEE802_11_AVS) {
      warnings.push(`不支持的链路层类型 ${parsed.linkType}，仅解析 802.11 抓包`);
      break;
    }
    const frame = parseWifiFrame(
      { index, ts: packet.ts, caplen: packet.caplen, wireLen: packet.wireLen, bytes: data },
      parsed.linkType === LINKTYPE_IEEE802_11 || parsed.linkType === LINKTYPE_IEEE802_11_AVS ? LINKTYPE_IEEE802_11 : parsed.linkType,
    );
    if (frame) frames.push(frame);
  }

  const first = frames[0]?.ts ?? 0;
  const last = frames[frames.length - 1]?.ts ?? 0;
  return {
    fileName,
    fileSize: buffer.byteLength,
    format: isNg ? "pcapng" : "pcap",
    linkType: parsed.linkType,
    linkTypeName: LINK_NAMES[parsed.linkType] ?? `LinkType ${parsed.linkType}`,
    frames,
    warnings: [...new Set(warnings)],
    parseMs: Math.round(performance.now() - started),
    durationSec: Math.max(0, last - first),
  };
}
