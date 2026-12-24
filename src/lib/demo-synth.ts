// ============ demo 场景共享合成内核（供各场景组 chunk 复用）============
// 注意：本文件是纯内核，不得 import demo-library（demo-library 动态 import 场景组，场景组 import 本文件）

/** 帧构造器输入：fc!=undefined 为管理帧；否则为 LLC/SNAP+IPv4+TCP/UDP 数据帧 */
export interface DemoFrameInput {
  fc?: number;
  dir?: 'ul' | 'dl';
  sta: string;
  ap: string;
  retry?: boolean;
  order?: boolean;
  tcpFlags?: number;
  seq?: number;
  ack?: number;
  window?: number;
  srcIP?: string;
  dstIP?: string;
  sport?: number;
  dport?: number;
  udp?: boolean;
  payload?: Uint8Array | number;
  mgmtBody?: number[];
  /** IPv4 flags+fragOffset 原始 16bit（0x2000=MF 首片）→ 触发 frag 标注 */
  ipFrag?: number;
  /** SNAP EtherType 覆盖（如 0x0806 ARP，跳过 IP 层直接透传 payload） */
  ethertype?: number;
  /** DNS 查询快捷构造 */
  dnsName?: string;
  dnsTxid?: number;
  /** ICMP 报文快捷构造（proto=1 + payload） */
  icmpPayload?: Uint8Array;
  /** EAPOL 帧 Protected 位（真实空口握手均加密） */
  protected?: boolean;
  /** QoS Control 的 TID（0-7）：音频流用 6=AC_VO，视频 5=AC_VI；设置后强制走 QoS 数据帧 */
  qosTid?: number;
  /** rawFrame 视为 L4 载荷并用 IPv4/UDP 封装（RADIUS 等应用层报文） */
  wrapUdp?: boolean;
  /** 原始帧字节直通（跳过所有构造，用于 CCMP 密文帧等手工合成） */
  rawFrame?: Uint8Array;
  /** EAPOL-Key 描述符快捷构造：按四次握手 msg 编号生成标准 107B 描述符 */
  eapolMsg?: 1 | 2 | 3 | 4;
  /** 收到「整个 EAPOL 帧」（EAPOL 头起），返回 16B MIC；版本不支持时返回 null */
  eapolMicFn?: (eapolFrame: Uint8Array) => Uint8Array | null;
  eapolAnonce?: string; // hex，msg1/msg3 携带
  eapolSnonce?: string; // hex，msg2 携带
  eapolMic?: string;    // hex 32B，msg2/msg3/msg4 携带
  eapolKed?: number;    // key data 长度（msg3 的 GTK IE）
}

const macBytes = (mac: string) => mac.split(':').map((h) => parseInt(h, 16));
const enc = new TextEncoder();

export function buildFrame(o: DemoFrameInput): Uint8Array {
  if (o.rawFrame) return o.rawFrame;
  if (o.eapolMsg) return eapolFrame({ udp: false, ...o });
  if (o.fc !== undefined) {
    const d = new Uint8Array(24 + (o.mgmtBody?.length ?? 0));
    d[0] = o.fc & 0xff; d[1] = (o.fc >> 8) & 0xff; // 完整 16 位 frame control（subtype≥8 需高位）
    d[2] = 0x3c; d[3] = 0x00;
    const a1 = o.ap === 'ff:ff:ff:ff:ff:ff' && o.dir === 'ul' ? o.ap : o.dir === 'dl' ? o.sta : o.ap;
    const a2 = o.dir === 'dl' ? o.ap : o.sta;
    macBytes(a1).forEach((b, i) => (d[4 + i] = b));
    macBytes(a2).forEach((b, i) => (d[10 + i] = b));
    macBytes(o.ap === 'ff:ff:ff:ff:ff:ff' ? o.sta : o.ap).forEach((b, i) => (d[16 + i] = b));
    o.mgmtBody?.forEach((b, i) => (d[24 + i] = b));
    return d;
  }
  let pl = o.payload !== undefined ? (typeof o.payload === 'number' ? new Uint8Array(Math.max(0, o.payload)) : o.payload) : new Uint8Array(40);
  if (o.icmpPayload) {
    // icmpPayload 是完整 ICMP 报文，必须作为 L3 body；payload 缺省/过短/为数字占位时以其回填
    pl = o.icmpPayload;
  }
  // DNS 快捷构造：payload 由 dnsName/dnsTxid 生成，UDP 承载
  let dnsQ: number[] | null = null;
  if (o.dnsName) {
    const tx = o.dnsTxid ?? 0x1a2b;
    dnsQ = [tx >> 8, tx & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for (const l of o.dnsName.split('.')) dnsQ.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
    dnsQ.push(0, 0, 1, 0, 1);
  }
  const isRawL3 = !!o.ethertype && !o.icmpPayload; // ARP 等：SNAP 后直接是 L3 载荷
  const isQos = o.order || o.protected || o.qosTid !== undefined; // A-MSDU/加密/带 TID 的帧均为 QoS 数据帧（subtype 8，头 24B + 2B seqctl）
  // Frame Control 低字节：bits0-1 版本、bits2-3 类型(2=Data)、bits4-7 子类型(8=QoS Data)；高字节：bit0 toDS、bit1 fromDS、bit3 retry、bit7 order
  const fc0 = isQos ? 0x88 : 0x08;
  const fc1 = (o.dir === 'ul' ? 0x01 : 0x02) | (o.retry ? 0x08 : 0) | (o.order ? 0x80 : 0);
  const qosOff = isQos ? 2 : 0; // QoS 数据帧在地址区后多 2B seqctl，LLC/SNAP 整体后移
  const snapO = 24 + qosOff;
  if (o.rawFrame && o.wrapUdp) {
    // 原始 L4 载荷 + IPv4/UDP 封装（RADIUS 等应用层报文需要完整 L2/L3/L4 头）
    const total = 20 + 8 + pl.length;
    const d = new Uint8Array(24 + qosOff + 8 + 20 + 8 + pl.length);
    d[0] = fc0; d[1] = fc1;
    d[2] = 0x3c; d[3] = 0x01;
    const a1u = o.dir === 'ul' ? o.ap : o.sta, a2u = o.dir === 'ul' ? o.sta : o.ap;
    macBytes(a1u).forEach((b, i) => (d[4 + i] = b));
    macBytes(a2u).forEach((b, i) => (d[10 + i] = b));
    macBytes(o.ap).forEach((b, i) => (d[16 + i] = b));
    if (qosOff) { d[24] = 0; d[25] = 0; }
    const snapO = 24 + qosOff;
    d[snapO] = 0xaa; d[snapO + 1] = 0xaa; d[snapO + 2] = 0x03; d[snapO + 5] = 0x00; d[snapO + 6] = 0x08; d[snapO + 7] = 0x00;
    const ipu = snapO + 8;
    d[ipu] = 0x45; d[ipu + 2] = total >> 8; d[ipu + 3] = total & 0xff;
    d[ipu + 6] = 0x40; d[ipu + 8] = 64; d[ipu + 9] = 17;
    (o.srcIP ?? '192.168.1.50').split('.').forEach((s, i) => (d[ipu + 12 + i] = +s));
    (o.dstIP ?? '10.0.0.5').split('.').forEach((s, i) => (d[ipu + 16 + i] = +s));
    const l4u = ipu + 20;
    const spu = o.sport ?? 51234, dpu = o.dport ?? 443;
    d[l4u] = spu >> 8; d[l4u + 1] = spu & 0xff; d[l4u + 2] = dpu >> 8; d[l4u + 3] = dpu & 0xff;
    const ulu = 8 + pl.length;
    d[l4u + 4] = ulu >> 8; d[l4u + 5] = ulu & 0xff;
    d.set(pl, l4u + 8);
    return d;
  }
  if (o.rawFrame) {
    // 完整帧直通（含 802.11 头，如手工 CCMP 密文帧）
    return o.rawFrame;
  }
  const ipBody = o.icmpPayload ? pl : dnsQ ? new Uint8Array(dnsQ) : pl;
  const l4len = o.icmpPayload || isRawL3 ? 0 : (o.udp || o.dnsName ? 8 : 20);
  const total = 20 + l4len + ipBody.length;
  const d = new Uint8Array(24 + qosOff + 8 + (isRawL3 ? pl.length : 20 + l4len + ipBody.length));
  d[0] = fc0; d[1] = fc1;
  d[2] = 0x3c; d[3] = 0x01;
  // QoS Control：低 4 位 TID，bit5-6 Ack Policy（0=Normal Ack），bit7 A-MSDU，高 8 位 TXOP
  if (qosOff) { d[24] = (o.qosTid ?? 0) & 0x0f; d[25] = 0; }
  const a1 = o.dir === 'ul' ? o.ap : o.sta, a2 = o.dir === 'ul' ? o.sta : o.ap;
  macBytes(a1).forEach((b, i) => (d[4 + i] = b));
  macBytes(a2).forEach((b, i) => (d[10 + i] = b));
  macBytes(o.ap).forEach((b, i) => (d[16 + i] = b));
  d[snapO] = 0xaa; d[snapO + 1] = 0xaa; d[snapO + 2] = 0x03; d[snapO + 5] = 0x00;
  const et = o.ethertype ?? 0x0800;
  d[snapO + 6] = et >> 8; d[snapO + 7] = et & 0xff;
  if (isRawL3) {
    d.set(pl, snapO + 8);
    return d;
  }
  const ip = snapO + 8;
  d[ip] = 0x45; d[ip + 2] = total >> 8; d[ip + 3] = total & 0xff;
  d[ip + 6] = (o.ipFrag ?? 0x4000) >> 8; d[ip + 7] = (o.ipFrag ?? 0x4000) & 0xff;
  d[ip + 8] = 64;
  d[ip + 9] = o.icmpPayload ? 1 : (o.udp || o.dnsName) ? 17 : 6;
  (o.srcIP ?? '192.168.1.50').split('.').forEach((s, i) => (d[ip + 12 + i] = +s));
  (o.dstIP ?? '10.0.0.5').split('.').forEach((s, i) => (d[ip + 16 + i] = +s));
  if (o.icmpPayload) { d.set(ipBody, ip + 20); return d; }
  const l4o = ip + 20;
  const sp = o.sport ?? 51234, dp = o.dport ?? 443;
  d[l4o] = sp >> 8; d[l4o + 1] = sp & 0xff; d[l4o + 2] = dp >> 8; d[l4o + 3] = dp & 0xff;
  if (l4len === 8) {
    const ul = 8 + ipBody.length;
    d[l4o + 4] = ul >> 8; d[l4o + 5] = ul & 0xff;
    d.set(ipBody, l4o + 8);
    return d;
  }
  {
    const sv = o.seq ?? 1000, av = o.ack ?? 1000;
    d[l4o + 4] = sv >> 24; d[l4o + 5] = sv >> 16; d[l4o + 6] = sv >> 8; d[l4o + 7] = sv;
    d[l4o + 8] = av >> 24; d[l4o + 9] = av >> 16; d[l4o + 10] = av >> 8; d[l4o + 11] = av;
    d[l4o + 12] = 0x50; d[l4o + 13] = o.tcpFlags ?? 0x18;
    const w = o.window ?? 65535;
    d[l4o + 14] = w >> 8; d[l4o + 15] = w & 0xff;
  }
  d.set(pl, l4o + l4len);
  return d;
}

/** EAPOL-Key（RSN/WPA2）四次握手帧：802.11 QoS 数据头 + LLC/SNAP(0x888E) + EAPOL 头 + 107B Key 描述符 */
function eapolFrame(o: DemoFrameInput): Uint8Array {
  const m = o.eapolMsg!;
  const fromAp = m === 1 || m === 3;
  // Key Information 按 RSN 规范逐位构造（低 3 位=描述符版本 2/CCMP，bit3=Pairwise，
  // bit6=Install，bit7=ACK，bit8=MIC，bit9=Secure）。
  // 旧实现漏了 bit8(MIC)：msg2/msg4 因此没有 MIC 位，而提取侧按规范用 keyInfo&0x0100 判 msg2，
  // 内置场景合成出的握手永远只有 msg1、完整组恒为 0。
  const keyInfo =
    0x0002 | 0x0008
    | ((m === 2 || m === 4) ? 0x0100 : 0) // Key MIC
    | ((m === 1 || m === 3) ? 0x0080 : 0) // ACK
    | (m === 3 ? 0x0040 : 0) // Install
    | (m === 4 ? 0x0200 : 0); // Secure
  const ked = o.eapolKed ?? (m === 3 ? 96 : 0);
  // RSN Key Descriptor 规范布局（802.1X-2010，版本是 Key Information 低 3 位而非独立字节）：
  // type@0 keyInfo@1-2 keyLen@3-4 replay@5(8B) nonce@13(32B) iv@45 rsc@61 keyId@69 **MIC@77(16B)** kedLen@93 data@95
  // 旧实现多写了一个「descriptor version @1」字节，nonce/MIC/kedLen/data 全部 +1 偏移，
  // 与真实抓包不一致（内置场景因共用同一张错表而自洽，真实抓包一律对不上）。
  const bodyLen = 95 + ked;
  const snap = 8;
  const eapol = new Uint8Array(snap + 4 + bodyLen);
  let p = 0;
  eapol[p++] = 0xaa; eapol[p++] = 0xaa; eapol[p++] = 0x03; eapol[p++] = 0; eapol[p++] = 0; eapol[p++] = 0;
  eapol[p++] = 0x88; eapol[p++] = 0x8e; // EtherType PAE
  const descStart = snap + 4; // key descriptor 起点 = 12（snap+4），EAPOL 头占 snap..snap+3
  // EAPOL header 4B：PAE version(1) + packet type(1) + bodyLength(2)
  // 旧实现写成 version=3 / type=0，而 type=0 是 EAPOL-Packet（无 Key MIC），
  // 真实抓包一律是 02 03（PAE v2 + EAPOL-Key），校验侧按规范读时会被整批拒掉。
  eapol[snap] = 0x02; eapol[snap + 1] = 0x03;
  eapol[snap + 2] = bodyLen >> 8; eapol[snap + 3] = bodyLen & 0xff;
  p = descStart; // 描述符从 snap+4 起写入
  eapol[p++] = 0x02; // key descriptor type = RSN @0
  // Key Information @1..2：版本 2（CCMP）在低 3 位，与真实帧 0x0a01/0x13ca 同构
  eapol[p++] = keyInfo >> 8; eapol[p++] = keyInfo & 0xff;
  eapol[p++] = 0; eapol[p++] = 0; // key length @3..4
  eapol[p + 7] = m; p += 8; // replay counter @5..12（8B；末字节记 msg 号，便于对照握手）
  const an = hexToBytesLocal(o.eapolAnonce ?? ''); const sn = hexToBytesLocal(o.eapolSnonce ?? '');
  eapol.set((fromAp ? an : sn).subarray(0, 32), p); p += 32; // key nonce @13..44（msg1/3=ANonce，msg2/4=SNonce；msg4 全零）
  p += 16; // key IV @45..60（随构造保持全零）
  p += 8; // key RSC @61..68
  p += 8; // key ID @69..76
  if (o.eapolMicFn) {
    // 真实 MIC：回调收到「整个 EAPOL 帧」（EAPOL 头起，与校验侧 verifyEapolMic 完全同口径）。
    // MIC 区先清零再计算，最后写回同一位置。偏移必须用 p（= descStart+77）而不是 snap+77：
    // 描述符起点在 snap+4，写 snap+77 会整体前移 4 字节，帧内 MIC 与校验侧读到的位置对不上。
    eapol.fill(0, p, p + 16);
    const mic = o.eapolMicFn(eapol.subarray(snap));
    if (mic) eapol.set(mic.subarray(0, 16), p);
  } else {
    eapol.set(hexToBytesLocal(o.eapolMic ?? '').subarray(0, 16), p);
  }
  p += 16; // key MIC @77..92
  eapol[p++] = ked >> 8; eapol[p++] = ked & 0xff; // key data length @93..94
  if (ked) {
    // GTK IE：id=254 len=... 简化填充
    for (let i = 0; i < ked; i++) eapol[p++] = (i * 7) & 0xff;
  }
  const hdr = new Uint8Array(24);
  hdr[0] = 0x08; hdr[1] = (fromAp ? 0x02 : 0x01) | (o.protected ? 0x40 : 0); // 非 QoS 数据帧（subtype 0，头 24B）+ Protected(bit14→d1|=0x40)
  hdr[2] = 0x3c; hdr[3] = 0x01;
  const a1 = fromAp ? o.sta : o.ap, a2 = fromAp ? o.ap : o.sta;
  macBytes(a1).forEach((b, i) => (hdr[4 + i] = b));
  macBytes(a2).forEach((b, i) => (hdr[10 + i] = b));
  macBytes(o.ap).forEach((b, i) => (hdr[16 + i] = b));
  const out = new Uint8Array(hdr.length + eapol.length);
  out.set(hdr); out.set(eapol, hdr.length);
  return out;
}

function hexToBytesLocal(h: string): Uint8Array {
  const clean = h.replace(/[:\s]/g, '');
  const out = new Uint8Array(Math.ceil(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16) || 0;
  return out;
}

export function assemble(frames: Array<{ f: DemoFrameInput; dt: number }>): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt } of frames) {
    t += dt;
    const data = buildFrame(f);
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(t), true);
    hv.setUint32(4, Math.floor((t % 1) * 1e6), true);
    hv.setUint32(8, data.length, true);
    hv.setUint32(12, data.length, true);
    parts.push(h, data);
  }
  const buf = new Uint8Array(24 + parts.reduce((s, p) => s + p.length, 0));
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 0, true); // linktype 0
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

// ---------- 应用层报文片段 ----------
export function dnsQuery(name: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1);
  return new Uint8Array(q);
}
export function dnsResponse(name: string, ip: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 4, 64, ...ip.split('.').map(Number));
  return new Uint8Array(q);
}
export function dhcpDiscover(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 1; m[1] = 6; m[2] = 5;
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 1; m[243] = 255;
  return m;
}
export function dhcpNak(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 2; m[1] = 6; m[2] = 5;
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 6; m[243] = 255;
  return m;
}
export function httpReq(path: string, host: string): Uint8Array {
  return enc.encode(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DemoSTA/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`);
}
export function httpResp(code: number, reason: string): Uint8Array {
  return enc.encode(`HTTP/1.1 ${code} ${reason}\r\nContent-Length: 0\r\nServer: nginx\r\n\r\n`);
}
export function tlsClientHello(sni: string): Uint8Array {
  const sniB = [...sni].map((c) => c.charCodeAt(0));
  const ext = [0, 0, 0, sniB.length + 5, 0, sniB.length + 3, 0, sniB.length, ...sniB];
  const hs = [1, 0, 0, 40 + ext.length, 3, 3, ...new Array(32).fill(7), 0, 0, 0, ...ext, 0, 0];
  const rec = [22, 3, 1, (hs.length >> 8) & 0xff, hs.length & 0xff, ...hs];
  return new Uint8Array(rec);
}
export function beaconBody(ssid: string, channel: number): number[] {
  const b: number[] = [...new Array(8).fill(0), 0x64, 0, 0x00, 0x21, 0, 0];
  b.push(0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0)));
  b.push(1, 8, 0x82, 0x84, 0x8c, 0x96, 0x24, 0x30, 0x48, 0x60);
  b.push(3, 1, channel);
  return b;
}
export function assocReqBody(ssid: string): number[] {
  return [0x31, 0x00, 0x2c, 0x01, 0x00, 0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0))];
}
export function assocRespBody(status: number): number[] {
  return [0x31, 0x04, 0x2c, 0x01, status & 0xff, (status >> 8) & 0xff];
}
export function deauthBody(reason: number): number[] {
  return [reason & 0xff, (reason >> 8) & 0xff];
}

// ---------- 场景公共终端常量 ----------
export const STA1 = 'A4:83:E7:2B:1C:9F', STA2 = 'D0:C5:D3:F1:88:2A', AP = '9C:2F:71:A4:5D:0B';
export const GW = '10.0.0.5';
export type FSeq = Array<{ f: DemoFrameInput; dt: number }>;

export function normalTraffic(n: number, base: number, dt = 0.2): FSeq {
  const out: FSeq = [];
  for (let i = 0; i < n; i++) {
    const up = i % 2 === 0;
    out.push({
      dt,
      f: {
        dir: up ? 'ul' : 'dl', sta: i % 3 ? STA1 : STA2, ap: AP,
        srcIP: up ? `192.168.1.${10 + (i % 3)}` : GW, dstIP: up ? GW : `192.168.1.${10 + (i % 3)}`,
        sport: 51000 + i, dport: base + (i % 4), payload: 80 + ((i * 53) % 300),
        seq: 1000 + i * 1460, ack: 2000 + i * 512,
      },
    });
  }
  return out;
}

// ---------- 6GHz 辅助 ----------
const f6 = (ch: number) => 5950 + ch * 5;

/** 按频点/带宽写 radiotap 头：邻区场景要精确控制各 AP 的占频区间，不能只给信道号 */
function rtWrapAt(freq: number, widthMHz: number, sigDbm: number, body: Uint8Array, fcsBad = false, ampdu = false, rateOverride?: number): Uint8Array {
  const it = new Uint8Array(16);
  const iv = new DataView(it.buffer);
  iv.setUint8(0, 0);
  iv.setUint16(2, 16, true);
  // present 位序（IEEE 802.11 规范固定）：flags(bit1) + rate(bit2) + channel(bit3) + signal(bit5)
  iv.setUint32(4, (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5), true);
  // 对齐：flags(1)@8 → rate(2)@9 → channel(3, align2)@10(4 字节：freq u16+flags u16) → signal(5)@14
  // Flags：bit0 = F_AGGREGATE（该帧属于 A-MPDU 聚合），bit2 = FailFCS
  iv.setUint8(8, (ampdu ? 0x01 : 0) | (fcsBad ? 0x04 : 0));
  // 补 Rate 字段（500kbps 单位）：没有它，空口利用率精算只能走回退模型，
  // 演示场景就看不到「低速小包吃空口」的真实占比。管理帧按 6.5Mbps，数据帧按帧长给 24/65/144Mbps。
  const ftype = body.length >= 2 ? (body[0] >> 2) & 0x3 : 2;
  const rateMbps = rateOverride ?? (ftype === 0 ? 6.5 : body.length < 220 ? 24 : body.length < 700 ? 65 : 144);
  iv.setUint8(9, Math.round(rateMbps * 2));
  iv.setUint16(10, freq & 0xffff, true);
  // flags 低 4 位是带宽编码：0=20MHz 1=40 3=80 4=160（解析侧据此推算占频半宽）
  const bwCode = widthMHz >= 160 ? 4 : widthMHz >= 80 ? 3 : widthMHz >= 40 ? 1 : 0;
  iv.setUint16(12, bwCode, true);
  iv.setInt8(14, sigDbm);
  const out = new Uint8Array(it.length + body.length);
  out.set(it, 0); out.set(body, it.length);
  return out;
}

/** 6GHz 单帧包装（存量调用方契约不变） */
function rtWrap(ch: number, sigDbm: number, body: Uint8Array, fcsBad = false): Uint8Array {
  return rtWrapAt(f6(ch), 20, sigDbm, body, fcsBad);
}
export const AP6 = 'F4:CE:22:6B:01:E7', STA6A = '88:A4:C2:5F:11:D3', STA6B = '3C:5A:B7:9D:44:E1';
export function frame6(o: DemoFrameInput, ch: number, sig = -48, fcsBad = false): Uint8Array {
  return rtWrap(ch, sig, buildFrame(o), fcsBad);
}
export function assemble6(frames: FSeq, ch: number, sig = -48, fcsBad = false): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt } of frames) {
    t += dt;
    const data = frame6(f, ch, sig, fcsBad);
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(t), true);
    hv.setUint32(4, Math.floor((t % 1) * 1e6), true);
    hv.setUint32(8, data.length, true);
    hv.setUint32(12, data.length, true);
    parts.push(h, data);
  }
  const buf = new Uint8Array(24 + parts.reduce((s, p) => s + p.length, 0));
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 127, true);
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

export interface FSeqAt {
  f: DemoFrameInput;
  dt: number;
  /** 该帧 radiotap 频点（MHz）：同一次抓包里不同 BSS 各在自己的信道上 */
  freq?: number;
  width?: number;
  sig?: number;
  fcsBad?: boolean;
  /** Radiotap flags bit0：标记该帧属于 A-MPDU 聚合（聚合率统计依据） */
  ampdu?: boolean;
  /** 该帧 radiotap 实测速率（Mbps，500kbps 精度）：邻区低速大包场景必须显式给，否则按帧长启发式会高估 */
  rateMbps?: number;
}

/**
 * 802.11 重传的时间惩罚（µs）：原帧发送 + SIFS + ACK 超时 + DIFS + 随机退避 + 重发。
 *
 * 依据 IEEE 802.11-2020 §10.3.2（DCF/EDCA 信道接入）与 §10.22（重传）：
 * - SIFS = 16µs（2.4/5GHz OFDM），ACK 超时按 SIFS + ACK 时长计；
 * - DIFS = SIFS + 2×SlotTime，5GHz 下 SlotTime = 9µs → DIFS = 34µs；
 * - 退避从 [0, CW] 中随机取整数个时隙，每次重传 CW 翻倍（CWmin=15 → 31 → 63 → 127）；
 * - 重发本身再占一次完整帧时长（前导 + 载荷 + SIFS + ACK）。
 *
 * 关键量级（实测，见下方注释）：80B 小包连续 5 次重传的惩罚约 2.88ms，
 * 相对 10ms 的音频包间隔约 29%；但 RFC 3550 的 J 是 1/16 平滑值，
 * 单帧 2.88ms 的偏移经平滑后只剩约 0.2ms，远低于 30ms 告警线。
 *
 * 这是协议与算法的量级关系，不是建模缺陷：
 * - 802.11 单次重传的退避窗口（CWmin=15 → 135µs）远小于音频包间隔（10~20ms）；
 * - 即使 CW 翻倍到 CWmax=1023（9.2ms），连续重传 5~6 次也只有 3~5ms；
 * - 要产生 30ms 级抖动，需要「信道被邻区长时间占用」或「队列积压」，
 *   而不是单帧重传——这正是 multi-sta-audio-saturated 场景（邻区抢占 + 介质饱和）的定位。
 *
 * 因此本函数只负责让重传帧在时间轴上真实晚到（供 retry-bit 与空口时长统计使用），
 * 不承诺单靠重传就能造出 30ms 抖动。
 */
function retryPenaltyUs(f: DemoFrameInput): number {
  const SIFS_US = 16;
  const SLOT_US = 9;          // 5GHz OFDM 时隙
  const ACK_US = 24;
  const DIFS_US = SIFS_US + 2 * SLOT_US; // 34µs
  const CW_MIN = 15;
  // 连续重传次数：由载荷长度派生（可复现，不用 Math.random）。
  // 小包场景载荷 80B → 5 次连续重传；大包场景载荷更长 → 次数更多。
  const payloadLen = typeof f.payload === 'number' ? f.payload : (f.payload?.length ?? 0);
  const bytes = payloadLen + 40; // 载荷 + 802.11/LLC/IP/UDP 头
  const attempts = 5 + (bytes % 2); // 5~6 次连续重传
  let total = 0;
  let cw = CW_MIN;
  for (let a = 0; a < attempts; a++) {
    // 每次重传：一次完整发送 + DIFS + 平均退避（CW/2 个时隙）
    const txUs = 20 + (bytes * 8) / 24 + SIFS_US + ACK_US; // 24Mbps 典型小包速率
    total += txUs + DIFS_US + (cw / 2) * SLOT_US;
    cw = Math.min(cw * 2 + 1, 1023); // CW 翻倍，上限 CWmax
  }
  return total;
}

/**
 * 按帧指定频点/带宽组装 pcap（linktype 127）。
 * 邻区场景必须这样做：主 AP 与邻区 AP 的信道不同，而 assemble() 只能全篇同一信道。
 */
export function assembleRadiotap(frames: FSeqAt[], base: { freq: number; width?: number; sig?: number }): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt, freq, width, sig, fcsBad, ampdu, rateMbps } of frames) {
    // 802.11 重传时序：原帧发完 → 等 SIFS+ACK 超时 → DIFS + 随机退避（CW 翻倍）→ 重发。
    // 重传帧的到达时间因此比正常帧晚「一次完整发送 + 退避窗口」，且退避是随机的。
    // 这是小包场景抖动的物理来源：固定开销放大信道占用 → 竞争加剧 → ACK 丢失 → 重传。
    // 不建模这一步，retry 帧会和正常帧一样准时到达，RTP 抖动永远算不出来。
    t += dt + (f.retry ? retryPenaltyUs(f) / 1e6 : 0);
    const data = rtWrapAt(freq ?? base.freq, width ?? base.width ?? 20, sig ?? base.sig ?? -48, buildFrame(f), fcsBad, ampdu, rateMbps);
    const h = new Uint8Array(16);
    const hv = new DataView(h.buffer);
    hv.setUint32(0, Math.floor(t), true);
    hv.setUint32(4, Math.floor((t % 1) * 1e6), true);
    hv.setUint32(8, data.length, true);
    hv.setUint32(12, data.length, true);
    parts.push(h, data);
  }
  const buf = new Uint8Array(24 + parts.reduce((s, p) => s + p.length, 0));
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
  dv.setUint32(16, 262144, true); dv.setUint32(20, 127, true);
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

/** 场景组导出契约：id → 合成函数 */
export type ScenarioBuilders = Record<string, () => ArrayBuffer>;
