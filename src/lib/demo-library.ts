// ============ 测试数据 demo 库：按典型异常场景合成 pcap（linktype 0 = IEEE 802.11）============
import type { FrameStatus } from '@/types/pcap';

const macBytes = (mac: string) => mac.split(':').map((h) => parseInt(h, 16));
const enc = new TextEncoder();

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
}

function buildFrame(o: DemoFrameInput): Uint8Array {
  if (o.fc !== undefined) {
    const d = new Uint8Array(24 + (o.mgmtBody?.length ?? 0));
    d[0] = o.fc; d[1] = 0;
    d[2] = 0x3c; d[3] = 0x00;
    // 广播地址特殊处理（Probe 等 addr1=ff:...）
    const a1 = o.ap === 'ff:ff:ff:ff:ff:ff' && o.dir === 'ul' ? o.ap : o.dir === 'dl' ? o.sta : o.ap;
    const a2 = o.dir === 'dl' ? o.ap : o.sta;
    macBytes(a1).forEach((b, i) => (d[4 + i] = b));
    macBytes(a2).forEach((b, i) => (d[10 + i] = b));
    macBytes(o.ap === 'ff:ff:ff:ff:ff:ff' ? o.sta : o.ap).forEach((b, i) => (d[16 + i] = b));
    o.mgmtBody?.forEach((b, i) => (d[24 + i] = b));
    return d;
  }
  const pl = o.payload !== undefined ? (typeof o.payload === 'number' ? new Uint8Array(Math.max(0, o.payload)) : o.payload) : new Uint8Array(40);
  const l4 = o.udp ? 8 : 20;
  const d = new Uint8Array(24 + 8 + 20 + l4 + pl.length);
  d[0] = 0x08; d[1] = (o.dir === 'ul' ? 0x01 : 0x02) | (o.retry ? 0x08 : 0) | (o.order ? 0x80 : 0);
  d[2] = 0x3c; d[3] = 0x01;
  const a1 = o.dir === 'ul' ? o.ap : o.sta, a2 = o.dir === 'ul' ? o.sta : o.ap;
  macBytes(a1).forEach((b, i) => (d[4 + i] = b));
  macBytes(a2).forEach((b, i) => (d[10 + i] = b));
  macBytes(o.ap).forEach((b, i) => (d[16 + i] = b));
  d[24] = 0xaa; d[25] = 0xaa; d[26] = 0x03; d[29] = 0x00;
  d[30] = 0x08; d[31] = 0x00;
  const ip = 32;
  const total = 20 + l4 + pl.length;
  d[ip] = 0x45; d[ip + 2] = total >> 8; d[ip + 3] = total & 0xff;
  d[ip + 6] = 0x40; d[ip + 8] = 64; d[ip + 9] = o.udp ? 17 : 6;
  (o.srcIP ?? '192.168.1.50').split('.').forEach((s, i) => (d[ip + 12 + i] = +s));
  (o.dstIP ?? '10.0.0.5').split('.').forEach((s, i) => (d[ip + 16 + i] = +s));
  const l4o = ip + 20;
  const sp = o.sport ?? 51234, dp = o.dport ?? 443;
  d[l4o] = sp >> 8; d[l4o + 1] = sp & 0xff; d[l4o + 2] = dp >> 8; d[l4o + 3] = dp & 0xff;
  if (o.udp) {
    const ul = 8 + pl.length;
    d[l4o + 4] = ul >> 8; d[l4o + 5] = ul & 0xff;
  } else {
    const sv = o.seq ?? 1000, av = o.ack ?? 1000;
    d[l4o + 4] = sv >> 24; d[l4o + 5] = sv >> 16; d[l4o + 6] = sv >> 8; d[l4o + 7] = sv;
    d[l4o + 8] = av >> 24; d[l4o + 9] = av >> 16; d[l4o + 10] = av >> 8; d[l4o + 11] = av;
    d[l4o + 12] = 0x50; d[l4o + 13] = o.tcpFlags ?? 0x18;
    const w = o.window ?? 65535;
    d[l4o + 14] = w >> 8; d[l4o + 15] = w & 0xff;
  }
  d.set(pl, l4o + l4);
  return d;
}

function assemble(frames: Array<{ f: DemoFrameInput; dt: number }>): ArrayBuffer {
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
function dnsQuery(name: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1);
  return new Uint8Array(q);
}
function dnsResponse(name: string, ip: string, txid = 0x1a2b): Uint8Array {
  const q: number[] = [txid >> 8, txid & 0xff, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
  for (const l of name.split('.')) q.push(l.length, ...[...l].map((c) => c.charCodeAt(0)));
  q.push(0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 4, 64, ...ip.split('.').map(Number));
  return new Uint8Array(q);
}
function dhcpDiscover(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 1; m[1] = 6; m[2] = 5; // BOOTREQUEST
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 1; m[243] = 255; // Message Type: DISCOVER
  return m;
}
function dhcpNak(): Uint8Array {
  const m = new Uint8Array(248);
  m[0] = 2; m[1] = 6; m[2] = 5; // BOOTREPLY
  m[28] = 0x33; m[29] = 0x34; m[30] = 0x35; m[31] = 0x36;
  m[236] = 0x63; m[237] = 0x82; m[238] = 0x53; m[239] = 0x63;
  m[240] = 53; m[241] = 1; m[242] = 6; m[243] = 255; // Message Type: NAK
  return m;
}
function httpReq(path: string, host: string): Uint8Array {
  return enc.encode(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DemoSTA/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`);
}
function httpResp(code: number, reason: string): Uint8Array {
  return enc.encode(`HTTP/1.1 ${code} ${reason}\r\nContent-Length: 0\r\nServer: nginx\r\n\r\n`);
}
function tlsClientHello(sni: string): Uint8Array {
  const sniB = [...sni].map((c) => c.charCodeAt(0));
  const ext = [0, 0, 0, sniB.length + 5, 0, sniB.length + 3, 0, sniB.length, ...sniB];
  const hs = [1, 0, 0, 40 + ext.length, 3, 3, ...new Array(32).fill(7), 0, 0, 0, ...ext, 0, 0];
  const rec = [22, 3, 1, (hs.length >> 8) & 0xff, hs.length & 0xff, ...hs];
  return new Uint8Array(rec);
}
function beaconBody(ssid: string, channel: number): number[] {
  const b: number[] = [...new Array(8).fill(0), 0x64, 0, 0x00, 0x21, 0, 0];
  b.push(0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0)));
  b.push(1, 8, 0x82, 0x84, 0x8c, 0x96, 0x24, 0x30, 0x48, 0x60);
  b.push(3, 1, channel); // DS set → 信道
  return b;
}
function assocReqBody(ssid: string): number[] {
  return [0x31, 0x00, 0x2c, 0x01, 0x00, 0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0))];
}
function assocRespBody(status: number): number[] {
  return [0x31, 0x04, 0x2c, 0x01, status & 0xff, (status >> 8) & 0xff];
}
function deauthBody(reason: number): number[] {
  return [reason & 0xff, (reason >> 8) & 0xff];
}

// ---------- 场景生成器 ----------
const STA1 = 'A4:83:E7:2B:1C:9F', STA2 = 'D0:C5:D3:F1:88:2A', AP = '9C:2F:71:A4:5D:0B';
const GW = '10.0.0.5';
type FSeq = Array<{ f: DemoFrameInput; dt: number }>;

function normalTraffic(n: number, base: number, dt = 0.2): FSeq {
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

export interface DemoScenario {
  id: string;
  name: string;
  desc: string;
  fileName: string;
  highlights: FrameStatus[];
  hint: string;
  build: () => ArrayBuffer;
}

// ---------- 6GHz (WiFi 6E/7) 场景辅助 ----------
// 6GHz 信道号 → 中心频点 MHz：ch n → 5950 + 5n（UNII-5..8，支持 320MHz 宽频）
const f6 = (ch: number) => 5950 + ch * 5;
// 带 Radiotap(IEEE80211 Channel present bit=bit11) 的帧封装，使解析器可推导 6GHz 频段
function rtWrap(ch: number, sigDbm: number, body: Uint8Array): Uint8Array {
  const it = new Uint8Array(14);
  const iv = new DataView(it.buffer);
  iv.setUint8(0, 0); iv.setUint8(1, 0); // version/pad
  iv.setUint16(2, 14, true);            // it_len
  iv.setUint32(4, (1 << 5) | (1 << 11), true); // present: bit5=dBM_AntSignal bit11=Channel(freq+flags)
  iv.setInt8(8, sigDbm);                // dBMAntSignal(i8)
  iv.setUint16(10, f6(ch) & 0xffff, true); // freq(MHz)
  iv.setUint16(12, 0x140, true);        // channel flags
  const out = new Uint8Array(it.length + body.length);
  out.set(it, 0); out.set(body, it.length);
  return out;
}
// 6GHz 数据帧：buildFrame 后套 Radiotap 头（携带 6GHz 中心频点），供频段识别
const AP6 = 'F4:CE:22:6B:01:E7', STA6A = '88:A4:C2:5F:11:D3', STA6B = '3C:5A:B7:9D:44:E1';
function frame6(o: DemoFrameInput, ch: number, sig = -48): Uint8Array {
  return rtWrap(ch, sig, buildFrame(o));
}
/** 6GHz 场景专用组装：每帧前加 Radiotap(Channel+dBM_AntSignal)，linktype=127 */
function assemble6(frames: FSeq, ch: number): ArrayBuffer {
  const parts: Uint8Array[] = [];
  let t = Date.now() / 1000 - 90;
  for (const { f, dt } of frames) {
    t += dt;
    const data = frame6(f, ch);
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
  dv.setUint32(16, 262144, true); dv.setUint32(20, 127, true); // linktype 127 = IEEE 802.11 Radiotap
  let o = 24;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf.buffer;
}

export const DEMO_SCENARIOS: DemoScenario[] = [
  {
    id: 'deauth-flood',
    name: 'Deauth 攻击风暴',
    desc: 'AP 侧连续发送 Deauthenticate（reason 2/7），随后终端重连。识别踢站攻击与强制重连行为。',
    fileName: 'demo_deauth_flood.pcap',
    highlights: ['deauth'],
    hint: '管理/认证层过滤下查看连续 Deauth 帧与 reason code。',
    build: () => {
      const fr: FSeq = [...normalTraffic(40, 443)];
      for (let i = 0; i < 12; i++) {
        fr.push({ dt: 0.05, f: { fc: 0xc0, dir: 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, mgmtBody: deauthBody(i % 2 ? 2 : 7) } });
      }
      fr.push(...normalTraffic(30, 443));
      return assemble(fr);
    },
  },
  {
    id: 'assoc-reject',
    name: '关联拒绝 / 认证失败',
    desc: 'STA 发起 Authentication 与 Association Request，AP 返回非零 status code（12/17），终端反复重试无法入网。',
    fileName: 'demo_assoc_reject.pcap',
    highlights: ['assoc-fail'],
    hint: '管理/认证层查看 Assoc Response 的 statusReason 字段。',
    build: () => {
      const fr: FSeq = [...normalTraffic(20, 443)];
      for (let r = 0; r < 4; r++) {
        fr.push({ dt: 0.3, f: { fc: 0xb0, dir: 'ul', sta: STA1, ap: AP, mgmtBody: [0, 0, 0, 0, 0, 0] } });
        fr.push({ dt: 0.02, f: { fc: 0xb0, dir: 'dl', sta: STA1, ap: AP, mgmtBody: [0, 0, 0, 0, 12, 0] } });
        fr.push({ dt: 0.15, f: { fc: 0x00, dir: 'ul', sta: STA1, ap: AP, mgmtBody: assocReqBody('Office-5G') } });
        fr.push({ dt: 0.02, f: { fc: 0x10, dir: 'dl', sta: STA1, ap: AP, mgmtBody: assocRespBody(r < 2 ? 12 : 17) } });
      }
      fr.push(...normalTraffic(20, 443));
      return assemble(fr);
    },
  },
  {
    id: 'tcp-retransmit',
    name: 'TCP 重传与快重传',
    desc: '下行链路丢包导致大量重传位帧与重复 ACK 触发的快重传链，空口质量恶化时最常见。',
    fileName: 'demo_tcp_retransmit.pcap',
    highlights: ['retransmit', 'fast-retransmit', 'dup-ack'],
    hint: '传输层观察同 Seq 号重复出现与 dup-ack 计数。',
    build: () => {
      const fr: FSeq = [];
      let seq = 5000;
      for (let i = 0; i < 60; i++) {
        const retrans = i % 7 === 0;
        if (!retrans) seq += 1460;
        fr.push({
          dt: 0.08,
          f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 51234,
            seq, ack: 9000, retry: retrans, payload: 1460 },
        });
        if (i % 7 === 5) {
          for (let k = 0; k < 4; k++) {
            fr.push({ dt: 0.01, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 51234, dport: 443, seq: 9000, ack: seq, tcpFlags: 0x10, payload: 0 } });
          }
        }
      }
      return assemble(fr);
    },
  },
  {
    id: 'zero-window',
    name: '零窗口与窗口停滞',
    desc: '接收端 TCP 窗口收缩为 0，发送端被迫停发；伴随 Window Update 反复不增长，典型的端侧缓冲耗尽。',
    fileName: 'demo_zero_window.pcap',
    highlights: ['zero-window', 'window-update-stall'],
    hint: '传输层查看 window=0 帧与其后的窗口停滞序列。',
    build: () => {
      const fr: FSeq = [...normalTraffic(15, 443)];
      for (let i = 0; i < 10; i++) {
        fr.push({ dt: 0.12, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 51234, dport: 443, seq: 8000, ack: 20000, tcpFlags: 0x10, window: 0 } });
        fr.push({ dt: 0.3, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 51234, seq: 20000, ack: 8000, tcpFlags: 0x10, window: 1200, payload: 1100 } });
      }
      return assemble(fr);
    },
  },
  {
    id: 'dns-fail',
    name: 'DNS 解析异常',
    desc: '终端对可疑域名反复查询、部分查询 1 秒内无任何响应（请求无响应），拖慢业务首包时延。',
    fileName: 'demo_dns_fail.pcap',
    highlights: ['no-response'],
    hint: '应用层查看 DNS 查询与缺失回包的配对。',
    build: () => {
      const fr: FSeq = [];
      for (let i = 0; i < 14; i++) {
        const name = i % 3 === 0 ? 'cdn-update.example-sinkhole.cn' : 'api.vendor-app.cn';
        fr.push({ dt: 0.25, f: { dir: 'ul', sta: i % 2 ? STA1 : STA2, ap: AP, srcIP: '192.168.1.50', dstIP: '223.5.5.5', sport: 40000 + i, dport: 53, udp: true, payload: dnsQuery(name, 0x1a2b + i) } });
        if (i % 4 !== 2) {
          fr.push({ dt: 0.03, f: { dir: 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, srcIP: '223.5.5.5', dstIP: '192.168.1.50', sport: 53, dport: 40000 + i, udp: true, payload: dnsResponse(name, '93.184.216.34', 0x1a2b + i) } });
        }
      }
      fr.push(...normalTraffic(15, 443));
      return assemble(fr);
    },
  },
  {
    id: 'http-error',
    name: 'HTTP 5xx 服务异常',
    desc: '明文 HTTP 业务出现 502/503 连续错误响应，配合上下文可定位网关回源失败的时间段。',
    fileName: 'demo_http_error.pcap',
    highlights: ['http-error'],
    hint: '应用层查看 HTTP 状态码与 Host 归属。',
    build: () => {
      const fr: FSeq = [];
      for (let i = 0; i < 12; i++) {
        fr.push({ dt: 0.2, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 52000 + i, dport: 80, payload: httpReq('/v1/status', 'portal.local') } });
        fr.push({ dt: 0.05, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 52000 + i, payload: httpResp(i % 3 === 0 ? 200 : i % 3 === 1 ? 502 : 503, i % 3 === 0 ? 'OK' : i % 3 === 1 ? 'Bad Gateway' : 'Service Unavailable') } });
      }
      return assemble(fr);
    },
  },
  {
    id: 'tls-fail',
    name: 'TLS 握手失败',
    desc: 'Client Hello 携带 SNI 后服务端直接回 TLS Alert（handshake failure），证书或协议版本协商类故障。',
    fileName: 'demo_tls_fail.pcap',
    highlights: ['tls-handshake-fail', 'tls-alert'],
    hint: '应用层展开 TLS 记录可见 alert description。',
    build: () => {
      const fr: FSeq = [];
      const alert = new Uint8Array([21, 3, 3, 0, 2, 2, 40]);
      for (let i = 0; i < 6; i++) {
        fr.push({ dt: 0.4, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 53000 + i, dport: 443, payload: tlsClientHello('update.device-vendor.cn') } });
        fr.push({ dt: 0.06, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 53000 + i, payload: alert } });
      }
      fr.push(...normalTraffic(15, 443));
      return assemble(fr);
    },
  },
  {
    id: 'dhcp-nak',
    name: 'DHCP NAK 地址冲突',
    desc: '终端迁移网段后仍请求旧 IP，服务器回 DHCP NAK 强制重新发现，表现为反复获取地址失败。',
    fileName: 'demo_dhcp_nak.pcap',
    highlights: ['dhcp-nak'],
    hint: '应用层 UDP 67/68 端口查看消息类型。',
    build: () => {
      const fr: FSeq = [...normalTraffic(10, 443)];
      for (let i = 0; i < 4; i++) {
        fr.push({ dt: 0.5, f: { dir: 'ul', sta: STA2, ap: AP, srcIP: '0.0.0.0', dstIP: '255.255.255.255', sport: 68, dport: 67, udp: true, payload: dhcpDiscover() } });
        fr.push({ dt: 0.04, f: { dir: 'dl', sta: STA2, ap: AP, srcIP: '192.168.1.1', dstIP: '255.255.255.255', sport: 67, dport: 68, udp: true, payload: dhcpNak() } });
      }
      return assemble(fr);
    },
  },
  {
    id: 'weak-signal',
    name: '弱信号高重传',
    desc: '边缘覆盖区域终端持续以低速率收发，retry 位密集出现，吞吐塌方的典型空口特征。',
    fileName: 'demo_weak_signal.pcap',
    highlights: ['retry-bit'],
    hint: '空口层结合证据行中的重传位统计查看。',
    build: () => {
      const fr: FSeq = [];
      for (let i = 0; i < 70; i++) {
        fr.push({ dt: 0.1, f: { dir: i % 2 ? 'ul' : 'dl', sta: STA2, ap: AP, srcIP: i % 2 ? '192.168.1.52' : GW, dstIP: i % 2 ? GW : '192.168.1.52', sport: 54000 + i, dport: 443, retry: i % 3 === 0, payload: 200 + (i % 5) * 60 } });
      }
      return assemble(fr);
    },
  },
  {
    id: 'beacon-probe',
    name: 'Beacon/Probe 扫描全景',
    desc: '多 SSID Beacon（含信道信息）与终端 Probe Request 扫描，用于环境信道占用与隐藏网排查体验。',
    fileName: 'demo_beacon_probe.pcap',
    highlights: [],
    hint: '载入后切到「AP 资源利用率」视图查看各 BSSID 空口占比。',
    build: () => {
      const fr: FSeq = [];
      const ssids: Array<[string, number]> = [['Office-5G', 36], ['Guest-2.4G', 6], ['IOT-NET', 149]];
      for (let i = 0; i < 30; i++) {
        const [s, ch] = ssids[i % 3];
        fr.push({ dt: 0.1, f: { fc: 0x80, dir: 'dl', sta: STA1, ap: `9C:2F:71:0${i % 3}:5D:0${ch % 9}`, mgmtBody: beaconBody(s, ch) } });
        if (i % 5 === 0) fr.push({ dt: 0.05, f: { fc: 0x40, dir: 'ul', sta: STA1, ap: 'ff:ff:ff:ff:ff:ff', mgmtBody: [4, 0, ...[...s].map((c) => c.charCodeAt(0))] } });
      }
      fr.push(...normalTraffic(20, 443));
      return assemble(fr);
    },
  },
  {
    id: 'wifi6e-6g-deauth',
    name: '6GHz Deauth 攻击风暴（WiFi 6E）',
    desc: '6GHz 频段 AP（信道 37 / 5950+ MHz）连续发送 Deauthenticate 踢站，终端被迫重连。验证 6G 环境下的管理帧攻击识别与频段归属。',
    fileName: 'demo_wifi6e_deauth.pcap',
    highlights: ['deauth'],
    hint: '载入后在「AP 资源利用率」查看 6G 频段徽标；空口层过滤看连续 Deauth 帧。',
    build: () => {
      const fr: FSeq = [];
      for (let i = 0; i < 8; i++) fr.push({ dt: 0.1, f: { fc: 0x80, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: beaconBody('Lab-6E', 37) } });
      for (let i = 0; i < 14; i++) {
        fr.push({ dt: 0.15, f: { dir: i % 2 ? 'ul' : 'dl', sta: i % 3 ? STA6A : STA6B, ap: AP6, srcIP: i % 2 ? '192.168.9.20' : GW, dstIP: i % 2 ? GW : '192.168.9.20', sport: 56000 + i, dport: 443, payload: 120 + (i % 4) * 80 } });
      }
      for (let i = 0; i < 10; i++) fr.push({ dt: 0.04, f: { fc: 0xc0, dir: 'dl', sta: i % 2 ? STA6A : STA6B, ap: AP6, mgmtBody: deauthBody(i % 2 ? 2 : 7) } });
      for (let i = 0; i < 10; i++) fr.push({ dt: 0.12, f: { dir: 'ul', sta: STA6A, ap: AP6, srcIP: '192.168.9.20', dstIP: GW, sport: 56100 + i, dport: 443, payload: 100 } });
      return assemble6(fr, 37);
    },
  },
  {
    id: 'wifi7-6g-mlo-stall',
    name: '6GHz 高重传与窗口停滞（WiFi 7）',
    desc: 'WiFi 7 6GHz 宽频链路（信道 93）边缘覆盖下 retry 位密集、TCP 窗口收缩为 0，吞吐塌方。验证 6G 数据面异常与频段统计。',
    fileName: 'demo_wifi7_6g_stall.pcap',
    highlights: ['retry-bit', 'zero-window', 'window-update-stall'],
    hint: '传输层查看 window=0 序列；AP 视图确认该 BSSID 归属 6G 频段。',
    build: () => {
      const fr: FSeq = [];
      let seq = 9000;
      for (let i = 0; i < 50; i++) {
        const retrans = i % 4 === 0;
        if (!retrans) seq += 1460;
        fr.push({ dt: 0.06, f: { dir: 'dl', sta: STA6A, ap: AP6, srcIP: GW, dstIP: '192.168.9.20', sport: 443, dport: 57100, seq, ack: 15000, retry: retrans, payload: 1400 } });
        if (i % 6 === 5) fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA6A, ap: AP6, srcIP: '192.168.9.20', dstIP: GW, sport: 57100, dport: 443, seq: 15000, ack: seq, tcpFlags: 0x10, window: 0 } });
      }
      return assemble6(fr, 93);
    },
  },
  {
    id: 'wifi6e-6g-assoc-reject',
    name: '6GHz 关联拒绝（WiFi 6E）',
    desc: '终端向 6GHz SSID 发起认证与关联，AP 返回非零 status code（12/17），反复重试无法入网。验证 6G 管理/认证层故障定位。',
    fileName: 'demo_wifi6e_assoc_reject.pcap',
    highlights: ['assoc-fail'],
    hint: '管理/认证层展开 Assoc Response 的 statusReason；AP 视图显示 6G 徽标。',
    build: () => {
      const fr: FSeq = [];
      for (let r = 0; r < 5; r++) {
        fr.push({ dt: 0.3, f: { fc: 0xb0, dir: 'ul', sta: STA6B, ap: AP6, mgmtBody: [0, 0, 0, 0, 0, 0] } });
        fr.push({ dt: 0.02, f: { fc: 0xb0, dir: 'dl', sta: STA6B, ap: AP6, mgmtBody: [0, 0, 0, 0, 0, 0] } });
        fr.push({ dt: 0.15, f: { fc: 0x00, dir: 'ul', sta: STA6B, ap: AP6, mgmtBody: assocReqBody('Lab-6E') } });
        fr.push({ dt: 0.02, f: { fc: 0x10, dir: 'dl', sta: STA6B, ap: AP6, mgmtBody: assocRespBody(r < 3 ? 12 : 17) } });
      }
      for (let i = 0; i < 6; i++) fr.push({ dt: 0.2, f: { fc: 0x80, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: beaconBody('Lab-6E', 37) } });
      return assemble6(fr, 37);
    },
  },
];

/** 按场景 id 生成 pcap ArrayBuffer */
export function buildDemoPcap(id: string): ArrayBuffer | null {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  return sc ? sc.build() : null;
}
