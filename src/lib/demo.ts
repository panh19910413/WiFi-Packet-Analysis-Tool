/**
 * 演示抓包数据：办公室 5G 环境（3 个 AP / 4 个 STA / 含 WPA2 四次握手与多类异常）。
 * 纯前端合成，不依赖任何外部文件，用于「载入演示抓包」与首次体验。
 */
import type { EapolInfo, IpInfo, ParseResult, TcpInfo, UdpInfo, WifiFrame } from "./types";

const AP_MAIN = "a4:2b:8c:11:20:01";
const AP_5G2 = "a4:2b:8c:11:20:02";
const AP_2G = "a4:2b:8c:11:20:03";
const SSID_MAIN = "Office-5G";
const SSID_5G2 = "Office-5G-Guest";
const SSID_2G = "Office-2.4G";

const STA_LAPTOP = "3c:22:fb:7a:10:aa";
const STA_PHONE = "8c:85:90:2f:44:bb";
const STA_CAM = "b0:4e:26:9d:31:cc";
const STA_TABLET = "f0:18:98:5c:77:dd";

const BASE_TS = 1766000000;

interface Ctx {
  frames: WifiFrame[];
  ts: number;
}

function macBytes(mac: string): number[] {
  return mac.split(":").map((part) => parseInt(part, 16));
}

function buildBytes(src: string, dst: string, bssid: string, toDS: boolean, fromDS: boolean, retry: boolean, prot: boolean, payloadLen: number): Uint8Array {
  const total = 24 + 8 + payloadLen;
  const bytes = new Uint8Array(total);
  bytes[0] = 0x08;
  bytes[1] = (toDS ? 0x01 : 0) | (fromDS ? 0x02 : 0) | (prot ? 0x40 : 0);
  bytes.set(macBytes(dst), 4);
  bytes.set(macBytes(src), 10);
  bytes.set(macBytes(bssid), 16);
  bytes[22] = retry ? 0x08 : 0x00;
  for (let i = 24; i < total; i += 1) bytes[i] = (i * 37 + payloadLen) & 0xff;
  return bytes;
}

function push(
  ctx: Ctx,
  opts: {
    src: string;
    dst: string;
    bssid: string;
    toDS?: boolean;
    fromDS?: boolean;
    retry?: boolean;
    prot?: boolean;
    rssi?: number;
    channel?: number;
    subtype?: string;
    frameType?: WifiFrame["frameType"];
    ip?: IpInfo | null;
    tcp?: TcpInfo | null;
    udp?: UdpInfo | null;
    eapol?: EapolInfo | null;
    plaintext?: Uint8Array | null;
    note?: string | null;
    wireLen?: number;
    durationUs?: number;
  },
): WifiFrame {
  const payloadLen = opts.tcp?.payloadLen ?? opts.udp?.len ?? 0;
  const bytes = buildBytes(opts.src, opts.dst, opts.bssid, !!opts.toDS, !!opts.fromDS, !!opts.retry, !!opts.prot, payloadLen);
  const frame: WifiFrame = {
    index: ctx.frames.length + 1,
    ts: ctx.ts,
    caplen: bytes.length,
    wireLen: opts.wireLen ?? bytes.length,
    truncated: (opts.wireLen ?? bytes.length) > bytes.length,
    frameType: opts.frameType ?? "data",
    subtypeLabel: opts.subtype ?? "QoS Data",
    src: opts.src,
    dst: opts.dst,
    bssid: opts.bssid,
    toDS: !!opts.toDS,
    fromDS: !!opts.fromDS,
    retry: !!opts.retry,
    protectedFrame: !!opts.prot,
    qos: true,
    fragment: 0,
    seq: ctx.frames.length % 4096,
    rssi: opts.rssi ?? -52,
    channel: opts.channel ?? 36,
    durationUs: opts.durationUs ?? Math.round((bytes.length * 8) / 433 * 1.6),
    bytes,
    ip: opts.ip ?? null,
    tcp: opts.tcp ?? null,
    udp: opts.udp ?? null,
    eapol: opts.eapol ?? null,
    plaintext: opts.plaintext ?? null,
    // 演示数据自带明文载荷，视作已解密帧，便于展示解密结果
    decrypted: !!opts.plaintext,
    note: opts.note ?? null,
  };
  ctx.frames.push(frame);
  return frame;
}

function ip(src: string, dst: string, proto: number, protoName: IpInfo["protoName"], totalLen: number, fragOffset = 0, moreFrag = false): IpInfo {
  return { src, dst, proto, protoName, ttl: 64, id: 0x4a00 + Math.floor(Math.random() * 200), totalLen, fragOffset, moreFrag };
}

function tcp(srcPort: number, dstPort: number, seq: number, ack: number, flags: Partial<TcpInfo> & { payloadLen?: number }): TcpInfo {
  return {
    srcPort,
    dstPort,
    seq,
    ack,
    flags: "",
    syn: !!flags.syn,
    ackFlag: flags.ackFlag ?? true,
    fin: !!flags.fin,
    rst: !!flags.rst,
    psh: !!flags.psh,
    win: flags.win ?? 64240,
    payloadLen: flags.payloadLen ?? 0,
  };
}

function textBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export async function buildDemoParseResult(): Promise<ParseResult> {
  const started = performance.now();
  const ctx: Ctx = { frames: [], ts: BASE_TS };

  const tick = (ms: number) => {
    ctx.ts += ms / 1000;
  };

  /* ---------- 1. 三个 AP 的 Beacon ---------- */
  const beacons: Array<[string, string, number, number]> = [
    [AP_MAIN, SSID_MAIN, 36, -38],
    [AP_5G2, SSID_5G2, 44, -55],
    [AP_2G, SSID_2G, 6, -61],
  ];
  for (const [bssid, , channel, rssi] of beacons) {
    push(ctx, {
      src: bssid,
      dst: "ff:ff:ff:ff:ff:ff",
      bssid,
      frameType: "mgmt",
      subtype: "Beacon",
      channel,
      rssi,
      durationUs: 320,
      note: `SSID 广播 · 信道 ${channel}`,
    });
    tick(4);
  }

  /* ---------- 2. 笔记本 WPA2 四次握手 ---------- */
  const nonceAp = "9f1c2d3e4a5b6c7d8e9f0a1b2c3d4e5f";
  const nonceSta = "1a2b3c4d5e6f708192a3b4c5d6e7f809";
  push(ctx, { src: STA_LAPTOP, dst: AP_MAIN, bssid: AP_MAIN, toDS: true, subtype: "Authentication", frameType: "mgmt", rssi: -41, note: "Open System 认证" });
  tick(2);
  push(ctx, { src: STA_LAPTOP, dst: AP_MAIN, bssid: AP_MAIN, toDS: true, subtype: "Association Request", frameType: "mgmt", rssi: -41, note: "关联请求 · RSN WPA2-PSK" });
  tick(3);
  push(ctx, { src: AP_MAIN, dst: STA_LAPTOP, bssid: AP_MAIN, fromDS: true, subtype: "Association Response", frameType: "mgmt", rssi: -40, note: "关联成功 · AID 3" });
  tick(6);
  push(ctx, { src: AP_MAIN, dst: STA_LAPTOP, bssid: AP_MAIN, fromDS: true, prot: true, eapol: { msg: 1, keyInfo: 0x008a, replay: 1, nonceHex: nonceAp }, rssi: -40, note: "EAPOL msg1 · ANonce" });
  tick(3);
  push(ctx, { src: STA_LAPTOP, dst: AP_MAIN, bssid: AP_MAIN, toDS: true, prot: true, eapol: { msg: 2, keyInfo: 0x010a, replay: 1, nonceHex: nonceSta }, rssi: -41, note: "EAPOL msg2 · SNonce + MIC" });
  tick(4);
  push(ctx, { src: AP_MAIN, dst: STA_LAPTOP, bssid: AP_MAIN, fromDS: true, prot: true, eapol: { msg: 3, keyInfo: 0x13ca, replay: 2, nonceHex: nonceAp }, rssi: -40, note: "EAPOL msg3 · GTK 下发" });
  tick(2);
  push(ctx, { src: STA_LAPTOP, dst: AP_MAIN, bssid: AP_MAIN, toDS: true, prot: true, eapol: { msg: 4, keyInfo: 0x030a, replay: 2, nonceHex: nonceSta }, rssi: -41, note: "EAPOL msg4 · 握手完成" });
  tick(8);

  /* ---------- 3. 笔记本正常 HTTPS 会话（含重传 / 重复 ACK / 慢响应） ---------- */
  const laptopIp = "10.20.3.41";
  const serverIp = "104.18.32.7";
  let seq = 1000;
  let ack = 5000;
  for (let i = 0; i < 6; i += 1) {
    push(ctx, {
      src: STA_LAPTOP,
      dst: AP_MAIN,
      bssid: AP_MAIN,
      toDS: true,
      prot: true,
      rssi: -44,
      ip: ip(laptopIp, serverIp, 6, "TCP", 1400),
      tcp: tcp(51234, 443, seq, ack, { psh: true, payloadLen: 1360 }),
      plaintext: textBytes(`GET /api/v2/telemetry HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n#${i}`),
    });
    seq += 1360;
    tick(11);
    push(ctx, {
      src: AP_MAIN,
      dst: STA_LAPTOP,
      bssid: AP_MAIN,
      fromDS: true,
      prot: true,
      rssi: -46,
      ip: ip(serverIp, laptopIp, 6, "TCP", 1400),
      tcp: tcp(443, 51234, ack, seq, { ackFlag: true, payloadLen: 0 }),
    });
    ack += 1360;
    tick(9);
  }
  // 重传：同一 seq 再次发送
  push(ctx, {
    src: STA_LAPTOP,
    dst: AP_MAIN,
    bssid: AP_MAIN,
    toDS: true,
    prot: true,
    retry: true,
    rssi: -47,
    ip: ip(laptopIp, serverIp, 6, "TCP", 1400),
    tcp: tcp(51234, 443, seq - 1360, ack, { psh: true, payloadLen: 1360 }),
    note: "空口重传位 + TCP 重传",
  });
  tick(14);
  // 重复 ACK
  for (let i = 0; i < 3; i += 1) {
    push(ctx, {
      src: AP_MAIN,
      dst: STA_LAPTOP,
      bssid: AP_MAIN,
      fromDS: true,
      prot: true,
      rssi: -46,
      ip: ip(serverIp, laptopIp, 6, "TCP", 40),
      tcp: tcp(443, 51234, ack, seq - 1360, { ackFlag: true }),
      note: "重复 ACK（同一确认号）",
    });
    tick(3);
  }
  // 慢响应：请求后 480ms 才回第一个字节
  push(ctx, {
    src: STA_LAPTOP,
    dst: AP_MAIN,
    bssid: AP_MAIN,
    toDS: true,
    prot: true,
    rssi: -45,
    ip: ip(laptopIp, serverIp, 6, "TCP", 120),
    tcp: tcp(51234, 443, seq, ack, { psh: true, payloadLen: 80 }),
    plaintext: textBytes("GET /api/v2/slow-report HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n"),
  });
  seq += 80;
  tick(480);
  push(ctx, {
    src: AP_MAIN,
    dst: STA_LAPTOP,
    bssid: AP_MAIN,
    fromDS: true,
    prot: true,
    rssi: -46,
    ip: ip(serverIp, laptopIp, 6, "TCP", 1400),
    tcp: tcp(443, 51234, ack, seq, { psh: true, payloadLen: 1200 }),
    plaintext: textBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"),
  });
  ack += 1200;
  tick(12);

  /* ---------- 4. 手机：弱信号 + 零窗口 + 分片 ---------- */
  const phoneIp = "10.20.3.77";
  for (let i = 0; i < 4; i += 1) {
    push(ctx, {
      src: STA_PHONE,
      dst: AP_MAIN,
      bssid: AP_MAIN,
      toDS: true,
      prot: true,
      rssi: -78 - i,
      ip: ip(phoneIp, "142.250.72.14", 6, "TCP", 1400),
      tcp: tcp(49812, 443, 2000 + i * 1200, 9000, { psh: true, payloadLen: 1200 }),
      plaintext: textBytes(`POST /gcm/send HTTP/1.1\r\nHost: mtalk.google.com\r\n\r\n#${i}`),
    });
    tick(16);
  }
  // 零窗口
  push(ctx, {
    src: AP_MAIN,
    dst: STA_PHONE,
    bssid: AP_MAIN,
    fromDS: true,
    prot: true,
    rssi: -80,
    ip: ip("142.250.72.14", phoneIp, 6, "TCP", 40),
    tcp: tcp(443, 49812, 9000, 6800, { ackFlag: true, win: 0 }),
    note: "接收窗口为 0",
  });
  tick(20);
  // 分片
  push(ctx, {
    src: AP_MAIN,
    dst: STA_PHONE,
    bssid: AP_MAIN,
    fromDS: true,
    prot: true,
    rssi: -79,
    ip: ip("142.250.72.14", phoneIp, 17, "UDP", 1480, 0, true),
    udp: { srcPort: 443, dstPort: 49813, len: 1460 },
    note: "IP 分片 1/2（MF=1）",
  });
  tick(2);
  push(ctx, {
    src: AP_MAIN,
    dst: STA_PHONE,
    bssid: AP_MAIN,
    fromDS: true,
    prot: true,
    rssi: -79,
    ip: ip("142.250.72.14", phoneIp, 17, "UDP", 620, 185, false),
    udp: { srcPort: 443, dstPort: 49813, len: 600 },
    note: "IP 分片 2/2（偏移 185）",
  });
  tick(24);

  /* ---------- 5. 摄像头：RST 重置 + 截断帧 ---------- */
  const camIp = "10.20.3.120";
  push(ctx, {
    src: STA_CAM,
    dst: AP_MAIN,
    bssid: AP_MAIN,
    toDS: true,
    prot: true,
    rssi: -63,
    ip: ip(camIp, "10.20.3.5", 6, "TCP", 60),
    tcp: tcp(40122, 554, 3000, 0, { syn: true, ackFlag: false }),
    note: "RTSP 建连",
  });
  tick(6);
  push(ctx, {
    src: AP_MAIN,
    dst: STA_CAM,
    bssid: AP_MAIN,
    fromDS: true,
    prot: true,
    rssi: -64,
    ip: ip("10.20.3.5", camIp, 6, "TCP", 40),
    tcp: tcp(554, 40122, 0, 3001, { rst: true, ackFlag: true }),
    note: "服务端 RST 重置连接",
  });
  tick(9);
  push(ctx, {
    src: STA_CAM,
    dst: AP_MAIN,
    bssid: AP_MAIN,
    toDS: true,
    prot: true,
    rssi: -66,
    wireLen: 1514,
    durationUs: 260,
    ip: ip(camIp, "10.20.3.5", 6, "TCP", 1400),
    tcp: tcp(40122, 554, 3001, 0, { psh: true, payloadLen: 1360 }),
    note: "快照长度不足，帧被截断",
  });
  tick(30);

  /* ---------- 6. 平板：Deauth 踢出 + 流静默 ---------- */
  const tabletIp = "10.20.3.88";
  for (let i = 0; i < 3; i += 1) {
    push(ctx, {
      src: STA_TABLET,
      dst: AP_5G2,
      bssid: AP_5G2,
      toDS: true,
      prot: true,
      rssi: -58,
      channel: 44,
      ip: ip(tabletIp, "151.101.1.69", 6, "TCP", 1400),
      tcp: tcp(52100, 443, 7000 + i * 900, 12000, { psh: true, payloadLen: 900 }),
      plaintext: textBytes(`GET /feed?page=${i} HTTP/1.1\r\nHost: api.example.net\r\n\r\n`),
    });
    tick(18);
  }
  push(ctx, {
    src: AP_5G2,
    dst: STA_TABLET,
    bssid: AP_5G2,
    fromDS: true,
    frameType: "mgmt",
    subtype: "Deauthentication",
    channel: 44,
    rssi: -57,
    note: "AP 主动踢出（reason 7）",
  });
  tick(4200);
  push(ctx, {
    src: STA_TABLET,
    dst: AP_5G2,
    bssid: AP_5G2,
    toDS: true,
    prot: true,
    rssi: -59,
    channel: 44,
    ip: ip(tabletIp, "151.101.1.69", 6, "TCP", 1400),
    tcp: tcp(52100, 443, 9700, 12000, { psh: true, payloadLen: 900 }),
    note: "静默 4.2s 后恢复",
  });
  tick(26);

  /* ---------- 7. 2.4G 频段：信道拥塞 ---------- */
  for (let i = 0; i < 10; i += 1) {
    push(ctx, {
      src: i % 2 === 0 ? STA_CAM : STA_PHONE,
      dst: AP_2G,
      bssid: AP_2G,
      toDS: true,
      prot: true,
      retry: i % 3 === 0,
      rssi: -68 - (i % 4),
      channel: 6,
      durationUs: 900,
      ip: ip(i % 2 === 0 ? camIp : phoneIp, "10.20.3.9", 17, "UDP", 1200),
      udp: { srcPort: 5000 + i, dstPort: 9000, len: 1180 },
    });
    tick(7);
  }

  const frames = ctx.frames;
  const durationSec = frames.length ? frames[frames.length - 1].ts - frames[0].ts : 0;

  return {
    fileName: "office-5g-demo.pcap",
    fileSize: frames.reduce((sum, f) => sum + f.caplen, 0),
    format: "demo",
    linkType: 127,
    linkTypeName: "IEEE802_11_RADIOTAP",
    frames,
    warnings: ["演示数据为本地合成，用于展示分析能力，不代表真实网络状况"],
    parseMs: Math.max(1, Math.round(performance.now() - started)),
    durationSec,
  };
}
