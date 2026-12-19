// WPA2 四次握手 + CCMP 加密数据帧场景组（端到端解密回归用）
// 口令 'testpass123'，SSID 'DemoWiFi'；ANonce/SNonce 固定，便于测试侧独立推导 TK 并构造密文。
import { assemble, STA1, AP, GW, type ScenarioBuilders, type FSeq } from '../demo-synth';
import { derivePmk, derivePtk, hexToBytes, macToBytes, ccmpEncrypt, computeEapolMic, type CcmpHeader } from '../wpa-crypto';

export const WPA_PASSPHRASE = 'testpass123';
export const WPA_SSID = 'DemoWiFi';
export const ANONCE_HEX = 'A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90';
export const SNONCE_HEX = '0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0';

/** 供测试与场景共用的真实 TK 推导 */
export function demoTemporalKey(): Uint8Array {
  const pmk = derivePmk(WPA_PASSPHRASE, WPA_SSID);
  const ptk = derivePtk(pmk, macToBytes(AP), macToBytes(STA1), hexToBytes(ANONCE_HEX), hexToBytes(SNONCE_HEX));
  return ptk.subarray(32, 48); // TK = KCK(16) || KEK(16) || TK(16) 的后 16B
}

/** msg2 的真实 Key MIC 所用 KCK（管线 verifyEapolMic 用 KCK 校验，必须同口径） */
function demoMsg2Mic(): Uint8Array {
  const pmk = derivePmk(WPA_PASSPHRASE, WPA_SSID);
  const ptk = derivePtk(pmk, macToBytes(AP), macToBytes(STA1), hexToBytes(ANONCE_HEX), hexToBytes(SNONCE_HEX));
  return ptk.subarray(0, 16); // KCK
}

/**
 * 构造一个 CCMP 加密的 QoS 数据帧：明文 = LLC/SNAP(0x0800)+IPv4+TCP(HTTP GET)
 *
 * CCMP 的 nonce 与 AAD 都取自 802.11 头本身（nonce = TID|A2|PN，AAD = FC|A1|A2|SC），
 * 因此必须先把头字段按上行方向（toDS：addr1=BSSID、addr2=SA）摆好，再交给 ccmpEncrypt，
 * 加密与解密两侧才能用同一组头字段算出相同的 nonce/AAD。旧签名只传 a2，缺 A1 与 SC，
 * 与真实空口帧的认证数据不一致。
 */
function encryptedDataFrame(tk: Uint8Array, pn6: number[], prio: number, plainL3: Uint8Array): Uint8Array {
  const snap = new Uint8Array([0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
  const plain = new Uint8Array(snap.length + plainL3.length);
  plain.set(snap); plain.set(plainL3, snap.length);

  const a1 = macToBytes(AP);     // 上行帧 addr1 = BSSID
  const a2 = macToBytes(STA1);   // 上行帧 addr2 = SA
  const da = macToBytes(AP);     // addr3 = DA（本场景 AP 即目的网关侧）
  const sc = new Uint8Array([0x3c, 0x01]); // Sequence Control：seq=0x13c, frag=0x0c

  // 802.11 QoS 数据帧头（24B 基础 + 2B QoS Control = 26B）
  const hdr = new Uint8Array(26);
  hdr[0] = 0x08;
  hdr[1] = 0x01 | 0x08 | 0x40; // toDS + QoS data(subtype 8) + Protected(bit14)
  hdr[2] = 0x3c; hdr[3] = 0x01; // Duration
  hdr.set(a1, 4);
  hdr.set(a2, 10);
  hdr.set(da, 16);
  hdr[22] = sc[0]; hdr[23] = sc[1];
  hdr[24] = prio & 0x0f; // QoS Control：低 4 位 = TID，CCMP nonce 的 Priority 即取此值
  hdr[25] = 0;

  const ccmpHeader: CcmpHeader = {
    fc: new Uint8Array([hdr[0], hdr[1]]),
    a1,
    a2,
    a3: da, // AAD 必须含 addr3，否则与真实抓包口径不一致
    sc,
    tid: prio,
  };
  // pn6 是 CCMP 头里的存储顺序（PN0 在前），而 nonce 要求 PN5..PN0（高位在前）。
  // 直接把 pn6 传给 ccmpEncrypt 会让加密侧 nonce 与解密侧解析出的 nonce 互为倒序，
  // 合成场景自己都解不开（真实抓包不受影响，因为两侧都从帧里读 PN）。
  const pnNonce = new Uint8Array([pn6[5], pn6[4], pn6[3], pn6[2], pn6[1], pn6[0]]);
  const body = ccmpEncrypt(tk, ccmpHeader, pnNonce, plain);

  // CCMP 头 8B：PN0 PN1 | KeyID(0)/ExtIV(1) | PN2 PN3 | PN4 PN5
  const ccmpHdr = new Uint8Array(8);
  ccmpHdr[0] = pn6[0]; ccmpHdr[1] = pn6[1];
  ccmpHdr[2] = 0x20; ccmpHdr[3] = 0; // KeyID=0，ExtIV=1
  ccmpHdr[4] = pn6[2]; ccmpHdr[5] = pn6[3];
  ccmpHdr[6] = pn6[4]; ccmpHdr[7] = pn6[5];

  const out = new Uint8Array(hdr.length + ccmpHdr.length + body.length);
  out.set(hdr); out.set(ccmpHdr, hdr.length); out.set(body, hdr.length + ccmpHdr.length);
  return out;
}

const macBytesOf = (mac: string) => mac.split(':').map((h) => parseInt(h, 16));

function ipv4TcpHttp(path: string, host: string): Uint8Array {
  const http = new TextEncoder().encode(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DemoSTA/1.0\r\n\r\n`);
  const total = 20 + 20 + http.length;
  const d = new Uint8Array(total);
  d[0] = 0x45; d[2] = total >> 8; d[3] = total & 0xff; d[6] = 0x40; d[8] = 64; d[9] = 6;
  [192, 168, 1, 50].forEach((b, i) => (d[12 + i] = b));
  [10, 0, 0, 5].forEach((b, i) => (d[16 + i] = b));
  // 标准 TCP 头 20B：sp/dport@20..23、seq@24..27、ack@28..31、flags@32..33、window@34..35；数据从 40 起
  const sp = 51234, dp = 80;
  d[20] = sp >> 8; d[21] = sp & 0xff; d[22] = dp >> 8; d[23] = dp & 0xff;
  d[32] = 0x50; d[33] = 0x18; d[34] = 0xff; d[35] = 0xff;
  d.set(http, 40);
  return d;
}

export const builders: ScenarioBuilders = {
  'eapol-decrypt': () => {
    const fr: FSeq = [];
    // 关联前 Beacon + Assoc 正常流程
    fr.push({ dt: 0.1, f: { fc: 0x80, dir: 'dl', sta: STA1, ap: AP, mgmtBody: beaconLike() } });
    // 四次握手 msg1..msg4（Protected 位置位，模拟真实空口加密 EAPOL）
    fr.push({ dt: 0.05, f: { dir: 'dl', sta: STA1, ap: AP, eapolMsg: 1, eapolAnonce: ANONCE_HEX, protected: true } });
    fr.push({ dt: 0.03, f: { dir: 'ul', sta: STA1, ap: AP, eapolMsg: 2, eapolSnonce: SNONCE_HEX, eapolMicFn: (frame) => computeEapolMic(demoMsg2Mic(), frame), protected: true } });
    fr.push({ dt: 0.03, f: { dir: 'dl', sta: STA1, ap: AP, eapolMsg: 3, eapolAnonce: ANONCE_HEX, eapolMic: MIC_PLACEHOLDER, protected: true } });
    fr.push({ dt: 0.02, f: { dir: 'ul', sta: STA1, ap: AP, eapolMsg: 4, eapolMic: MIC_PLACEHOLDER, protected: true } });
    // 握手完成后的加密业务流量（六条 CCMP 密文帧）
    const tk = demoTemporalKey();
    for (let i = 0; i < 6; i++) {
      const pn = [0x10 + i * 2, 0x20, 0x30, 0x40, 0x00, 0x00];
      const bytes = encryptedDataFrame(tk, pn, 0, ipv4TcpHttp(`/secret/api${i}.json`, 'corp.example.com'));
      fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA1, ap: AP, rawFrame: bytes } });
    }
    return assemble(fr);
  },
};

const MIC_PLACEHOLDER = 'DEADBEEFCAFE0123456789ABCDEF0123456789AB';
function beaconLike(): number[] {
  const ssid = [...'DemoWiFi'].map((c) => c.charCodeAt(0));
  return [...new Array(8).fill(0), 0x64, 0, 0x00, 0x21, 0, 0, 0, ssid.length, ...ssid, 1, 8, 0x82, 0x84, 0x8c, 0x96];
}
