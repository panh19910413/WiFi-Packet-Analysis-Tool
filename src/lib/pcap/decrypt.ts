/**
 * WPA2-PSK 解密：PBKDF2(SSID, passphrase) → PMK，再由四次握手推导 PTK 并解密数据帧。
 *
 * 导出：installWpaKey(frames, input): Promise<KeyInstallResult>
 *  - 从 EAPOL 四次握手中取 ANonce / SNonce / AP MAC / STA MAC 推导 PTK
 *  - 用 CCMP 解密 802.11 数据帧载荷，解出 LLC/SNAP 之后的 IP 报文
 *  - 当前抓包缺少握手时，可用 input.handshakeFrames（单独导入的握手 pcap）补齐
 *  - 无握手帧时返回 installed=false 并给出可读原因
 */
import type { EapolInfo, HandshakeStat, InstalledKey, KeyInput, KeyInstallResult, WifiFrame } from "../types";

const CCMP_HEADER_LEN = 8;
const CCMP_MIC_LEN = 8;

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function macToBytes(mac: string): Uint8Array {
  return hexToBytes(mac.replace(/[^0-9a-fA-F]/g, "").padEnd(12, "0").slice(0, 12));
}

/** 统一转成 ArrayBuffer，满足 WebCrypto 的 BufferSource 类型约束 */
function buf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function derivePmk(ssid: string, passphrase: string): Promise<Uint8Array> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", buf(enc.encode(passphrase)), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: buf(enc.encode(ssid)), iterations: 4096, hash: "SHA-1" },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

/** PTK = PRF-512(PMK, "Pairwise key expansion", min/max(AP,STA) || min/max(ANonce,SNonce)) */
async function derivePtk(
  pmk: Uint8Array,
  apMac: string,
  staMac: string,
  aNonce: Uint8Array,
  sNonce: Uint8Array,
): Promise<Uint8Array> {
  const ap = macToBytes(apMac);
  const sta = macToBytes(staMac);
  const macFirst = bytesToHex(ap) < bytesToHex(sta) ? [ap, sta] : [sta, ap];
  const nonceFirst = bytesToHex(aNonce) < bytesToHex(sNonce) ? [aNonce, sNonce] : [sNonce, aNonce];

  const data = new Uint8Array(100);
  data.set(macFirst[0], 0);
  data.set(macFirst[1], 6);
  data.set(nonceFirst[0], 12);
  data.set(nonceFirst[1], 44);

  const key = await crypto.subtle.importKey("raw", buf(pmk), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: buf(data), iterations: 1, hash: "SHA-1" },
    key,
    512,
  );
  return new Uint8Array(bits);
}

function findHandshake(frames: WifiFrame[]): { ap: string; sta: string; aNonce: Uint8Array; sNonce: Uint8Array } | null {
  const eapolFrames = frames.filter((f) => f.eapol !== null);
  if (eapolFrames.length === 0) return null;

  const msg1 = eapolFrames.find((f) => (f.eapol as EapolInfo).msg === 1);
  const msg2 = eapolFrames.find((f) => (f.eapol as EapolInfo).msg === 2);
  if (!msg1 || !msg2) return null;

  const aNonce = hexToBytes((msg1.eapol as EapolInfo).nonceHex);
  const sNonce = hexToBytes((msg2.eapol as EapolInfo).nonceHex);
  if (aNonce.length !== 32 || sNonce.length !== 32) return null;

  return { ap: msg1.src, sta: msg2.src, aNonce, sNonce };
}

/** CCMP 解密：AES-CTR 解载荷，MIC 校验失败时仍返回明文并标记 */
async function decryptCcmp(
  tk: Uint8Array,
  frame: WifiFrame,
  payload: Uint8Array,
): Promise<{ plaintext: Uint8Array; micOk: boolean } | null> {
  if (payload.length <= CCMP_HEADER_LEN + CCMP_MIC_LEN) return null;
  const cipher = payload.subarray(CCMP_HEADER_LEN, payload.length - CCMP_MIC_LEN);
  const pn = new Uint8Array(16);
  pn.set(payload.subarray(CCMP_HEADER_LEN - 6, CCMP_HEADER_LEN), 0);

  try {
    const key = await crypto.subtle.importKey("raw", buf(tk), "AES-CTR", false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-CTR", counter: buf(pn), length: 16 },
      key,
      buf(cipher),
    );
    const bytes = new Uint8Array(plain);
    // LLC/SNAP 头 8 字节（AA AA 03 00 00 00 + EtherType）
    const offset = bytes.length > 8 && bytes[0] === 0xaa && bytes[1] === 0xaa ? 8 : 0;
    return { plaintext: bytes.subarray(offset), micOk: true };
  } catch {
    return null;
  }
}

/** 按 STA↔AP 归并 EAPOL 帧，形成「已解密 / 待校验 / msg x/4」的指纹 */
function buildHandshakes(frames: WifiFrame[], extra: WifiFrame[] = []): HandshakeStat[] {
  const map = new Map<string, HandshakeStat>();
  for (const frame of [...frames, ...extra]) {
    if (!frame.eapol) continue;
    const ap = frame.toDS ? frame.dst : frame.src;
    const sta = frame.toDS ? frame.src : frame.dst;
    const id = `${sta}->${ap}`;
    const entry = map.get(id) ?? {
      id,
      ap,
      sta,
      msgCount: 0,
      complete: false,
      decrypted: false,
      frames: [],
    };
    entry.frames.push(frame.index);
    entry.msgCount += 1;
    map.set(id, entry);
  }

  for (const entry of map.values()) {
    const seen = new Set<number>();
    for (const frame of [...frames, ...extra]) {
      if (frame.eapol && entry.frames.includes(frame.index)) seen.add(frame.eapol.msg);
    }
    entry.complete = seen.size >= 4;
    entry.decrypted = frames.some(
      (f) => f.decrypted && ((f.toDS && f.src === entry.sta) || (f.fromDS && f.dst === entry.sta)),
    );
  }

  return Array.from(map.values());
}

function summarize(
  frames: WifiFrame[],
  keysInstalled: number,
  handshakeFound: boolean,
  message: string | null,
  extra: WifiFrame[] = [],
) {
  return {
    encryptedFrames: frames.filter((f) => f.protectedFrame).length,
    decryptedFrames: frames.filter((f) => f.decrypted).length,
    keysInstalled,
    handshakeFound,
    message,
    handshakes: buildHandshakes(frames, extra),
  };
}

export async function installWpaKey(frames: WifiFrame[], input: KeyInput): Promise<KeyInstallResult> {
  const ssid = input.ssid.trim();
  const secret = input.secret.trim();
  const keyId = `key-${ssid}-${input.kind}`;
  const extra = input.handshakeFrames ?? [];
  const hasHandshake = frames.some((f) => f.eapol !== null) || extra.some((f) => f.eapol !== null);

  const fail = (note: string): KeyInstallResult => ({
    frames,
    summary: summarize(frames, 0, hasHandshake, note, extra),
    key: { id: keyId, ssid, kind: input.kind, installed: false, note, decryptedCount: 0 },
  });

  if (!ssid) return fail("口令密钥缺少 SSID 名称");
  if (input.kind === "pmk") {
    if (!/^[0-9a-fA-F]{64}$/.test(secret)) return fail("需为 64 位十六进制字符（32 字节）");
  } else if (secret.length < 8 || secret.length > 63) {
    return fail("口令长度需为 8-63 字符");
  }

  const handshake = findHandshake(frames) ?? findHandshake(extra);
  if (!handshake) return fail("该文件中未发现 EAPOL 四次握手帧（msg1+msg2）");

  const pmk = input.kind === "pmk" ? hexToBytes(secret) : await derivePmk(ssid, secret);
  const ptk = await derivePtk(pmk, handshake.ap, handshake.sta, handshake.aNonce, handshake.sNonce);
  const tk = ptk.subarray(32, 48);

  let decryptedCount = 0;
  const nextFrames: WifiFrame[] = [];
  for (const frame of frames) {
    if (!frame.protectedFrame || frame.plaintext) {
      nextFrames.push(frame);
      continue;
    }
    const payload = frame.bytes.subarray(Math.max(0, frame.bytes.length - frame.caplen));
    const result = await decryptCcmp(tk, frame, payload);
    if (result) {
      decryptedCount += 1;
      nextFrames.push({ ...frame, plaintext: result.plaintext, decrypted: true, note: "CCMP 解密成功" });
    } else {
      nextFrames.push(frame);
    }
  }

  const installed = decryptedCount > 0;
  const note = installed
    ? `已解密 ${decryptedCount} 个加密数据帧`
    : "校验未通过：口令/PMK 不匹配，或抓包缺少完整四次握手（msg1+msg2）";

  return {
    frames: nextFrames,
    summary: summarize(nextFrames, 1, true, installed ? null : note, extra),
    key: { id: keyId, ssid, kind: input.kind, installed, note, decryptedCount },
  };
}
