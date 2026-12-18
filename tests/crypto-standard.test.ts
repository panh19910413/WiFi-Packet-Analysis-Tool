// 密码学标准的独立参照验证：全部用 node:crypto（OpenSSL）作为对照侧，
// 项目实现必须逐字节一致才算正确。这是防止「自证自洽」的关键测试。
import { describe, expect, it } from 'vitest';
import { createCipheriv, createHmac, pbkdf2Sync } from 'node:crypto';
import {
  ccmpDecrypt,
  ccmpEncrypt,
  computeEapolMic,
  derivePmk,
  derivePtk,
  prfX,
  verifyEapolMic,
  hexToBytes,
  type CcmpHeader,
} from '../src/lib/wpa-crypto';

const buf = (u: Uint8Array) => Buffer.from(u);

/** 用 OpenSSL 单块 ECB 加密构造标准 AES-128 原语 */
function refEcb(key: Uint8Array, block: Buffer): Buffer {
  const c = createCipheriv('aes-128-ecb', buf(key), null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(block), c.final()]);
}

/** RFC 3610 / 802.11 CCMP 参照实现（全部基于 OpenSSL AES） */
function refCcmp(tk: Uint8Array, hdr: CcmpHeader, pn: Uint8Array, plain: Uint8Array): Buffer {
  const nonce = Buffer.alloc(13);
  nonce[0] = hdr.tid & 0x0f;
  nonce.set(buf(hdr.a2).subarray(0, 6), 1);
  nonce.set(buf(pn).subarray(0, 6), 7);
  const aadLen = hdr.a4 ? 30 : 22;
  const aad = Buffer.alloc(aadLen);
  aad[0] = hdr.fc[0];
  aad[1] = hdr.fc[1] & ~0x40;
  aad.set(buf(hdr.a1).subarray(0, 6), 2);
  aad.set(buf(hdr.a2).subarray(0, 6), 8);
  aad[14] = hdr.sc[0] & 0x0f;
  aad[15] = 0;
  if (hdr.a4) aad.set(buf(hdr.a4).subarray(0, 6), 16);

  const msgLen = plain.length;
  const b0 = Buffer.alloc(16);
  b0[0] = 0x59;
  nonce.copy(b0, 1);
  b0[14] = (msgLen >> 8) & 0xff;
  b0[15] = msgLen & 0xff;

  // CBC-MAC
  let x = refEcb(tk, b0);
  const aadBlock = Buffer.alloc(2 + aad.length + ((16 - ((2 + aad.length) % 16)) % 16));
  aadBlock[0] = (aad.length >> 8) & 0xff;
  aadBlock[1] = aad.length & 0xff;
  aad.copy(aadBlock, 2);
  const feed = (data: Buffer) => {
    for (let i = 0; i < data.length; i += 16) {
      const blk = Buffer.alloc(16);
      data.copy(blk, 0, i, Math.min(i + 16, data.length));
      x = refEcb(tk, Buffer.from(x.map((v, k) => v ^ blk[k])));
    }
  };
  feed(aadBlock);
  feed(Buffer.from(plain));

  // CTR
  const ct = Buffer.alloc(msgLen);
  for (let i = 0, blk = 1; i < msgLen; i += 16, blk++) {
    const a = Buffer.alloc(16);
    a[0] = 0x01;
    nonce.copy(a, 1);
    a[14] = (blk >> 8) & 0xff;
    a[15] = blk & 0xff;
    const ks = refEcb(tk, a);
    for (let j = 0; j < Math.min(16, msgLen - i); j++) ct[i + j] = plain[i + j] ^ ks[j];
  }
  const out = Buffer.concat([ct, Buffer.from(x.subarray(0, 8))]);
  return out;
}

const HDR: CcmpHeader = {
  fc: Uint8Array.of(0x88, 0x41), // QoS 数据帧 + Protected + toDS
  a1: hexToBytes('9c2f71a45008'),
  a2: hexToBytes('a483e72b1c9f'),
  sc: Uint8Array.of(0x3c, 0x01),
  tid: 5,
};

describe('密码学标准对照', () => {
  it('AES-128 单块加密符合 FIPS-197 向量（经 CCMP 路径间接验证）', () => {
    // 用全零 TK + 固定输入，先确认本实现在 ECB 等价路径上给出标准结果：
    // CCMP 的 CTR 首块 = AES(0x01||nonce||counter=1)，直接与 OpenSSL 对照
    const tk = new Uint8Array(16);
    const pn = hexToBytes('000000000001');
    const out = ccmpEncrypt(tk, HDR, pn, new Uint8Array(16));
    const ref = refCcmp(tk, HDR, pn, new Uint8Array(16));
    expect(buf(out).toString('hex')).toBe(ref.toString('hex'));
  });

  it('PRF-X 符合 IEEE 802.11 定义（对照 node hmac-sha1）', () => {
    const key = new Uint8Array(32).fill(0x0b);
    const label = new TextEncoder().encode('Pairwise key expansion');
    const data = new Uint8Array(76).map((_, i) => (i * 7) & 0xff);
    const base = Buffer.concat([Buffer.from(label), Buffer.from([0]), Buffer.from(data)]);
    const ref = Buffer.alloc(48);
    for (let i = 0, off = 0; off < 48; i++, off += 20) {
      const blk = createHmac('sha1', Buffer.from(key)).update(base).update(Buffer.from([i])).digest();
      blk.copy(ref, off, 0, Math.min(20, 48 - off));
    }
    expect(Buffer.from(prfX(key, label, data, 384)).toString('hex')).toBe(ref.toString('hex'));
  });

  it('PBKDF2 派生 PMK 与 OpenSSL 一致（PBKDF2-SHA1/4096/32）', () => {
    const ref = pbkdf2Sync('password', 'IEEE', 4096, 32, 'sha1');
    expect(Buffer.from(derivePmk('password', 'IEEE')).toString('hex')).toBe(ref.toString('hex'));
  });

  it('CCMP 加解密往返：明文完整还原，改动密文必须校验失败', () => {
    const tk = hexToBytes('00112233445566778899aabbccddeeff');
    const pn = hexToBytes('010203040506');
    const plain = new TextEncoder().encode('AAAA BBBB CCCC DDDD 中文测试 payload');
    const sealed = ccmpEncrypt(tk, HDR, pn, plain);
    expect(buf(sealed).toString('hex')).toBe(refCcmp(tk, HDR, pn, plain).toString('hex'));
    const opened = ccmpDecrypt(tk, HDR, pn, sealed);
    expect(opened && Buffer.from(opened).toString('hex')).toBe(Buffer.from(plain).toString('hex'));
    const tampered = sealed.slice();
    tampered[3] ^= 0xff;
    expect(ccmpDecrypt(tk, HDR, pn, tampered)).toBeNull();
    // 头字段参与认证：换 A2 必须失败（旧实现 AAD 只有 A2，无法区分方向，这里一并锁住）
    const otherHdr = { ...HDR, a2: hexToBytes('a483e72b1c00') };
    expect(ccmpDecrypt(tk, otherHdr, pn, sealed)).toBeNull();
  });

  it('PTK 推导对 A2/A1 顺序不敏感（Min/Max 规范化）', () => {
    const pmk = new Uint8Array(32).fill(7);
    const ap = hexToBytes('9c2f71a45008');
    const sta = hexToBytes('a483e72b1c9f');
    const an = new Uint8Array(32).fill(0x11);
    const sn = new Uint8Array(32).fill(0x22);
    const a = Buffer.from(derivePtk(pmk, ap, sta, an, sn)).toString('hex');
    const b = Buffer.from(derivePtk(pmk, sta, ap, sn, an)).toString('hex');
    expect(a).toBe(b);
    expect(a.length).toBe(96);
  });

  it('EAPOL MIC 使用描述符偏移 78（而非 80）', () => {
    const kck = new Uint8Array(16).fill(0xaa);
    const body = new Uint8Array(100).fill(0x11);
    body.fill(0, 78, 94);
    const mic = computeEapolMic(kck, body);
    const withMic = body.slice();
    withMic.set(mic, 78);
    expect(verifyEapolMic(kck, withMic)).toBe(true);
    // 旧口径 80..96 写回必须失败：证明偏移已切到规范位置
    const wrong = body.slice();
    wrong.set(mic, 80);
    expect(verifyEapolMic(kck, wrong)).toBe(false);
  });
});
